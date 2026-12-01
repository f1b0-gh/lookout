//! Membership in a retained native snapshot and fresh confirmation at delivery
//! are deliberately different proofs. Only the latter can close a ranked read.
use super::{Authority, Profile, Reply, unavailable};
use lookout_executor::HuntRankSnapshot;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tokio::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Member,
    Capture,
    Current,
}

impl Mode {
    pub(super) fn header(self) -> &'static str {
        match self {
            Self::Member | Self::Capture => "x-lookout-hunt-checkpoint",
            Self::Current => "x-lookout-hunt-current-checkpoint",
        }
    }
}

pub(super) fn digest_text(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}

fn combined(scope: &[u8; 32], worker: &str, native: &str) -> Option<String> {
    if !digest_text(worker) || !digest_text(native) {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(b"lookout.hunt.checkpoint.v1\0");
    hash.update(scope);
    hash.update(worker.as_bytes());
    hash.update(native.as_bytes());
    Some(format!("{:x}", hash.finalize()))
}

pub(super) struct Check {
    mode: Mode,
    scope: [u8; 32],
    current: Option<String>,
}

#[derive(Clone)]
enum Capture {
    Prepared,
    Unavailable,
    Ready(Arc<HuntRankSnapshot>),
}

struct Cached {
    scope: [u8; 32],
    expires: Instant,
    capture: Capture,
}

#[derive(Default)]
pub(super) struct Snapshots(Mutex<Option<Cached>>);

impl Snapshots {
    pub(super) fn expire(&self) {
        if let Ok(mut entry) = self.0.lock()
            && entry.as_ref().is_some_and(|e| e.expires <= Instant::now())
        {
            *entry = None;
        }
    }

    fn set(&self, scope: [u8; 32], capture: Capture, seconds: u64) -> Result<(), Reply> {
        *self.0.lock().map_err(|_| unavailable(false))? = Some(Cached {
            scope,
            capture,
            expires: Instant::now() + Duration::from_secs(seconds),
        });
        Ok(())
    }

    // The global native output gate serializes these transitions. The first
    // request prepares the publisher. A separately authorized retry captures
    // Lookout's map so the two acquisitions have separate work deadlines.
    fn admission(&self, scope: [u8; 32], mode: Mode) -> Result<Capture, Reply> {
        let mut slot = self.0.lock().map_err(|_| unavailable(false))?;
        if let Some(entry) = slot.as_mut()
            && entry.expires > Instant::now()
        {
            if entry.scope != scope {
                return Ok(Capture::Unavailable);
            }
            if matches!(entry.capture, Capture::Ready(_)) {
                entry.expires = Instant::now() + Duration::from_secs(120);
            }
            return Ok(entry.capture.clone());
        }
        *slot = None;
        if mode != Mode::Member {
            return Ok(Capture::Unavailable);
        }
        *slot = Some(Cached {
            scope,
            capture: Capture::Prepared,
            expires: Instant::now() + Duration::from_secs(30),
        });
        Ok(Capture::Prepared)
    }

    pub(super) async fn begin(
        &self,
        mode: Mode,
        source: &crate::QuerySource,
        authority: &Authority,
        profile: &Profile,
        request: &str,
    ) -> Result<Option<Check>, Reply> {
        let b = &authority.binding;
        let scope = Sha256::digest(
            serde_json::to_vec(&(
                "lookout.hunt.scope.v1",
                &authority.team,
                &b.actor,
                &b.case_id,
                request,
                &b.tenant,
                &b.producer,
                &b.host_group,
                &profile.payload_fields,
                &profile.definitions,
                profile.event_filter_columns(),
                authority.catalogue.hunt_target(),
            ))
            .map_err(|_| unavailable(false))?,
        )
        .into();
        let mut current = None;
        if mode == Mode::Current {
            // Validate native data first. The worker's final check of source,
            // release, ledger and registry must follow this potentially long scan.
            let Capture::Ready(snapshot) = self.admission(scope, mode)? else {
                return Ok(None);
            };
            current = source
                .hunt_rank_checkpoint(
                    authority.delivery.0.clone(),
                    &authority.catalogue,
                    profile.native_projection(),
                )
                .await?;
            if current.as_deref() != Some(snapshot.checkpoint()) {
                self.set(scope, Capture::Unavailable, 1)?;
                return Ok(None);
            }
        }
        Ok(Some(Check {
            mode,
            scope,
            current,
        }))
    }

    pub(super) async fn proof(
        &self,
        check: Check,
        source: &crate::QuerySource,
        authority: &Authority,
        profile: &Profile,
        projection: &super::wire::Projected,
    ) -> Result<Option<(&'static str, String)>, Reply> {
        let Check {
            scope,
            mode,
            current,
        } = check;
        let Some(worker) = projection
            .worker_checkpoint
            .as_deref()
            .filter(|v| digest_text(v))
        else {
            return Ok(None);
        };
        if (mode == Mode::Current) != projection.worker_current {
            return Ok(None);
        }
        let native = match mode {
            Mode::Member | Mode::Capture => {
                let snapshot = match self.admission(scope, mode)? {
                    Capture::Prepared if mode == Mode::Member => {
                        return Ok(Some((
                            "x-lookout-hunt-checkpoint-prepared",
                            "v1".to_owned(),
                        )));
                    }
                    Capture::Prepared => {
                        let capture = source
                            .hunt_rank_snapshot(
                                authority.delivery.0.clone(),
                                &authority.catalogue,
                                profile.native_projection(),
                            )
                            .await?;
                        let Some(value) = capture else {
                            self.set(scope, Capture::Unavailable, 15)?;
                            return Ok(None);
                        };
                        let value = Arc::new(value);
                        self.set(scope, Capture::Ready(value.clone()), 120)?;
                        value
                    }
                    Capture::Ready(value) => value,
                    Capture::Unavailable => return Ok(None),
                };
                let rows = projection.public["rows"]
                    .as_array()
                    .ok_or_else(|| unavailable(false))?;
                if !snapshot.matches_page(rows) {
                    // Ineligible members can also indicate stale data. Give a
                    // later read a chance to capture the changed source once.
                    self.set(scope, Capture::Unavailable, 15)?;
                    return Ok(None);
                }
                snapshot.checkpoint().to_owned()
            }
            Mode::Current => {
                let Some(current) = current else {
                    return Ok(None);
                };
                current
            }
        };
        Ok(combined(&scope, worker, &native).map(|p| (mode.header(), p)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_scoped_prepared_request_can_start_capture() {
        let cache = Snapshots::default();
        assert!(matches!(
            cache.admission([1; 32], Mode::Capture),
            Ok(Capture::Unavailable)
        ));
        assert!(matches!(
            cache.admission([1; 32], Mode::Current),
            Ok(Capture::Unavailable)
        ));
        assert!(matches!(
            cache.admission([1; 32], Mode::Member),
            Ok(Capture::Prepared)
        ));
        assert!(matches!(
            cache.admission([2; 32], Mode::Capture),
            Ok(Capture::Unavailable)
        ));
        assert!(matches!(
            cache.admission([1; 32], Mode::Capture),
            Ok(Capture::Prepared)
        ));
    }

    #[test]
    fn both_independent_proofs_and_the_authorized_scope_bind_the_stamp() {
        let native = "01".repeat(32);
        let worker = "02".repeat(32);
        let token = combined(&[3; 32], &worker, &native).unwrap();
        assert_ne!(combined(&[4; 32], &worker, &native).unwrap(), token);
        assert_ne!(combined(&[3; 32], &native, &worker).unwrap(), token);
        assert_ne!(combined(&[3; 32], &worker, &worker).unwrap(), token);
        assert!(combined(&[3; 32], "", &native).is_none());
        assert!(combined(&[3; 32], &worker, &"FF".repeat(32)).is_none());
        assert_ne!(Mode::Current.header(), Mode::Member.header());
    }
}
