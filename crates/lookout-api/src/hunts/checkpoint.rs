//! Membership in a retained native snapshot and fresh confirmation at delivery
//! are deliberately different proofs. Only the latter can close a ranked read.
use super::{Authority, Profile, Reply, unavailable};
use lookout_executor::HuntRankSnapshot;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};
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
    reservation: Option<Arc<()>>,
}

#[derive(Clone)]
enum Capture {
    Prepared,
    Reserved {
        owner: Weak<()>,
        prepared_until: Instant,
    },
    Unavailable,
    Ready(Arc<HuntRankSnapshot>),
}

const MAX_SCOPES: usize = 16;
const CACHE_BYTES: usize = 80 * 1024 * 1024;

struct Cached<T> {
    scope: [u8; 32],
    expires: Instant,
    weight: usize,
    capture: T,
}

struct Entries<T>(VecDeque<Cached<T>>);

impl<T> Entries<T> {
    fn expire(&mut self, now: Instant) {
        self.0.retain(|entry| entry.expires > now);
    }

    // Most recently used first. The global native gate serializes captures,
    // so only one extra source scan can hold an unpublished map at a time.
    fn get(&mut self, scope: [u8; 32], now: Instant) -> Option<&mut Cached<T>> {
        self.expire(now);
        let index = self.0.iter().position(|entry| entry.scope == scope)?;
        let item = self.0.remove(index)?;
        self.0.push_front(item);
        self.0.front_mut()
    }

    fn set(&mut self, entry: Cached<T>, now: Instant) -> bool {
        self.0
            .retain(|old| old.scope != entry.scope && old.expires > now);
        let mut bytes = self.0.iter().map(|old| old.weight).sum::<usize>();
        if entry.weight > CACHE_BYTES {
            return false;
        }
        while self.0.len() >= MAX_SCOPES || bytes > CACHE_BYTES - entry.weight {
            let Some(old) = self.0.pop_back() else {
                return false;
            };
            bytes -= old.weight;
        }
        self.0.push_front(entry);
        true
    }
}

impl Entries<Capture> {
    fn lookup(&mut self, scope: [u8; 32], now: Instant) -> Option<&mut Cached<Capture>> {
        // A cancelled request releases its reservation on drop. A retry can
        // claim the remainder of the original Prepared window.
        for entry in &mut self.0 {
            if let Capture::Reserved {
                owner,
                prepared_until,
            } = &entry.capture
                && owner.strong_count() == 0
            {
                entry.expires = *prepared_until;
                entry.capture = Capture::Prepared;
            }
        }
        self.get(scope, now)
    }
}

impl Capture {
    fn reserved_for(&self, request: &Arc<()>) -> bool {
        matches!(self, Self::Reserved { owner, .. } if owner.ptr_eq(&Arc::downgrade(request)))
    }
}

pub(super) struct Snapshots(Mutex<Entries<Capture>>);

impl Default for Snapshots {
    fn default() -> Self {
        Self(Mutex::new(Entries(VecDeque::with_capacity(MAX_SCOPES))))
    }
}

impl Snapshots {
    pub(super) fn expire(&self) {
        if let Ok(mut entries) = self.0.lock() {
            entries.expire(Instant::now());
        }
    }

    fn set(
        &self,
        scope: [u8; 32],
        capture: Capture,
        seconds: u64,
        owner: Option<&Arc<()>>,
    ) -> Result<bool, Reply> {
        // Charge map and string capacities, the Arc value and its two counters.
        // Slot metadata has a separate fixed limit of MAX_SCOPES.
        let weight = match &capture {
            Capture::Ready(value) => {
                std::mem::size_of::<HuntRankSnapshot>()
                    + 2 * std::mem::size_of::<usize>()
                    + value.heap_bytes()
            }
            _ => 0,
        };
        let mut entries = self.0.lock().map_err(|_| unavailable(false))?;
        let now = Instant::now();
        if let Some(owner) = owner
            && !entries
                .get(scope, now)
                .is_some_and(|entry| entry.capture.reserved_for(owner))
        {
            return Ok(false);
        }
        Ok(entries.set(
            Cached {
                scope,
                capture,
                weight,
                expires: now + Duration::from_secs(seconds),
            },
            now,
        ))
    }

    fn admission(&self, scope: [u8; 32], mode: Mode) -> Result<Capture, Reply> {
        let mut entries = self.0.lock().map_err(|_| unavailable(false))?;
        let now = Instant::now();
        if let Some(entry) = entries.lookup(scope, now) {
            if matches!(entry.capture, Capture::Ready(_)) {
                entry.expires = now + Duration::from_secs(120);
            }
            return Ok(entry.capture.clone());
        }
        if mode != Mode::Member {
            return Ok(Capture::Unavailable);
        }
        entries.set(
            Cached {
                scope,
                capture: Capture::Prepared,
                weight: 0,
                expires: now + Duration::from_secs(30),
            },
            now,
        );
        Ok(Capture::Prepared)
    }

    fn capture_request(&self, scope: [u8; 32], deadline: Instant) -> Result<Option<Check>, Reply> {
        let mut entries = self.0.lock().map_err(|_| unavailable(false))?;
        let now = Instant::now();
        if deadline <= now {
            return Ok(None);
        }
        let Some(entry) = entries.lookup(scope, now) else {
            return Ok(None);
        };
        let reservation = match entry.capture {
            Capture::Prepared => {
                let owner = Arc::new(());
                entry.capture = Capture::Reserved {
                    owner: Arc::downgrade(&owner),
                    prepared_until: entry.expires,
                };
                entry.expires = deadline;
                Some(owner)
            }
            Capture::Ready(_) => None,
            _ => return Ok(None),
        };
        Ok(Some(Check {
            mode: Mode::Capture,
            scope,
            current: None,
            reservation,
        }))
    }

    fn admitted(&self, check: &Check) -> Result<Capture, Reply> {
        if let Some(owner) = &check.reservation {
            let mut entries = self.0.lock().map_err(|_| unavailable(false))?;
            let active = entries
                .get(check.scope, Instant::now())
                .is_some_and(|entry| entry.capture.reserved_for(owner));
            return Ok(if active {
                Capture::Prepared
            } else {
                Capture::Unavailable
            });
        }
        let state = self.admission(check.scope, check.mode)?;
        if check.mode == Mode::Capture && !matches!(state, Capture::Ready(_)) {
            return Ok(Capture::Unavailable);
        }
        Ok(state)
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
        if mode == Mode::Capture {
            let lease = &authority.delivery.0;
            lease.check_local().map_err(crate::access_error)?;
            return self.capture_request(scope, lease.work_deadline());
        }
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
                self.set(scope, Capture::Unavailable, 1, None)?;
                return Ok(None);
            }
        }
        Ok(Some(Check {
            mode,
            scope,
            current,
            reservation: None,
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
        let scope = check.scope;
        let mode = check.mode;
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
                let snapshot = match self.admitted(&check)? {
                    Capture::Prepared if mode == Mode::Member => {
                        return Ok(Some((
                            "x-lookout-hunt-checkpoint-prepared",
                            "v1".to_owned(),
                        )));
                    }
                    Capture::Prepared => {
                        let Some(owner) = check.reservation.as_ref() else {
                            return Ok(None);
                        };
                        let lease = &authority.delivery.0;
                        lease.check_local().map_err(crate::access_error)?;
                        let capture = source
                            .hunt_rank_snapshot(
                                lease.clone(),
                                &authority.catalogue,
                                profile.native_projection(),
                            )
                            .await?;
                        lease.check_local().map_err(crate::access_error)?;
                        let Some(value) = capture else {
                            self.set(scope, Capture::Unavailable, 15, Some(owner))?;
                            return Ok(None);
                        };
                        let value = Arc::new(value);
                        if !self.set(scope, Capture::Ready(value.clone()), 120, Some(owner))? {
                            return Ok(None);
                        }
                        value
                    }
                    Capture::Ready(value) => value,
                    Capture::Unavailable | Capture::Reserved { .. } => return Ok(None),
                };
                let rows = projection.public["rows"]
                    .as_array()
                    .ok_or_else(|| unavailable(false))?;
                if !snapshot.matches_page(rows) {
                    // Ineligible members can also indicate stale data. Give a
                    // later read a chance to capture the changed source once.
                    self.set(scope, Capture::Unavailable, 15, None)?;
                    return Ok(None);
                }
                snapshot.checkpoint().to_owned()
            }
            Mode::Current => {
                let Some(current) = check.current else {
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
    fn capture_admitted_before_slow_projection_outlives_the_prepared_marker() {
        let cache = Snapshots::default();
        let now = Instant::now();
        let scope = [1; 32];
        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        let check = cache
            .capture_request(scope, now + Duration::from_secs(120))
            .ok()
            .flatten()
            .unwrap();
        // The worker and independent native page projection finish 48 seconds later.
        cache
            .0
            .lock()
            .unwrap()
            .expire(now + Duration::from_secs(48));
        assert!(
            matches!(cache.admitted(&check), Ok(Capture::Prepared)),
            "authorized capture lost during native projection"
        );
    }

    #[test]
    fn only_one_concurrent_capture_can_claim_a_prepared_scope() {
        let cache = Snapshots::default();
        let scope = [1; 32];
        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        let deadline = Instant::now() + Duration::from_secs(120);
        let start = std::sync::Barrier::new(2);
        let [first, second] = std::thread::scope(|threads| {
            let run = || {
                start.wait();
                cache.capture_request(scope, deadline).ok().flatten()
            };
            let first = threads.spawn(run);
            [run(), first.join().unwrap()]
        });
        assert_ne!(first.is_some(), second.is_some());
        let request = first.or(second).unwrap();
        assert!(matches!(cache.admitted(&request), Ok(Capture::Prepared)));
        assert!(matches!(cache.capture_request([2; 32], deadline), Ok(None)));
        drop(request);
        // Cancellation returns only the remainder of the original window.
        let retry = cache
            .capture_request(scope, deadline)
            .ok()
            .flatten()
            .unwrap();
        drop(retry);
        let mut entries = cache.0.lock().unwrap();
        let expired = Instant::now() + Duration::from_secs(31);
        assert!(entries.lookup(scope, expired).is_none());
    }

    #[test]
    fn an_expired_evicted_or_replaced_reservation_cannot_install_a_snapshot() {
        let cache = Snapshots::default();
        let scope = [1; 32];
        let now = Instant::now();
        let deadline = now + Duration::from_secs(100);
        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        assert!(matches!(cache.capture_request(scope, now), Ok(None)));
        let expired = cache
            .capture_request(scope, deadline)
            .ok()
            .flatten()
            .unwrap();
        cache.0.lock().unwrap().expire(deadline);
        assert!(matches!(cache.admitted(&expired), Ok(Capture::Unavailable)));
        assert!(matches!(cache.capture_request(scope, deadline), Ok(None)));

        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        let evicted = cache
            .capture_request(scope, deadline)
            .ok()
            .flatten()
            .unwrap();
        for n in 2..=17 {
            assert!(matches!(
                cache.admission([n; 32], Mode::Member),
                Ok(Capture::Prepared)
            ));
        }
        assert!(matches!(cache.capture_request(scope, deadline), Ok(None)));
        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        let active = cache
            .capture_request(scope, deadline)
            .ok()
            .flatten()
            .unwrap();
        for old in [&expired, &evicted] {
            assert!(matches!(cache.admitted(old), Ok(Capture::Unavailable)));
            assert!(matches!(
                cache.set(scope, Capture::Unavailable, 15, old.reservation.as_ref()),
                Ok(false)
            ));
        }
        assert!(matches!(cache.admitted(&active), Ok(Capture::Prepared)));
        assert!(matches!(
            cache.set(scope, Capture::Unavailable, 15, active.reservation.as_ref()),
            Ok(true)
        ));
        assert!(matches!(cache.capture_request(scope, deadline), Ok(None)));
        assert!(matches!(cache.admitted(&active), Ok(Capture::Unavailable)));
    }

    #[test]
    fn capture_arriving_after_the_prepared_window_cannot_start_a_scan() {
        let cache = Snapshots::default();
        let now = Instant::now();
        let scope = [2; 32];
        assert!(matches!(
            cache.admission(scope, Mode::Member),
            Ok(Capture::Prepared)
        ));
        cache
            .0
            .lock()
            .unwrap()
            .expire(now + Duration::from_secs(31));
        assert!(matches!(
            cache.capture_request(scope, now + Duration::from_secs(120)),
            Ok(None)
        ));
    }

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
    fn scopes_evict_by_bytes_and_count_in_order_of_last_use() {
        let mut entries = Entries(VecDeque::new());
        let now = Instant::now();
        let entry = |n, weight| Cached {
            scope: [n; 32],
            capture: n,
            weight,
            expires: now + Duration::from_secs(30),
        };
        entries.set(entry(1, CACHE_BYTES / 2), now);
        entries.set(entry(2, CACHE_BYTES / 2), now);
        assert_eq!(entries.get([1; 32], now).unwrap().capture, 1);
        entries.set(entry(3, 1), now);
        assert!(entries.get([2; 32], now).is_none());
        assert_eq!(entries.get([1; 32], now).unwrap().capture, 1);
        entries.set(entry(1, CACHE_BYTES + 1), now);
        assert!(entries.get([1; 32], now).is_none());
        for n in 4..=19 {
            entries.set(entry(n, 0), now);
        }
        assert_eq!(entries.0.len(), MAX_SCOPES);
        assert!(entries.get([3; 32], now).is_none());
        entries.expire(now + Duration::from_secs(30));
        assert!(entries.0.is_empty());
    }

    #[test]
    fn independent_readers_can_prepare_and_invalidate_only_their_own_scope() {
        let cache = Snapshots::default();
        for n in [1, 2] {
            assert!(matches!(
                cache.admission([n; 32], Mode::Member),
                Ok(Capture::Prepared)
            ));
        }
        assert!(cache.set([1; 32], Capture::Unavailable, 15, None).is_ok());
        assert!(matches!(
            cache.admission([1; 32], Mode::Capture),
            Ok(Capture::Unavailable)
        ));
        assert!(matches!(
            cache.admission([2; 32], Mode::Capture),
            Ok(Capture::Prepared)
        ));
    }

    #[test]
    #[ignore = "emit cache residency inputs for the multi-case indexed-reader benchmark"]
    fn four_investigator_cache_trace() {
        let now = Instant::now();
        let docs = 5000;
        let mut entries = Entries(VecDeque::new());
        let mut original = None;
        for n in 0..4 {
            let make_entry = || {
                let capture = vec![n; docs * 40];
                Cached {
                    scope: [n; 32],
                    weight: capture.capacity(),
                    capture,
                    expires: now + Duration::from_secs(120),
                }
            };
            // The previous live entry declines a second scope until expiry.
            original.get_or_insert_with(make_entry);
            entries.set(make_entry(), now);
        }
        let mut one = Vec::new();
        let mut multiple = Vec::new();
        for n in 0..4 {
            one.push(
                original
                    .as_ref()
                    .is_some_and(|entry| entry.scope == [n; 32]),
            );
            multiple.push(entries.get([n; 32], now).is_some());
        }
        assert_eq!(one, [true, false, false, false]);
        assert_eq!(multiple, [true; 4]);
        let report = serde_json::json!({
            "documents_per_scope": docs,
            "single": { "members": one, "packed_record_bytes": original.unwrap().weight },
            "multiple": { "members": multiple, "packed_record_bytes": entries.0.iter().map(|e| e.weight).sum::<usize>() },
        });
        println!("SCOPE_TRACE={report}");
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
