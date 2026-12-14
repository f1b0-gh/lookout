//! Finite, independently approved releases on one retained controller journal.
//! Rotation creates a new exact operation; it never extends an old observation.
use super::{files::PinnedFile, trust::ClientTrust};
use crate::Result;
use lo_control::{
    ControlAuthority, Operation,
    journal::{Authority, EnrolledObservation, ManagedJournal},
};
use lo_gnap_as::{Server, policy_management::DeploymentPolicy};
use lo_gnap_core::TokenResponses;
use lo_gnap_db::{SlateGnapStore, StoreClock};
use lo_gnap_http::RequestEnvelope;
use lookout_api::{EnrollmentFuture, SourceEnrollment};
use serde::Deserialize;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub operations: u8,
    pub signing_seed: PinnedFile,
}

/// Only a fresh unused revision can select an approved operation. Unknown
/// pending attempts remain operator work, including after process death.
fn next_index(first: u64, count: usize, revision: u64, pending: bool) -> Result<usize> {
    if pending {
        return Err("Original release journal has unsettled work".into());
    }
    let index = revision
        .checked_sub(first)
        .and_then(|offset| usize::try_from(offset).ok())
        .filter(|index| *index < count)
        .ok_or("Approved source release schedule is exhausted or mismatched")?;
    Ok(index)
}

pub(super) struct Schedule {
    pub operations: Vec<Operation>,
    pub journal: ManagedJournal,
    pub server: Arc<Server>,
    pub selected: Arc<DeploymentPolicy>,
    pub authority: Arc<ControlAuthority>,
    pub clock: Arc<dyn StoreClock>,
    pub store: Arc<SlateGnapStore>,
    pub client: ClientTrust,
    pub seed: [u8; 32],
    pub origin: String,
    pub expires_at: u64,
    #[cfg(test)]
    pub pause: Option<Arc<TestPause>>,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TestStage {
    BeforeGrant,
    AfterGrant,
}
#[cfg(test)]
pub(super) struct TestPause {
    stage: TestStage,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    arrivals: std::sync::atomic::AtomicUsize,
}
#[cfg(test)]
impl TestPause {
    async fn at(&self, stage: TestStage) {
        if self.stage == stage {
            self.arrivals.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            self.release.notified().await;
        }
    }
}

impl Schedule {
    async fn issue(&mut self) -> Result<Arc<EnrolledObservation<'static>>> {
        let started = std::time::Instant::now();
        trace("release_start", started);
        let now = self.clock.now()?;
        if now >= self.expires_at {
            return Err("Independently approved source release schedule expired".into());
        }
        let first = self
            .operations
            .first()
            .and_then(Operation::control_revision)
            .ok_or("Missing original release schedule")?
            .1;
        let index = next_index(
            first,
            self.operations.len(),
            self.journal.revision()?,
            self.journal.pending()?,
        )?;
        let operation = self.operations[index].clone();
        #[cfg(test)]
        if let Some(pause) = &self.pause {
            pause.at(TestStage::BeforeGrant).await;
        }
        let nonce: [u8; 32] = crate::state::seed()?;
        let nonce = nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let body = serde_json::to_vec(&serde_json::json!({
            "client":{"key":self.client.key_id},"access_token":{"access":[operation.access()]}
        }))?;
        let grant = self.client.client.sign(
            RequestEnvelope::new(
                "POST",
                &format!("{}/gnap/grant", self.origin),
                vec![("content-type".into(), b"application/json".to_vec())],
                body,
            )?,
            &self.seed,
            now,
            &format!("grant-{nonce}"),
        )?;
        let proof = self
            .client
            .client
            .authenticate(grant, self.clock.as_ref(), self.store.as_ref())
            .await?;
        trace("grant_authenticated", started);
        let response = self.server.dispatch(&proof).await?;
        if response.status != 200 {
            return Err(
                format!("Scheduled exact source grant refused ({})", response.status).into(),
            );
        }
        let Some(TokenResponses::Single(token)) =
            lo_gnap_core::parse_response(&response.body)?.access_token
        else {
            return Err("Missing scheduled exact source token".into());
        };
        trace("grant_issued", started);
        #[cfg(test)]
        if let Some(pause) = &self.pause {
            pause.at(TestStage::AfterGrant).await;
        }
        let request = self.client.client.sign(
            RequestEnvelope::new(
                "POST",
                &operation.endpoint(),
                vec![
                    ("content-type".into(), b"application/json".to_vec()),
                    (
                        "authorization".into(),
                        format!("GNAP {}", token.value.expose()).into_bytes(),
                    ),
                ],
                operation.body().to_vec(),
            )?,
            &self.seed,
            self.clock.now()?,
            &format!("release-{nonce}"),
        )?;
        let proof = self
            .client
            .client
            .authenticate(request, self.clock.as_ref(), self.store.as_ref())
            .await?;
        trace("release_authenticated", started);
        let enrolled = lookout_native::control_plan::enroll(
            operation,
            &mut self.journal,
            Authority {
                server: self.server.as_ref(),
                proof: &proof,
                clock: self.clock.as_ref(),
                selected: self.selected.as_ref(),
                provider: &self.authority,
            },
        )
        .await?
        .into_owned(
            self.server.clone(),
            self.selected.clone(),
            self.authority.clone(),
            self.clock.clone(),
        )?;
        trace("release_complete", started);
        eprintln!(
            "Native source scheduled release {}/{} expires at Unix second {}; approved schedule ends at {}",
            index + 1,
            self.operations.len(),
            enrolled.not_after(),
            self.expires_at
        );
        Ok(Arc::new(enrolled))
    }
}

pub(super) struct Enrollment {
    observations: Mutex<Observations>,
    schedule: Option<tokio::sync::Mutex<Schedule>>,
    closed: AtomicBool,
}
struct Observations {
    current: Arc<EnrolledObservation<'static>>,
    // At most 63 old parents, bounded by the independently approved schedule.
    // Existing queries keep their original parent and original expiry.
    retired: Vec<Arc<EnrolledObservation<'static>>>,
}
struct Rotation<'a> {
    owner: &'a Enrollment,
    installed: bool,
}
impl Drop for Rotation<'_> {
    fn drop(&mut self) {
        if !self.installed {
            self.owner.close();
        }
    }
}
impl Enrollment {
    pub fn fixed(current: Arc<EnrolledObservation<'static>>) -> Self {
        Self {
            observations: Mutex::new(Observations {
                current,
                retired: Vec::new(),
            }),
            schedule: None,
            closed: AtomicBool::new(false),
        }
    }
    pub async fn scheduled(mut schedule: Schedule) -> Result<Self> {
        let current = schedule.issue().await?;
        Ok(Self {
            observations: Mutex::new(Observations {
                current,
                retired: Vec::new(),
            }),
            schedule: Some(tokio::sync::Mutex::new(schedule)),
            closed: AtomicBool::new(false),
        })
    }
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        // Poison must not prevent revoking retained output owners. Recovery
        // here only closes handles; admission still refuses a poisoned lock.
        let observations = match self.observations.lock() {
            Ok(observations) => observations,
            Err(poisoned) => poisoned.into_inner(),
        };
        observations.current.close();
        for retired in &observations.retired {
            retired.close();
        }
    }
    pub async fn shutdown(&self) {
        self.close();
        // Prevent closing protected stores under an in-flight release. A
        // cancelled admission drops this mutex guard and leaves durable CAS
        // state for the next explicit startup to inspect.
        if let Some(schedule) = &self.schedule {
            let _release = schedule.lock().await;
            self.close();
        }
    }
    fn current(&self) -> Result<Arc<EnrolledObservation<'static>>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err("Original source enrollment is closed".into());
        }
        Ok(self
            .observations
            .lock()
            .map_err(|_| "Original enrollment owner lock poisoned")?
            .current
            .clone())
    }
}
impl SourceEnrollment for Enrollment {
    fn enroll(&self) -> EnrollmentFuture<'_> {
        Box::pin(async move {
            let Some(schedule) = &self.schedule else {
                let current = self.current()?;
                if current.is_closed() {
                    return Err("Original source enrollment is closed".into());
                }
                return Ok(current);
            };
            // Serialize admission/rotation. Cancellation leaves the original
            // journal intact; a pending attempt is never skipped on restart.
            let mut schedule = schedule.lock().await;
            let current = self.current()?;
            if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
                eprintln!(
                    "native source: phase=admission current_closed={} current_not_after={}",
                    current.is_closed(),
                    current.not_after(),
                );
            }
            if current.is_closed() {
                return Err(
                    "Original native cohort was closed; independent re-adoption is required".into(),
                );
            }
            let now = schedule.clock.now()?;
            if current.not_after().saturating_sub(now) > 60
                || (now < current.not_after() && current.not_after() >= schedule.expires_at)
            {
                return Ok(current);
            }
            // Arm before any proof/grant work. Cancellation before journal
            // reservation must close this owner too, not merely returned Err.
            let mut rotation = Rotation {
                owner: self,
                installed: false,
            };
            let next = schedule.issue().await?;
            {
                let mut observations = self
                    .observations
                    .lock()
                    .map_err(|_| "Original enrollment owner lock poisoned")?;
                if self.closed.load(Ordering::SeqCst) {
                    next.close();
                    return Err("Original source enrollment closed during release".into());
                }
                let previous = std::mem::replace(&mut observations.current, next.clone());
                observations.retired.push(previous);
            }
            rotation.installed = true;
            Ok(next)
        })
    }
}

fn trace(phase: &'static str, started: std::time::Instant) {
    if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
        eprintln!(
            "native source: phase={phase} elapsed={:?}",
            started.elapsed()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::next_index;

    #[test]
    fn finite_schedule_restart_never_reuses_a_consumed_revision() {
        for revision in 7..71 {
            assert_eq!(
                next_index(7, 64, revision, false).unwrap(),
                (revision - 7) as usize
            );
        }
        for revision in [0, 6, 71, u64::MAX] {
            assert!(next_index(7, 64, revision, false).is_err());
        }
        assert!(next_index(7, 64, 8, true).is_err());
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod integration_tests;
