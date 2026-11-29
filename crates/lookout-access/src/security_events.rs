//! GNAP notifications only invalidate work; they never authorize it.
use crate::{Error, Result};
use lo_gnap_jwt::{JwtError, set::SetVerifier};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const HISTORY_LIMIT: usize = 4096;
#[derive(Debug)]
pub enum ReceiveError {
    Signature(JwtError),
    Invalid,
    Conflict,
    Unavailable,
}
impl std::fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Signature(_) => "invalid SET signature or envelope",
            Self::Invalid => "invalid SET",
            Self::Conflict => "conflicting SET identity",
            Self::Unavailable => "SET receiver unavailable",
        })
    }
}
impl std::error::Error for ReceiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Signature(cause) => Some(cause),
            _ => None,
        }
    }
}
#[derive(Default)]
struct History {
    seen: HashMap<[u8; 32], [u8; 32]>,
    order: VecDeque<[u8; 32]>,
}
#[derive(Default)]
struct State {
    epoch: AtomicU64,
    stopped: AtomicBool,
    history: Mutex<History>,
}
impl State {
    fn invalidate(&self) -> std::result::Result<(), ReceiveError> {
        if self
            .epoch
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .is_err()
        {
            self.stopped.store(true, Ordering::Release);
            return Err(ReceiveError::Unavailable);
        }
        Ok(())
    }
}
/// One operator-provisioned native GNAP verifier. Contains no signing keys.
pub struct Receiver {
    verifier: SetVerifier,
    state: Arc<State>,
    verification: Arc<tokio::sync::Semaphore>,
}
/// Negative change detector, captured before a separately authorized admission.
/// Neither serializable nor a reusable positive permission.
#[derive(Clone)]
pub struct Watch {
    state: Arc<State>,
    epoch: u64,
}
impl Receiver {
    pub fn new(verifier: SetVerifier) -> Self {
        Self {
            verifier,
            state: Arc::new(State::default()),
            verification: Arc::new(tokio::sync::Semaphore::new(4)),
        }
    }
    pub fn verification_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.verification
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)
    }
    pub fn watch(&self) -> Result<Watch> {
        let watch = Watch {
            state: self.state.clone(),
            epoch: self.state.epoch.load(Ordering::Acquire),
        };
        watch.check()?;
        Ok(watch)
    }
    /// Synchronous bounded verification; network hosts must admit and offload it.
    /// A duplicate is idempotent within bounded history. Replays after eviction
    /// or restart can only invalidate again, never resurrect a positive decision.
    pub fn receive(&self, jwt: &str, now: u64) -> std::result::Result<(), ReceiveError> {
        if jwt.is_empty() || jwt.len() > 65536 {
            return Err(ReceiveError::Invalid);
        }
        let claims = self
            .verifier
            .verify(jwt, now)
            .map_err(ReceiveError::Signature)?;
        let id: [u8; 32] = Sha256::digest(claims.jti.as_bytes()).into();
        let digest: [u8; 32] = Sha256::digest(jwt.as_bytes()).into();
        let mut history = self
            .state
            .history
            .lock()
            .map_err(|_| ReceiveError::Unavailable)?;
        if self.state.stopped.load(Ordering::Acquire) {
            return Err(ReceiveError::Unavailable);
        }
        if let Some(previous) = history.seen.get(&id) {
            if previous == &digest {
                return Ok(());
            }
            self.state.invalidate()?;
            return Err(ReceiveError::Conflict);
        }
        // Only explicitly informational events avoid invalidation. Unknown
        // authenticated events are conservative invalidations, not new grants.
        if claims.events.keys().any(|kind| {
            !matches!(
                kind.as_str(),
                "https://logusoperandi.org/events/session-started"
                    | "https://logusoperandi.org/events/grant-created"
                    | "https://logusoperandi.org/events/token-issued"
            )
        }) {
            self.state.invalidate()?;
        }
        if history.order.len() == HISTORY_LIMIT
            && let Some(old) = history.order.pop_front()
        {
            history.seen.remove(&old);
        }
        history.order.push_back(id);
        history.seen.insert(id, digest);
        Ok(())
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.state.stopped.store(true, Ordering::Release);
    }
}
impl Watch {
    pub fn check(&self) -> Result<()> {
        if self.state.stopped.load(Ordering::Acquire)
            || self.state.history.is_poisoned()
            || self.state.epoch.load(Ordering::Acquire) != self.epoch
        {
            Err(Error::StalePolicy)
        } else {
            Ok(())
        }
    }
    /// Serialize a bounded output poll with applying/acknowledging an event.
    /// The callback may check this watch, but must never receive a SET or await.
    pub(crate) fn with_current<T>(&self, output: impl FnOnce() -> Result<T>) -> Result<T> {
        let _guard = self.state.history.lock().map_err(|_| Error::Unavailable)?;
        self.check()?;
        output()
    }
}
#[cfg(test)]
#[path = "security_events/tests.rs"]
mod tests;
