//! Process-local abuse control for new grants. GNAP continuation deadlines
//! are enforced independently by the client and authorization server.
use crate::{Error, Result};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

const GAP: Duration = Duration::from_secs(5);
pub const MAX_BROWSER_SIGNERS: usize = 65536;
static STARTS: LazyLock<GrantSpacing> = LazyLock::new(GrantSpacing::default);

struct Slot {
    next: Instant,
}

#[derive(Default)]
struct GrantSpacing {
    state: Mutex<State>,
}
#[derive(Default)]
struct State {
    slots: HashMap<[u8; 32], Slot>,
    deadlines: BTreeSet<(Instant, [u8; 32])>,
}

pub(super) struct Reservation<'a> {
    spacing: &'a GrantSpacing,
    key: [u8; 32],
}

pub(super) fn start(signer: &lo_gnap_client::SoftwareSigner) -> Result<Reservation<'static>> {
    // Use provisioned public material so aliases for one key share a slot.
    STARTS.reserve(signer.binding().public_key(), Instant::now)
}

impl GrantSpacing {
    fn reserve<'a>(&'a self, key: &[u8], now: impl FnOnce() -> Instant) -> Result<Reservation<'a>> {
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(key).into();
        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        let now = now();
        while let Some((_, key)) = state
            .deadlines
            .first()
            .copied()
            .filter(|(until, _)| *until <= now)
        {
            state.deadlines.pop_first();
            state.slots.remove(&key);
        }
        if let Some(slot) = state.slots.get(&key) {
            let remaining = slot.next.saturating_duration_since(now);
            return Err(Error::GrantInProgress {
                retry_after: remaining.max(Duration::from_secs(1)),
            });
        }
        if state.slots.len() >= MAX_BROWSER_SIGNERS {
            return Err(Error::Unavailable);
        }
        state.slots.insert(key, Slot { next: now + GAP });
        Ok(Reservation { spacing: self, key })
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // Failure and cancellation release exclusivity without moving the deadline.
        if let Ok(mut state) = self.spacing.state.lock()
            && let Some(slot) = state.slots.get(&self.key)
        {
            let next = slot.next;
            state.deadlines.insert((next, self.key));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_second_start_by_the_same_key_is_limited() -> Result<()> {
        let spacing = GrantSpacing::default();
        let start = Instant::now();
        let first = spacing.reserve(b"one", || start)?;
        let independent = spacing.reserve(b"two", || start)?;
        let alias = b"one".to_vec();
        assert!(matches!(
            spacing.reserve(&alias, || start + GAP),
            Err(Error::GrantInProgress { .. })
        ));
        drop(first);
        let next = spacing.reserve(&alias, || start + GAP)?;
        drop(next);
        drop(independent);
        let still_cooling = spacing.reserve(b"one", || start + GAP + Duration::from_secs(3));
        assert!(
            matches!(still_cooling, Err(Error::GrantInProgress { retry_after }) if retry_after == Duration::from_secs(2))
        );
        // A refusal never renews the window. The boundary is inclusive.
        assert!(spacing.reserve(b"one", || start + GAP * 2).is_ok());
        Ok(())
    }

    #[test]
    fn cancellation_keeps_the_start_deadline() -> Result<()> {
        let spacing = GrantSpacing::default();
        let now = Instant::now();
        drop(spacing.reserve(b"signer", || now)?);
        assert!(matches!(
            spacing.reserve(b"signer", || now + GAP - Duration::from_nanos(1)),
            Err(Error::GrantInProgress { .. })
        ));
        assert!(spacing.reserve(b"signer", || now + GAP).is_ok());
        Ok(())
    }
}
