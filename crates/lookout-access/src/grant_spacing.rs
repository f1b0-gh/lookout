//! One new grant at a time across all browser sessions of a principal.
use crate::{Error, Result};
use lo_gnap_core::Principal;
use std::{collections::HashMap, sync::Mutex, time::Duration};
use tokio::time::Instant;

const GAP: Duration = Duration::from_secs(5);
const MAX_PRINCIPALS: usize = 4096;
type Key = (String, String);

enum State {
    Reserved,
    CoolingUntil(Instant),
}

#[derive(Default)]
pub(super) struct GrantSpacing {
    slots: Mutex<HashMap<Key, State>>,
}

pub(super) struct Reservation<'a> {
    spacing: &'a GrantSpacing,
    key: Key,
    earliest: Option<Instant>,
    started: bool,
}

impl GrantSpacing {
    pub(super) fn reserve(&self, principal: &Principal) -> Result<Reservation<'_>> {
        let key = (principal.issuer.clone(), principal.subject.clone());
        let mut slots = self.slots.lock().map_err(|_| Error::Unavailable)?;
        let now = Instant::now();
        slots.retain(|_, state| !matches!(state, State::CoolingUntil(t) if *t <= now));
        let earliest = match slots.get(&key) {
            Some(State::Reserved) => return Err(Error::GrantInProgress),
            Some(State::CoolingUntil(t)) => Some(*t),
            None if slots.len() >= MAX_PRINCIPALS => return Err(Error::Unavailable),
            None => None,
        };
        slots.insert(key.clone(), State::Reserved);
        Ok(Reservation {
            spacing: self,
            key,
            earliest,
            started: false,
        })
    }
}

impl Reservation<'_> {
    pub(super) async fn wait(&self) {
        if let Some(deadline) = self.earliest {
            tokio::time::sleep_until(deadline).await;
        }
    }

    pub(super) fn start(&mut self) {
        self.started = true;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // Cancelling a wait preserves the original deadline. Once a grant
        // starts, even a failed or cancelled attempt earns the full cooldown.
        let deadline = if self.started {
            Some(Instant::now() + GAP)
        } else {
            self.earliest
        };
        if let Ok(mut slots) = self.spacing.slots.lock() {
            if let Some(t) = deadline {
                if let Some(slot) = slots.get_mut(&self.key) {
                    *slot = State::CoolingUntil(t);
                }
            } else {
                slots.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(issuer: &str, subject: &str) -> Principal {
        Principal {
            issuer: issuer.into(),
            subject: subject.into(),
        }
    }

    #[tokio::test]
    async fn spacing_is_per_principal_and_survives_cancellation() -> Result<()> {
        let spacing = GrantSpacing::default();
        let alice = principal("one", "alice");
        let mut first = spacing.reserve(&alice)?;
        assert!(first.earliest.is_none());
        first.start();
        assert!(matches!(
            spacing.reserve(&alice),
            Err(Error::GrantInProgress)
        ));
        assert!(
            spacing
                .reserve(&principal("two", "alice"))?
                .earliest
                .is_none()
        );
        assert!(
            spacing
                .reserve(&principal("one", "bob"))?
                .earliest
                .is_none()
        );
        let end = Instant::now();
        drop(first);
        let cancelled = spacing.reserve(&alice)?;
        let deadline = cancelled.earliest.ok_or(Error::Invalid)?;
        assert!(deadline >= end + Duration::from_secs(5));
        assert!(matches!(
            spacing.reserve(&alice),
            Err(Error::GrantInProgress)
        ));
        drop(cancelled);
        let next = spacing.reserve(&alice)?;
        assert_eq!(next.earliest, Some(deadline));
        next.wait().await;
        assert!(Instant::now() >= deadline);
        drop(next);
        assert!(spacing.reserve(&alice)?.earliest.is_none());
        Ok(())
    }
}
