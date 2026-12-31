//! Browser-held OIDC transactions. Abandoned redirects occupy no server slots.
//! Once a callback has been claimed its state stays spent until expiry, even
//! if the exchange fails or is cancelled.
use super::{Error, Secret, random};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use lo_gnap_db::{Aes256Gcm, SecretProtector};
use std::collections::HashMap;

pub(super) const LIFETIME: u64 = 300;
const CONTEXT: &[u8] = b"lookout/oidc-login/v1";
const MAX_COOKIE: usize = 512;
const MAX_MARKERS: usize = 16_384;

pub(super) struct Pending {
    pub state: Secret,
    pub nonce: Secret,
    pub verifier: Secret,
    pub expires_at: u64,
}

pub(super) struct Cookies(Aes256Gcm);

impl Cookies {
    pub fn new() -> Result<Self, Error> {
        let key = URL_SAFE_NO_PAD
            .decode(random()?.expose())
            .map_err(|_| Error::Unavailable)?
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self(Aes256Gcm::new(key).map_err(|_| Error::Unavailable)?))
    }

    pub fn seal(&self, login: &Pending) -> Result<Secret, Error> {
        let data = serde_json::to_vec(&(
            login.state.expose(),
            login.nonce.expose(),
            login.verifier.expose(),
            login.expires_at,
        ))
        .map_err(|_| Error::Unavailable)?;
        let bytes = self
            .0
            .seal(CONTEXT, &data)
            .map_err(|_| Error::Unavailable)?;
        Ok(Secret::new(URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub fn open(&self, browser: &str) -> Result<Pending, Error> {
        if browser.len() > MAX_COOKIE {
            return Err(Error::Callback);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(browser)
            .map_err(|_| Error::Callback)?;
        let data = self.0.open(CONTEXT, &bytes).map_err(|_| Error::Callback)?;
        let (state, nonce, verifier, expires_at): (String, String, String, u64) =
            serde_json::from_slice(&data).map_err(|_| Error::Callback)?;
        Ok(Pending {
            state: Secret::new(state),
            nonce: Secret::new(nonce),
            verifier: Secret::new(verifier),
            expires_at,
        })
    }
}

#[derive(Default)]
pub(super) struct Replay {
    exchanged: HashMap<String, u64>,
    replaced: HashMap<String, u64>,
    last_cleanup: Option<u64>,
}

impl Replay {
    pub fn retire(&mut self, pending: &Pending, now: u64, exchange: bool) -> Result<(), Error> {
        // Avoid a full scan for every callback while either budget is full.
        if self.last_cleanup != Some(now)
            && (self.exchanged.len() >= MAX_MARKERS || self.replaced.len() >= MAX_MARKERS)
        {
            self.exchanged.retain(|_, expiry| now < *expiry);
            self.replaced.retain(|_, expiry| now < *expiry);
            self.last_cleanup = Some(now);
        }
        let key = pending.state.expose();
        if now >= pending.expires_at
            || self.exchanged.contains_key(key)
            || self.replaced.contains_key(key)
        {
            return if exchange {
                Err(Error::Callback)
            } else {
                Ok(())
            };
        }
        // Restarting a login cannot consume the callback budget. Never evict
        // live replay markers, even under pressure.
        let ledger = if exchange {
            &mut self.exchanged
        } else {
            &mut self.replaced
        };
        if ledger.len() >= MAX_MARKERS {
            return Err(Error::Capacity);
        }
        ledger.insert(key.to_owned(), pending.expires_at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_budgets_are_separate_and_never_evict_live_states() {
        let mut replay = Replay::default();
        let pending = Pending {
            state: Secret::new("other".into()),
            nonce: Secret::new("nonce".into()),
            verifier: Secret::new("verifier".into()),
            expires_at: 300,
        };
        for i in 0..MAX_MARKERS {
            replay.replaced.insert(i.to_string(), 150);
        }
        assert_eq!(replay.retire(&pending, 100, false), Err(Error::Capacity));
        assert_eq!(replay.retire(&pending, 100, true), Ok(()));
        assert_eq!(replay.retire(&pending, 101, true), Err(Error::Callback));
        assert_eq!(replay.retire(&pending, 150, true), Err(Error::Callback));
        assert!(replay.replaced.is_empty());
        assert_eq!(replay.exchanged.len(), 1);
    }
}
