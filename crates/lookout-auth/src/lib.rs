//! Lookout browser identity adapter over the maintained GNAP OIDC verifier.
//! Identity establishes who signed in; resource authorization is separate.
pub mod http;
mod login;
use lo_gnap_binding_host::oauth_client::{AuthorizationResponse, random_secret};
use lo_gnap_core::BrowserSessionId;
use lo_gnap_core::Secret;
pub use lo_gnap_core::VerifiedIdentity;
pub use lo_gnap_host::{OidcConfig, OidcProvider, Transport};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Callback,
    Session,
    Csrf,
    Provider,
    Capacity,
    Clock,
    Unavailable,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Clock = Arc<dyn Fn() -> Result<u64, Error> + Send + Sync>;
pub struct LoginStart {
    pub authorization_url: String,
    pub browser: Secret,
    pub expires_at: u64,
}
#[derive(Clone)]
pub struct Session {
    slot: usize,
    identity: VerifiedIdentity,
    token: Secret,
    csrf: Secret,
    expires_at: u64,
}
impl Session {
    /// Bounded position for derived per-session caches. A position may be
    /// reused after logout/expiry. Always compare the exact session as well.
    pub fn cache_slot(&self) -> usize {
        self.slot
    }

    pub fn identity(&self) -> &VerifiedIdentity {
        &self.identity
    }
    pub fn token(&self) -> &Secret {
        &self.token
    }
    pub fn csrf(&self) -> &Secret {
        &self.csrf
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
#[derive(Default)]
struct State {
    logins: login::Replay,
    sessions: HashMap<String, Session>,
    deadlines: BTreeSet<(u64, String)>,
    counts: HashMap<(String, String), usize>,
    free: Vec<usize>,
    last_now: u64,
}
impl State {
    fn remove(&mut self, token: &str) -> Result<(), Error> {
        let Some(session) = self.sessions.remove(token) else {
            return Ok(());
        };
        self.free.push(session.slot);
        self.deadlines
            .remove(&(session.expires_at, token.to_owned()));
        let owner = session.identity.principal();
        let key = (owner.issuer.clone(), owner.subject.clone());
        let count = self.counts.get_mut(&key).ok_or(Error::Unavailable)?;
        *count = count.checked_sub(1).ok_or(Error::Unavailable)?;
        if *count == 0 {
            self.counts.remove(&key);
        }
        Ok(())
    }

    fn expire(&mut self, now: u64) -> Result<(), Error> {
        while let Some((_, token)) = self.deadlines.first().filter(|(until, _)| *until <= now) {
            let token = token.clone();
            if !self.sessions.contains_key(&token) {
                return Err(Error::Unavailable);
            }
            self.remove(&token)?;
        }
        Ok(())
    }
}
/// Process-local, bounded browser sessions. Restarting requires sign-in again.
/// This adapter establishes identity only: every domain operation still needs
/// current resource authorization and membership checks, including after waits.
pub struct BrowserAuth {
    provider: OidcProvider,
    clock: Clock,
    limit: usize,
    state: Mutex<State>,
    cookies: login::Cookies,
    exchanges: Arc<tokio::sync::Semaphore>,
    origin: String,
}
impl BrowserAuth {
    pub fn new(provider: OidcProvider, clock: Clock, limit: usize) -> Result<Self, Error> {
        if !(1..=4096).contains(&limit) {
            return Err(Error::Capacity);
        }
        let origin = provider.config().origin();
        Ok(Self {
            provider,
            clock,
            limit,
            origin,
            state: Mutex::new(State::default()),
            cookies: login::Cookies::new()?,
            exchanges: Arc::new(tokio::sync::Semaphore::new(limit.min(16))),
        })
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn secure_cookie(&self) -> bool {
        self.provider.config().secure_cookie()
    }
    fn current(&self) -> Result<(MutexGuard<'_, State>, u64), Error> {
        let mut state = self.state.lock().map_err(|_| Error::Unavailable)?;
        let now = (self.clock)()?;
        if now < state.last_now {
            return Err(Error::Clock);
        }
        state.last_now = now;
        state.expire(now)?;
        Ok((state, now))
    }
    pub fn begin(&self) -> Result<LoginStart, Error> {
        self.begin_replacing(None)
    }
    fn begin_replacing(&self, previous: Option<&str>) -> Result<LoginStart, Error> {
        let replaced = previous.and_then(|cookie| self.cookies.open(cookie).ok());
        let expires_at = {
            let (mut state, now) = self.current()?;
            if let Some(old) = replaced {
                state.logins.retire(&old, now, false)?;
            }
            now.checked_add(login::LIFETIME).ok_or(Error::Clock)?
        };
        let pending = login::Pending {
            state: random()?,
            nonce: random()?,
            verifier: random()?,
            expires_at,
        };
        Ok(LoginStart {
            authorization_url: self.provider.authorization_url(
                &pending.state,
                &pending.nonce,
                &pending.verifier,
            ),
            browser: self.cookies.seal(&pending)?,
            expires_at,
        })
    }
    /// Consume the original browser-bound transaction before exchanging its code.
    /// Failed or uncertain exchanges are not replayed. Tokens remain in GNAP's
    /// verifier; Lookout receives only the verified identity.
    pub async fn finish(&self, browser: &str, query: &str) -> Result<Session, Error> {
        let pending = self.cookies.open(browser)?;
        let callback = AuthorizationResponse::parse(query).map_err(|_| Error::Callback)?;
        if !same(callback.state.expose(), pending.state.expose()) {
            return Err(Error::Callback);
        }
        let _permit = self
            .exchanges
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Capacity)?;
        {
            let (mut state, now) = self.current()?;
            state.logins.retire(&pending, now, true)?;
        }
        if callback.denied
            || callback
                .issuer
                .as_deref()
                .is_some_and(|iss| iss != self.provider.config().issuer())
        {
            return Err(Error::Callback);
        }
        let code = callback.code.ok_or(Error::Callback)?;
        let token = random()?;
        let identity = tokio::time::timeout(
            Duration::from_secs(30),
            self.provider.verify_authorization_code(
                &code,
                &pending.verifier,
                pending.nonce.expose(),
                BrowserSessionId(token.expose().into()),
                || (self.clock)().map_err(|_| lo_gnap_host::Error::Clock),
            ),
        )
        .await
        .map_err(|_| Error::Provider)?
        .map_err(|_| Error::Provider)?;
        let (mut state, now) = self.current()?;
        if now >= pending.expires_at
            || now < identity.authenticated_at()
            || now >= identity.expires_at()
        {
            return Err(Error::Session);
        }
        // A single verified principal may use several profiles, but cannot
        // fill a multi-user host. Never evict another analyst's live session.
        let per_principal = self.limit.div_ceil(2).min(8);
        let owner = identity.principal();
        let key = (owner.issuer.clone(), owner.subject.clone());
        if state.sessions.len() >= self.limit
            || state.counts.get(&key).copied().unwrap_or(0) >= per_principal
        {
            return Err(Error::Capacity);
        }
        if state.sessions.contains_key(token.expose()) {
            return Err(Error::Session);
        }
        let expires_at = identity
            .expires_at()
            .min(now.checked_add(3600).ok_or(Error::Clock)?);
        let csrf = random()?;
        let slot = state.free.pop().unwrap_or_else(|| state.sessions.len());
        let session = Session {
            slot,
            identity,
            token,
            csrf,
            expires_at,
        };
        state
            .deadlines
            .insert((expires_at, session.token.expose().to_owned()));
        *state.counts.entry(key).or_default() += 1;
        state
            .sessions
            .insert(session.token.expose().into(), session.clone());
        Ok(session)
    }
    /// Use mutation=(exact Origin, session CSRF token) for every browser mutation.
    /// HTTP adapters must reject missing/duplicate Origin or token headers first.
    /// Recheck the original session after asynchronous work before releasing data.
    pub fn authenticate(
        &self,
        token: &str,
        mutation: Option<(&str, &str)>,
    ) -> Result<Session, Error> {
        if !token_shape(token) {
            return Err(Error::Session);
        }
        let (state, now) = self.current()?;
        let session = state.sessions.get(token).ok_or(Error::Session)?;
        if now < session.identity.authenticated_at() {
            return Err(Error::Session);
        }
        if let Some((origin, csrf)) = mutation
            && (origin != self.origin || !same(csrf, session.csrf.expose()))
        {
            return Err(Error::Csrf);
        }
        Ok(session.clone())
    }
    /// One synchronous publication under the current session lock. The callback
    /// must not await or reenter this authentication registry. Use it for an I/O
    /// poll, not for a complete network operation or an asynchronous DB commit.
    pub fn with_session<T>(
        &self,
        original: &Session,
        publish: impl FnOnce() -> T,
    ) -> Result<T, Error> {
        self.with_session_at(original, |_| publish())
    }
    /// Run one local cache lookup with a verified session and the same clock
    /// reading used to evict expired entries. Do not reenter this registry.
    pub fn with_session_at<T>(
        &self,
        original: &Session,
        publish: impl FnOnce(u64) -> T,
    ) -> Result<T, Error> {
        let (state, now) = self.current()?;
        let current = state
            .sessions
            .get(original.token.expose())
            .ok_or(Error::Session)?;
        if current.slot != original.slot
            || now < current.identity.authenticated_at()
            || current.identity.principal() != original.identity.principal()
            || current.identity.session() != original.identity.session()
            || current.expires_at != original.expires_at
        {
            return Err(Error::Session);
        }
        Ok(publish(now))
    }
    /// Local Lookout logout. Does not claim to terminate the provider's session.
    pub fn logout(&self, token: &str, origin: &str, csrf: &str) -> Result<(), Error> {
        self.authenticate(token, Some((origin, csrf)))?;
        let (mut state, _) = self.current()?;
        state.remove(token)
    }
}
fn random() -> Result<Secret, Error> {
    random_secret().map_err(|_| Error::Unavailable)
}
fn token_shape(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
