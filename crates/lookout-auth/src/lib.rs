//! Lookout browser identity adapter over the maintained GNAP OIDC verifier.
//! Identity establishes who signed in; resource authorization is separate.
pub mod http;
use lo_gnap_binding_host::oauth_client::{AuthorizationResponse, random_secret};
use lo_gnap_core::BrowserSessionId;
use lo_gnap_core::Secret;
pub use lo_gnap_core::VerifiedIdentity;
pub use lo_gnap_host::{OidcConfig, OidcProvider, Transport};
use std::{
    collections::HashMap,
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
    identity: VerifiedIdentity,
    token: Secret,
    csrf: Secret,
    expires_at: u64,
}
impl Session {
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
struct Pending {
    browser: Secret,
    nonce: Secret,
    verifier: Secret,
    expires_at: u64,
}
#[derive(Default)]
struct State {
    pending: HashMap<String, Pending>,
    sessions: HashMap<String, Session>,
    last_now: u64,
}
/// Process-local, bounded browser sessions. Restarting requires sign-in again.
/// This adapter establishes identity only: every domain operation still needs
/// current resource authorization and membership checks, including after waits.
pub struct BrowserAuth {
    provider: OidcProvider,
    clock: Clock,
    limit: usize,
    state: Mutex<State>,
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
        state.pending.retain(|_, v| now < v.expires_at);
        state.sessions.retain(|_, v| now < v.expires_at);
        Ok((state, now))
    }
    pub fn begin(&self) -> Result<LoginStart, Error> {
        let (mut state, now) = self.current()?;
        if state.pending.len() >= self.limit {
            return Err(Error::Capacity);
        }
        let key = random()?;
        let browser = random()?;
        let nonce = random()?;
        let verifier = random()?;
        let expires_at = now.checked_add(300).ok_or(Error::Clock)?;
        let authorization_url = self.provider.authorization_url(&key, &nonce, &verifier);
        state.pending.insert(
            key.expose().into(),
            Pending {
                browser: browser.clone(),
                nonce,
                verifier,
                expires_at,
            },
        );
        Ok(LoginStart {
            authorization_url,
            browser,
            expires_at,
        })
    }
    /// Consume the original browser-bound transaction before exchanging its code.
    /// Failed or uncertain exchanges are not replayed. Tokens remain in GNAP's
    /// verifier; Lookout receives only the verified identity.
    pub async fn finish(&self, browser: &str, query: &str) -> Result<Session, Error> {
        if !token_shape(browser) {
            return Err(Error::Callback);
        }
        let callback = AuthorizationResponse::parse(query).map_err(|_| Error::Callback)?;
        if !token_shape(callback.state.expose()) {
            return Err(Error::Callback);
        }
        let _permit = self
            .exchanges
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Capacity)?;
        let pending = {
            let (mut state, _) = self.current()?;
            let pending = state
                .pending
                .get(callback.state.expose())
                .ok_or(Error::Callback)?;
            if !same(pending.browser.expose(), browser) {
                return Err(Error::Callback);
            }
            state
                .pending
                .remove(callback.state.expose())
                .ok_or(Error::Callback)?
        };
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
        if state.sessions.len() >= self.limit {
            return Err(Error::Capacity);
        }
        let expires_at = identity
            .expires_at()
            .min(now.checked_add(3600).ok_or(Error::Clock)?);
        let session = Session {
            identity,
            token,
            csrf: random()?,
            expires_at,
        };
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
        let (state, now) = self.current()?;
        let current = state
            .sessions
            .get(original.token.expose())
            .ok_or(Error::Session)?;
        if now < current.identity.authenticated_at()
            || current.identity.principal() != original.identity.principal()
            || current.identity.session() != original.identity.session()
            || current.expires_at != original.expires_at
        {
            return Err(Error::Session);
        }
        Ok(publish())
    }
    /// Local Lookout logout. Does not claim to terminate the provider's session.
    pub fn logout(&self, token: &str, origin: &str, csrf: &str) -> Result<(), Error> {
        self.authenticate(token, Some((origin, csrf)))?;
        let (mut state, _) = self.current()?;
        state.sessions.remove(token);
        Ok(())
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
