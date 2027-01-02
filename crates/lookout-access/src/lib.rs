//! Session-bound GNAP rights for Lookout's trusted application router.
mod batch;
pub use batch::GrantLimits;
mod browser_hosts;
#[cfg(feature = "grant-benchmark")]
pub mod phase_times;
pub use browser_hosts::BrowserHosts;
mod data_policy;
mod enrolled;
mod enrolled_io;
mod grant_spacing;
pub use grant_spacing::MAX_BROWSER_SIGNERS;
mod private_proof;
pub mod security_events;
pub use enrolled::{EnrolledGuard, EnrolledLease};
pub mod io;
use lo_gnap_binding_host::oauth_client::random_secret;
use lo_gnap_client::{ClientFlow, Event, PreparedRequest};
use lo_gnap_core::{Access, Secret};
use lo_gnap_db::{OutputFence, OutputObservation, PublicationError, StoreClock, StoreError};
use lo_gnap_policy::{Decision, Permission, PolicySnapshot, Right};
use lookout_auth::Session;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const MAX_OPENINGS: usize = 16;
const REQUEST_PROOF_SECONDS: u64 = 30;

/// Run request tasks on these workers (including in integration tests). The
/// pinned native AS has a large debug dispatch poll frame; its integration
/// tooling also uses 16 MiB stacks. Worker counts are bounded, including blocking
/// work such as resolver calls; request concurrency has separate limits.
/// `Runtime::block_on` runs on the caller's stack: spawn request tasks instead.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    runtime_with_workers(2)
}
pub fn runtime_with_workers(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
    if !(1..=64).contains(&workers) {
        return Err(std::io::Error::other("invalid authority worker count"));
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(4)
        .thread_name("lookout-authority")
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    StalePolicy,
    OpeningCapacity,
    OpeningTimeout,
    GrantInProgress { retry_after: Duration },
    Invalid,
    Unavailable,
    Protocol(&'static str),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Alerts,
    OpenCase,
    ReadCase,
    ChangeStatus,
    Query,
    ReadQuery,
    Append,
    Catalogue,
    Generate,
    ReadSearch,
    WriteSearch,
    CreateHunt,
    ReadHunt,
    ReleaseHunt,
}
impl Action {
    pub const ALL: [Self; 14] = [
        Self::Alerts,
        Self::OpenCase,
        Self::ReadCase,
        Self::ChangeStatus,
        Self::Query,
        Self::ReadQuery,
        Self::Append,
        Self::Catalogue,
        Self::Generate,
        Self::ReadSearch,
        Self::WriteSearch,
        Self::CreateHunt,
        Self::ReadHunt,
        Self::ReleaseHunt,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Alerts => "alerts.read",
            Self::OpenCase => "case.create",
            Self::ReadCase => "case.read",
            Self::ChangeStatus => "case.status",
            Self::Query => "query.execute",
            Self::ReadQuery => "query.read",
            Self::Append => "case.append",
            Self::Catalogue => "catalogue.read",
            Self::Generate => "sql.generate",
            Self::ReadSearch => "search.read",
            Self::WriteSearch => "search.write",
            Self::CreateHunt => "hunt.create",
            Self::ReadHunt => "hunt.read",
            Self::ReleaseHunt => "hunt.release",
        }
    }
}
pub fn catalogue(resource: &str) -> Vec<Right> {
    Action::ALL
        .into_iter()
        .map(|a| Right {
            access: Access::Reference(a.name().into()),
            checks: vec![Permission {
                action: a.name().into(),
                resource: resource.into(),
            }],
        })
        .collect()
}
#[derive(Clone)]
pub struct Config {
    pub resource_origin: String,
    pub resource: String,
}

/// A private, signed, redirect-only flow has a verified completion signal
/// and cannot poll. Only this known signer gets explicit wait=0 (RFC 9635
/// §3.1). All other clients keep the server default. See docs/IMPLEMENTATION.md.
pub fn browser_server(
    server: lo_gnap_as::Server,
    signer: &lo_gnap_client::SoftwareSigner,
) -> std::result::Result<Arc<lo_gnap_as::Server>, lo_gnap_as::ServerError> {
    server
        .with_immediate_redirect_client_keys(vec![signer.key_id()])
        .map(Arc::new)
}

/// One explicit authorization source per installed key group. No
/// verification failure can switch the request to another representation.
#[derive(Clone)]
pub enum SigningEvidence {
    Direct(Arc<Vec<Vec<u8>>>),
    Operational(Arc<lo_did::Resolver>),
}

impl From<Vec<Vec<u8>>> for SigningEvidence {
    fn from(events: Vec<Vec<u8>>) -> Self {
        Self::Direct(Arc::new(events))
    }
}

impl SigningEvidence {
    fn matches(&self, checkpoint: &lo_sig_appkey::TrustedCheckpoint) -> bool {
        match self {
            Self::Direct(events) => {
                !events.is_empty()
                    && events.len() <= 256
                    && events.iter().map(Vec::len).sum::<usize>() <= 262144
            }
            Self::Operational(resolver) => {
                resolver.did().aid() == checkpoint.aid
                    && resolver.head()
                        == Some(lo_did::Version {
                            sn: checkpoint.head.0,
                            said: checkpoint.head.1,
                        })
            }
        }
    }
}

pub struct Owners {
    pub server: Arc<lo_gnap_as::Server>,
    pub auth: Arc<lookout_auth::BrowserAuth>,
    pub policy: lo_gnap_policy::SharedPolicy,
    pub signer: lo_gnap_client::SoftwareSigner,
    pub keyset: Arc<lo_appkey::KeySet>,
    pub events: SigningEvidence,
    pub checkpoint: Arc<lo_sig_appkey::TrustedCheckpoint>,
    pub replay: Arc<lo_gnap_db::GnapStore>,
    pub clock: Arc<dyn lo_gnap_db::StoreClock>,
}
struct Draft {
    session: Session,
    snapshot: PolicySnapshot,
    actions: Vec<Action>,
    rights: Vec<Access>,
    finish: String,
    flow: ClientFlow,
}
struct Signed {
    envelope: lo_gnap_http::RequestEnvelope,
    nonce: Secret,
}

struct Continuation {
    draft: Draft,
    callback: String,
    resume_at: tokio::time::Instant,
}

pub struct Host {
    active: std::sync::RwLock<bool>,
    gate: Arc<batch::Gate>,
    config: Config,
    owners: Owners,
    identity: Arc<()>,
    principal: Option<lo_gnap_core::Principal>,
    openings: Arc<tokio::sync::Semaphore>,
    hunt_proof_seconds: std::sync::atomic::AtomicU64,
}
/// Server-side only. Neither browser JSON nor historical evidence can create a grant.
pub struct SessionGrant {
    host: Arc<()>,
    session: Session,
    flow: std::sync::Mutex<ClientFlow>,
    actions: Vec<Action>,
    policy_version: String,
    token_expires_at: Option<u64>,
}
/// One session generation. Replacement is single-flight, while independent
/// requests can prepare fresh signed proofs for the same live grant.
pub type GrantSlot = tokio::sync::Mutex<Option<Arc<SessionGrant>>>;

fn evict_refused<T>(slot: &mut Option<Arc<T>>, refused: &Arc<T>) {
    if slot
        .as_ref()
        .is_some_and(|active| Arc::ptr_eq(active, refused))
    {
        *slot = None;
    }
}

/// One exact request's original authority; refreshing never extends its deadline.
pub struct Lease {
    host: Arc<Host>,
    session: Session,
    action: Action,
    method: String,
    path: String,
    body_sha256: String,
    policy_version: String,
    policy_ids: Vec<String>,
    deadline: u64,
    authorization: lo_gnap_as::ResourceAuthorization,
    site_read: Option<lo_gnap_client::OwnedResourceObservation>,
    data_policy: data_policy::Binding,
}
pub type SharedLease = Arc<tokio::sync::Mutex<Lease>>;
/// Fresh original-store fences for one synchronous I/O poll. Consume immediately;
/// never hold across unrelated awaits or reenter the original GNAP stores.
pub struct Publication {
    lease: tokio::sync::OwnedMutexGuard<Lease>,
    fence: OutputFence,
    data_fence: Option<lo_pdp_sdk::ActivePolicyFence>,
}
impl Publication {
    pub async fn prepare(lease: SharedLease) -> Result<Self> {
        let mut lease = lease.lock_owned().await;
        // Business source first, independent GNAP stores second. GNAP providers
        // must not reenter this business store while the source fence is held.
        let data_fence = lease.data_fence().await?;
        let fence = lease.refresh_for_output().await?;
        Ok(Self {
            lease,
            fence,
            data_fence,
        })
    }
    pub fn publish<T>(self, publish: impl FnOnce() -> T) -> Result<T> {
        self.lease
            .publish_fenced(&self.fence, self.data_fence.as_ref(), publish)
    }
}
impl Host {
    /// Trust material comes from host provisioning, never from an HTTP request.
    pub fn new(config: Config, owners: Owners) -> Result<Arc<Self>> {
        Self::build(
            config,
            owners,
            None,
            Arc::new(tokio::sync::Semaphore::new(MAX_OPENINGS)),
            Arc::new(batch::Gate::new(GrantLimits::new(
                MAX_OPENINGS,
                1,
                None,
                None,
            )?)),
        )
    }
    fn build(
        config: Config,
        owners: Owners,
        principal: Option<lo_gnap_core::Principal>,
        openings: Arc<tokio::sync::Semaphore>,
        gate: Arc<batch::Gate>,
    ) -> Result<Arc<Self>> {
        let origin = url::Url::parse(&config.resource_origin).map_err(|_| Error::Invalid)?;
        let binding = owners.signer.binding();
        if origin.scheme() != "https"
            || origin.origin().ascii_serialization() != config.resource_origin
            || owners.auth.origin() != config.resource_origin
            || config.resource.is_empty()
            || config.resource.len() > 512
            || config.resource.chars().any(char::is_control)
            || binding.aid() != owners.keyset.aid()
            || owners.checkpoint.aid != binding.aid()
            || owners.keyset.binding(binding.id()) != Some(binding)
            || owners.checkpoint.observed_at >= owners.checkpoint.valid_until
            || !owners.events.matches(&owners.checkpoint)
        {
            return Err(Error::Invalid);
        }
        Ok(Arc::new(Self {
            config,
            owners,
            identity: Arc::new(()),
            principal,
            openings,
            gate,
            active: std::sync::RwLock::new(true),
            hunt_proof_seconds: std::sync::atomic::AtomicU64::new(0),
        }))
    }
    pub fn enable_hunts(&self, proof_seconds: u64) -> Result<()> {
        if !(1..=120).contains(&proof_seconds) {
            return Err(Error::Invalid);
        }
        self.hunt_proof_seconds
            .store(proof_seconds, std::sync::atomic::Ordering::Release);
        Ok(())
    }
    fn proof_seconds(&self, action: Action) -> u64 {
        if matches!(
            action,
            Action::CreateHunt | Action::ReadHunt | Action::ReleaseHunt
        ) {
            self.hunt_proof_seconds
                .load(std::sync::atomic::Ordering::Acquire)
        } else {
            REQUEST_PROOF_SECONDS
        }
    }
    fn now(&self) -> Result<u64> {
        self.owners.clock.now().map_err(|_| Error::Unavailable)
    }
    fn live(&self) -> Result<std::sync::RwLockReadGuard<'_, bool>> {
        let guard = self.active.read().map_err(|_| Error::Unavailable)?;
        if !*guard {
            return Err(Error::Denied);
        }
        Ok(guard)
    }
    /// Keep a retired host from replacing a new signer's cached grant. The
    /// callback must only touch the local cache and cannot reenter the host.
    pub fn with_grant_slot<T>(
        &self,
        session: &Session,
        lookup: impl FnOnce(u64) -> T,
    ) -> Result<T> {
        let _active = self.live()?;
        if self
            .principal
            .as_ref()
            .is_some_and(|p| p != session.identity().principal())
        {
            return Err(Error::Denied);
        }
        self.owners
            .auth
            .with_session_at(session, lookup)
            .map_err(|_| Error::Denied)
    }
    fn current_session(&self, original: &Session) -> Result<Session> {
        let _active = self.live()?;
        let current = self
            .owners
            .auth
            .authenticate(original.token().expose(), None)
            .map_err(|_| Error::Denied)?;
        if self
            .principal
            .as_ref()
            .is_some_and(|p| p != current.identity().principal())
            || current.identity().principal() != original.identity().principal()
            || current.identity().session() != original.identity().session()
            || current.expires_at() != original.expires_at()
        {
            return Err(Error::Denied);
        }
        Ok(current)
    }
    fn snapshot(&self, version: Option<&str>) -> Result<PolicySnapshot> {
        let snapshot = self
            .owners
            .policy
            .snapshot_with_clock(|| {
                self.owners
                    .clock
                    .now()
                    .map_err(|_| lo_gnap_policy::Error::Clock)
            })
            .map_err(|_| Error::Unavailable)?;
        let (snapshot, _) = snapshot;
        if version.is_some_and(|v| v != snapshot.version()) {
            return Err(Error::StalePolicy);
        }
        Ok(snapshot)
    }
    fn permission(&self, action: Action) -> Permission {
        Permission {
            action: action.name().into(),
            resource: self.config.resource.clone(),
        }
    }
    /// Obtain only the application's currently permitted investigation rights.
    /// No response/remediation or third-party delegation is consented here.
    /// The canonical OIDC session is checked again after every protocol wait.
    pub async fn open(self: &Arc<Self>, session: &Session) -> Result<SessionGrant> {
        let permit = Arc::new(
            self.openings
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::OpeningCapacity)?,
        );
        let work = boxed(|| self.open_inner(session, permit));
        let grant = tokio::time::timeout(Duration::from_secs(30), work)
            .await
            .map_err(|_| Error::OpeningTimeout)??;
        // A final confirmation can outlive the session or the policy used
        // to issue the token. Check both again before returning the flow.
        self.current_session(&grant.session)?;
        self.snapshot(Some(&grant.policy_version))?;
        let now = self.now()?;
        if grant.token_expires_at.is_some_and(|until| now >= until) {
            return Err(Error::Denied);
        }
        Ok(grant)
    }
    async fn open_inner(
        self: &Arc<Self>,
        session: &Session,
        _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<SessionGrant> {
        let session = self.current_session(session)?;
        let snapshot = self.snapshot(None)?;
        let mut actions = Vec::new();
        for action in Action::ALL {
            if self.proof_seconds(action) == 0 {
                continue;
            }

            match snapshot.authorize(
                session.identity(),
                &self.permission(action),
                &self.owners.signer.key_id(),
                self.now()?,
            ) {
                Ok(Decision::Allow) => actions.push(action),
                Ok(_) => {}
                // Older policy schemas cannot construct this request. Leave the
                // new right out of the grant without disabling existing reads.
                Err(lo_gnap_policy::Error::Request) if action == Action::ChangeStatus => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        if actions.is_empty() {
            return Err(Error::Denied);
        }
        // Refused local policy checks never initiate a grant. Reserve before
        // constructing or signing the initial request, outside all ledger I/O.
        let _reservation = Arc::new(grant_spacing::start(&self.owners.signer)?);
        let preparing = self.gate.prepare(batch::Preparation::Open).await?;
        if preparing.is_some() {
            self.current_session(&session)?;
            self.snapshot(Some(snapshot.version()))?;
        }
        let rights: Vec<_> = actions
            .iter()
            .map(|a| Access::Reference(a.name().into()))
            .collect();
        let finish = format!("{}/gnap/finish", self.config.resource_origin);
        let request = json!({
            "client":{"key":self.owners.signer.key_id()},
            "access_token":{"access":rights},
            "interact":{"start":["redirect"],"finish":{"method":"redirect","uri":finish,"nonce":random()?.expose()}}
        });
        let flow = ClientFlow::new(
            lo_gnap_client::Config {
                grant_uri: format!("{}/gnap/grant", self.owners.server.origin()),
                resource_origins: vec![self.config.resource_origin.clone()],
                authorization_origins: vec![],
            },
            &serde_json::to_vec(&request).map_err(|_| Error::Invalid)?,
            session.identity().session().clone(),
            self.now()?,
            session.expires_at(),
        )
        .map_err(|_| Error::Protocol("create flow"))?;
        let initial = flow
            .initial()
            .map_err(|_| Error::Protocol("initial request"))?;
        let draft = Draft {
            session,
            snapshot,
            actions,
            rights,
            finish,
            flow,
        };
        #[cfg(feature = "grant-index")]
        if self.gate.width > 1 {
            use sha2::{Digest, Sha256};
            let id = format!("{:x}", Sha256::digest(random()?.expose().as_bytes()));
            let initial = initial.with_operation_id(&id).map_err(|_| Error::Invalid)?;
            let signed = self.sign(initial, REQUEST_PROOF_SECONDS)?;
            let pending = private_proof::Queued::prepare(self, signed).await?;
            let opening = (_reservation, _permit);
            let batch::Reply::Http(reply) = self
                .submit(
                    &draft.session,
                    draft.snapshot.version(),
                    Some(&opening),
                    batch::Operation::Create(pending),
                )
                .await?
            else {
                return Err(Error::Invalid);
            };
            let next = boxed(|| self.interact(draft, reply, Some(&opening))).await?;
            return self.finish(next, preparing, Some(&opening)).await;
        }
        let signed = self.sign(initial, REQUEST_PROOF_SECONDS)?;
        let next = {
            let _turn = self.gate.turn.lock().await;
            self.current_session(&draft.session)?;
            self.snapshot(Some(draft.snapshot.version()))?;
            self.owners
                .replay
                .prepare_grant(boxed(|| async {
                    let reply = self.dispatch(self.authenticate(signed, None)).await?;
                    self.interact(
                        draft,
                        reply,
                        #[cfg(feature = "grant-index")]
                        None,
                    )
                    .await
                }))
                .await
                .map_err(|_| Error::Unavailable)??
        };
        self.finish(
            next,
            preparing,
            #[cfg(feature = "grant-index")]
            None,
        )
        .await
    }

    #[cfg(feature = "grant-index")]
    async fn submit(
        self: &Arc<Self>,
        session: &Session,
        version: &str,
        opening: Option<&batch::Opening>,
        operation: batch::Operation,
    ) -> Result<batch::Reply> {
        self.gate
            .submit(batch::Command {
                host: self.clone(),
                session: session.clone(),
                version: version.into(),
                opening: opening.cloned(),
                #[cfg(feature = "grant-benchmark")]
                queued: std::time::Instant::now(),
                operation,
            })
            .await
    }

    async fn interact(
        self: &Arc<Self>,
        draft: Draft,
        reply: lo_gnap_as::HttpReply,
        #[cfg(feature = "grant-index")] opening: Option<&batch::Opening>,
    ) -> Result<Continuation> {
        let Draft {
            session,
            snapshot,
            actions,
            rights,
            finish,
            mut flow,
        } = draft;
        self.current_session(&session)?;
        self.snapshot(Some(snapshot.version()))?;
        // Measure the full advertised interval from receipt, even when
        // the authority clock crosses an integer-second boundary during consent.
        let received_at = self.now()?;
        let received = tokio::time::Instant::now();
        let Event::Interaction {
            presentation,
            not_before,
            ..
        } = flow
            .receive(reply.status, &reply.body, received_at)
            .map_err(|_| Error::Protocol("initial response"))?
        else {
            return Err(Error::Denied);
        };
        let delay = not_before
            .checked_sub(received_at)
            .ok_or(Error::Unavailable)?;
        if delay > 30 {
            return Err(Error::Unavailable);
        }
        let resume_at = received + Duration::from_secs(delay);
        let redirect = presentation
            .redirect
            .ok_or(Error::Protocol("interaction redirect"))?;
        let prefix = format!("{}/gnap/interact/", self.owners.server.origin());
        let handle = redirect
            .strip_prefix(&prefix)
            .filter(|v| {
                !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
            .ok_or(Error::Protocol("interaction origin"))?;
        let callback = boxed(|| async {
            #[cfg(feature = "grant-index")]
            if opening.is_some() {
                let batch::Reply::Callback(callback) = self
                    .submit(
                        &session,
                        snapshot.version(),
                        opening,
                        batch::Operation::Interaction {
                            handle: handle.into(),
                            rights: rights.clone(),
                            finish: finish.clone(),
                        },
                    )
                    .await?
                else {
                    return Err(Error::Invalid);
                };
                return Ok(callback);
            }
            self.bind_and_consent(&session, snapshot.version(), handle, &rights, &finish)
                .await
        })
        .await?;
        Ok(Continuation {
            draft: Draft {
                session,
                snapshot,
                actions,
                rights,
                finish,
                flow,
            },
            callback,
            resume_at,
        })
    }

    // The AS observes the bound grant again before releasing its private
    // consent view. Keep that read under the next conditional submission.
    async fn bind_and_consent(
        &self,
        session: &Session,
        version: &str,
        handle: &str,
        rights: &[Access],
        finish: &str,
    ) -> Result<String> {
        #[cfg(feature = "grant-benchmark")]
        let start = std::time::Instant::now();
        let view = boxed(|| {
            self.owners
                .server
                .begin_interaction(handle, session.identity())
        })
        .await
        .map_err(|_| Error::Protocol("bind interaction"))?;
        self.current_session(session)?;
        self.snapshot(Some(version))?;
        if view.client_key != self.owners.signer.key_id()
            || view.rights.len() != 1
            || view.rights[0].as_slice() != rights
            || view.policy_version != version
            || view.finish_uri.as_deref() != Some(finish)
        {
            return Err(Error::Denied);
        }
        #[cfg(feature = "grant-benchmark")]
        let decision = std::time::Instant::now();
        let callback = boxed(|| {
            self.owners
                .server
                .consent(&view.grant_id, view.version, session.identity(), true)
        })
        .await
        .map_err(|_| Error::Protocol("consent"))?;
        #[cfg(feature = "grant-benchmark")]
        {
            let end = std::time::Instant::now();
            phase_times::record("claim", start, start, decision, 1);
            phase_times::record("consent", decision, decision, end, 1);
        }
        Ok(callback)
    }

    async fn finish(
        self: &Arc<Self>,
        next: Continuation,
        preparing: Option<tokio::sync::SemaphorePermit<'_>>,
        #[cfg(feature = "grant-index")] opening: Option<&batch::Opening>,
    ) -> Result<SessionGrant> {
        let Continuation {
            draft:
                Draft {
                    session,
                    snapshot,
                    mut flow,
                    actions,
                    ..
                },
            callback,
            resume_at,
        } = next;
        // The caller retains its global opening and per-key reservation.
        // Recheck authority after both the protocol wait and any pool wait.
        let _resume = self.gate.resume(preparing, resume_at).await?;
        self.current_session(&session)?;
        self.snapshot(Some(snapshot.version()))?;
        let continuation = flow
            .finish_redirect_uri(&callback, session.identity().session(), self.now()?)
            .map_err(|_| Error::Protocol("finish binding"))?;
        let signed = self.sign(continuation, REQUEST_PROOF_SECONDS)?;
        let reply = boxed(|| async {
            #[cfg(feature = "grant-index")]
            if opening.is_some() {
                let pending = private_proof::Queued::prepare(self, signed).await?;
                let batch::Reply::Http(reply) = self
                    .submit(
                        &session,
                        snapshot.version(),
                        opening,
                        batch::Operation::Continue(pending),
                    )
                    .await?
                else {
                    return Err(Error::Invalid);
                };
                return Ok(reply);
            }
            let _turn = self.gate.turn.lock().await;
            self.current_session(&session)?;
            self.snapshot(Some(snapshot.version()))?;
            self.owners
                .replay
                .prepare_grant(boxed(|| self.dispatch(self.authenticate(signed, None))))
                .await
                .map_err(|_| Error::Unavailable)?
        })
        .await?;
        self.current_session(&session)?;
        self.snapshot(Some(snapshot.version()))?;
        let token_expires_at = match flow
            .receive(reply.status, &reply.body, self.now()?)
            .map_err(|_| Error::Protocol("token response"))?
        {
            Event::Tokens { tokens } if tokens.len() == 1 => tokens[0].expires_at,
            _ => return Err(Error::Denied),
        };
        Ok(SessionGrant {
            host: self.identity.clone(),
            session,
            flow: std::sync::Mutex::new(flow),
            actions,
            policy_version: snapshot.version().into(),
            token_expires_at,
        })
    }
    fn sign(&self, request: PreparedRequest, proof_seconds: u64) -> Result<Signed> {
        if !request.requires_proof() || request.key_reference() != self.owners.signer.key_id() {
            return Err(Error::Denied);
        }
        let now = self.now()?;
        let expires = now
            .checked_add(proof_seconds)
            .ok_or(Error::Unavailable)?
            .min(request.valid_until())
            .min(self.owners.signer.binding().not_after())
            .min(self.owners.checkpoint.valid_until);
        let nonce = random()?;
        #[cfg(feature = "grant-benchmark")]
        let start = std::time::Instant::now();
        let envelope = request
            .sign(&self.owners.signer, now, expires, nonce.expose())
            .map_err(|_| Error::Protocol("sign request"))?;
        #[cfg(feature = "grant-benchmark")]
        phase_times::record("sign", start, start, std::time::Instant::now(), 1);
        Ok(Signed { envelope, nonce })
    }
    async fn authenticate(
        &self,
        request: Signed,
        pause: Option<&private_proof::BeforeReplay>,
    ) -> Result<lo_gnap_http::AuthenticatedRequest> {
        let Signed {
            envelope: signed,
            nonce,
        } = request;
        let key = self.owners.signer.key_id();
        let replay = private_proof::PrivateProof {
            store: &self.owners.replay,
            key: &key,
            nonce: nonce.expose(),
            used: Default::default(),
            pause,
            #[cfg(feature = "grant-benchmark")]
            started: std::time::Instant::now(),
        };
        let binding = self.owners.signer.binding();
        let checkpoint = Some(self.owners.checkpoint.as_ref());
        let direct;
        let view = match &self.owners.events {
            SigningEvidence::Direct(events) => {
                direct = events.iter().map(Vec::as_slice).collect::<Vec<_>>();
                lo_sig_appkey::VerificationView::Direct(lo_sig_appkey::View {
                    aid: binding.aid(),
                    domain: binding.domain(),
                    checkpoint,
                    evidence: Some(lo_sig_appkey::Evidence {
                        keyset: &self.owners.keyset,
                        events: &direct,
                    }),
                })
            }
            SigningEvidence::Operational(resolver) => {
                lo_sig_appkey::VerificationView::Operational(lo_sig_appkey::OperationalView {
                    aid: binding.aid(),
                    domain: binding.domain(),
                    checkpoint,
                    evidence: Some(lo_sig_appkey::OperationalEvidence {
                        keyset: &self.owners.keyset,
                        resolver,
                    }),
                })
            }
        };
        let clock = SignatureClock(self.owners.clock.as_ref());
        let proof = lo_gnap_http::authenticate_request(
            signed,
            lo_gnap_http::ProofContext {
                view,
                clock: &clock,
                replay: &replay,
            },
        )
        .await
        .map_err(|_| Error::Protocol("authenticate request"))?;
        if proof.key_id() != self.owners.signer.key_id() {
            return Err(Error::Denied);
        }
        Ok(proof)
    }
    async fn dispatch(
        &self,
        verification: impl std::future::Future<Output = Result<lo_gnap_http::AuthenticatedRequest>>,
    ) -> Result<lo_gnap_as::HttpReply> {
        self.owners
            .replay
            .signed_grant_step(async {
                let proof = verification.await?;
                boxed(|| self.owners.server.dispatch(&proof))
                    .await
                    .map_err(|_| Error::Protocol("authorization server"))
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
    /// Admit a new incoming request with a sufficiently fresh cached token.
    /// This is never a retry of a Lease: replacement precedes its resource proof.
    /// Dropping the old client flow does not revoke already admitted work.
    pub async fn admit_cached(
        self: &Arc<Self>,
        caller: &Session,
        cached: &GrantSlot,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Lease> {
        let action = route(method, path)?;
        if body.len() > 65536 || (method == "GET" && !body.is_empty()) {
            return Err(Error::Invalid);
        }
        let grant = {
            let mut slot = cached.lock().await;
            let reusable = slot
                .as_ref()
                .map(|grant| self.covers_new_request(caller, grant, self.proof_seconds(action)))
                .transpose();
            match reusable {
                Ok(Some(true)) => {}
                Ok(_) => {
                    // Cancellation during replacement leaves the slot empty.
                    *slot = None;
                    *slot = Some(Arc::new(self.open(caller).await?));
                }
                Err(error) => {
                    *slot = None;
                    return Err(error);
                }
            }
            slot.clone().ok_or(Error::Unavailable)?
        };
        if !grant.actions.contains(&action) {
            return Err(Error::Denied);
        }
        let result = self.admit(caller, &grant, method, path, body).await;
        if result.is_err() {
            // A late refusal cannot evict a newer grant or retry this request.
            let mut slot = cached.lock().await;
            evict_refused(&mut slot, &grant);
        }
        result
    }

    fn covers_new_request(
        &self,
        caller: &Session,
        grant: &SessionGrant,
        proof_seconds: u64,
    ) -> Result<bool> {
        if !Arc::ptr_eq(&self.identity, &grant.host) {
            return Err(Error::Denied);
        }
        let caller = self.current_session(caller)?;
        if caller.identity().session() != grant.session.identity().session() {
            return Err(Error::Denied);
        }
        let session = self.current_session(&grant.session)?;
        let snapshot = self.snapshot(Some(&grant.policy_version))?;
        let now = self.now()?;
        // Re-sample after the current-owner checks. The extra second handles
        // the integer clock boundary before signing the new resource proof.
        // Independent owner ceilings cannot be repaired by opening a new grant.
        let needed_until = now
            .checked_add(proof_seconds + 1)
            .ok_or(Error::Unavailable)?
            .min(session.expires_at())
            .min(snapshot.expires_at())
            .min(self.owners.signer.binding().not_after())
            .min(self.owners.checkpoint.valid_until);
        if now >= needed_until {
            return Err(Error::Denied);
        }
        Ok(grant
            .token_expires_at
            .is_none_or(|expires_at| expires_at >= needed_until))
    }

    pub async fn admit(
        self: &Arc<Self>,
        caller: &Session,
        grant: &SessionGrant,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Lease> {
        use sha2::{Digest, Sha256};
        let action = route(method, path)?;
        if body.len() > 65536 || (method == "GET" && !body.is_empty()) {
            return Err(Error::Invalid);
        }
        if !Arc::ptr_eq(&self.identity, &grant.host) {
            return Err(Error::Denied);
        }
        let _preparing = self.gate.prepare(batch::Preparation::Resource).await?;
        let caller = self.current_session(caller)?;
        if caller.identity().session() != grant.session.identity().session() {
            return Err(Error::Denied);
        }
        let session = self.current_session(&grant.session)?;
        let snapshot = self.snapshot(Some(&grant.policy_version))?;
        if !grant.actions.contains(&action) {
            return Err(Error::Denied);
        }
        let report = snapshot
            .authorize_detailed(
                session.identity(),
                &self.permission(action),
                &self.owners.signer.key_id(),
                self.now()?,
            )
            .map_err(|_| Error::Unavailable)?;
        if report.decision != Decision::Allow || report.truncated {
            return Err(Error::Denied);
        }
        let body_sha256 = format!("{:x}", Sha256::digest(&body));
        let request = grant
            .flow
            .lock()
            .map_err(|_| Error::Unavailable)?
            .resource(
                0,
                method,
                &format!("{}{path}", self.config.resource_origin),
                body,
                self.now()?,
            )
            .map_err(|_| Error::Denied)?;
        let signed = self.sign(request, self.proof_seconds(action))?;
        let authorization = boxed(|| async {
            #[cfg(feature = "grant-index")]
            if self.gate.width > 1 {
                let pending = private_proof::Queued::prepare(self, signed).await?;
                let batch::Reply::Authorization(auth) = self
                    .submit(
                        &session,
                        &grant.policy_version,
                        None,
                        batch::Operation::Resource(pending, action),
                    )
                    .await?
                else {
                    return Err(Error::Invalid);
                };
                return Ok(*auth);
            }
            let _turn = self.gate.turn.lock().await;
            self.current_session(&session)?;
            self.snapshot(Some(&grant.policy_version))?;
            self.resource_step(
                self.authenticate(signed, None),
                action,
                &session,
                &grant.policy_version,
            )
            .await
        })
        .await?;
        self.current_session(&session)?;
        self.snapshot(Some(&grant.policy_version))?;
        let lease = Lease {
            deadline: authorization
                .valid_until()
                .min(snapshot.expires_at())
                .min(session.expires_at()),
            host: self.clone(),
            session,
            action,
            method: method.into(),
            path: path.into(),
            body_sha256,
            policy_version: grant.policy_version.clone(),
            policy_ids: report.policy_ids,
            authorization,
            site_read: None,
            data_policy: data_policy::Binding::Unbound,
        };
        lease.check()?;
        Ok(lease)
    }

    async fn resource_step(
        &self,
        verification: impl std::future::Future<Output = Result<lo_gnap_http::AuthenticatedRequest>>,
        action: Action,
        session: &Session,
        version: &str,
    ) -> Result<lo_gnap_as::ResourceAuthorization> {
        self.owners
            .replay
            .signed_resource_step(async {
                let proof = verification.await?;
                self.current_session(session)?;
                self.snapshot(Some(version))?;
                boxed(|| {
                    self.owners
                        .server
                        .authorize_resource_constrained_guarded_at(
                            &proof,
                            vec![Access::Reference(action.name().into())],
                            &self.config.resource_origin,
                            None,
                        )
                })
                .await
                .map_err(|_| Error::Denied)
            })
            .await
            .map_err(|_| Error::Unavailable)?
    }
}
impl Lease {
    /// Fresh original-store observation and fence for one synchronous publication.
    /// The callback must not await, reenter GNAP storage, or retarget this request.
    /// This does not make a remote PostgreSQL commit atomic with authorization.
    pub async fn publish<T>(&mut self, publish: impl FnOnce() -> T) -> Result<T> {
        let data_fence = self.data_fence().await?;
        let fence = self.refresh_for_output().await?;
        self.publish_fenced(&fence, data_fence.as_ref(), publish)
    }
    /// Keep the holder-bound site operation current through native response delivery.
    pub fn bind_site_read(
        &mut self,
        observation: lo_gnap_client::OwnedResourceObservation,
    ) -> Result<()> {
        if self.action != Action::Alerts || self.site_read.is_some() {
            return Err(Error::Denied);
        }
        self.site_read = Some(observation);
        self.check()
    }
    /// Reject a stale session, GNAP observation or deadline. Every effect still
    /// requires its own independent refresh and live publication guards.
    pub fn check(&self) -> Result<()> {
        self.host.current_session(&self.session)?;
        self.check_authority()
    }
    fn publish_fenced<T>(
        &self,
        fence: &OutputFence,
        data_fence: Option<&lo_pdp_sdk::ActivePolicyFence>,
        publish: impl FnOnce() -> T,
    ) -> Result<T> {
        let _active = self.host.live()?;
        self.host
            .owners
            .auth
            .with_session(&self.session, || {
                self.check_authority()?;
                self.check_data_fence(data_fence)?;
                fence.reject_withdrawal().map_err(|_| Error::Unavailable)?;
                Ok(publish())
            })
            .map_err(|_| Error::Denied)?
    }
    fn check_authority(&self) -> Result<()> {
        self.host.snapshot(Some(&self.policy_version))?;
        let now = self.host.now()?;
        if now >= self.deadline {
            return Err(Error::Denied);
        }
        if let Some(read) = &self.site_read
            && !matches!(
                read.decision_at(now),
                Ok(lo_gnap_core::AccessDecision::Accept)
            )
        {
            return Err(Error::Denied);
        }
        self.data_policy.check(now)?;
        self.authorization.check_at(now).map_err(|_| Error::Denied)
    }
    // Nothing escapes the read-only refresh until the original store is
    // fenced and has confirmed the exact revision at public admission.
    async fn refresh_for_output(&mut self) -> Result<OutputFence> {
        self.check()?;
        let (authorization, fence) = OutputFence::reauthorize(boxed(|| {
            self.host
                .owners
                .server
                .refresh_resource(&self.authorization)
        }))
        .await
        .map_err(|error| match error {
            PublicationError::Refresh => Error::Denied,
            PublicationError::Fence(_) => Error::Unavailable,
        })?;
        // Keep the confirmed observation for evidence, negative checks and
        // the next refresh. The lease deadline stays fixed. Only this fence
        // can admit the current poll, and no admission survives its drop.
        self.authorization = authorization;
        self.check()?;
        Ok(fence)
    }

    pub async fn refresh(&mut self) -> Result<()> {
        self.check()?;
        let (authorization, _) = OutputObservation::capture(boxed(|| {
            self.host
                .owners
                .server
                .refresh_resource(&self.authorization)
        }))
        .await
        .map_err(|_| Error::Denied)?;
        self.authorization = authorization;
        self.check()
    }
    /// Historical metadata only; never deserialize it into current authority.
    pub fn evidence(&self) -> Result<serde_json::Value> {
        Ok(json!({
            "version":1, "owner":self.session.identity().principal(), "action":self.action.name(),
            "method":self.method,"path":self.path,"body_sha256":self.body_sha256,
            "policy_version":self.policy_version,"policy_ids":self.policy_ids,"valid_until":self.deadline,
            "resource_authorization":self.authorization.evidence().map_err(|_| Error::Unavailable)?,
        }))
    }
}
fn random() -> Result<Secret> {
    random_secret().map_err(|_| Error::Unavailable)
}
struct SignatureClock<'a>(&'a dyn StoreClock);
impl lo_sig::Clock for SignatureClock<'_> {
    type Error = StoreError;
    fn now(&self) -> std::result::Result<i64, StoreError> {
        self.0
            .now()?
            .try_into()
            .map_err(|_| StoreError::Unavailable)
    }
}
fn route(method: &str, path: &str) -> Result<Action> {
    if let Some(tail) = path.strip_prefix("/api/teams/") {
        let (team, suffix) = tail.split_once('/').ok_or(Error::Invalid)?;
        if !canonical_id(team) {
            return Err(Error::Invalid);
        }
        return match (method, suffix) {
            ("GET", "catalogue") => Ok(Action::Catalogue),
            ("POST", "sql-proposals") => Ok(Action::Generate),
            ("GET", "searches") => Ok(Action::ReadSearch),
            ("POST", "searches") => Ok(Action::WriteSearch),
            ("GET", suffix)
                if suffix
                    .strip_prefix("searches/after/")
                    .is_some_and(canonical_id) =>
            {
                Ok(Action::ReadSearch)
            }
            ("GET", suffix) if suffix.strip_prefix("searches/").is_some_and(canonical_id) => {
                Ok(Action::ReadSearch)
            }
            ("POST", suffix)
                if suffix
                    .strip_prefix("searches/")
                    .and_then(|s| s.strip_suffix("/delete"))
                    .is_some_and(canonical_id) =>
            {
                Ok(Action::WriteSearch)
            }
            _ => Err(Error::Invalid),
        };
    }
    match (method, path) {
        ("GET", "/api/alerts") => return Ok(Action::Alerts),
        ("POST", "/api/cases") => return Ok(Action::OpenCase),
        _ => {}
    }
    let tail = path.strip_prefix("/api/cases/").ok_or(Error::Invalid)?;
    let (id, suffix) = tail.split_once('/').unwrap_or((tail, ""));
    // A single canonical UUID spelling keeps the signed target unambiguous.
    if !canonical_id(id) {
        return Err(Error::Invalid);
    }
    match (method, suffix) {
        ("GET", "") if !tail.ends_with('/') => Ok(Action::ReadCase),
        ("GET", suffix) if suffix.strip_prefix("evidence/").is_some_and(canonical_id) => {
            Ok(Action::ReadCase)
        }
        ("POST", "hunts") => Ok(Action::CreateHunt),
        ("POST", "hunts/view") => Ok(Action::ReadHunt),
        ("POST", "hunts/release") => Ok(Action::ReleaseHunt),
        ("POST", "queries") => Ok(Action::Query),
        ("POST", "status") => Ok(Action::ChangeStatus),
        ("POST", "evidence" | "questions") => Ok(Action::Append),
        ("GET", suffix) if suffix.strip_prefix("queries/").is_some_and(canonical_id) => {
            Ok(Action::ReadQuery)
        }
        _ => Err(Error::Invalid),
    }
}

fn canonical_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

#[cfg(test)]
mod analyst_routes {
    use super::*;
    #[test]
    fn generation_and_saved_searches_have_separate_rights_and_exact_targets() {
        let team = "00000000-0000-4000-8000-000000000001";
        let search = "00000000-0000-4000-8000-000000000002";
        for (method, suffix, action) in [
            ("GET", "catalogue", "catalogue.read"),
            ("POST", "sql-proposals", "sql.generate"),
            ("GET", "searches", "search.read"),
            ("POST", "searches", "search.write"),
            ("GET", &format!("searches/{search}"), "search.read"),
            ("GET", &format!("searches/after/{search}"), "search.read"),
            ("POST", &format!("searches/{search}/delete"), "search.write"),
        ] {
            let target = format!("/api/teams/{team}/{suffix}");
            assert_eq!(route(method, &target).map(Action::name), Ok(action));
            assert!(route(method, &format!("{target}/")).is_err());
        }
        assert!(route("POST", &format!("/api/teams/{team}/catalogue")).is_err());
        assert!(route("GET", &format!("/api/teams/{team}/sql-proposals")).is_err());
        assert!(route("GET", "/api/teams/anything/searches").is_err());
    }
}

// The maintained GNAP host uses this construction boundary for its large AS
// route futures. The closure keeps construction out of the caller's poll frame;
// type erasure also keeps the route's poll frame separate under optimization.
#[inline(never)]
fn boxed<'a, F: std::future::Future + Send + 'a>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = F::Output> + Send + 'a>> {
    Box::pin(make())
}

#[cfg(test)]
mod route_tests {
    use super::*;
    #[test]
    fn late_refusal_preserves_a_replacement_even_with_equal_contents() {
        let retired = Arc::new(1);
        let fresh = Arc::new(1);
        let mut slot = Some(fresh.clone());
        evict_refused(&mut slot, &retired);
        assert!(
            slot.as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &fresh))
        );
        evict_refused(&mut slot, &fresh);
        assert!(slot.is_none());
    }
    #[test]
    fn workflow_changes_have_their_own_permission() {
        let path = "/api/cases/00000000-0000-4000-8000-000000000001/status";
        assert_eq!(route("POST", path).unwrap().name(), "case.status");
        assert!(route("GET", path).is_err());
        assert!(route("POST", &format!("{path}/")).is_err());
    }
    #[test]
    fn recovery_is_a_read_and_question_changes_append() {
        let id = "00000000-0000-4000-8000-000000000001";
        assert_eq!(
            route("GET", &format!("/api/cases/{id}/queries/{id}"))
                .unwrap()
                .name(),
            "query.read"
        );
        assert_eq!(
            route("POST", &format!("/api/cases/{id}/questions")).unwrap(),
            Action::Append
        );
        for suffix in ["/", "/more", "?x=1"] {
            assert!(route("GET", &format!("/api/cases/{id}/queries/{id}{suffix}")).is_err());
        }
        assert!(route("POST", &format!("/api/cases/{id}/queries/{id}")).is_err());
    }
    #[test]
    fn evidence_reads_bind_only_the_exact_canonical_read_target() {
        let id = "00000000-0000-4000-8000-000000000001";
        let target = format!("/api/cases/{id}/evidence/{id}");
        assert_eq!(route("GET", &target).unwrap(), Action::ReadCase);
        assert!(route("POST", &target).is_err());
        for suffix in ["/", "?page=2", "/more"] {
            assert!(route("GET", &format!("{target}{suffix}")).is_err());
        }
        assert!(route("GET", &format!("/api/cases/{id}/evidence/not-an-id")).is_err());
    }
}
