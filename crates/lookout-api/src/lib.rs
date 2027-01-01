//! Authenticated investigation API. Source query execution is integrated separately.
#![recursion_limit = "256"]

mod cases;
mod connections;
pub use connections::next_connection;
mod data_policy;
#[cfg(test)]
mod delivery_tests;
mod evidence;
mod generation;
mod hunts;
mod investigation;
pub use hunts::HuntConfig;
pub mod alert_result;
mod query;
mod reviewed_site;
mod searches;
mod security_events;
mod site;
mod site_alerts;
pub mod site_browser;
pub use reviewed_site::ReviewedSite;
pub use site_alerts::EnrolledSiteAlerts;
mod transport;
pub use data_policy::DataPolicy;
use http::{Method, Request, StatusCode};
use lookout_access::{
    BrowserHosts, EnrolledLease, SessionGrant, SharedLease,
    io::{AuthorizedSocket, EnrolledSocket},
};
use lookout_auth::{BrowserAuth, Session};
use lookout_store::Store;
pub use query::{EnrollmentFuture, QuerySource, SourceEnrollment};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
pub use site::StaticSite;
use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex as AsyncMutex, Semaphore},
    task::JoinHandle,
};

/// A trusted, local database endpoint. Remote deployments need a separately
/// qualified TLS transport; NoTls is deliberately limited to loopback here.
pub struct Database {
    address: SocketAddr,
    config: tokio_postgres::Config,
    retention: lookout_executor::CaseDatabase,
}
impl Database {
    pub fn loopback(address: SocketAddr, mut config: tokio_postgres::Config) -> io::Result<Self> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "database must be loopback",
            ));
        }
        let retention = lookout_executor::CaseDatabase::loopback(config.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if retention.address() != address {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "case database endpoints differ",
            ));
        }
        config.ssl_mode(tokio_postgres::config::SslMode::Disable);
        config.options("-c statement_timeout=6000 -c lock_timeout=2000");
        Ok(Self {
            address,
            config,
            retention,
        })
    }
    async fn connect(&self, lease: SharedLease) -> Result<Connection, Reply> {
        let stream = TcpStream::connect(self.address)
            .await
            .map_err(|_| unavailable(false))?;
        let stream = AuthorizedSocket::new(stream, lease);
        self.open(stream).await
    }
    async fn open(
        &self,
        stream: impl tokio::io::AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> Result<Connection, Reply> {
        let (client, connection) = self
            .config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await
            .map_err(|_| unavailable(false))?;
        Ok(Connection {
            store: Store::new(client),
            driver: Some(tokio::spawn(async move {
                let _ = connection.await;
            })),
        })
    }
}
struct Connection {
    store: Store,
    driver: Option<JoinHandle<()>>,
}
impl Connection {
    async fn close(mut self) -> Result<(), Reply> {
        let driver = self.driver.take().ok_or_else(|| unavailable(false))?;
        driver.abort();
        match driver.await {
            Ok(()) => Ok(()),
            Err(error) if error.is_cancelled() => Ok(()),
            Err(_) => Err(unavailable(false)),
        }
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        // Cancellation must also stop the driver. A lost commit acknowledgement
        // remains an unknown outcome, resolved only by replaying the same key.
        if let Some(driver) = &self.driver {
            driver.abort();
        }
    }
}
type GrantSlot = Arc<AsyncMutex<Option<SessionGrant>>>;
#[derive(Default)]
struct GrantCache {
    slots: HashMap<usize, CachedGrant>,
    deadlines: BTreeSet<(u64, usize)>,
}
struct CachedGrant {
    token_digest: [u8; 32],
    owner: std::sync::Weak<lookout_access::Host>,
    until: u64,
    slot: GrantSlot,
}
pub struct Service {
    auth: Arc<BrowserAuth>,
    host: BrowserHosts,
    database: Database,
    grants: Mutex<GrantCache>,
    connections: usize,
    requests: Semaphore,
    queries: Option<QuerySource>,
    hunts: Option<hunts::Hunts>,
    data_policy: Option<DataPolicy>,
    generation: Option<lookout_generation::GenerationService>,
    proposals: Mutex<generation::Proposals>,
    security_events: Option<Arc<lookout_access::security_events::Receiver>>,
    site: Option<StaticSite>,
    site_alerts: Option<EnrolledSiteAlerts>,
    reviewed_site: Option<Arc<ReviewedSite>>,
    site_alerts_staged: bool,
}
impl Service {
    pub fn with_capacity(mut self, requests: usize, connections: usize) -> io::Result<Self> {
        if !(1..=4096).contains(&requests) || !(requests..=8192).contains(&connections) {
            return Err(io::Error::other("invalid request or connection capacity"));
        }
        self.requests = Semaphore::new(requests);
        self.connections = connections;
        Ok(self)
    }
    /// Serve the trusted loopback side of the configured HTTPS origin.
    pub async fn serve(
        self: Arc<Self>,
        listener: tokio::net::TcpListener,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) -> io::Result<()> {
        if let Some(hunts) = &self.hunts {
            tokio::select! {
                result = transport::serve(self.clone(), listener, shutdown) => result,
                result = hunts.serve_callbacks(self.clone()) => result,
            }
        } else {
            transport::serve(self, listener, shutdown).await
        }
    }
    pub fn new(auth: Arc<BrowserAuth>, host: impl Into<BrowserHosts>, database: Database) -> Self {
        Self {
            auth,
            host: host.into(),
            database,
            grants: Mutex::new(GrantCache::default()),
            connections: 64,
            requests: Semaphore::new(16),
            queries: None,
            hunts: None,
            data_policy: None,
            generation: None,
            security_events: None,
            proposals: Mutex::new(generation::Proposals::default()),
            site: None,
            site_alerts: None,
            reviewed_site: None,
            site_alerts_staged: false,
        }
    }
    pub fn with_hunts(mut self, mut config: HuntConfig) -> io::Result<Self> {
        if !(1..=120).contains(&config.request_proof_seconds) {
            return Err(io::Error::other("invalid hunt proof duration"));
        }
        let store_seconds = self
            .data_policy
            .as_ref()
            .map_or(30, |p| p.observation_seconds);
        let proof_seconds = config.request_proof_seconds.min(store_seconds);
        config.request_proof_seconds = proof_seconds;
        self.hunts = Some(hunts::Hunts::new(config)?);
        self.host
            .enable_hunts(proof_seconds)
            .map_err(|_| io::Error::other("invalid hunt proof duration"))?;
        Ok(self)
    }
    pub fn connection_timeout(&self) -> std::time::Duration {
        let seconds = self.hunts.as_ref().map_or(45, |h| h.request_budget() + 15);
        std::time::Duration::from_secs(seconds)
    }
    pub fn with_queries(mut self, source: QuerySource) -> Self {
        self.queries = Some(source);
        self
    }
    /// Attach only a trusted operator-configured generator. Proposals never run SQL.
    pub fn with_generation(mut self, generation: lookout_generation::GenerationService) -> Self {
        self.generation = Some(generation);
        self
    }
    /// Consume notifications from the same GNAP AS; this never replaces admission.
    pub fn with_security_events(
        mut self,
        receiver: Arc<lookout_access::security_events::Receiver>,
    ) -> Self {
        self.security_events = Some(receiver);
        self
    }
    pub fn with_data_policy(mut self, policy: DataPolicy) -> Self {
        self.data_policy = Some(policy);
        self
    }
    /// Attach an immutable public Astrok build. Authentication and API routes
    /// continue through their original session and publication boundaries.
    pub fn with_site(mut self, site: StaticSite) -> Self {
        self.site = Some(site);
        self
    }
    /// Keep all authenticated investigation routes closed while commissioning the holder.
    pub fn with_staged_site_alerts(mut self) -> Self {
        self.site_alerts_staged = true;
        self
    }
    pub fn with_site_alerts(mut self, site: EnrolledSiteAlerts) -> Self {
        self.site_alerts = Some(site);
        self.reviewed_site = None;
        self
    }
    pub fn with_reviewed_site(mut self, site: ReviewedSite) -> Self {
        self.site_alerts = None;
        self.reviewed_site = Some(Arc::new(site));
        self
    }
    pub async fn handle(&self, request: Request<Vec<u8>>) -> Reply {
        // Event admission has its own bounded verifier capacity: busy analyst
        // requests must not consume every slot needed to invalidate their work.
        if request.uri().path() == security_events::PATH {
            return security_events::receive(self.security_events.clone(), request).await;
        }
        let Ok(_permit) = self.requests.try_acquire() else {
            return error(429, "capacity");
        };
        let mutation = request.method() == Method::POST;
        // Include admission/provisioning overhead without extending any admitted
        // request: the executor, persistence and delivery retain its own deadline.
        let budget = if let Some(hunts) = &self.hunts
            && hunts::route(request.method(), request.uri().path()).is_some()
        {
            hunts.request_budget()
        } else if mutation
            && (query::case(request.uri().path()).is_some()
                || generation::route(request.method(), request.uri().path()).is_some())
        {
            40
        } else {
            20
        };
        let protected_read =
            (self.reviewed_site.is_some() || self.site_alerts.is_some() || self.site_alerts_staged)
                && site_alerts::is_resource_read(&request);
        let fail = |reply: Reply| {
            if protected_read && reply.status == StatusCode::UNAUTHORIZED {
                site_alerts::with_challenge(reply)
            } else {
                reply
            }
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(budget);
        let session = match lookout_auth::http::authenticate_request(&self.auth, &request) {
            Ok(session) => session,
            Err(e) => {
                return fail(match e {
                    lookout_auth::Error::Session => error(401, "invalid_session"),
                    lookout_auth::Error::Csrf => error(403, "invalid_csrf"),
                    lookout_auth::Error::Callback => error(400, "invalid_request"),
                    _ => unavailable(false),
                });
            }
        };
        let finish = (site_browser::is_finish_document(&request)
            && self
                .reviewed_site
                .as_ref()
                .is_some_and(|s| s.browser.is_some()))
        .then(|| session.clone());
        let reply = match tokio::time::timeout_at(deadline, self.route(session, request)).await {
            Ok(Ok(reply)) => return reply,
            Ok(Err(reply)) => reply,
            Err(_) => unavailable(mutation),
        };
        if let Some(session) = finish
            && reply.status == StatusCode::SERVICE_UNAVAILABLE
        {
            if self.auth.with_session(&session, || ()).is_err() {
                return error(401, "invalid_session");
            }
            return site_browser::finish_unavailable(&self.auth, &session);
        }
        fail(reply)
    }
    fn grant_slot(
        &self,
        session: &Session,
        host: &Arc<lookout_access::Host>,
    ) -> Result<GrantSlot, Reply> {
        let token_digest: [u8; 32] = Sha256::digest(session.token().expose().as_bytes()).into();
        let index = session.cache_slot();
        let owner = Arc::downgrade(host);
        // Lock the host and current session before the cache. Neither logout
        // nor rotation can strand a new occupant behind a late caller.
        host.with_grant_slot(session, |now| {
            let mut cache = self.grants.lock().ok()?;
            while let Some((_, expired)) = cache
                .deadlines
                .first()
                .copied()
                .filter(|(until, _)| *until <= now)
            {
                cache.deadlines.pop_first();
                cache.slots.remove(&expired);
            }
            if let Some(entry) = cache.slots.get(&index) {
                if entry.token_digest == token_digest && entry.owner.ptr_eq(&owner) {
                    return Some(entry.slot.clone());
                }
                let old = (entry.until, index);
                cache.deadlines.remove(&old);
            }
            let slot = Arc::new(AsyncMutex::new(None));
            let until = session.expires_at();
            cache.deadlines.insert((until, index));
            cache.slots.insert(
                index,
                CachedGrant {
                    token_digest,
                    owner,
                    until,
                    slot: slot.clone(),
                },
            );
            Some(slot)
        })
        .map_err(|_| error(401, "invalid_session"))?
        .ok_or_else(|| unavailable(false))
    }
    async fn authorize(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
    ) -> Result<SharedLease, Reply> {
        let host = self.host.for_session(session).map_err(access_error)?;
        let slot = self.grant_slot(session, &host)?;
        let mut grant = slot.lock().await;
        host.admit_cached(
            session,
            &mut grant,
            request.method().as_str(),
            request.uri().path(),
            request.body().clone(),
        )
        .await
        .map(|lease| Arc::new(AsyncMutex::new(lease)))
        .map_err(access_error)
    }
    async fn route(&self, session: Session, mut request: Request<Vec<u8>>) -> Result<Reply, Reply> {
        if self.site_alerts_staged {
            return Err(error(403, "denied"));
        }
        if let Some(site) = &self.reviewed_site {
            if !site.accepts_session(&session) {
                return Err(error(403, "denied"));
            }
            if let Some(browser) = &site.browser
                && let Some(reply) = browser
                    .prepare(
                        &self.auth,
                        &session,
                        &mut request,
                        site.source_path(),
                        site.includes_source_log(),
                    )
                    .await?
            {
                return Ok(reply);
            }
            return site
                .read(&self.auth, &self.database, session, &request)
                .await
                .map_err(|mut reply| {
                    if request
                        .extensions()
                        .get::<site_browser::HolderPresentation>()
                        .is_some()
                        && let Some(headers) = &mut reply.headers
                        && headers.remove(http::header::WWW_AUTHENTICATE).is_some()
                    {
                        reply.status = StatusCode::FORBIDDEN;
                    }
                    reply
                });
        }
        if self.site_alerts.is_some()
            && (request.method() != Method::GET
                || request.uri().path_and_query().map(|p| p.as_str()) != Some("/api/alerts"))
        {
            return Err(error(403, "denied"));
        }
        if let Some((case, operation)) = hunts::route(request.method(), request.uri().path()) {
            return self.hunt_request(&session, &request, case, operation).await;
        }
        if let Some(target) = searches::route(request.method(), request.uri().path()) {
            return self.saved_search_request(&session, &request, target).await;
        }
        if let Some(team) = generation::route(request.method(), request.uri().path()) {
            return self.generation_request(&session, &request, team).await;
        }
        if request.method() == Method::GET
            && let Some(target) = cases::route(request.uri().path())
        {
            return self.case_read(&session, &request, target).await;
        }
        if request.method() == Method::POST
            && let Some(case) = investigation::edit_case(request.uri().path())
        {
            return self.edit_case(&session, &request, case).await;
        }
        if request.method() == Method::GET
            && let Some((case, id)) = investigation::recovery(request.uri().path())
        {
            return self.recover_query(&session, &request, case, id).await;
        }
        if request.method() == Method::POST
            && let Some(case) = evidence::case(request.uri().path())
        {
            return self.save_evidence(&session, &request, case).await;
        }
        if request.method() == Method::POST
            && let Some(case) = query::case(request.uri().path())
        {
            let started = std::time::Instant::now();
            query::trace_preflight("preflight_start", started, None);
            content_type(&request)?;
            let input = lookout_executor::Input::parse(request.body())
                .map_err(|_| error(400, "invalid_request"))?;
            query::trace_preflight("request_validated", started, None);
            let lease = self.authorize(&session, &request).await?;
            query::trace_preflight(
                "request_authorized",
                started,
                Some(Arc::strong_count(&lease)),
            );
            let mut connection = self.database.connect(lease.clone()).await?;
            query::trace_preflight(
                "database_connected",
                started,
                Some(Arc::strong_count(&lease)),
            );
            let principal = session.identity().principal();
            let lookout_store::CaseMembership {
                team_id: team,
                actor_id: actor,
            } = connection
                .store
                .case_membership_for_identity(&principal.issuer, &principal.subject, case)
                .await
                .map_err(|e| storage_error(e, false))?;
            query::trace_preflight("membership_complete", started, None);
            let mut origin = lookout_executor::QueryOrigin::manual(
                input.search_id.is_some() || input.proposal_id.is_some(),
            );
            if let (Some(id), Some(revision)) = (&input.search_id, input.search_revision)
                && let Some(search) = self
                    .resolve_query_search(&session, &actor, &team, id, revision, &input.sql)
                    .await?
            {
                origin = lookout_executor::QueryOrigin::saved_search(&search);
            }
            if let Some(id) = &input.proposal_id {
                let verified = self
                    .proposals
                    .lock()
                    .map_err(|_| unavailable(false))?
                    .verified(
                        &actor,
                        &team,
                        id,
                        &input.sql,
                        &input.from.to_rfc3339(),
                        &input.to.to_rfc3339(),
                    );
                if let Some(metadata) = verified {
                    origin = lookout_executor::QueryOrigin::generated(metadata);
                }
            }
            if let Some(id) = input.operation_id {
                let digest = format!("{:x}", Sha256::digest(request.body()));
                if !connection
                    .store
                    .begin_attempt(&actor, case, &id, &digest)
                    .await
                    .map_err(|e| storage_error(e, true))?
                {
                    connection.close().await?;
                    return Ok(Reply {
                        status: StatusCode::CONFLICT,
                        body: json!({"error":"execution_already_started","operation_id":id})
                            .to_string()
                            .into_bytes(),
                        lease: Some(ReplyLease::Request(lease)),
                        headers: None,
                        _cause: None,
                    });
                }
            }
            // The preflight driver must actually release the original owner
            // before it is consumed by native enrollment. Never copy or rebuild
            // authority from the historical request evidence.
            query::trace_preflight(
                "database_close_start",
                started,
                Some(Arc::strong_count(&lease)),
            );
            connection.close().await?;
            query::trace_preflight("lease_take", started, Some(Arc::strong_count(&lease)));
            let lease = Arc::try_unwrap(lease)
                .map_err(|lease| {
                    query::trace_preflight(
                        "lease_take_refused",
                        started,
                        Some(Arc::strong_count(&lease)),
                    );
                    unavailable(false)
                })?
                .into_inner();
            let source = self.queries.as_ref().ok_or_else(|| unavailable(false))?;
            let policy = self
                .data_policy
                .as_ref()
                .ok_or_else(|| unavailable(false))?;
            return source
                .execute(
                    policy,
                    lease,
                    request.body(),
                    &self.database.retention,
                    origin,
                )
                .await;
        }
        let command = match (request.method(), request.uri().path()) {
            (&Method::GET, "/api/alerts") => None,
            (&Method::POST, "/api/cases") => {
                content_type(&request)?;
                let command: CreateCase = serde_json::from_slice(request.body())
                    .map_err(|_| error(400, "invalid_request"))?;
                if !uuid(&command.alert_id)
                    || command.title.trim().is_empty()
                    || command.title.len() > 256
                    || command.request_key.trim().is_empty()
                    || command.request_key.len() > 128
                {
                    return Err(error(400, "invalid_request"));
                }
                Some(command)
            }
            _ => return Err(error(404, "not_found")),
        };
        let lease = self.authorize(&session, &request).await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let (status, body) = match command {
            Some(command) => {
                let actor = connection
                    .store
                    .actor_for_identity(&principal.issuer, &principal.subject)
                    .await
                    .map_err(|e| storage_error(e, false))?;
                let id = connection
                    .store
                    .create_case_once(
                        &actor,
                        &command.alert_id,
                        &command.title,
                        &command.request_key,
                    )
                    .await
                    .map_err(|e| storage_error(e, true))?;
                (StatusCode::CREATED, json!({"id":id}))
            }
            None if let Some(site) = &self.site_alerts => {
                let actor = connection
                    .store
                    .actor_for_identity(&principal.issuer, &principal.subject)
                    .await
                    .map_err(|e| storage_error(e, false))?;
                let observation = site.account_read(&request, &actor).await?;
                lease
                    .lock()
                    .await
                    .bind_site_read(observation)
                    .map_err(access_error)?;
                let rows = connection
                    .store
                    .site_alerts(&actor, &principal.issuer, &principal.subject, &site.source)
                    .await
                    .map_err(|e| storage_error(e, false))?;
                return Ok(Reply {
                    status: StatusCode::OK,
                    body: rows.to_string().into_bytes(),
                    lease: Some(ReplyLease::SiteRead(lease, Box::new(connection))),
                    headers: None,
                    _cause: None,
                });
            }
            None => (
                StatusCode::OK,
                connection
                    .store
                    .alerts_for_identity(&principal.issuer, &principal.subject)
                    .await
                    .map_err(|e| storage_error(e, false))?,
            ),
        };
        Ok(Reply {
            status,
            body: body.to_string().into_bytes(),
            lease: Some(ReplyLease::Request(lease)),
            headers: None,
            _cause: None,
        })
    }
}
fn content_type(request: &Request<Vec<u8>>) -> Result<(), Reply> {
    let mut types = request.headers().get_all("content-type").iter();
    if types.next().and_then(|v| v.to_str().ok()) != Some("application/json")
        || types.next().is_some()
    {
        return Err(error(400, "invalid_request"));
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateCase {
    alert_id: String,
    title: String,
    request_key: String,
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
fn access_error(e: lookout_access::Error) -> Reply {
    match e {
        lookout_access::Error::Denied => error(403, "denied"),
        lookout_access::Error::StalePolicy => error(409, "authority_changed"),
        lookout_access::Error::OpeningCapacity => error(429, "capacity"),
        lookout_access::Error::GrantInProgress { retry_after } => {
            let mut reply = error(429, "grant_rate_limited");
            reply.headers.get_or_insert_with(Default::default).insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from(
                    retry_after.as_secs() + u64::from(retry_after.subsec_nanos() != 0),
                ),
            );
            reply
        }
        lookout_access::Error::Invalid => error(400, "invalid_request"),
        _ => unavailable(false),
    }
}
fn storage_error(e: lookout_store::Error, mutation: bool) -> Reply {
    match e {
        lookout_store::Error::Denied => error(403, "denied"),
        lookout_store::Error::Conflict => error(409, "conflict"),
        lookout_store::Error::Invalid => error(400, "invalid_request"),
        lookout_store::Error::Database(_) => unavailable(mutation),
    }
}
fn unavailable(mutation: bool) -> Reply {
    error(
        503,
        if mutation {
            "outcome_unknown"
        } else {
            "unavailable"
        },
    )
}
fn error(status: u16, code: &str) -> Reply {
    Reply {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        body: json!({"error":code}).to_string().into_bytes(),
        lease: None,
        headers: None,
        _cause: None,
    }
}
/// Private response bytes cannot escape through a getter before authorization.
pub struct Reply {
    status: StatusCode,
    body: Vec<u8>,
    lease: Option<ReplyLease>,
    headers: Option<Box<http::HeaderMap>>,
    _cause: Option<lookout_executor::Error>,
}
enum ReplyLease {
    Browser(Arc<BrowserAuth>, Session),
    BrowserFinishDocument(Arc<BrowserAuth>, Session),
    Request(SharedLease),
    SiteRead(SharedLease, Box<Connection>),
    Reviewed(Arc<reviewed_site::ReadGrant>, Box<Connection>),
    Native(NativeDelivery),
    Hunt(
        Arc<NativeDelivery>,
        Option<std::time::SystemTime>,
        Box<Connection>,
        tokio::sync::OwnedMutexGuard<()>,
    ),
}
/// Owns the child through execution, retention and output. Cancellation before
/// polling output and completed delivery both release the original child.
struct NativeDelivery(Arc<EnrolledLease>);
impl Drop for NativeDelivery {
    fn drop(&mut self) {
        self.0.close();
    }
}
impl Reply {
    /// The HTTP listener passes its connected local socket here. A prepared
    /// protected reply still has to pass current authority at every write poll.
    pub async fn write_to(self, stream: TcpStream) -> io::Result<()> {
        let framing = if self.status == StatusCode::NO_CONTENT {
            if !self.body.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "204 response contains a body",
                ));
            }
            String::new()
        } else {
            format!("Content-Length: {}\r\n", self.body.len())
        };
        let content_type = match self.lease {
            Some(ReplyLease::BrowserFinishDocument(..)) => "text/html; charset=utf-8",
            _ => "application/json",
        };
        let mut header = format!(
            "HTTP/1.1 {} {}\r\n{}Content-Type: {content_type}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",
            self.status.as_u16(),
            self.status.canonical_reason().unwrap_or("Response"),
            framing
        ).into_bytes();
        for (name, value) in self.headers.iter().flat_map(|headers| headers.iter()) {
            if matches!(
                name.as_str(),
                "content-length"
                    | "content-type"
                    | "connection"
                    | "cache-control"
                    | "x-content-type-options"
                    | "transfer-encoding"
            ) {
                continue;
            }
            header.extend_from_slice(name.as_str().as_bytes());
            header.extend_from_slice(b": ");
            header.extend_from_slice(value.as_bytes());
            header.extend_from_slice(b"\r\n");
        }
        header.extend_from_slice(b"\r\n");
        match self.lease {
            Some(
                ReplyLease::Browser(auth, session)
                | ReplyLease::BrowserFinishDocument(auth, session),
            ) => site_browser::deliver(stream, &auth, &session, &header, &self.body).await,
            Some(ReplyLease::Request(lease)) => {
                send(AuthorizedSocket::new(stream, lease), &header, &self.body).await
            }
            Some(ReplyLease::Reviewed(grant, mut db)) => {
                let driver = db
                    .driver
                    .as_mut()
                    .ok_or_else(|| io::Error::other("site database lock unavailable"))?;
                tokio::select! { biased; _ = driver => Err(io::Error::other("site database lock ended")),
                result = send(reviewed_site::ReviewedSocket::new(stream,grant,reviewed_site::Destination::Browser), &header,&self.body) => result }
            }
            Some(ReplyLease::SiteRead(lease, mut membership)) => {
                let driver = membership
                    .driver
                    .as_mut()
                    .ok_or_else(|| io::Error::other("site alert membership unavailable"))?;
                tokio::select! {
                    biased;
                    _ = driver => Err(io::Error::other("site alert membership lock ended")),
                    result = send(AuthorizedSocket::new(stream, lease), &header, &self.body) => result,
                }
            }
            Some(ReplyLease::Hunt(owner, deadline, mut membership, _native_output)) => {
                let driver = membership
                    .driver
                    .as_mut()
                    .ok_or_else(|| io::Error::other("case membership unavailable"))?;
                tokio::select! {
                    biased;
                    _ = driver => Err(io::Error::other("case membership lock ended")),
                    result = send(EnrolledSocket::new(stream, owner.0.clone()).with_valid_until(deadline), &header, &self.body) => result,
                }
            }
            Some(ReplyLease::Native(owner)) => {
                let started = std::time::Instant::now();
                let result = send(
                    EnrolledSocket::new(stream, owner.0.clone()),
                    &header,
                    &self.body,
                )
                .await;
                query::trace_delivery(started, &owner.0, &result);
                result
            }
            None => send(stream, &header, &self.body).await,
        }
    }
}
async fn send(mut stream: impl AsyncWrite + Unpin, header: &[u8], body: &[u8]) -> io::Result<()> {
    // A small reply fits in one enrolled write. Sending headers separately
    // forced another full authority observation before any body bytes, even
    // when the socket could accept the entire response at once. Keep staging
    // bounded to the enrolled transport's write limit; partial writes and every
    // retry still go through that transport's original authority checks.
    let prefix = body.len().min(65536_usize.saturating_sub(header.len()));
    if prefix == 0 {
        stream.write_all(header).await?;
    } else {
        let mut first = Vec::with_capacity(header.len() + prefix);
        first.extend_from_slice(header);
        first.extend_from_slice(&body[..prefix]);
        stream.write_all(&first).await?;
        // Release the extra prefix before waiting on the remaining body.
    }
    stream.write_all(&body[prefix..]).await?;
    stream.shutdown().await
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    #[test]
    fn permit_pressure_and_per_key_spacing_are_distinct() {
        let full = access_error(lookout_access::Error::OpeningCapacity);
        assert_eq!(full.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&full.body).unwrap()["error"],
            "capacity"
        );
        let cooling = access_error(lookout_access::Error::GrantInProgress {
            retry_after: Duration::from_millis(1001),
        });
        assert_eq!(cooling.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&cooling.body).unwrap()["error"],
            "grant_rate_limited"
        );
        assert_eq!(cooling.headers.unwrap()[http::header::RETRY_AFTER], "2");
    }
}
