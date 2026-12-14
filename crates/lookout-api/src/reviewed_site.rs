//! A current reviewed site read binds the browser's verified principal to the original holder request.
use crate::{Database, EnrolledSiteAlerts, Reply, ReplyLease, error, storage_error, unavailable};
use http::{Request, StatusCode};
use lo_gnap_client::OwnedResourceObservation;
use lo_gnap_core::{AccessDecision, ReviewedSubject};
use lo_gnap_http::AuthenticatedRequest;
use lookout_auth::{BrowserAuth, Session};
use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;
mod socket;
mod source_event;
use crate::site_alerts::ReadTarget;
pub(super) use socket::{Destination, ReviewedSocket};
use source_event::SourceEvent;

pub struct ReviewedSite {
    pub(super) browser: Option<crate::site_browser::SiteBrowser>,
    reader: EnrolledSiteAlerts,
    source_event: Option<SourceEvent>,
    result: Option<crate::alert_result::AlertResult>,
    issuer: String,
    binding_id: String,
    resource_server: String,
}
impl ReviewedSite {
    pub fn new(
        reader: EnrolledSiteAlerts,
        issuer: String,
        binding_id: String,
        resource_server: String,
    ) -> Self {
        Self {
            browser: None,
            source_event: None,
            result: None,
            reader,
            issuer,
            binding_id,
            resource_server,
        }
    }
    pub(super) fn accepts_session(&self, session: &Session) -> bool {
        session.identity().principal().issuer == self.issuer
    }
    pub fn with_browser(mut self, browser: crate::site_browser::SiteBrowser) -> Self {
        self.browser = Some(browser);
        self
    }
    pub fn with_source_event(
        mut self,
        alert_id: String,
        occurrence: String,
        binding_id: String,
        content: String,
    ) -> io::Result<Self> {
        if binding_id == self.binding_id {
            return Err(io::Error::other("source and inbox bindings must differ"));
        }
        if binding_id.starts_with("lookout-site-a1-result-") {
            let result = crate::alert_result::AlertResult::new(&alert_id, &occurrence)
                .ok_or_else(|| io::Error::other("invalid result identifiers"))?;
            if result.binding() != binding_id
                || self.binding_id != "lookout-site-a1-alert-read"
                || self.reader.source.tenant() != "A"
                || self.reader.source.site() != "site-a1"
                || self.reader.public_uri != format!("{}/api/alerts", crate::alert_result::AUDIENCE)
                || self.resource_server != "lookout-site-a1-resource-server"
            {
                return Err(io::Error::other("invalid reviewed result binding"));
            }
            self.result = Some(result);
        }
        self.source_event = Some(SourceEvent::new(
            &self.reader,
            alert_id,
            occurrence,
            binding_id,
            content,
        )?);
        Ok(self)
    }
    pub(super) fn includes_source_log(&self) -> bool {
        self.result.is_some()
    }
    pub(super) fn source_path(&self) -> Option<&str> {
        self.source_event.as_ref().map(|event| event.target().path)
    }
    fn read_target(&self, binding: &str) -> Result<ReadTarget<'_>, Reply> {
        if binding == self.binding_id {
            return Ok(self.reader.inbox());
        }
        self.source_event
            .as_ref()
            .filter(|event| event.binding_id == binding)
            .map(SourceEvent::target)
            .ok_or_else(|| error(403, "denied"))
    }
    async fn observe(
        &self,
        proof: &AuthenticatedRequest,
        expected: &ReviewedSubject,
    ) -> Result<OwnedResourceObservation, Reply> {
        let target = self.read_target(&expected.binding_id)?;
        let mut route = target.route(self.reader.source.tenant());
        let right = if let Some(result) = &self.result {
            if expected.binding_id != result.binding() {
                return Err(error(403, "denied"));
            }
            route.resource = result.resource();
            result.right()
        } else {
            target.right()
        };
        let observation = self
            .reader
            .authority
            .observe_operation_for_reviewed_subject(proof, route, expected, vec![right])
            .await
            .map_err(crate::site_alerts::introspection_error)?;
        match observation.decision_at(now().map_err(|_| unavailable(false))?) {
            Ok(AccessDecision::Accept) => Ok(observation.into_owned()),
            Ok(AccessDecision::Reject) => Err(crate::site_alerts::grant_denied()),
            Err(cause) => Err(crate::site_alerts::introspection_error(cause)),
            _ => Err(unavailable(false)),
        }
    }
    pub(super) async fn read(
        self: &Arc<Self>,
        auth: &Arc<BrowserAuth>,
        db: &Database,
        session: Session,
        request: &Request<Vec<u8>>,
    ) -> Result<Reply, Reply> {
        let principal = session.identity().principal();
        if principal.issuer != self.issuer {
            return Err(error(403, "denied"));
        }
        let path = request.uri().path();
        let event = self
            .source_event
            .as_ref()
            .filter(|event| path == event.target().path);
        let binding = event.map_or(self.binding_id.as_str(), |event| event.binding_id.as_str());
        let target = self.read_target(binding)?;
        let proof = self.reader.proof(request, target).await?;
        let expected = ReviewedSubject {
            principal: principal.clone(),
            application_id: "lookout".into(),
            binding_id: self
                .result
                .as_ref()
                .map_or(binding, |r| r.binding())
                .to_owned(),
            site: self.reader.source.site().into(),
            resource_server: self.resource_server.clone(),
        };
        let initial = self.observe(&proof, &expected).await?;
        let grant = Arc::new(ReadGrant {
            site: self.clone(),
            auth: auth.clone(),
            session,
            proof,
            expected,
            initial,
        });
        let stream = TcpStream::connect(db.address)
            .await
            .map_err(|_| unavailable(false))?;
        let connection = match db
            .open(ReviewedSocket::new(
                stream,
                grant.clone(),
                Destination::Database,
            ))
            .await
        {
            Ok(connection) => connection,
            Err(error) => return Err(grant.database_failure(error).await),
        };
        let mut rows = match connection
            .store
            .reviewed_site_alerts(
                &self.reader.source,
                self.reader.source.tenant(),
                &grant.expected.site,
            )
            .await
        {
            Ok(rows) => rows,
            Err(err) => return Err(grant.database_failure(storage_error(err, false)).await),
        };
        let body = if let Some(event) = event {
            event
                .projected_row(&mut rows)
                .ok_or_else(|| error(403, "denied"))?;
            event.response()
        } else {
            let linked = self.source_event.as_ref().and_then(|event| {
                let row = event.projected_row(&mut rows)?;
                row["detectr"]["source_event_path"] = event.target().path.into();
                Some(row)
            });
            if self.result.is_some() {
                let row = linked.ok_or_else(|| error(403, "denied"))?;
                serde_json::Value::Array(vec![row.take()])
            } else {
                rows
            }
        };
        Ok(Reply {
            status: StatusCode::OK,
            body: body.to_string().into_bytes(),
            lease: Some(ReplyLease::Reviewed(grant, Box::new(connection))),
            headers: None,
            _cause: None,
        })
    }
}
fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(io::Error::other)
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "reviewed site authorization unavailable",
    )
}

pub(super) struct ReadGrant {
    site: Arc<ReviewedSite>,
    auth: Arc<BrowserAuth>,
    session: Session,
    proof: AuthenticatedRequest,
    expected: ReviewedSubject,
    initial: OwnedResourceObservation,
}
impl ReadGrant {
    /// The guarded PostgreSQL connection can close while executing a query if the decision changes.
    async fn database_failure(&self, fallback: Reply) -> Reply {
        if self.auth.with_session(&self.session, || ()).is_err() {
            return error(401, "invalid_session");
        }
        match self.site.observe(&self.proof, &self.expected).await {
            Ok(_) => fallback,
            Err(current) => current,
        }
    }
    async fn refresh(&self) -> io::Result<OwnedResourceObservation> {
        self.auth
            .with_session(&self.session, || ())
            .map_err(|_| denied())?;
        self.site
            .observe(&self.proof, &self.expected)
            .await
            .map_err(|_| denied())
    }
    fn publish<T>(
        &self,
        current: Option<&OwnedResourceObservation>,
        effect: impl FnOnce() -> T,
    ) -> io::Result<T> {
        self.auth
            .with_session(&self.session, || {
                let at = now()?;
                for authority in std::iter::once(&self.initial).chain(current) {
                    if authority.decision_at(at).map_err(|_| denied())? != AccessDecision::Accept {
                        return Err(denied());
                    }
                }
                Ok(effect())
            })
            .map_err(|_| denied())?
    }
}
