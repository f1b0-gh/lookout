//! Grant state remains in the same container as its enrolled client key.
mod quota;
use super::{ALERT_BINDING, AUDIENCE, AUTHORITY, Assignment, Custody, DOMAIN, Role, Route, routes};
use crate::site_alerts::appkeys;
use crate::{
    Result,
    config::{private_directory, private_read},
    native::files,
};
use lo_crypto_profiles::policy::Operation as CryptoOp;
use lo_gnap_client::{
    ClientFlow, ClientSession, Config, Event, HttpOptions, HttpTransport, PreparedRequest,
    SoftwareSigner,
};
use lo_gnap_core::{Access, AccessDescription};
use lookout_api::site_browser::{
    HolderRequest, HolderResponse as Reply, MAX_FINISH_QUERY_BYTES, Operation,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const MAX_OPERATION_BYTES: usize = 1024;
// A raw URI query can double in size when quoted in the JSON envelope.
const MAX_WIRE_BYTES: usize = MAX_OPERATION_BYTES + 2 * MAX_FINISH_QUERY_BYTES;

fn decode_browser_request(input: &[u8]) -> Result<HolderRequest> {
    if input.len() > MAX_WIRE_BYTES {
        return Err("oversized browser operation".into());
    }
    let request: HolderRequest = files::decode(input)?;
    let within_limit = match &request.operation {
        Operation::Finish(query) => query.len() <= MAX_FINISH_QUERY_BYTES,
        _ => input.len() <= MAX_OPERATION_BYTES,
    };
    if !within_limit {
        return Err("oversized browser operation".into());
    }
    Ok(request)
}

fn browser_interaction(redirect: &str, enrolled_authority: &str) -> Option<String> {
    let browser = if enrolled_authority == AUTHORITY {
        "https://home.gnappy.org"
    } else {
        enrolled_authority
    };
    let (origin, handle) = redirect.split_once("/gnap/interact/")?;
    if (origin != enrolled_authority && origin != browser)
        || handle.len() != 64
        || !handle
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    Some(format!("{browser}/gnap/interact/{handle}"))
}

fn source_callback(context: &lo_gnap_core::FinishContext, query: &str) -> bool {
    let mut params = url::form_urlencoded::parse(query.as_bytes());
    let (Some(a), Some(b), None) = (params.next(), params.next(), params.next()) else {
        return false;
    };
    let (hash, reference) = match (a.0.as_ref(), b.0.as_ref()) {
        ("hash", "interact_ref") => (a.1, b.1),
        ("interact_ref", "hash") => (b.1, a.1),
        _ => return false,
    };
    lo_gnap_core::interaction_hash(
        context,
        &lo_gnap_core::InteractionRef(reference.into_owned()),
    )
    .is_ok_and(|expected| expected == hash)
}

fn fingerprint(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn management_reference(origin: &str, uri: &str) -> Option<String> {
    let grant_id = uri
        .strip_prefix(origin)?
        .strip_prefix("/gnap/token/")?
        .strip_suffix("/0")?;
    routes::canonical_digest(grant_id).then(|| fingerprint(grant_id))
}

const TTL: u64 = 600;
const ALERT_FINISH: &str = "https://home.gnappy.org/lookout/_gnap/finish";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    authority_ca: files::PinnedFile,
    resource_reference: String,
    source_resource_reference: Option<String>,
    socket: PathBuf,
    #[serde(default)]
    redirect_finish: bool,
    #[serde(default)]
    source_redirect_finish: bool,
}
struct Grant {
    flow: ClientFlow,
    finish: Option<BrowserFinish>,
    expires: u64,
    wait: u64,
    next: u32,
    retry: Option<PreparedRequest>,
    timeout_retries: u8,
    conflict_seen: bool,
    redirect: Option<String>,
    interaction_ref: Option<String>,
    grant_ref: Option<String>,
    token_expires_at: Option<u64>,
    revocation: Revocation,
    issued: bool,
    operation_seed: String,
}
struct BrowserFinish {
    session: lo_gnap_core::BrowserSessionId,
    accepted: Option<String>,
    source_context: Option<lo_gnap_core::FinishContext>,
}
enum Revocation {
    Available,
    Pending,
    Confirmed,
}
struct Owner {
    redirect_finish: bool,
    source_redirect_finish: bool,
    signer: SoftwareSigner,
    http: HttpTransport,
    origin: String,
    alerts: Target,
    source: Option<Target>,
    combined_result: bool,
    flows: BTreeMap<(String, Scope), Grant>,
    // A long Retry-After can outlive a grant. Retain only its deadline after grant expiry.
    cooldowns: BTreeMap<(String, Scope), quota::Cooldown>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub(super) enum Scope {
    Alerts,
    Source,
}

struct Target {
    reference: String,
    uri: String,
    right: Access,
}

impl Target {
    fn new(assignment: &Assignment, reference: &str) -> Result<Self> {
        if !lo_gnap_core::valid_resource_reference(reference) {
            return Err("invalid registered resource reference".into());
        }
        let route = assignment.slot.validate(&assignment.tenant, Role::Client)?;
        let kind = match route {
            Route::Alerts => "lookout-site-alerts",
            Route::Source { .. } => "lookout-source-event",
            Route::Result { alert_id, event_id } => {
                let result = lookout_api::alert_result::AlertResult::new(alert_id, event_id)
                    .ok_or("invalid alert result")?;
                return Ok(Self {
                    reference: reference.into(),
                    right: result.right(),
                    uri: format!("{AUDIENCE}{}", route.path()),
                });
            }
        };
        let uri = format!("{AUDIENCE}{}", route.path());
        Ok(Self {
            reference: reference.into(),
            right: Access::Description(AccessDescription {
                kind: kind.into(),
                actions: vec!["read".into()],
                locations: vec![uri.clone()],
                datatypes: vec![],
                privileges: vec![],
                identifier: Some(assignment.slot.binding.resource_id.clone()),
            }),
            uri,
        })
    }
}
fn clock() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
impl Owner {
    fn load(directory: &Path, profile: &Profile) -> Result<Self> {
        let a: Assignment = files::decode(&private_read(&directory.join("assignment.json"))?)?;
        let (binding, _, _) = a.credential()?;
        let Custody::Client { trust, scalar_file } = &a.custody else {
            return Err("client custody required".into());
        };
        if scalar_file != &directory.join("appkey.scalar")
            || a.tenant != "A"
            || a.slot.site != "site-a1"
            || a.slot.binding.binding_id != ALERT_BINDING
            || a.slot.binding.audience != AUDIENCE
            || a.slot.validate(&a.tenant, Role::Client)? != Route::Alerts
        {
            return Err("site browser assignment differs".into());
        }
        let trusted = appkeys::trusted(trust, DOMAIN)?;
        let scalar = Zeroizing::new(private_read(scalar_file)?);
        let signer =
            SoftwareSigner::from_es384_scalar(scalar.as_slice().try_into()?, &binding.encode())?
                .with_algorithm_gate(appkeys::gate(
                    &trusted,
                    CryptoOp::Sign,
                    lo_gnap_db::SystemClock,
                ));
        let http = HttpTransport::new_pinned(HttpOptions {
            ca_pem: Some(profile.authority_ca.read(65536)?),
            timeout: Duration::from_secs(20),
            response_limit: 65536,
        })?;
        let mut alerts = Target::new(&a, &profile.resource_reference)?;
        let mut combined_result = false;
        let source = if let Some(reference) = &profile.source_resource_reference {
            if reference == &profile.resource_reference {
                return Err("source and alert must use distinct registered references".into());
            }
            let assignment = routes::client_source(directory, &a)?;
            let target = Target::new(&assignment, reference)?;
            if matches!(
                assignment.slot.validate(&a.tenant, Role::Client)?,
                Route::Result { .. }
            ) {
                // Both signed requests carry the new, explicitly reviewed result right.
                alerts.reference = target.reference.clone();
                alerts.right = target.right.clone();
                combined_result = true;
            }
            Some(target)
        } else {
            None
        };
        Ok(Self {
            redirect_finish: profile.redirect_finish,
            source_redirect_finish: profile.source_redirect_finish,
            signer,
            http,
            origin: AUTHORITY.into(),
            alerts,
            combined_result,
            source,
            flows: BTreeMap::new(),
            cooldowns: BTreeMap::new(),
        })
    }
    fn begin(&self, target: &Target, at: u64, request_finish: bool) -> Result<Grant> {
        let identity = ClientSession::generate()?;
        let resource_origin = url::Url::parse(&target.uri)?.origin().ascii_serialization();
        let mut interact = json!({"start":["redirect"]});
        let source = self.source.as_ref().is_some_and(|s| s.uri == target.uri);
        let supported = if source {
            self.source_redirect_finish
        } else {
            self.redirect_finish && target.uri == self.alerts.uri
        };
        let finish = (request_finish && supported).then(|| {
            interact["finish"] =
                json!({"method":"redirect","uri":ALERT_FINISH,"nonce":identity.finish_nonce()});
            BrowserFinish {
                session: identity.browser_session().clone(),
                accepted: None,
                source_context: source.then(|| lo_gnap_core::FinishContext {
                    client_nonce: identity.finish_nonce().to_owned(),
                    server_nonce: String::new(),
                    grant_uri: format!("{}/gnap/grant", self.origin),
                }),
            }
        });
        let body = serde_json::to_vec(
            &json!({"client":{"key":self.signer.key_id()},"access_token":{"access":[target.reference]},"interact":interact}),
        )?;
        let flow = ClientFlow::new(
            Config {
                grant_uri: format!("{}/gnap/grant", self.origin),
                resource_origins: vec![resource_origin],
                authorization_origins: vec![],
            },
            &body,
            identity.browser_session().clone(),
            at,
            at + TTL,
        )?;
        let operation_seed = identity.finish_nonce().to_owned();
        let request = flow
            .initial()?
            .with_operation_id(&op_id(&operation_seed, 0))?;
        Ok(Grant {
            flow,
            finish,
            expires: at + TTL,
            wait: at,
            next: 1,
            retry: Some(request),
            timeout_retries: 0,
            conflict_seen: false,
            redirect: None,
            interaction_ref: None,
            grant_ref: None,
            token_expires_at: None,
            revocation: Revocation::Available,
            issued: false,
            operation_seed,
        })
    }
    async fn manage(&mut self, req: super::control::Request) -> Result<super::control::Response> {
        use super::control::{Request, Response};
        let (session, scope, interaction, expected) = match req {
            Request::GrantReceipt {
                session_ref,
                scope,
                interaction_ref,
            } => (session_ref, scope, interaction_ref, None),
            Request::Revoke {
                session_ref,
                scope,
                interaction_ref,
                expected_grant_ref,
            } => (
                session_ref,
                scope,
                interaction_ref,
                Some(expected_grant_ref),
            ),
        };
        if !routes::canonical_digest(&session)
            || !routes::canonical_digest(&interaction)
            || expected
                .as_deref()
                .is_some_and(|s| !routes::canonical_digest(s))
        {
            return Err("invalid control reference".into());
        }
        let now = clock()?;
        let scope = if self.combined_result {
            Scope::Alerts
        } else {
            scope
        };
        let grant = self
            .flows
            .get_mut(&(session, scope))
            .filter(|g| {
                g.expires > now && g.issued && g.interaction_ref.as_ref() == Some(&interaction)
            })
            .ok_or("no matching issued interaction")?;
        let grant_ref = grant
            .grant_ref
            .as_ref()
            .ok_or("missing management reference")?;
        let Some(expected) = expected else {
            if !matches!(grant.revocation, Revocation::Available) {
                return Err("grant is under revocation".into());
            }
            if grant.token_expires_at.is_some_and(|expires| now >= expires) {
                return Err("data token expired".into());
            }
            return Ok(Response::Issued {
                grant_ref: grant_ref.clone(),
                expires_at: grant
                    .token_expires_at
                    .map(|expires| expires.min(grant.expires)),
            });
        };
        if &expected != grant_ref {
            return Err("grant reference differs".into());
        }
        if !matches!(grant.revocation, Revocation::Confirmed) {
            // Retries use the same operation ID, token, endpoint and unsigned envelope.
            let request = grant
                .flow
                .revoke(0, now)?
                .with_operation_id(&op_id(&grant.operation_seed, grant.next))?;
            if management_reference(&self.origin, &request.envelope().uri).as_ref()
                != Some(grant_ref)
            {
                return Err("unmatched management endpoint".into());
            }
            // Cancellation after send may hide a committed DELETE. New reads wait for resolution.
            grant.revocation = Revocation::Pending;
            let response = self.http.send(&request, &self.signer).await?;
            grant.flow.accept_revocation(0, response.status)?;
            grant.revocation = Revocation::Confirmed;
        }
        Ok(Response::Revoked {
            grant_ref: expected,
        })
    }

    async fn dispatch(&mut self, mut req: HolderRequest) -> Result<Reply> {
        // Both independently registered rights use the issuer's canonical callback URI.
        // Route only a matching source callback. The selected SDK flow verifies it again
        // against the original browser, deadline, wait and consumed state before use.
        if let Operation::Finish(query) = &req.operation {
            if req.source_event.is_some() {
                return Ok(Reply::Refused);
            }
            if let Some(context) = self
                .flows
                .get(&(req.session.clone(), Scope::Source))
                .and_then(|grant| grant.finish.as_ref()?.source_context.as_ref())
                && source_callback(context, query)
            {
                let Some(path) = self
                    .source
                    .as_ref()
                    .and_then(|s| s.uri.strip_prefix(AUDIENCE))
                    .map(str::to_owned)
                else {
                    return Ok(Reply::Refused);
                };
                req.source_event = Some(path.clone());
                return match self.dispatch_scoped(req).await? {
                    Reply::Ready | Reply::Pending => Ok(Reply::SourceReturn { path }),
                    other => Ok(other),
                };
            }
        }
        self.dispatch_scoped(req).await
    }

    async fn dispatch_scoped(&mut self, req: HolderRequest) -> Result<Reply> {
        if !routes::canonical_digest(&req.session) {
            return Err("invalid session reference".into());
        }
        let (scope, target) = match &req.source_event {
            None => (Scope::Alerts, &self.alerts),
            Some(path) => {
                let Some(source) = self
                    .source
                    .as_ref()
                    .filter(|s| s.uri.strip_prefix(AUDIENCE) == Some(path.as_str()))
                else {
                    return Ok(Reply::Refused);
                };
                let scope = if self.combined_result {
                    Scope::Alerts
                } else {
                    Scope::Source
                };
                (scope, source)
            }
        };
        let session = (req.session, scope);
        let at = clock()?;
        self.flows.retain(|_, g| g.expires > at);
        if let Some(grant) = self.flows.get(&session) {
            match grant.revocation {
                Revocation::Pending => return Ok(Reply::Unavailable),
                Revocation::Confirmed
                    if matches!(req.operation, Operation::Start | Operation::StartRedirect) =>
                {
                    self.flows.remove(&session);
                }
                Revocation::Confirmed => return Ok(Reply::Required),
                Revocation::Available => {}
            }
        }
        self.cooldowns
            .retain(|_, cooldown| cooldown.remaining() > 0);
        if !matches!(req.operation, Operation::Read)
            && let Some(cooldown) = self.cooldowns.get(&session)
        {
            return Ok(Reply::RateLimited {
                retry_after: cooldown.remaining().max(1),
            });
        }
        if !self.flows.contains_key(&session) {
            if !matches!(req.operation, Operation::Start | Operation::StartRedirect) {
                return Ok(Reply::Required);
            }
            let cooldown_only = self
                .cooldowns
                .keys()
                .filter(|key| !self.flows.contains_key(*key))
                .count();
            if self.flows.len() + cooldown_only >= 1024 {
                return Ok(Reply::Unavailable);
            }
            self.flows.insert(
                session.clone(),
                self.begin(
                    if self.combined_result {
                        &self.alerts
                    } else {
                        target
                    },
                    at,
                    matches!(req.operation, Operation::StartRedirect),
                )?,
            );
        }
        let grant = self
            .flows
            .get_mut(&session)
            .ok_or("missing selected grant")?;
        if matches!(req.operation, Operation::Read) {
            if !grant.issued {
                return Ok(Reply::Pending);
            }
            let prepared = match grant.flow.resource(0, "GET", &target.uri, vec![], at) {
                Ok(p) if p.is_bound_resource() => p,
                _ => {
                    self.flows.remove(&session);
                    return Ok(Reply::Required);
                }
            };
            let nonce = ClientSession::generate()?;
            let proof = prepared.sign(
                &self.signer,
                at,
                prepared.valid_until().min(at + 30),
                nonce.finish_nonce(),
            )?;
            let headers = proof
                .headers
                .into_iter()
                .map(|(key, value)| Ok((key, String::from_utf8(value)?)))
                .collect::<Result<_>>()?;
            return Ok(Reply::Proof { headers });
        }
        if let Operation::Finish(query) = &req.operation {
            let Some(finish) = &mut grant.finish else {
                return Ok(Reply::Refused);
            };
            let digest = fingerprint(query);
            if let Some(accepted) = &finish.accepted {
                if accepted != &digest {
                    return Ok(Reply::Refused);
                }
            } else {
                let uri = format!("{ALERT_FINISH}?{query}");
                let prepared = match grant.flow.finish_redirect_uri(&uri, &finish.session, at) {
                    Ok(request) => request,
                    Err(lo_gnap_client::Error::Interaction(
                        lo_gnap_core::InteractionError::TooEarly,
                    )) if at < grant.wait => {
                        return Ok(Reply::FinishWait {
                            retry_after: grant.wait - at,
                        });
                    }
                    Err(_) => return Ok(Reply::Refused),
                };
                let operation = op_id(&grant.operation_seed, grant.next);
                grant.retry = Some(prepared.with_operation_id(&operation)?);
                grant.next = grant.next.checked_add(1).ok_or("too many attempts")?;
                finish.accepted = Some(digest);
                grant.wait = at;
            }
        }
        if grant.issued {
            return Ok(Reply::Ready);
        }
        if matches!(req.operation, Operation::Start | Operation::StartRedirect)
            && let Some(redirect) = &grant.redirect
        {
            return Ok(Reply::Interaction {
                redirect: redirect.clone(),
                returns_to_app: grant.finish.is_some(),
            });
        }
        if matches!(req.operation, Operation::Continue)
            && grant.finish.as_ref().is_some_and(|f| f.accepted.is_none())
            && grant.retry.is_none()
        {
            return Ok(Reply::Pending);
        }
        if at < grant.wait {
            return Ok(Reply::Pending);
        }
        if grant.retry.is_none() {
            let id = op_id(&grant.operation_seed, grant.next);
            grant.next = grant.next.checked_add(1).ok_or("too many attempts")?;
            grant.retry = Some(grant.flow.poll(at)?.with_operation_id(&id)?);
        }
        let request = grant.retry.as_ref().ok_or("missing grant request")?;
        // A transport failure can follow a committed operation. Keep its exact bytes and ID.
        let (response, sent) = loop {
            let sent = std::time::Instant::now();
            let response = match self.http.send(request, &self.signer).await {
                Ok(response) => response,
                Err(error) => {
                    let timeout = matches!(&error, lo_gnap_client::Error::TransportFailure(f)
                    if f.kind() == lo_gnap_client::TransportError::Timeout);
                    eprintln!(
                        "lookout_grant transport_timeout={} elapsed_ms={}",
                        timeout,
                        sent.elapsed().as_millis()
                    );
                    if timeout
                        && matches!(req.operation, Operation::Continue)
                        && grant.next > 1
                        && grant.timeout_retries < 2
                    {
                        // Keep the exact pending request for a poll after a possibly committed timeout.
                        grant.timeout_retries += 1;
                        grant.wait = clock()?.saturating_add(5);
                        return Ok(Reply::Pending);
                    }
                    return Err(error.into());
                }
            };
            if response.status != 409 {
                break (response, sent);
            }
            eprintln!(
                "lookout_grant upstream_status=409 elapsed_ms={}",
                sent.elapsed().as_millis()
            );
            let already_checked = grant.conflict_seen;
            grant.conflict_seen = true;
            if already_checked || grant.next <= 1 || clock()? >= request.valid_until() {
                return Ok(Reply::Conflict);
            }
            // Reconcile exactly one retained continuation. A new signature covers
            // the same operation ID, continuation credential, URI and body.
        };
        if matches!(response.status, 429 | 500..=599) {
            eprintln!(
                "lookout_grant upstream_status={} elapsed_ms={}",
                response.status,
                sent.elapsed().as_millis()
            );
            if response.status == 429 {
                let wait = match grant.slow_down(&response, clock()?) {
                    Ok(quota::Quota::Retry(wait)) => wait,
                    Ok(quota::Quota::End) => {
                        self.flows.remove(&session);
                        0
                    }
                    Ok(quota::Quota::Denied) => {
                        self.flows.remove(&session);
                        return Ok(Reply::Refused);
                    }
                    Err(_) => {
                        self.flows.remove(&session);
                        return Ok(Reply::Unavailable);
                    }
                };
                let cooldown = quota::Cooldown::from_response(&response, wait);
                let retry_after = cooldown.remaining();
                self.cooldowns.insert(session, cooldown);
                return Ok(Reply::RateLimited { retry_after });
            }
            return Ok(Reply::Unavailable);
        }
        if (grant.timeout_retries > 0 || grant.conflict_seen)
            && matches!(response.status, 200 | 201)
        {
            let expected = op_id(&grant.operation_seed, grant.next - 1);
            let mut receipt = response
                .headers
                .iter()
                .filter(|(name, _)| name == "gnap-operation-id");
            if receipt
                .next()
                .is_none_or(|(_, value)| value != expected.as_bytes())
                || receipt.next().is_some()
            {
                eprintln!("lookout_grant recovery_receipt=uncorrelated");
                return Ok(Reply::Unavailable);
            }
        }
        let reply = grant.receive(
            target,
            &self.origin,
            response.status,
            response.protocol_body()?,
            clock()?,
        )?;
        if matches!(reply, Reply::Refused) {
            self.flows.remove(&session);
        }
        Ok(reply)
    }
}

impl Grant {
    fn slow_down(
        &mut self,
        response: &lo_gnap_client::HttpResponse,
        now: u64,
    ) -> Result<quota::Quota> {
        if quota::transport_only(response) {
            // The transport returned no GNAP decision. Preserve the exact prepared operation.
            return Ok(quota::Quota::Retry(0));
        }
        let body = response.protocol_body()?;
        let decoded = lo_gnap_core::parse_response(body)?;
        let Err(lo_gnap_client::Error::Protocol(code)) =
            self.flow.receive(response.status, body, now)
        else {
            return Err("invalid GNAP throttling response".into());
        };
        // A protocol error consumes this request. A validated replacement has its own token and wait.
        self.retry = None;
        self.timeout_retries = 0;
        self.conflict_seen = false;
        self.redirect = None;
        match decoded.continuation {
            Some(continuation) => {
                let wait = continuation.wait.unwrap_or(5);
                self.wait = now.saturating_add(wait);
                Ok(quota::Quota::Retry(wait))
            }
            None if matches!(
                code,
                lo_gnap_core::ProtocolError::TooFast | lo_gnap_core::ProtocolError::TooManyAttempts
            ) =>
            {
                Ok(quota::Quota::End)
            }
            None => Ok(quota::Quota::Denied),
        }
    }

    fn receive(
        &mut self,
        target: &Target,
        origin: &str,
        status: u16,
        body: &[u8],
        now: u64,
    ) -> Result<Reply> {
        let event = self.flow.receive(status, body, now);
        self.retry = None;
        self.timeout_retries = 0;
        self.conflict_seen = false;
        match event {
            Ok(Event::Interaction {
                presentation,
                not_before,
                ..
            }) => {
                let redirect = presentation.redirect.ok_or("missing interactive URL")?;
                let Some(redirect) = browser_interaction(&redirect, origin) else {
                    return Ok(Reply::Refused);
                };
                if let Some(context) = self.finish.as_mut().and_then(|f| f.source_context.as_mut())
                {
                    context.server_nonce = lo_gnap_core::parse_response(body)?
                        .interact
                        .and_then(|i| i.finish)
                        .ok_or("missing verified interaction finish nonce")?;
                }
                self.wait = not_before;
                self.interaction_ref = Some(fingerprint(&redirect));
                self.redirect = Some(redirect.clone());
                Ok(Reply::Interaction {
                    redirect,
                    returns_to_app: self.finish.is_some(),
                })
            }
            Ok(Event::Pending { not_before }) => {
                self.wait = not_before;
                Ok(Reply::Pending)
            }
            Ok(Event::Tokens { tokens }) if matches!(tokens.as_slice(),[t] if t.index==0 && !t.token.is_bearer() && t.token.access.as_slice()==std::slice::from_ref(&target.right)) =>
            {
                self.issued = true;
                self.token_expires_at = tokens.first().and_then(|t| t.expires_at);
                self.grant_ref = tokens
                    .first()
                    .and_then(|t| t.token.manage.as_ref())
                    .filter(|m| m.access_token.is_some())
                    .and_then(|m| management_reference(origin, &m.uri));
                self.redirect = None;
                Ok(Reply::Ready)
            }
            _ => Ok(Reply::Refused),
        }
    }
}
fn op_id(seed: &str, n: u32) -> String {
    let mut digest = Sha256::new();
    digest.update(b"lookout-site-grant-v1\0");
    digest.update(seed.as_bytes());
    digest.update(n.to_be_bytes());
    format!("{:x}", digest.finalize())
}
pub(super) fn start(
    directory: &Path,
) -> Result<Option<tokio::sync::mpsc::Sender<super::control::Call>>> {
    use std::{
        fs,
        os::unix::fs::{FileTypeExt, PermissionsExt},
    };
    let path = directory.join("browser.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let profile: Profile = files::decode(&private_read(&path)?)?;
    lookout_api::site_browser::SiteBrowser::new(&profile.socket)?;
    let parent = profile.socket.parent().ok_or("holder socket parent")?;
    private_directory(parent)?;
    if parent == directory {
        return Err("browser socket requires a separate private mount".into());
    }
    let mut owner = Owner::load(directory, &profile)?;
    if profile.socket.try_exists()? {
        if !fs::symlink_metadata(&profile.socket)?
            .file_type()
            .is_socket()
        {
            return Err("unexpected existing browser socket path".into());
        }
        fs::remove_file(&profile.socket)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(&profile.socket)?;
    fs::set_permissions(&profile.socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (control, mut private) = tokio::sync::mpsc::channel::<super::control::Call>(1);
    std::thread::Builder::new()
        .name("lookout-site-browser".into())
        .spawn(move || {
            use tokio::{
                io::{AsyncReadExt, AsyncWriteExt},
                time::timeout,
            };
            runtime.block_on(async move {
                let Ok(listener) = tokio::net::UnixListener::from_std(listener) else {
                    return;
                };
                loop {
                    let mut stream = tokio::select! {
                        Some(call) = private.recv() => {
                            let result = if tokio::time::Instant::now() < call.deadline {
                                tokio::time::timeout_at(call.deadline, owner.manage(call.request))
                                    .await.ok().and_then(Result::ok)
                            } else {
                                None
                            };
                            let _ = call.reply.send(result);
                            continue;
                        }
                        connection = listener.accept() => match connection {
                            Ok((stream, _)) => stream,
                            Err(_) => break,
                        }
                    };
                    let mut input = vec![];
                    let answer = timeout(Duration::from_secs(23), async {
                        (&mut stream)
                            .take(MAX_WIRE_BYTES as u64 + 1)
                            .read_to_end(&mut input)
                            .await?;
                        owner.dispatch(decode_browser_request(&input)?).await
                    })
                    .await;
                    let response = match answer {
                        Ok(Ok(result)) => result,
                        _ => Reply::Unavailable,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&response) {
                        let _ = timeout(Duration::from_secs(2), stream.write_all(&bytes)).await;
                    }
                }
            });
        })?;
    Ok(Some(control))
}

#[cfg(test)]
mod tests;
