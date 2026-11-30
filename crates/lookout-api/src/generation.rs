//! Temporary proposals are attributed drafts, never execution permission.
use crate::{
    Connection, NativeDelivery, Reply, ReplyLease, Service, access_error, error, storage_error,
    unavailable,
};
use chrono::{DateTime, SecondsFormat, Utc};
use http::{Method, Request, StatusCode};
use lookout_access::{EnrolledLease, io::EnrolledSocket};
use lookout_generation::{
    Authority, AuthorityFuture, Column, GenerationInput, GenerationResponse, Proposal,
    QueryContext, SqlDialect,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

const MAX_PROPOSALS: usize = 256;
const PROPOSAL_LIFETIME: Duration = Duration::from_secs(900);

pub(crate) fn route<'a>(method: &Method, path: &'a str) -> Option<&'a str> {
    let (team, suffix) = path.strip_prefix("/api/teams/")?.split_once('/')?;
    if !crate::uuid(team) {
        return None;
    }
    match (method, suffix) {
        (&Method::GET, "catalogue") | (&Method::POST, "sql-proposals") => Some(team),
        _ => None,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    question: String,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    previous_sql: Option<String>,
}
fn parse(request: &Request<Vec<u8>>) -> Result<Input, Reply> {
    crate::content_type(request)?;
    if request.body().len() > 8192 || request.uri().query().is_some() {
        return Err(error(400, "invalid_request"));
    }
    let input: Input =
        serde_json::from_slice(request.body()).map_err(|_| error(400, "invalid_request"))?;
    if input.question.trim().is_empty()
        || input.question.len() > lookout_generation::MAX_QUESTION_BYTES
        || input.to <= input.from
        || input.to - input.from > chrono::Duration::days(31)
        || input
            .previous_sql
            .as_ref()
            .is_some_and(|sql| sql.trim().is_empty() || sql.len() > 2400)
    {
        return Err(error(400, "invalid_request"));
    }
    Ok(input)
}
fn validate_previous(
    sql: &str,
    columns: &[lookout_executor::CatalogueColumn],
    wildcard: bool,
) -> Result<(), Reply> {
    let allowed: Vec<_> = columns.iter().map(|c| c.name.clone()).collect();
    let mut available = allowed.clone();
    // The existing SQL dependency resolver requires its internal policy/time
    // fields in the inventory. They are never added to the permitted model
    // catalogue or allowed set; referring to a hidden field still fails.
    for field in ["host_group", "tier", "ts"] {
        if !available.iter().any(|name| name == field) {
            available.push(field.into());
        }
    }
    lookout_sql::column_dependencies(
        sql,
        if wildcard {
            lookout_sql::Engine::PostgresWildcard
        } else {
            lookout_sql::Engine::Postgres
        },
        &lookout_sql::ColumnAccess { available, allowed },
    )
    .map(|_| ())
    .map_err(|_| error(400, "invalid_context"))
}

struct Entry {
    actor: String,
    team: String,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    response: GenerationResponse,
    catalogue: String,
    expires: Instant,
}
#[derive(Default)]
pub(crate) struct Proposals {
    entries: HashMap<String, Entry>,
}
impl Proposals {
    pub(crate) fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires > now);
    }
    fn available(&mut self, now: Instant) -> bool {
        self.expire(now);
        self.entries.len() < MAX_PROPOSALS
    }
    fn insert(&mut self, id: String, entry: Entry, now: Instant) -> Result<(), Reply> {
        if !self.available(now) || self.entries.contains_key(&id) {
            return Err(error(429, "capacity"));
        }
        self.entries.insert(id, entry);
        Ok(())
    }
    pub(crate) fn verified(
        &mut self,
        actor: &str,
        team: &str,
        id: &str,
        sql: &str,
        from: &str,
        to: &str,
    ) -> Option<Value> {
        self.expire(Instant::now());
        let entry = self.entries.get(id)?;
        if actor != entry.actor
            || team != entry.team
            || sql.len() > 32768
            || from.parse::<DateTime<Utc>>().ok()? != entry.from
            || to.parse::<DateTime<Utc>>().ok()? != entry.to
        {
            return None;
        }
        let Proposal::Candidate { sql: candidate, .. } = &entry.response.proposal else {
            return None;
        };
        let response = &entry.response;
        Some(
            json!({"version":1,"proposal_id":id,"candidate_sql":candidate,"submitted_sql":sql,
            "edited":candidate != sql,"from":entry.from,"to":entry.to,"relation":"logs",
            "request_id":response.request_id,"provider":response.provider,"model":response.model,
            "component":response.component,"template":response.template,"template_sha256":response.template_sha256,
            "catalogue_digest":entry.catalogue,"column_digest":response.catalog,"context_sha256":response.context_sha256,
            "reference_time":response.reference_time,"elapsed_ms":response.elapsed_ms}),
        )
    }
}

/// Admission and final validation use the original native owner and current
/// membership. A configured SET watch makes intermediate supervision local;
/// direct/unmanaged database changes still require the final full observation.
struct CurrentAuthority {
    source: crate::QuerySource,
    expected_catalogue: lookout_executor::Catalogue,
    lease: Arc<EnrolledLease>,
    address: SocketAddr,
    config: tokio_postgres::Config,
    actor: String,
    team: String,
    membership: tokio::sync::Mutex<Option<Connection>>,
}
impl Authority for CurrentAuthority {
    fn check(&self) -> AuthorityFuture<'_> {
        if self.lease.watches_events() {
            Box::pin(async {
                self.lease
                    .check_local()
                    .map_err(|_| "generation_authority_changed".into())
            })
        } else {
            self.revalidate()
        }
    }
    fn final_check(&self) -> AuthorityFuture<'_> {
        self.revalidate()
    }
    fn disclosure_check(&self) -> AuthorityFuture<'_> {
        self.revalidate()
    }
}
impl CurrentAuthority {
    fn revalidate(&self) -> AuthorityFuture<'_> {
        Box::pin(async move {
            let started = std::time::Instant::now();
            // Only the transport is reused. Take it out of the slot while the
            // observation is pending: cancellation or refusal drops Connection,
            // which aborts the owned PG driver instead of retaining uncertain I/O.
            let mut slot = self.membership.lock().await;
            let retained = slot.take();
            let membership = async {
                let mut connection = match retained {
                    Some(connection) => connection,
                    None => {
                        let stream = tokio::net::TcpStream::connect(self.address)
                            .await
                            .map_err(|_| "generation_membership_unavailable")?;
                        let stream = EnrolledSocket::new(stream, self.lease.clone());
                        let (client, driver) = self
                            .config
                            .connect_raw(stream, tokio_postgres::NoTls)
                            .await
                            .map_err(|_| "generation_membership_unavailable")?;
                        Connection {
                            store: lookout_store::Store::new(client),
                            driver: Some(tokio::spawn(async move {
                                let _ = driver.await;
                            })),
                        }
                    }
                };
                connection
                    .store
                    .check_team_member(&self.actor, &self.team)
                    .await
                    .map_err(|cause| match cause {
                        lookout_store::Error::Denied => "generation_authority_changed",
                        _ => "generation_membership_unavailable",
                    })?;
                crate::query::trace("generation_membership", started, &self.lease, None);
                Ok::<Connection, &str>(connection)
            };
            // These independent observations both use the original enrolled
            // owner. Neither may authorize the result alone. No task is detached;
            // a refusal drops the sibling future and the owned PG connection.
            let catalogue = async {
                // Source ownership alone does not observe column GRANT changes.
                self.source
                    .revalidate_catalogue(&self.expected_catalogue, self.lease.clone())
                    .await
                    .map_err(|_| "generation_authority_changed")?;
                crate::query::trace(
                    "generation_catalogue_revalidation",
                    started,
                    &self.lease,
                    None,
                );
                Ok::<(), &str>(())
            };
            let (connection, ()) = tokio::try_join!(membership, catalogue)?;
            // The two observations can finish at different times. An event
            // acknowledged while either remained pending must forbid disclosure.
            self.lease
                .check_local()
                .map_err(|_| "generation_authority_changed")?;
            *slot = Some(connection);
            Ok(())
        })
    }
}

fn public_error(code: &str) -> Reply {
    match code {
        "generation_authority_changed" => error(409, "authority_changed"),
        "generation_busy" => error(429, "capacity"),
        "generation_input_contract" | "generation_input_budget" => error(400, "invalid_context"),
        _ => error(503, "generation_failed"),
    }
}
fn proposal_id() -> Result<String, Reply> {
    let entropy =
        lo_gnap_binding_host::oauth_client::random_secret().map_err(|_| unavailable(false))?;
    let mut bytes: [u8; 32] = Sha256::digest(entropy.expose().as_bytes()).into();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
impl Service {
    pub(crate) fn expire_proposals(&self) {
        if let Ok(mut proposals) = self.proposals.lock() {
            proposals.expire(Instant::now());
        }
    }
    pub(crate) async fn generation_request(
        &self,
        session: &lookout_auth::Session,
        request: &Request<Vec<u8>>,
        team: &str,
    ) -> Result<Reply, Reply> {
        let started = Instant::now();
        let input = if request.method() == Method::POST {
            Some(parse(request)?)
        } else {
            if !request.body().is_empty() || request.uri().query().is_some() {
                return Err(error(400, "invalid_request"));
            }
            None
        };
        // Capture before any admission read: a change during admission may not
        // be hidden by installing a newer epoch afterwards.
        let events = self
            .security_events
            .as_ref()
            .map(|receiver| receiver.watch())
            .transpose()
            .map_err(access_error)?;
        let lease = self.authorize(session, request).await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        connection
            .store
            .check_team_member(&actor, team)
            .await
            .map_err(|e| storage_error(e, false))?;
        connection.close().await?;
        if input.is_some() && self.generation.is_none() {
            return Err(error(503, "generation_unavailable"));
        }
        let lease = Arc::try_unwrap(lease)
            .map_err(|_| unavailable(false))?
            .into_inner();
        let source = self.queries.as_ref().ok_or_else(|| unavailable(false))?;
        let policy = self
            .data_policy
            .as_ref()
            .ok_or_else(|| unavailable(false))?;
        let (lease, catalogue) = source
            .catalogue_lease(policy, lease, Default::default())
            .await?;
        let delivery = NativeDelivery(lease.clone());
        if let Some(watch) = events {
            lease.watch_events(watch).map_err(access_error)?;
        }
        crate::query::trace("generation-catalogue", started, &lease, None);
        let authority = Arc::new(CurrentAuthority {
            source: source.clone(),
            expected_catalogue: catalogue.clone(),
            lease: lease.clone(),
            address: self.database.address,
            config: self.database.config.clone(),
            actor: actor.clone(),
            team: team.into(),
            membership: tokio::sync::Mutex::new(None),
        });
        let body = match input {
            None => {
                authority
                    .revalidate()
                    .await
                    .map_err(|code| public_error(&code))?;
                json!({"relation":catalogue.relation,"columns":catalogue.columns,"digest":catalogue.digest,
                    "functions":if catalogue.wildcard { vec!["wc_match"] } else { vec![] },
                    "generation":{"available":self.generation.is_some(),"provider":self.generation.as_ref().map(|g|g.provider_mode())}})
            }
            Some(input) => {
                if let Some(sql) = &input.previous_sql {
                    validate_previous(sql, &catalogue.columns, catalogue.wildcard)?;
                }
                if !self
                    .proposals
                    .lock()
                    .map_err(|_| unavailable(false))?
                    .available(Instant::now())
                {
                    return Err(error(429, "capacity"));
                }
                let generator = self
                    .generation
                    .as_ref()
                    .ok_or_else(|| error(503, "generation_unavailable"))?;
                crate::query::trace("generation-host-start", started, &lease, None);
                let generated = generator
                    .generate(
                        GenerationInput {
                            question: input.question,
                            from: input.from.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                            to: input.to.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                            reference_time: DateTime::<Utc>::from(SystemTime::now())
                                .to_rfc3339_opts(SecondsFormat::AutoSi, true),
                            columns: catalogue
                                .columns
                                .iter()
                                .map(|c| Column {
                                    name: c.name.clone(),
                                    data_type: c.data_type.clone(),
                                    description: String::new(),
                                })
                                .collect(),
                            context: QueryContext {
                                dialect: if catalogue.wildcard {
                                    SqlDialect::PostgresqlWildcard
                                } else {
                                    SqlDialect::Postgresql
                                },
                                semantics: Vec::new(),
                                previous_sql: input.previous_sql,
                            },
                        },
                        authority.clone(),
                    )
                    .await;
                crate::query::trace("generation-host-returned", started, &lease, None);
                let generated = generated.map_err(|code| public_error(&code))?;
                // The generation host held its original admission/deadline
                // through final_check, including direct PG/catalogue changes.
                // Only bounded synchronous staging remains before publication.
                let id = if matches!(&generated.proposal, Proposal::Candidate { .. }) {
                    Some(proposal_id()?)
                } else {
                    None
                };
                let body = json!({"id":id,"proposal":generated.proposal,"reference_time":generated.reference_time,
                    "expires_in_seconds":PROPOSAL_LIFETIME.as_secs(),"catalogue_digest":catalogue.digest});
                if let Some(id) = id {
                    let now = Instant::now();
                    self.proposals
                        .lock()
                        .map_err(|_| unavailable(false))?
                        .insert(
                            id,
                            Entry {
                                actor,
                                team: team.into(),
                                from: input.from,
                                to: input.to,
                                response: generated,
                                catalogue: catalogue.digest,
                                expires: now + PROPOSAL_LIFETIME,
                            },
                            now,
                        )?;
                }
                body
            }
        };
        // A final native guard plus the enrolled delivery owner protects staged
        // bytes. This endpoint never calls Executor::execute.
        lease.publish(|_| Ok(())).await.map_err(access_error)?;
        Ok(Reply {
            status: StatusCode::OK,
            body: body.to_string().into_bytes(),
            lease: Some(ReplyLease::Native(delivery)),
            headers: None,
            _cause: None,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> Value {
        json!({"question":"Count logs", "from":"2026-11-01T00:00:00Z", "to":"2026-11-02T00:00:00Z"})
    }
    fn request(value: Value) -> Request<Vec<u8>> {
        Request::post("/api/teams/00000000-0000-4000-8000-000000000001/sql-proposals")
            .header("content-type", "application/json")
            .body(value.to_string().into_bytes())
            .unwrap()
    }
    #[test]
    fn requests_exclude_forged_context_and_provider_configuration() {
        assert!(parse(&request(input())).is_ok());
        for (key, value) in [
            ("columns", json!([])),
            ("provider", json!("simulated")),
            ("reference_time", json!("now")),
            ("actor", json!("other")),
            ("question", json!("é".repeat(1025))),
            ("previous_sql", json!("x".repeat(2401))),
            ("to", json!("2026-10-01T00:00:00Z")),
        ] {
            let mut bad = input();
            bad[key] = value;
            assert!(parse(&request(bad)).is_err(), "{key}");
        }
    }
    #[test]
    fn generation_routes_are_exact_and_team_scoped() {
        let team = "00000000-0000-4000-8000-000000000001";
        assert_eq!(
            route(&Method::GET, &format!("/api/teams/{team}/catalogue")),
            Some(team)
        );
        assert_eq!(
            route(&Method::POST, &format!("/api/teams/{team}/sql-proposals")),
            Some(team)
        );
        assert!(route(&Method::GET, &format!("/api/teams/{team}/sql-proposals")).is_none());
        assert!(route(&Method::POST, &format!("/api/teams/{team}/sql-proposals/")).is_none());
        assert!(route(&Method::POST, "/api/teams/other/sql-proposals").is_none());
    }
    #[test]
    fn previous_sql_cannot_disclose_unavailable_fields() {
        let columns = vec![lookout_executor::CatalogueColumn {
            name: "ts".into(),
            data_type: "timestamp".into(),
        }];
        assert!(validate_previous("SELECT ts FROM logs", &columns, false).is_ok());
        assert!(validate_previous("SELECT secret FROM logs", &columns, false).is_err());
        assert!(validate_previous("SELECT host_group FROM logs", &columns, false).is_err());
        assert!(validate_previous("SELECT ts FROM physical_secret", &columns, false).is_err());
    }
    #[test]
    fn wildcard_refinement_requires_qualified_source_and_permitted_dependency() {
        let columns = vec![lookout_executor::CatalogueColumn {
            name: "message".into(),
            data_type: "text".into(),
        }];
        let sql = "SELECT message FROM logs WHERE wc_match(message, '*token expired*') LIMIT 20";
        assert!(validate_previous(sql, &columns, true).is_ok());
        assert!(validate_previous(sql, &columns, false).is_err());
        assert!(
            validate_previous(
                "SELECT message FROM logs WHERE wc_match(secret, '*')",
                &columns,
                true
            )
            .is_err()
        );
        assert!(
            validate_previous(
                "SELECT message FROM logs WHERE wc_match(message, '*', 'lower')",
                &columns,
                true
            )
            .is_err()
        );
        assert!(
            validate_previous(
                "SELECT message FROM logs WHERE wc_regex(message, '.*')",
                &columns,
                true
            )
            .is_err()
        );
    }
    fn entry(expires: Instant) -> Entry {
        Entry {
            actor: "alice".into(),
            team: "blue".into(),
            from: "2026-11-01T00:00:00Z".parse().unwrap(),
            to: "2026-11-02T00:00:00Z".parse().unwrap(),
            catalogue: "qualified-source-digest".into(),
            expires,
            response: GenerationResponse {
                request_id: "gen-test".into(),
                provider: "test".into(),
                model: "test-model".into(),
                component: "component".into(),
                template: "template".into(),
                template_sha256: "prompt".into(),
                catalog: "columns".into(),
                context_sha256: "context".into(),
                elapsed_ms: 1,
                reference_time: "2026-11-01T12:00:00Z".into(),
                proposal: Proposal::Candidate {
                    sql: "SELECT COUNT(*) FROM logs".into(),
                    assumptions: vec![],
                },
            },
        }
    }
    #[test]
    fn provenance_is_owned_expiring_bounded_and_preserves_edits() {
        let mut cache = Proposals::default();
        let now = Instant::now();
        assert!(
            cache
                .insert("proposal".into(), entry(now + Duration::from_secs(60)), now)
                .is_ok()
        );
        let lookup = |cache: &mut Proposals, actor, team, id, sql| {
            cache.verified(
                actor,
                team,
                id,
                sql,
                "2026-11-01T00:00:00Z",
                "2026-11-02T00:00:00Z",
            )
        };
        assert!(
            lookup(
                &mut cache,
                "bob",
                "blue",
                "proposal",
                "SELECT COUNT(*) FROM logs"
            )
            .is_none()
        );
        assert!(
            lookup(
                &mut cache,
                "alice",
                "red",
                "proposal",
                "SELECT COUNT(*) FROM logs"
            )
            .is_none()
        );
        assert!(
            lookup(
                &mut cache,
                "alice",
                "blue",
                "missing",
                "SELECT COUNT(*) FROM logs"
            )
            .is_none()
        );
        let edited = lookup(
            &mut cache,
            "alice",
            "blue",
            "proposal",
            "SELECT ts FROM logs",
        )
        .unwrap();
        assert_eq!(edited["edited"], true);
        assert_eq!(edited["candidate_sql"], "SELECT COUNT(*) FROM logs");
        assert_eq!(edited["submitted_sql"], "SELECT ts FROM logs");
        assert!(edited.get("question").is_none());
        assert!(edited.get("previous_sql").is_none());
        assert!(edited.get("api_key").is_none());
        cache.entries.get_mut("proposal").unwrap().expires = now - Duration::from_secs(1);
        assert!(
            lookup(
                &mut cache,
                "alice",
                "blue",
                "proposal",
                "SELECT COUNT(*) FROM logs"
            )
            .is_none()
        );
        for i in 0..256 {
            assert!(
                cache
                    .insert(i.to_string(), entry(now + Duration::from_secs(60)), now)
                    .is_ok()
            );
        }
        assert!(
            cache
                .insert("overflow".into(), entry(now + Duration::from_secs(60)), now)
                .is_err()
        );
        assert!(
            cache
                .insert("0".into(), entry(now + Duration::from_secs(60)), now)
                .is_err()
        );
    }
}
