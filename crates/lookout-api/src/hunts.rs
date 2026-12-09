//! The browser supplies search intent. Lookout binds it to the current case,
//! host-owned source profile and original enrolled resource before dispatch.
mod checkpoint;
mod encoding;
mod http1;
mod replay;
mod socket;
mod tls;
mod wire;
use crate::{
    Connection, NativeDelivery, Reply, ReplyLease, Service, access_error, error, storage_error,
    unavailable,
};
use http::{Method, Request, StatusCode};
use lookout_auth::Session;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpStream, task::JoinSet, time::Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HuntConfig {
    #[serde(default = "original_proof_seconds")]
    pub(crate) request_proof_seconds: u64,
    #[serde(default, deserialize_with = "present")]
    worker_socket: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    authority_socket: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    https: Option<tls::Config>,
    teams: BTreeMap<String, Profile>,
}
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
fn original_proof_seconds() -> u64 {
    30
}
#[derive(Default, Deserialize, PartialEq, Eq)]
enum EventMetadataProjection {
    #[default]
    #[serde(skip)]
    Legacy,
    #[serde(rename = "ecs-host-v1")]
    EcsHostV1,
}
fn host_column(name: &str) -> bool {
    matches!(name, "host_id" | "host_name")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    tenant: String,
    producer: String,
    host_group: String,
    #[serde(default)]
    event_metadata_projection: EventMetadataProjection,
    #[serde(default)]
    destination_ip_filter: bool,
    payload_fields: Vec<String>,
    // Each searchable member maps to a native column. Both sides of the
    // private connection must be provisioned against the same source catalogue.
    definitions: BTreeMap<String, BTreeMap<String, String>>,
}
impl Profile {
    fn permits_column(&self, name: &str) -> bool {
        (!host_column(name) || self.event_metadata_projection == EventMetadataProjection::EcsHostV1)
            && self.payload_fields.iter().any(|field| field == name)
    }
    fn permits_filter_column(&self, name: &str) -> bool {
        (name != "dst_ip" || self.destination_ip_filter) && self.permits_column(name)
    }
    fn valid_payload_fields(&self) -> bool {
        !self.payload_fields.is_empty()
            && self.payload_fields.iter().all(|field| {
                !host_column(field)
                    || self.event_metadata_projection == EventMetadataProjection::EcsHostV1
            })
            && (!self.destination_ip_filter || self.permits_column("dst_ip"))
    }
    fn native_projection(&self) -> lookout_executor::HuntProjection<'_> {
        lookout_executor::HuntProjection {
            fields: &self.payload_fields,
            destination_ip_filter: self.destination_ip_filter,
        }
    }
    fn event_filter_columns(&self) -> Option<Vec<String>> {
        (self.event_metadata_projection == EventMetadataProjection::EcsHostV1
            || self.destination_ip_filter)
            .then(|| {
                ["dst_ip", "host_id", "host_name", "owner", "src_ip"]
                    .into_iter()
                    .filter(|name| self.permits_filter_column(name))
                    .map(str::to_owned)
                    .collect()
            })
    }
    fn fields(&self) -> Vec<String> {
        self.payload_fields
            .iter()
            .cloned()
            .chain(["id", "ts", "host_group", "tier"].map(str::to_owned))
            .chain(self.definitions.values().flat_map(|m| m.values().cloned()))
            .collect()
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Actor {
    issuer: String,
    subject: String,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    authority_id: String,
    actor: Actor,
    case_id: String,
    tenant: String,
    producer: String,
    host_group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    event_filters: Vec<wire::EventFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_filter_columns: Option<Vec<String>>,
}
struct Authority {
    binding: Binding,
    team: String,
    catalogue: lookout_executor::Catalogue,
    delivery: Arc<NativeDelivery>,
}
pub(crate) struct Hunts {
    config: HuntConfig,
    transport: socket::Transport,
    authorities: Mutex<HashMap<String, Arc<Authority>>>,
    native_output: Arc<tokio::sync::Mutex<()>>,
    rank_snapshots: checkpoint::Snapshots,
}
pub(crate) fn route<'a>(method: &Method, path: &'a str) -> Option<(&'a str, &'static str)> {
    let (case, suffix) = path.strip_prefix("/api/cases/")?.split_once('/')?;
    if method != Method::POST || !crate::uuid(case) {
        return None;
    }
    Some((
        case,
        match suffix {
            "hunts" => "/v1/hunts",
            "hunts/view" => "/v1/hunts/view",
            "hunts/release" => "/v1/hunts/release",
            _ => return None,
        },
    ))
}
fn named(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
impl Hunts {
    pub(crate) fn request_budget(&self) -> u64 {
        self.config.request_proof_seconds.saturating_add(10).max(40)
    }
    pub(crate) fn new(config: HuntConfig) -> io::Result<Self> {
        if config.teams.is_empty()
            || config.teams.iter().any(|(team, p)| {
                !crate::uuid(team)
                    || !named(&p.tenant)
                    || !named(&p.producer)
                    || !matches!(p.host_group.as_str(), "dmz" | "data")
                    || !p.valid_payload_fields()
                    || p.definitions.is_empty()
                    || p.definitions.iter().any(|(k, m)| {
                        !named(k) || m.is_empty() || m.keys().any(|name| !named(name))
                    })
                    || p.fields().iter().any(|f| !named(f))
            })
        {
            return Err(io::Error::other("invalid hunt source profile"));
        }
        let transport = socket::Transport::new(&config)?;
        Ok(Self {
            config,
            transport,
            authorities: Mutex::new(HashMap::new()),
            native_output: Arc::new(tokio::sync::Mutex::new(())),
            rank_snapshots: checkpoint::Snapshots::default(),
        })
    }
    fn install(&self, value: Arc<Authority>) -> Result<(), Reply> {
        let mut cache = self.authorities.lock().map_err(|_| unavailable(false))?;
        cache.retain(|_, v| v.delivery.0.work_deadline() > Instant::now());
        if cache.len() >= 512 {
            return Err(error(429, "capacity"));
        }
        cache.insert(value.binding.authority_id.clone(), value);
        Ok(())
    }
    pub(crate) async fn serve_callbacks(&self, service: Arc<Service>) -> io::Result<()> {
        let mut active = JoinSet::new();
        let mut expiry = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _=expiry.tick()=>{self.rank_snapshots.expire(); self.authorities.lock().map_err(|_|io::Error::other("hunt authority registry"))?.retain(|_,v|v.delivery.0.work_deadline()>Instant::now());}
                Some(join)=active.join_next(), if !active.is_empty()=>{join.map_err(io::Error::other)?;}
                accepted=self.transport.accept(), if active.len()<16=>{
                    let pending=accepted?;
                    let service=service.clone();
                    let budget=Duration::from_secs(self.request_budget());
                    active.spawn(async move {let _=tokio::time::timeout(budget,socket::callback(service,pending)).await;});
                }
            }
        }
    }
}
impl Service {
    async fn hunt_membership(&self, authority: &Authority) -> Result<Connection, Reply> {
        let actor = &authority.binding.actor;
        authority.delivery.0.check_local().map_err(access_error)?;
        let socket = TcpStream::connect(self.database.address)
            .await
            .map_err(|_| unavailable(false))?;
        let (client, driver) = self
            .database
            .config
            .connect_raw(socket, tokio_postgres::NoTls)
            .await
            .map_err(|_| unavailable(false))?;
        // This connection receives only fixed, private case predicates. The
        // original enrolled guard still protects every outgoing public byte.
        let driver = tokio::spawn(async move {
            let _ = driver.await;
        });
        let hold_ms = authority
            .delivery
            .0
            .work_deadline()
            .saturating_duration_since(Instant::now())
            .as_millis()
            .saturating_add(1000);
        if client
            .batch_execute(&format!(
                "BEGIN; SET LOCAL idle_in_transaction_session_timeout='{hold_ms}ms'"
            ))
            .await
            .is_err()
        {
            driver.abort();
            return Err(unavailable(false));
        }
        let connection = Connection {
            store: lookout_store::Store::new(client),
            driver: Some(driver),
        };
        let team = connection
            .store
            .case_team_for_identity(&actor.issuer, &actor.subject, &authority.binding.case_id)
            .await
            .map_err(|e| storage_error(e, false))?;
        if team != authority.team {
            return Err(error(403, "denied"));
        }
        // case_team_for_identity holds FOR SHARE locks on case, actor and
        // membership in this transaction through callback or HTTP delivery.
        Ok(connection)
    }
    async fn check_hunt_authority(&self, authority: &Authority) -> Result<Connection, Reply> {
        let membership = self.hunt_membership(authority).await?;
        let source = self.queries.as_ref().ok_or_else(|| unavailable(false))?;
        source
            .revalidate_catalogue(&authority.catalogue, authority.delivery.0.clone())
            .await?;
        authority.delivery.0.check_local().map_err(access_error)?;
        Ok(membership)
    }
    pub(crate) async fn hunt_request(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        case: &str,
        operation: &str,
    ) -> Result<Reply, Reply> {
        let started = std::time::Instant::now();
        crate::content_type(request)?;
        if request.uri().query().is_some() {
            return Err(error(400, "invalid_request"));
        }
        let mut command = wire::Command::parse(operation, request.body())?;
        let replay = command.apply_view_headers(request.headers())?;
        let watch = self
            .security_events
            .as_ref()
            .map(|v| v.watch())
            .transpose()
            .map_err(access_error)?;
        let lease = self.authorize(session, request).await?;
        crate::query::trace_preflight("hunt_grant", started, None);
        let hunts = self
            .hunts
            .as_ref()
            .ok_or_else(|| error(503, "hunts_unavailable"))?;
        let principal = session.identity().principal();
        let connection = self.database.connect(lease.clone()).await?;
        let team = connection
            .store
            .case_team_for_identity(&principal.issuer, &principal.subject, case)
            .await
            .map_err(|e| storage_error(e, false))?;
        connection.close().await?;
        let profile = hunts
            .config
            .teams
            .get(&team)
            .ok_or_else(|| error(403, "denied"))?;
        command.validate(profile)?;
        let source = self.queries.as_ref().ok_or_else(|| unavailable(false))?;
        let policy = self
            .data_policy
            .as_ref()
            .ok_or_else(|| unavailable(false))?;
        let lease = Arc::try_unwrap(lease)
            .map_err(|_| unavailable(false))?
            .into_inner();
        // The native participant owns one fenced output. Serialize independent checks
        // across worker callbacks and public replies, releasing it during worker I/O.
        let gate = hunts.native_output.clone().lock_owned().await;
        let (lease, catalogue) = source
            .catalogue_lease(policy, lease, profile.native_projection())
            .await?;
        let delivery = Arc::new(NativeDelivery(lease));
        if let Some(w) = watch {
            delivery.0.watch_events(w).map_err(access_error)?;
        }
        crate::query::trace("hunt_catalogue", started, &delivery.0, None);
        if !catalogue.permits_hunt(&profile.host_group, &profile.fields()) {
            return Err(error(403, "denied"));
        }
        let mut random = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|_| unavailable(false))?;
        let binding = Binding {
            authority_id: random.iter().map(|b| format!("{b:02x}")).collect(),
            actor: Actor {
                issuer: principal.issuer.clone(),
                subject: principal.subject.clone(),
            },
            case_id: case.into(),
            tenant: profile.tenant.clone(),
            producer: profile.producer.clone(),
            host_group: profile.host_group.clone(),
            request_id: command.request_id().map(str::to_owned),
            event_filters: command.event_filters().to_vec(),
            event_filter_columns: profile.event_filter_columns(),
        };
        // A worker uses UTC time while this original lease has a monotonic
        // deadline. Translate the remaining budget once, rounding downward.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| unavailable(false))?;
        let remaining = delivery
            .0
            .work_deadline()
            .saturating_duration_since(Instant::now());
        let expiry = now
            .checked_add(remaining)
            .and_then(|t| u64::try_from(t.as_micros()).ok())
            .ok_or_else(|| unavailable(false))?;
        let authority = Arc::new(Authority {
            binding,
            team,
            catalogue,
            delivery: delivery.clone(),
        });
        let check = if let (Some(mode), Some(request_id)) =
            (command.checkpoint_mode(), command.source_request())
        {
            hunts
                .rank_snapshots
                .begin(mode, source, &authority, profile, request_id)
                .await?
        } else {
            None
        };
        if check.is_none() {
            command.clear_checkpoint();
        }
        let bytes = command.encode(
            &authority.binding,
            authority
                .catalogue
                .hunt_target()
                .ok_or_else(|| error(403, "denied"))?,
            expiry,
        )?;
        hunts.install(authority.clone())?;
        let result = tokio::time::timeout_at(
            delivery.0.work_deadline(),
            socket::worker(
                &hunts.transport,
                command.worker_path(),
                &bytes,
                &delivery.0,
                gate,
            ),
        )
        .await
        .map_err(|_| unavailable(operation != "/v1/hunts/view"))??;
        crate::query::trace("hunt_worker", started, &delivery.0, None);
        let gate = tokio::time::timeout_at(
            delivery.0.work_deadline(),
            hunts.native_output.clone().lock_owned(),
        )
        .await
        .map_err(|_| unavailable(false))?;
        let projected = wire::project(
            &result,
            &command,
            profile,
            source,
            &authority.catalogue,
            delivery.0.clone(),
        )
        .await?;
        crate::query::trace("hunt_native_rows", started, &delivery.0, None);
        let mut headers = if let Some(check) = check
            && let Some((header, proof)) = hunts
                .rank_snapshots
                .proof(check, source, &authority, profile, &projected)
                .await?
        {
            let mut headers = http::HeaderMap::new();
            headers.insert(header, proof.parse().map_err(|_| unavailable(false))?);
            Some(Box::new(headers))
        } else {
            None
        };
        let deadline = projected.deadline;
        let body = serde_json::to_vec(&projected.public).map_err(|_| unavailable(false))?;
        let membership = self.check_hunt_authority(&authority).await?;
        let check_deadline = || {
            if deadline.is_some_and(|d| std::time::SystemTime::now() >= d) {
                return Err(error(409, "result_changed"));
            }
            Ok(())
        };
        check_deadline()?;
        let body = if let Some(replay) = replay {
            let compact = replay.response(&body);
            delivery.0.check_local().map_err(access_error)?;
            check_deadline()?;
            compact?
        } else {
            body
        };
        let body = if operation == "/v1/hunts/view" && encoding::wants_gzip(request.headers()) {
            let check = || {
                delivery.0.check_local().map_err(access_error)?;
                check_deadline()
            };
            if let Some(encoded) = encoding::gzip(&body, check).await? {
                headers.get_or_insert_with(Default::default).insert(
                    http::header::CONTENT_ENCODING,
                    http::HeaderValue::from_static("gzip"),
                );
                encoded
            } else {
                body
            }
        } else {
            body
        };
        Ok(Reply {
            status: StatusCode::OK,
            body,
            lease: Some(ReplyLease::Hunt(
                delivery,
                deadline,
                Box::new(membership),
                gate,
            )),
            headers,
            _cause: None,
        })
    }
}

#[cfg(test)]
mod transport_config_tests {
    use super::{HuntConfig, socket::Transport};
    use serde_json::json;
    use std::{fs, io, os::unix::fs::DirBuilderExt, path::PathBuf};

    struct SocketDirectory(PathBuf);
    impl Drop for SocketDirectory {
        fn drop(&mut self) {
            fs::remove_dir(&self.0).expect("empty test socket directory");
        }
    }

    #[tokio::test]
    async fn legacy_socket_profile_owns_listener_until_shutdown() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("hunt-profile-{}", std::process::id()));
        assert!(root.starts_with("/tmp/lookout/"));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let root = SocketDirectory(root);
        let listener = root.0.join("authority.sock");
        let config: HuntConfig = serde_json::from_value(json!({
            "worker_socket": root.0.join("worker.sock"), "authority_socket": listener, "teams": {}
        }))?;
        let transport = Transport::new(&config)?;
        assert!(listener.exists());
        drop(transport);
        assert!(!listener.exists());
        Ok(())
    }

    #[test]
    fn private_https_hunts_file() {
        let config = json!({
            "teams": {},
            "https": {
                "worker_url": "https://huntr.azpipeline.internal:30443",
                "authority_listen": "127.0.0.1:9444",
                "ca_file": "/run/hunt-tls/ca.pem",
                "certificate_file": "/run/hunt-tls/lookout.pem",
                "private_key_file": "/run/hunt-tls/lookout.key"
            }
        });
        assert!(serde_json::from_value::<HuntConfig>(config.clone()).is_ok());
        let mut mixed = config;
        mixed["worker_socket"] = json!("/run/worker.sock");
        let parsed = serde_json::from_value::<HuntConfig>(mixed).unwrap();
        assert!(
            matches!(Transport::new(&parsed), Err(e) if e.to_string() == "configure exactly one complete hunt transport")
        );
        let null = json!({"worker_socket": "/run/worker.sock", "authority_socket": "/run/authority.sock",
                          "https": null, "teams": {}});
        assert!(serde_json::from_value::<HuntConfig>(null).is_err());
    }
}
