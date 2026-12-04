//! Operator-owned original native sources. Observation is not release authority.
mod iceberg;
use crate::native::files::{PinnedFile, directory};
use lo_control::{
    cas::Error,
    journal::ManagedJournal,
    participants::{Cohort, Source},
};
use lookout_native::{
    control_plan::qualification::Artifact,
    native_clickhouse::{self as ch, QueryTarget},
    native_postgres,
};
use serde::Deserialize;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    profile: Profile,
    iceberg: Option<iceberg::Config>,
    database: PinnedFile,
    role: String,
    clickhouse: ClickHouse,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum Profile {
    #[serde(rename = "pg_clickhouse")]
    MergeTree,
    #[serde(rename = "pg_wildcard")]
    Wildcard,
    #[serde(rename = "pg_clickhouse_iceberg")]
    Iceberg,
}
impl Profile {
    fn policy_target(self) -> ch::PolicyTarget {
        match self {
            Self::MergeTree | Self::Wildcard => ch::PolicyTarget::LogicalLogs,
            Self::Iceberg => ch::PolicyTarget::IcebergCold,
        }
    }
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Participant {
    id: String,
    configuration: PinnedFile,
    qualification: PinnedFile,
    journal: Journal,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    path: PathBuf,
    domain: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClickHouse {
    participant: Participant,
    process: Process,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    docker: PathBuf,
    socket: PathBuf,
    container: String,
    engine: Engine,
    #[serde(default)]
    metadata_transport: MetadataTransport,
    address: IpAddr,
}
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MetadataTransport {
    #[default]
    Cli,
    EngineApi,
}
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Engine {
    Antalya,
    Clickhouse,
}

pub(crate) struct Prepared {
    pub database: tokio_postgres::Config,
    pub role: String,
    pub target: QueryTarget,
    pub cohort: Arc<Cohort>,
}
impl Config {
    pub(crate) fn journal_paths(&self) -> [&Path; 1] {
        [&self.clickhouse.participant.journal.path]
    }
    pub(crate) fn check_demo_source(&self, run: &Path) -> Result<(), Error> {
        let participant = &self.clickhouse.participant;
        if !matches!(self.profile, Profile::Wildcard | Profile::Iceberg)
            || self
                .iceberg
                .as_ref()
                .is_some_and(|iceberg| !iceberg.in_run(run))
            || !self.clickhouse.process.container.starts_with("antalya-rs-")
            || !matches!(self.clickhouse.process.engine, Engine::Antalya)
            || [
                &self.database.path,
                &participant.configuration.path,
                &participant.qualification.path,
                &participant.journal.path,
            ]
            .iter()
            .any(|path| !path.starts_with(run))
        {
            return Err("Local demo release requires original private native source custody within the same run".into());
        }
        self.validate()
    }
    pub(crate) fn validate(&self) -> Result<(), Error> {
        let participant = &self.clickhouse.participant;
        let process = &self.clickhouse.process;
        let private_address = match process.address {
            IpAddr::V4(address) => address.is_private() || address.is_loopback(),
            IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
        };
        if let Some(iceberg) = &self.iceberg {
            iceberg.validate()?;
        }
        if (self.profile == Profile::Iceberg) != self.iceberg.is_some()
            || !text(&self.role, 63)
            || !text(&participant.id, 128)
            || !text(&participant.journal.domain, 256)
            || !participant.journal.path.is_absolute()
            || participant.journal.path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
            || !process.docker.is_absolute()
            || !process.socket.is_absolute()
            || !private_address
            || !text(&process.container, 128)
            || !process
                .container
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            || !process
                .container
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Err("Unsupported original native source configuration".into());
        }
        Ok(())
    }
    /// Startup has one bounded source owner. Blocking file/journal reads and the
    /// participant's bounded setup run outside the async scheduler; no listener
    /// or current release authority is created here.
    pub(crate) async fn open(&self) -> Result<Prepared, Error> {
        let (loaded, source, process) = self.observe_original().await?;
        let database = loaded.database.clone();
        let role = loaded.role.clone();
        let id = loaded.id.clone();
        let participant = tokio::task::spawn_blocking(move || {
            let qualification = loaded.qualification.read(65536)?;
            let artifact = Artifact::from_bytes(
                loaded
                    .qualification
                    .path
                    .to_str()
                    .ok_or("Qualification path is not UTF-8")?,
                loaded.qualification.sha256,
                &qualification,
            )?;
            loaded
                .original
                .observe_participant(loaded.database, source, process, loaded.journal)?
                .with_qualification(&artifact)
        })
        .await??;
        let participant = Arc::new(participant);
        let target = participant.query_target();
        let requirement = participant.requirement(&id);
        let cohort = Arc::new(Cohort::new(vec![(
            requirement,
            participant as Arc<dyn Source>,
        )])?);
        Ok(Prepared {
            database,
            role,
            target,
            cohort,
        })
    }
    async fn observe_original(
        &self,
    ) -> Result<(Loaded, ch::ObservedSource, ch::ProcessObserver), Error> {
        self.validate()?;
        let configuration = self.clone();
        let loaded = tokio::task::spawn_blocking(move || configuration.load()).await??;
        let engine = match loaded.process.engine {
            Engine::Antalya => ch::ProcessEngine::Antalya,
            Engine::Clickhouse => ch::ProcessEngine::ClickHouse,
        };
        let (host, iceberg) = match &self.iceberg {
            Some(config) => {
                let (host, custody) = config.connect(loaded.docker.clone()).await?;
                (host, Some(custody))
            }
            None => (loaded.docker.clone(), None),
        };
        let process = ch::ProcessObserver::connect(
            host,
            &loaded.process.container,
            engine,
            loaded.process.address,
        )
        .await?;
        let observed = observe_source(&loaded, self.profile, iceberg).await?;
        Ok((loaded, observed, process))
    }

    /// Open the original terminal receipt and a read-only native observer. This
    /// entry point supplies no release, query executor or data policy.
    pub(crate) async fn probe(
        &self,
    ) -> Result<(ch::ClickHouseParticipant, Arc<Mutex<ManagedJournal>>), Error> {
        let (loaded, source, process) = self.observe_original().await?;
        let journal = loaded.journal.clone();
        let observer = tokio::task::spawn_blocking(move || {
            loaded
                .original
                .observe_participant(loaded.database, source, process, loaded.journal)
        })
        .await??;
        Ok((observer, journal))
    }
    fn load(self) -> Result<Loaded, Error> {
        let bytes = self.database.read(65536)?;
        let mut database: tokio_postgres::Config = std::str::from_utf8(&bytes)?
            .trim_end_matches(['\r', '\n'])
            .parse()?;
        validate_database(&database)?;
        database.ssl_mode(tokio_postgres::config::SslMode::Disable);
        database.connect_timeout(Duration::from_secs(3));
        database.options("-c statement_timeout=3500 -c lock_timeout=2000");
        let participant = self.clickhouse.participant;
        let original = ch::retained::Original::from_document(
            &participant.configuration.read(65536)?,
            participant.configuration.sha256,
        )?;
        let expected = original.expected()?;
        if expected.role != self.role || expected.target != self.profile.policy_target() {
            return Err(
                "Configured role or source profile differs from original ClickHouse adoption"
                    .into(),
            );
        }
        directory(&participant.journal.path)?;
        let journal = ManagedJournal::open(&participant.journal.path, &participant.journal.domain)?;
        // Refuse missing original custody before starting workers. The binding is
        // historical; Participant::connect requires Applied terminal evidence.
        original.original_binding(&journal)?;
        let docker = ch::LocalDocker::new(
            self.clickhouse.process.docker.clone(),
            self.clickhouse.process.socket.clone(),
        )?;
        let docker = match self.clickhouse.process.metadata_transport {
            MetadataTransport::Cli => docker,
            MetadataTransport::EngineApi => docker.with_engine_metadata()?,
        };
        Ok(Loaded {
            database,
            role: self.role,
            id: participant.id,
            original,
            qualification: participant.qualification,
            journal: Arc::new(Mutex::new(journal)),
            docker,
            process: self.clickhouse.process,
        })
    }
}
struct Loaded {
    database: tokio_postgres::Config,
    role: String,
    id: String,
    original: ch::retained::Original,
    qualification: PinnedFile,
    journal: Arc<Mutex<ManagedJournal>>,
    docker: ch::LocalDocker,
    process: Process,
}
fn text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn validate_database(database: &tokio_postgres::Config) -> Result<(), Error> {
    let [tokio_postgres::config::Host::Tcp(host)] = database.get_hosts() else {
        return Err("One restricted numeric loopback PostgreSQL source required".into());
    };
    let address: IpAddr = host.parse()?;
    let ports = database.get_ports();
    if !address.is_loopback()
        || !database.get_hostaddrs().is_empty()
        || ports.len() > 1
        || ports.first().copied().unwrap_or(5432) == 0
        || database.get_user() != Some("soc_api")
    {
        return Err("One restricted numeric loopback PostgreSQL source required".into());
    }
    Ok(())
}
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn observe_source(
    loaded: &Loaded,
    profile: Profile,
    iceberg: Option<iceberg::Custody>,
) -> Result<ch::ObservedSource, Error> {
    let role = &loaded.role;
    let (mut client, connection) = loaded.database.connect(tokio_postgres::NoTls).await?;
    let mut driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let observed: Result<_, Error> = async {
        let tx = client.build_transaction().read_only(true).start().await?;
        tx.batch_execute(&format!(
            "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; \
             SET LOCAL plan_cache_mode=force_custom_plan; SET LOCAL TIME ZONE 'UTC'; \
             SET LOCAL ROLE \"{}\"",
            role.replace('"', "\"\"")
        ))
        .await?;
        let pg = native_postgres::observe(&tx, "soc_api", role).await?;
        let remote = if profile == Profile::Wildcard {
            lookout_native::native_wildcard::observe(&tx, &pg, &loaded.original.expected()?).await?
        } else {
            ch::observe(&tx, &pg, role).await?
        };
        let source = match iceberg {
            Some(custody) => {
                ch::ObservedSource::Iceberg(Box::new(custody.observe(&tx, &pg, &remote).await?))
            }
            None => {
                ch::ObservedSource::Table(Box::new(ch::observe_table(&tx, &pg, &remote).await?))
            }
        };
        tx.rollback().await?;
        Ok(source)
    }
    .await;
    driver.0.abort();
    if let Err(error) = (&mut driver.0).await
        && !error.is_cancelled()
        && observed.is_ok()
    {
        return Err(error.into());
    }
    observed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn configuration() -> Value {
        let pin = |name: &str| json!({"path":format!("/tmp/lookout/operator/{name}"),"sha256":vec![7;32]});
        let participant = |id: &str| json!({"id":id,"configuration":pin(&format!("{id}.json")),"qualification":pin(&format!("{id}.qualification")),"journal":{"path":format!("/tmp/lookout/operator/{id}-journal"),"domain":id}});
        json!({"profile":"pg_clickhouse","database":pin("source.database"),"role":"team_dmz",
          "clickhouse":{"participant":participant("clickhouse"),
          "process":{"docker":"/usr/bin/docker","socket":"/var/run/docker.sock","container":"source","engine":"antalya","address":"127.0.0.1"}}})
    }
    #[test]
    fn supported_profile_requires_fixed_original_owner_and_known_shape() {
        let value = configuration();
        let config: Config = serde_json::from_value(value.clone()).unwrap();
        assert!(config.validate().is_ok());
        let mut wildcard = value.clone();
        wildcard["profile"] = "pg_wildcard".into();
        assert!(
            serde_json::from_value::<Config>(wildcard)
                .unwrap()
                .validate()
                .is_ok()
        );
        let mut changed = value.clone();
        changed["profile"] = "unknown_fdw".into();
        assert!(serde_json::from_value::<Config>(changed).is_err());
        let mut changed = value.clone();
        changed["role"] = "bad\nrole".into();
        assert!(
            serde_json::from_value::<Config>(changed)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut changed = value.clone();
        changed["postgres"] = json!({});
        assert!(serde_json::from_value::<Config>(changed).is_err());
        let mut changed = value.clone();
        changed["clickhouse"]["participant"]["journal"]["path"] = "relative/journal".into();
        assert!(
            serde_json::from_value::<Config>(changed)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut changed = value.clone();
        changed["clickhouse"]["process"]["address"] = "192.0.2.1".into();
        assert!(
            serde_json::from_value::<Config>(changed)
                .unwrap()
                .validate()
                .is_err()
        );
        let mut changed = value;
        changed["allow_unqualified"] = true.into();
        assert!(serde_json::from_value::<Config>(changed).is_err());
    }
    fn cold_configuration() -> Value {
        let mut value = configuration();
        value["profile"] = json!("pg_clickhouse_iceberg");
        value["clickhouse"]["process"]["container"] = json!("antalya-rs-cold");
        value["iceberg"] = json!({
            "service_root": "/tmp/lookout/operator/services",
            "services": [
                {"kind":"rustfs", "container":"storage", "address":"172.18.0.2"},
                {"kind":"ice-catalog", "container":"catalog", "address":"172.18.0.3"},
                {"kind":"storage-proxy", "container":"proxy", "address":"172.18.0.4"}],
            "catalog_bearer": {"path":"/tmp/lookout/operator/bearer","sha256":vec![5;32]}
        });
        value
    }

    #[test]
    fn cold_profile_requires_its_service_owners_and_private_catalog_custody() {
        let cold = cold_configuration();
        let config: Config = serde_json::from_value(cold.clone()).unwrap();
        assert!(config.validate().is_ok());
        let run = Path::new("/tmp/lookout/operator");
        assert!(config.check_demo_source(run).is_ok());
        let refused = |v| {
            crate::native::files::decode::<Config>(&serde_json::to_vec(&v).unwrap())
                .and_then(|c| c.validate())
                .is_err()
        };
        let mut bad = cold.clone();
        bad["profile"] = json!("pg_clickhouse");
        assert!(refused(bad));
        let mut bad = cold.clone();
        bad.as_object_mut().unwrap().remove("iceberg");
        assert!(refused(bad));
        let mut bad = cold.clone();
        bad["iceberg"]["services"][2]["kind"] = json!("ice-catalog");
        assert!(refused(bad));
        let mut bad = cold.clone();
        bad["iceberg"]["services"][2]["address"] = json!("203.0.113.1");
        assert!(refused(bad));
        let mut bad = cold.clone();
        bad["iceberg"]["snapshot_id"] = json!(17);
        assert!(refused(bad));
        for field in ["service_root", "catalog_bearer"] {
            let mut bad = cold.clone();
            let path = if field == "service_root" {
                &mut bad["iceberg"][field]
            } else {
                &mut bad["iceberg"][field]["path"]
            };
            *path = json!("/tmp/lookout/other/file");
            let config: Config = serde_json::from_value(bad).unwrap();
            assert!(config.check_demo_source(run).is_err());
        }
    }
    #[test]
    fn process_metadata_transport_defaults_to_cli_and_allows_only_the_local_engine_api() {
        let mut document = configuration();
        let default: Config = serde_json::from_value(document.clone()).unwrap();
        assert!(matches!(
            default.clickhouse.process.metadata_transport,
            MetadataTransport::Cli
        ));
        document["clickhouse"]["process"]["metadata_transport"] = json!("engine_api");
        let configured: Config = serde_json::from_value(document.clone()).unwrap();
        assert!(matches!(
            configured.clickhouse.process.metadata_transport,
            MetadataTransport::EngineApi
        ));
        assert!(configured.validate().is_ok());
        document["clickhouse"]["process"]["metadata_transport"] = json!("https://remote");
        assert!(serde_json::from_value::<Config>(document).is_err());
    }
    #[test]
    fn database_profile_refuses_role_bypass_remote_and_hostaddr_override() {
        assert!(
            validate_database(
                &"host=127.0.0.1 user=soc_api dbname=telemetry"
                    .parse()
                    .unwrap()
            )
            .is_ok()
        );
        for input in [
            "host=192.0.2.1 user=soc_api dbname=telemetry",
            "host=127.0.0.1 hostaddr=192.0.2.1 user=soc_api",
            "host=127.0.0.1 user=postgres",
            "host=127.0.0.1 port=0 user=soc_api",
            "host=/tmp user=soc_api",
            "host=127.0.0.1,127.0.0.2 user=soc_api",
        ] {
            assert!(validate_database(&input.parse().unwrap()).is_err());
        }
    }
}
