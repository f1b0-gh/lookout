//! Operator-owned original native sources. Observation is not release authority.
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
    profile: String,
    database: PinnedFile,
    role: String,
    clickhouse: ClickHouse,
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
        if self.profile != "pg_wildcard"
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
            return Err("Local demo release requires original private pg_wildcard source custody within the same run".into());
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
        if !matches!(self.profile.as_str(), "pg_clickhouse" | "pg_wildcard")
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
        let (loaded, table, process) = self.observe_original().await?;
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
                .connect(loaded.database, table, process, loaded.journal, &artifact)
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
    ) -> Result<(Loaded, ch::TableObservation, ch::ProcessObserver), Error> {
        self.validate()?;
        let configuration = self.clone();
        let loaded = tokio::task::spawn_blocking(move || configuration.load()).await??;
        let engine = match loaded.process.engine {
            Engine::Antalya => ch::ProcessEngine::Antalya,
            Engine::Clickhouse => ch::ProcessEngine::ClickHouse,
        };
        let process = ch::ProcessObserver::connect(
            loaded.docker.clone(),
            &loaded.process.container,
            engine,
            loaded.process.address,
        )
        .await?;
        let table = observe_table(
            &loaded.database,
            &loaded.role,
            &loaded.profile,
            &loaded.original,
        )
        .await?;
        Ok((loaded, table, process))
    }

    /// Open the original terminal receipt and a read-only native observer. This
    /// entry point supplies no release, query executor or data policy.
    pub(crate) async fn probe(
        &self,
    ) -> Result<(ch::ClickHouseParticipant, Arc<Mutex<ManagedJournal>>), Error> {
        let (loaded, table, process) = self.observe_original().await?;
        let journal = loaded.journal.clone();
        let observer = tokio::task::spawn_blocking(move || {
            let binding = {
                let guard = loaded
                    .journal
                    .try_lock()
                    .map_err(|_| "Original journal is busy")?;
                loaded.original.original_binding(&guard)?
            };
            ch::ClickHouseParticipant::connect(
                loaded.database,
                &loaded.original.expected()?,
                table,
                process,
                loaded.journal,
                loaded.original.operation().clone(),
                &binding,
            )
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
        if original.expected()?.role != self.role {
            return Err("Configured source role differs from original ClickHouse adoption".into());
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
            profile: self.profile,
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
    profile: String,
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
async fn observe_table(
    database: &tokio_postgres::Config,
    role: &str,
    profile: &str,
    original: &ch::retained::Original,
) -> Result<ch::TableObservation, Error> {
    let (mut client, connection) = database.connect(tokio_postgres::NoTls).await?;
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
        let remote = if profile == "pg_wildcard" {
            lookout_native::native_wildcard::observe(&tx, &pg, &original.expected()?).await?
        } else {
            ch::observe(&tx, &pg, role).await?
        };
        let table = ch::observe_table(&tx, &pg, &remote).await?;
        tx.rollback().await?;
        Ok(table)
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
        assert!(
            serde_json::from_value::<Config>(changed)
                .unwrap()
                .validate()
                .is_err()
        );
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
