//! Process lifecycle verification, not a product provisioning command.
//! The first child provisions disposable disk-backed owners; the second only
//! reopens them. The IdP and source live outside both application processes.
use crate::{Clock, Result, native, oidc};
use lo_gnap_db::{Aes256Gcm, GnapStore, StoreClock, StoreOptions};
use lo_pdp_sdk::{CompilerMapping, DeploymentContract, ManagedCompiler};
use lo_storage_host::policy::open_vsr;
use serde_json::{Value, json};
use std::{
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Before,
    After,
}
pub struct Context {
    directory: PathBuf,
    phase: Phase,
}
pub fn context() -> Result<Option<Context>> {
    let Some(directory) = std::env::var_os("LOOKOUT_RESTART_DIRECTORY") else {
        return Ok(None);
    };
    let directory = PathBuf::from(directory);
    assert!(directory.starts_with("/tmp/lookout/"));
    assert_eq!(directory.canonicalize()?, directory);
    let phase = match std::env::var("LOOKOUT_RESTART_PHASE")?.as_str() {
        "before" => Phase::Before,
        "after" => Phase::After,
        _ => return Err("unknown restart child phase".into()),
    };
    Ok(Some(Context { directory, phase }))
}
impl Context {
    pub fn endpoint(&self, name: &str) -> Result<lo_gnap_db::LedgerSettings> {
        let endpoint: lo_gnap_db::LedgerSettings =
            serde_json::from_value(read_json(&self.directory.join(format!("{name}.json")))?)?;
        assert!(endpoint.brokers.iter().all(|addr| addr.ip().is_loopback()));
        Ok(endpoint)
    }
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn read_json(path: &Path) -> Result<Value> {
    assert!(std::fs::metadata(path)?.len() <= 1024 * 1024);
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}
pub fn clock_epoch() -> Result<Option<std::time::SystemTime>> {
    if context()?.is_none() {
        return Ok(None);
    }
    let nanos = std::env::var("LOOKOUT_RESTART_EPOCH_NS")?.parse::<u128>()?;
    let elapsed = Duration::new(
        (nanos / 1_000_000_000).try_into()?,
        (nanos % 1_000_000_000).try_into()?,
    );
    Ok(Some(
        std::time::SystemTime::UNIX_EPOCH
            .checked_add(elapsed)
            .ok_or("restart epoch overflow")?,
    ))
}
pub fn material() -> Result<Option<native::Fixture>> {
    let (directory, pinned) = match context()? {
        Some(context) => (context.directory, false),
        None => match std::env::var_os("LOOKOUT_TEST_TRUST_DIRECTORY") {
            Some(path) => (PathBuf::from(path), true),
            None => return Ok(None),
        },
    };
    assert!(directory.starts_with("/tmp/lookout/") && directory.canonicalize()? == directory);
    let read = |name, pin| -> Result<Value> {
        let path = directory.join(name);
        if !pinned {
            return read_json(&path);
        }
        use sha2::{Digest, Sha256};
        assert!(std::fs::metadata(&path)?.len() <= 1024 * 1024);
        let bytes = std::fs::read(path)?;
        assert_eq!(format!("{:x}", Sha256::digest(&bytes)), std::env::var(pin)?);
        Ok(serde_json::from_slice(&bytes)?)
    };
    let bytes = read("application.json", "LOOKOUT_TEST_APPLICATION_SHA256")?;
    let checkpoint = read("trusted-checkpoint.json", "LOOKOUT_TEST_CHECKPOINT_SHA256")?;
    // The checkpoint is retained by the parent, independently of query receipts.
    // Do not derive a new current head or lifetime from the historical KEL.
    Ok(Some(native::Fixture {
        key: lo_appkey::MlDsa44Key::from_seed(&[0x71; 32]), // Existing test-only key.
        binding: lo_appkey::Binding::decode(&serde_json::from_value::<Vec<u8>>(
            bytes["binding"].clone(),
        )?)?,
        set: lo_appkey::KeySet::decode(&serde_json::from_value::<Vec<u8>>(
            bytes["keyset"].clone(),
        )?)?,
        kel: serde_json::from_value(bytes["events"].clone())?,
        checkpoint: lo_sig_appkey::TrustedCheckpoint {
            aid: lo_kernel::Aid(serde_json::from_value(checkpoint["aid"].clone())?),
            head: (
                lo_kernel::Sn(
                    checkpoint["sequence"]
                        .as_u64()
                        .ok_or("checkpoint sequence")?,
                ),
                serde_json::from_value(checkpoint["head"].clone())?,
            ),
            observed_at: checkpoint["observed_at"]
                .as_u64()
                .ok_or("checkpoint time")?,
            valid_until: checkpoint["valid_until"]
                .as_u64()
                .ok_or("checkpoint expiry")?,
        },
    }))
}
pub fn local_material() -> Result<native::Fixture> {
    match material()? {
        Some(material) => Ok(material),
        None => Ok(native::Fixture::new()?),
    }
}
pub fn save_material(directory: &Path, material: &native::Fixture) -> Result<()> {
    write(
        &directory.join("application.json"),
        &serde_json::to_vec(&json!({
            "keyset":material.set.encode(), "binding":material.binding.encode(), "events":material.kel,
        }))?,
    )?;
    write(
        &directory.join("trusted-checkpoint.json"),
        &serde_json::to_vec(&json!({
            "aid":material.checkpoint.aid.0, "sequence":material.checkpoint.head.0.0,
            "head":material.checkpoint.head.1, "observed_at":material.checkpoint.observed_at,
            "valid_until":material.checkpoint.valid_until,
        }))?,
    )?;
    Ok(())
}
pub fn save_session(session: &lookout_auth::Session) -> Result<()> {
    if let Some(context) = context()? {
        assert!(context.phase == Phase::Before);
        write(
            &context.directory.join("old-session.json"),
            &serde_json::to_vec(
                &json!({"token":session.token().expose(), "expires_at":session.expires_at()}),
            )?,
        )?;
    }
    Ok(())
}
pub fn save_business(definition: &[u8], mapping: &[u8]) -> Result<()> {
    if let Some(context) = context()? {
        assert!(context.phase == Phase::Before);
        write(
            &context.directory.join("business-definition.json"),
            definition,
        )?;
        write(&context.directory.join("business-mapping.json"), mapping)?;
    }
    Ok(())
}
pub async fn gnap_store(context: &Context, clock: Arc<Clock>) -> Result<GnapStore> {
    let endpoint = context.endpoint("gnap")?;
    let protector = Arc::new(Aes256Gcm::new([17; 32])?); // Disposable fixture only.
    let store = match context.phase {
        Phase::Before => {
            GnapStore::provision_ledger(
                "lookout-access-test",
                endpoint,
                protector,
                clock.clone(),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                [9; 32],
            )
            .await?
        }
        Phase::After => {
            GnapStore::open_ledger(
                "lookout-access-test",
                endpoint,
                protector,
                clock.clone(),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                [9; 32],
            )
            .await?
        }
    };
    // Demonstrate that the same replay history survived the process boundary.
    assert!(
        clock.now()? < 1199,
        "replay refusal must precede the original nonce expiry"
    );
    let admitted = store
        .consume_nonce("restart-fixture", "original-nonce", 1199)
        .await?;
    assert_eq!(
        admitted,
        context.phase == Phase::Before,
        "replay state was reset"
    );
    Ok(store)
}

pub async fn check() -> Result<()> {
    assert!(context()?.is_none());
    let root = PathBuf::from(std::env::var("LOOKOUT_NATIVE_CAMPAIGN_ROOT")?);
    assert!(root.starts_with("/tmp/lookout/"));
    assert_eq!(root.canonicalize()?, root);
    let directory = root.join(format!("restart-{}", std::process::id()));
    std::fs::create_dir(&directory)?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    // Both child processes connect to the same parent-owned groups.
    let grants = lo_gnap_db::LedgerFixture::start("lookout-access-test").await?;
    let policy = lo_gnap_db::LedgerFixture::start("lookout-business-test").await?;
    for (name, group) in [("gnap", &grants), ("business", &policy)] {
        write(
            &directory.join(format!("{name}.json")),
            &serde_json::to_vec(&group.endpoint())?,
        )?;
    }
    let material = native::Fixture::new()?;
    save_material(&directory, &material)?;
    drop(material);
    let clock = Arc::new(Clock {
        started: std::time::Instant::now(),
        epoch: Some(std::time::SystemTime::now()),
        offset: AtomicU64::new(0),
    });
    let sampled = clock.clone();
    let issuer = oidc::Issuer::start_browser(Arc::new(move || Ok(sampled.now()?))).await?;
    write(
        &directory.join("resource-policy.json"),
        &crate::policy_bytes(1, &issuer.origin, true)?,
    )?;
    let first = run_child(&directory, "before", &issuer.origin, &clock).await?;
    // run_child has waited for process exit, including its store close paths.
    let second = run_child(&directory, "after", &issuer.origin, &clock).await?;
    assert_ne!(first, second);
    let result = read_json(&directory.join("reopened.json"))?;
    assert_eq!(result["bob_read"], true);
    assert_eq!(result["charlie_denied"], true);
    write(
        &directory.join("process-result.json"),
        &serde_json::to_vec(&json!({
            "before_pid":first, "after_pid":second, "old_session_refused":true,
            "original_replay_retained":true, "current_policy_reopened":true,
            "browser":result, "scope":"disposable local fixture, not deployment startup",
        }))?,
    )?;
    eprintln!(
        "Native application process restart verified: {}",
        directory.display()
    );
    Ok(())
}
async fn run_child(directory: &Path, phase: &str, issuer: &str, clock: &Clock) -> Result<u32> {
    let log = std::fs::File::create(directory.join(format!("{phase}.log")))?;
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .args([
            "--ignored",
            "--exact",
            "native_restart_child",
            "--nocapture",
        ])
        .env("LOOKOUT_RESTART_DIRECTORY", directory)
        .env("LOOKOUT_RESTART_PHASE", phase)
        .env("LOOKOUT_RESTART_ISSUER", issuer)
        .env(
            "LOOKOUT_RESTART_EPOCH_NS",
            clock
                .epoch
                .ok_or("restart parent requires a shared epoch")?
                .duration_since(std::time::SystemTime::UNIX_EPOCH)?
                .as_nanos()
                .to_string(),
        )
        .stdout(std::process::Stdio::from(log.try_clone()?))
        .stderr(std::process::Stdio::from(log))
        .kill_on_drop(true)
        .spawn()?;
    let pid = child.id().ok_or("restart child PID")?;
    let status = match tokio::time::timeout(Duration::from_secs(240), child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            child.kill().await?;
            child.wait().await?;
            return Err(format!("restart child {phase} timed out; inspect its log").into());
        }
    };
    if !status.success() {
        return Err(format!(
            "restart child {phase} failed; inspect {}/{}.log",
            directory.display(),
            phase
        )
        .into());
    }
    Ok(pid)
}
pub async fn child() -> Result<()> {
    let context = context()?.ok_or("restart child requires its parent")?;
    match context.phase {
        Phase::Before => crate::grants(true, true, true).await,
        Phase::After => reopen(context).await,
    }
}

struct PolicyClock(Arc<Clock>);
impl lo_storage_host::policy::Clock for PolicyClock {
    fn unix_seconds(&self) -> std::result::Result<u64, lo_storage_host::policy::Error> {
        self.0
            .now()
            .map_err(|_| lo_policy_journal::Error::Clock.into())
    }
}
async fn reopen(context: Context) -> Result<()> {
    use crate::enrollment::native_api::browser::gateway;
    let material = material()?.ok_or("retained application identity")?;
    let clock = Arc::new(Clock {
        started: std::time::Instant::now(),
        epoch: clock_epoch()?,
        offset: AtomicU64::new(0),
    });
    let sampled = clock.clone();
    let auth = Arc::new(lookout_auth::BrowserAuth::new(
        oidc::provider(&std::env::var("LOOKOUT_RESTART_ISSUER")?).await?,
        Arc::new(move || sampled.now().map_err(|_| lookout_auth::Error::Clock)),
        16,
    )?);
    let policy = lo_gnap_policy::SharedPolicy::new(
        lo_gnap_policy::PolicySnapshot::from_document(&std::fs::read(
            context.directory.join("resource-policy.json"),
        )?)?,
        clock.now()?,
    )?;
    let replay = Arc::new(gnap_store(&context, clock.clone()).await?);
    let server = Arc::new(lo_gnap_as::Server::new(
        lo_gnap_as::ServerConfig {
            origin: "https://as.example".into(),
            grant_lifetime: 120,
            token_lifetime: 60,
            management_lifetime: 120,
        },
        replay.clone(),
        policy.clone(),
        lo_gnap_jwt::native::JwtIssuer::from_seed(
            &[44; 32],
            "https://as.example",
            "as-key",
            "https://client.example",
        )?,
        clock.clone(),
    )?);
    let host = lookout_access::Host::new(
        lookout_access::Config {
            resource_origin: "https://client.example".into(),
            resource: "lookout:lab".into(),
        },
        lookout_access::Owners {
            server,
            auth: auth.clone(),
            policy,
            signer: lo_gnap_client::SoftwareSigner::from_seed(
                &[0x71; 32],
                &material.binding.encode(),
            )?,
            keyset: material.set.into(),
            events: material.kel.into(),
            checkpoint: material.checkpoint.into(),
            replay: replay.clone(),
            clock: clock.clone(),
        },
    )?;
    let policy_clock = Arc::new(PolicyClock(clock.clone()));
    let data = open_vsr(
        &context.endpoint("business")?,
        lo_storage_host::policy::Config::new("lookout-business-test", [8; 32]),
        Arc::new(lo_storage_host::protection::Aes256Gcm::new([4; 32])?),
        policy_clock,
        tokio::time::Instant::now() + Duration::from_secs(20),
        false,
    )
    .await?;
    let mapping = CompilerMapping::from_host_document(&std::fs::read(
        context.directory.join("business-mapping.json"),
    )?)?;
    let compiler = ManagedCompiler::new(
        data.clone(),
        vec![DeploymentContract::from_document(&std::fs::read(
            context.directory.join("business-definition.json"),
        )?)?],
        CompilerMapping::from_host_document(mapping.host_document())?,
        "lookout",
    )?;
    let config: tokio_postgres::Config = std::env::var("LOOKOUT_TEST_DATABASE_URL")?.parse()?;
    assert_eq!(config.get_dbname(), Some("lookout_slice_test"));
    let address = lookout_executor::CaseDatabase::loopback(config.clone())?.address();
    let (database, connection) = config.connect(tokio_postgres::NoTls).await?;
    let connection = tokio::spawn(connection);
    database
        .batch_execute("SELECT pg_advisory_lock(824721)")
        .await?;
    let before: i64 = database
        .query_one("SELECT count(*) FROM lookout.query_execution", &[])
        .await?
        .get(0);
    assert_eq!(before, 2);
    let site = lookout_api::StaticSite::load(&PathBuf::from(std::env::var("LOOKOUT_WEB_DIST")?))?;
    let service = Arc::new(
        lookout_api::Service::new(
            auth,
            host,
            lookout_api::Database::loopback(address, config)?,
        )
        .with_data_policy(lookout_api::DataPolicy::new(
            Arc::new(compiler),
            mapping,
            crate::enrollment::native_query::fields(),
        )?)
        .with_site(site),
    );
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream = http.local_addr()?;
    let tls = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = tls.local_addr()?.port();
    let (stop_http, http_stopped) = tokio::sync::oneshot::channel();
    let http_task = tokio::spawn(service.serve(http, async {
        let _ = http_stopped.await;
    }));
    let (stop_tls, tls_stopped) = tokio::sync::oneshot::channel();
    let tls_task = tokio::spawn(gateway(tls, upstream, tls_stopped));
    let outcome: Result<()> = async {
        let original_session = read_json(&context.directory.join("old-session.json"))?;
        assert!(
            clock.now()?
                < original_session["expires_at"]
                    .as_u64()
                    .ok_or("original session expiry")?,
            "old-session refusal must precede its original expiry"
        );
        let old = original_session["token"]
            .as_str()
            .ok_or("original session token")?;
        let reply = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?
            .get(format!("http://{upstream}/auth/session"))
            .header("host", "client.example")
            .header("cookie", format!("__Host-lookout_session={old}"))
            .send()
            .await?;
        assert_eq!(
            reply.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "old session survived application restart"
        );
        let original = PathBuf::from(std::env::var("LOOKOUT_NATIVE_CAMPAIGN_ROOT")?)
            .join("browser-handoff.json");
        let output = context.directory.join("reopened.json");
        let script = PathBuf::from(std::env::var("LOOKOUT_BROWSER_SCRIPT")?)
            .with_file_name("native-reopen.mjs");
        let log = std::fs::File::create(context.directory.join("browser-reopen.log"))?;
        let mut browser = tokio::process::Command::new("node")
            .arg(script)
            .arg(port.to_string())
            .arg(clock.now()?.to_string())
            .arg(original)
            .arg(&output)
            .stdout(std::process::Stdio::from(log.try_clone()?))
            .stderr(std::process::Stdio::from(log))
            .kill_on_drop(true)
            .spawn()?;
        let status = match tokio::time::timeout(Duration::from_secs(120), browser.wait()).await {
            Ok(status) => status?,
            Err(_) => {
                browser.kill().await?;
                browser.wait().await?;
                return Err("restart browser timed out".into());
            }
        };
        assert!(
            status.success(),
            "restart browser failed; inspect browser-reopen.log"
        );
        let result = read_json(&output)?;
        assert_eq!(result["bob_read"], true);
        assert_eq!(result["charlie_denied"], true);
        let count: i64 = database
            .query_one("SELECT count(*) FROM lookout.query_execution", &[])
            .await?
            .get(0);
        assert_eq!(count, before, "reopening evidence executed telemetry");
        Ok(())
    }
    .await;
    let _ = stop_http.send(());
    let _ = stop_tls.send(());
    http_task.await??;
    tls_task.await??;
    drop(database);
    connection.await??;
    data.close().await?;
    replay.close().await?;
    outcome
}
