//! Real native adoption and original signed controller journal. This first
//! campaign deliberately refuses release without an independently pinned report.
use super::lab;
use crate::{Clock, Result, native};
use lo_control::{
    Direction, Operation,
    cas::Terminal,
    journal::{Authority, ManagedJournal},
    participants::Source,
};
use lo_gnap_db::StoreClock;
use lookout_native::{native_clickhouse as ch, native_postgres};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio_postgres::NoTls;

#[path = "cold_participant.rs"]
mod cold;

pub(super) async fn command(container: &str, sql: &str) -> Result<String> {
    let output = tokio::process::Command::new("/usr/bin/docker")
        .args([
            "--host",
            "unix:///run/docker.sock",
            "exec",
            container,
            "clickhouse-client",
            "--multiquery",
            "--query",
            sql,
        ])
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "owned native fixture command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub async fn check(material: Arc<native::Fixture>, clock: Arc<Clock>) -> Result<()> {
    assert!(prepare(material, clock, false).await?.is_none());
    Ok(())
}

pub async fn prepare(
    material: Arc<native::Fixture>,
    clock: Arc<Clock>,
    release: bool,
) -> Result<Option<Arc<ch::ClickHouseParticipant>>> {
    if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        lookout_native::set_qualification_observation_timeout(12)?;
    }
    let wildcard = std::env::var("LOOKOUT_NATIVE_PROFILE").as_deref() == Ok("pg_wildcard");
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    assert!(container.starts_with("antalya-rs-"));
    let config: tokio_postgres::Config =
        std::env::var("LOOKOUT_NATIVE_TEST_DATABASE_URL")?.parse()?;
    assert_eq!(config.get_user(), Some("soc_api"));
    assert_eq!(config.get_dbname(), Some("lookout_native_test"));
    let root = std::env::var_os("LOOKOUT_NATIVE_CAMPAIGN_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    assert!(root.starts_with("/tmp/lookout/") && root.canonicalize()? == root);
    let directory = root.join(format!(
        "native-adoption-{}-{}",
        std::process::id(),
        clock.now()?
    ));
    std::fs::create_dir(&directory)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let host = ch::LocalDocker::new(
        PathBuf::from("/usr/bin/docker"),
        PathBuf::from("/run/docker.sock"),
    )?;
    if super::native_query::cold() {
        return cold::prepare(
            host, material, clock, config, &container, &directory, release,
        )
        .await;
    }
    let host = if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        host.with_engine_metadata()?
    } else {
        host
    };
    let process = ch::ProcessObserver::connect(
        host,
        &container,
        ch::ProcessEngine::Antalya,
        std::env::var("LOOKOUT_NATIVE_TEST_ADDRESS")?.parse()?,
    )
    .await?;
    if wildcard && release {
        return reopen_wildcard(config, process).await.map(Some);
    }
    // The component fixture has two independent team policies. This separate
    // campaign explicitly provisions the native adapter's single-policy profile.
    if release {
        command(&container, "SELECT throwIf(count()!=1) FROM system.row_policies WHERE short_name='cap' AND database='logs' AND table='events_ice_v'").await?;
    } else {
        command(&container, "DROP ROW POLICY dmz ON logs.events_ice_v; DROP ROW POLICY core ON logs.events_ice_v; CREATE ROW POLICY cap ON logs.events_ice_v USING true TO team_dmz; GRANT SHOW ROW POLICIES ON *.* TO team_dmz; GRANT SELECT(query_id,query,user,type,exception_code) ON system.query_log TO team_dmz").await?;
    }
    let policy_id = command(&container, "SELECT toString(id) FROM system.row_policies WHERE short_name='cap' AND database='logs' AND table='events_ice_v'").await?;
    let (mut client, connection) = config.connect(NoTls).await?;
    let driver = tokio::spawn(connection);
    let tx = client.build_transaction().read_only(true).start().await?;
    tx.batch_execute(
        "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL ROLE team_dmz",
    )
    .await?;
    let pg = native_postgres::observe(&tx, "soc_api", "team_dmz").await?;
    let initial = if wildcard {
        None
    } else {
        let original = ch::observe(&tx, &pg, "team_dmz").await?;
        let table = ch::observe_table(&tx, &pg, &original).await?;
        Some((original, table))
    };
    // The wildcard metadata relation binds the already selected operation ID.
    // Its independent controller plan therefore precedes that native observation.
    let mut plan: [u8; 32] = match &initial {
        Some((_, table)) => Sha256::digest(serde_json::to_vec(&(
            process.identity(),
            table,
            &policy_id,
        ))?)
        .into(),
        None => Sha256::digest(serde_json::to_vec(&(
            "lookout-wildcard-demo-v1",
            process.identity(),
            &policy_id,
        ))?)
        .into(),
    };
    if !release {
        plan = Sha256::digest(serde_json::to_vec(&("observer-qualification-v1", plan))?).into();
    }
    let sql = "ALTER ROW POLICY cap ON logs.events_ice_v USING host_group='dmz' AND tier='hot'";
    let Dispatch {
        operation,
        binding,
        ticket,
        journal,
        lab,
    } = dispatch(plan, sql, &directory, &container, material, clock).await?;
    let expected = ch::ExpectedAdoption {
        query_id: operation.id(),
        query: sql,
        command_user: "default",
        target: ch::PolicyTarget::LogicalLogs,
        policy: "cap",
        policy_id: &policy_id,
        role: "team_dmz",
        select_filter: "(host_group = 'dmz') AND (tier = 'hot')",
    };
    let (original, table) = match initial {
        Some(value) => value,
        None => {
            let metadata = lookout_native::native_wildcard::metadata_source_sql(&expected)?;
            let admin: tokio_postgres::Config =
                std::env::var("LOOKOUT_NATIVE_TEST_ADMIN_URL")?.parse()?;
            let (client, connection) = admin.connect(NoTls).await?;
            let driver = tokio::spawn(connection);
            client.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS lookout_native; DROP FOREIGN TABLE IF EXISTS lookout_native.snapshot; CREATE FOREIGN TABLE lookout_native.snapshot(section integer,document text) SERVER antalya OPTIONS(table '{}'); GRANT USAGE ON SCHEMA lookout_native TO team_dmz; GRANT SELECT ON lookout_native.snapshot TO team_dmz",metadata.replace('\'',"''"))).await?;
            drop(client);
            driver.await??;
            let original = lookout_native::native_wildcard::observe(&tx, &pg, &expected).await?;
            let table = ch::observe_table(&tx, &pg, &original).await?;
            (original, table)
        }
    };
    let connect = || {
        ch::ClickHouseParticipant::connect(
            config.clone(),
            &expected,
            table.clone(),
            process.clone(),
            journal.clone(),
            operation.clone(),
            &binding,
        )
    };
    assert!(
        connect().is_err(),
        "matching database state settled unknown controller work"
    );
    let evidence = ch::observe_evidence(&tx, &pg, &original, &expected, &table, &process).await?;
    let terminal = evidence.terminal_digest(&operation)?;
    journal
        .lock()
        .unwrap()
        .complete(&ticket, Terminal::Applied, terminal)?;
    let source = connect()?;
    assert!(
        source.capabilities().is_err(),
        "unqualified native source became releasable"
    );
    if release {
        // Pin and artifact come from the independent owned fixture runner after
        // the preceding native campaign has completed, never this candidate.
        let pin = std::env::var("LOOKOUT_NATIVE_QUALIFICATION_SHA256")?;
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid trusted fixture qualification pin".into());
        }
        let bytes = (0..32)
            .map(|n| u8::from_str_radix(&pin[2 * n..2 * n + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let artifact = lookout_native::control_plan::qualification::Artifact::read(
            &PathBuf::from(std::env::var("LOOKOUT_NATIVE_QUALIFICATION_FILE")?),
            bytes.try_into().unwrap(),
        )?;
        let source = Arc::new(source.with_qualification(&artifact)?);
        tx.rollback().await?;
        drop(client);
        driver.await??;
        lab.store.close().await?;
        return Ok(Some(source));
    }
    let requirement = source.requirement("remote");
    let fence = source.fence()?;
    assert!(
        journal.try_lock().is_err(),
        "source failed to exclude its actual writer"
    );
    let observed = fence.current()?;
    assert_eq!(observed.target, requirement.target);
    assert_eq!(observed.active_revision, 1);
    assert_eq!(observed.active_digest, requirement.adoption.state_digest);
    assert!(observed.work == lo_control::participants::Work::Settled);
    assert_eq!(
        serde_json::to_value(&observed)?["adoption"]["evidence_digest"],
        serde_json::json!(terminal)
    );
    drop(fence);
    assert!(journal.try_lock().is_ok());
    let candidate = source.qualification_candidate()?.descriptor()?;
    if wildcard {
        let collation_source = connect()?;
        let admin: tokio_postgres::Config =
            std::env::var("LOOKOUT_NATIVE_TEST_ADMIN_URL")?.parse()?;
        let (admin, connection) = admin.connect(NoTls).await?;
        let task = tokio::spawn(connection);
        admin.batch_execute("CREATE COLLATION lookout_native.\"C\" (provider=libc,locale='C'); ALTER FOREIGN TABLE logs.events_ice_v ALTER COLUMN owner TYPE text COLLATE lookout_native.\"C\"").await?;
        assert!(
            collation_source.fence()?.current().is_err(),
            "shadow named C collation accepted"
        );
        admin.batch_execute("ALTER FOREIGN TABLE logs.events_ice_v ALTER COLUMN owner TYPE text COLLATE pg_catalog.\"C\"; DROP COLLATION lookout_native.\"C\"").await?;
        assert!(
            collation_source.fence()?.current().is_err(),
            "restoring C revived invalidated owner"
        );
        drop(collation_source);
        for function in [
            "public.wc_match(text,text,text)",
            "public.wc_rewrite_support(internal)",
        ] {
            let function_source = connect()?;
            admin
                .batch_execute(&format!("ALTER FUNCTION {function} VOLATILE"))
                .await?;
            assert!(
                function_source.fence()?.current().is_err(),
                "changed wildcard function accepted"
            );
            admin
                .batch_execute(&format!("ALTER FUNCTION {function} IMMUTABLE"))
                .await?;
            assert!(
                function_source.fence()?.current().is_err(),
                "restored function revived invalidated owner"
            );
        }
        drop(admin);
        task.await??;
    }

    command(
        &container,
        "ALTER TABLE logs.events_ice_v ADD COLUMN unexpected String",
    )
    .await?;
    assert!(
        source.fence()?.current().is_err(),
        "changed schema retained original source authority"
    );
    command(
        &container,
        "ALTER TABLE logs.events_ice_v DROP COLUMN unexpected",
    )
    .await?;
    assert!(
        source.fence()?.current().is_err(),
        "restoring schema reopened original source"
    );
    drop(source);
    let fresh = connect()?;
    assert_eq!(fresh.fence()?.current()?.target, requirement.target);
    command(
        &container,
        "ALTER ROW POLICY cap ON logs.events_ice_v USING true",
    )
    .await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "changed native policy retained original source authority"
    );
    command(&container, sql).await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "restoring policy reopened original source"
    );
    drop(fresh);
    let fresh = connect()?;
    command(&container, "RENAME TABLE logs.events_ice_v TO logs.original_events; CREATE TABLE logs.events_ice_v AS logs.original_events").await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "replacement native table accepted"
    );
    command(
        &container,
        "DROP TABLE logs.events_ice_v; RENAME TABLE logs.original_events TO logs.events_ice_v",
    )
    .await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "restoring original table reopened failed owner"
    );
    drop(fresh);
    let fresh = connect()?;
    command(&container, "REVOKE SHOW ROW POLICIES ON *.* FROM team_dmz").await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "metadata privilege loss accepted"
    );
    command(&container, "GRANT SHOW ROW POLICIES ON *.* TO team_dmz").await?;
    assert!(
        fresh.fence()?.current().is_err(),
        "restoring metadata privilege reopened failed owner"
    );
    drop(fresh);
    let fresh = connect()?;
    let original_settings =
        command(&container, "SHOW CREATE SETTINGS PROFILE fdw_readonly_one").await?;
    command(
        &container,
        "ALTER SETTINGS PROFILE fdw_readonly_one MODIFY SETTINGS readonly=0 CONST",
    )
    .await?;
    assert!(
        matches!(original.refresh(&tx, &pg).await, Err(ch::Error::Refused(_))),
        "writable reader did not produce a native profile refusal"
    );
    assert!(
        fresh.fence()?.current().is_err(),
        "writable reader accepted"
    );
    command(
        &container,
        "ALTER SETTINGS PROFILE fdw_readonly_one MODIFY SETTINGS readonly=1 CONST",
    )
    .await?;
    assert_eq!(
        command(&container, "SHOW CREATE SETTINGS PROFILE fdw_readonly_one").await?,
        original_settings
    );
    assert!(
        fresh.fence()?.current().is_err(),
        "restoring readonly profile reopened failed owner"
    );
    drop(fresh);
    let fresh = Arc::new(connect()?);
    assert_eq!(fresh.fence()?.current()?.target, requirement.target);
    let cohort = Arc::new(lo_control::participants::Cohort::new(vec![(
        requirement.clone(),
        fresh.clone(),
    )])?);
    assert!(
        lookout_native::control_plan::release(operation.clone().with_participants(cohort)?)
            .is_err(),
        "native cohort released without qualification"
    );
    let original_document = serde_json::json!({"version":1,"operation":{
        "plan":plan,"generation":2,"tenant":"tenant-a","audience":"https://control.example",
        "method":"POST","target":"https://participant.example/remote","direction":"apply",
        "command":sql,"control_domain":"native-remote","expected_revision":0},
        "adoption":{"command_user":"default","policy":"cap","policy_id":policy_id,"role":"team_dmz","select_filter":expected.select_filter}});
    let original_path = directory.join("original.json");
    let original_bytes = serde_json::to_vec(&original_document)?;
    std::fs::write(&original_path, &original_bytes)?;
    std::fs::set_permissions(&original_path, std::fs::Permissions::from_mode(0o600))?;
    let original_pin = format!("{:x}", Sha256::digest(&original_bytes));
    std::fs::write(
        directory.join("native-participant-evidence.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "original_configuration":{"path":original_path,"sha256":original_pin}, "original_journal":directory,
            "candidate":candidate, "requirement":requirement, "observed":observed, "native":evidence,
            "terminal_digest":terminal, "unknown_original_refused":true, "unqualified_release_refused":true,
            "writer_excluded_while_fenced":true, "schema_drift_refused":true, "policy_drift_refused":true,
            "table_replacement_refused":true, "metadata_privilege_loss_refused":true,
            "writable_reader_refused":true, "unqualified_cohort_release_refused":true,
            "restoration_did_not_revive_owner":true,"shadow_collation_refused":wildcard,"matcher_drift_refused":wildcard,
            "qualification":"observed component assertions only; no approved release or caller-query claim"
        }))?,
    )?;
    tx.rollback().await?;
    drop(client);
    driver.await??;
    lab.store.close().await?;
    eprintln!("Native participant evidence: {}", directory.display());
    Ok(None)
}

async fn reopen_wildcard(
    config: tokio_postgres::Config,
    process: ch::ProcessObserver,
) -> Result<Arc<ch::ClickHouseParticipant>> {
    let original_path = PathBuf::from(std::env::var("LOOKOUT_NATIVE_ORIGINAL_FILE")?);
    let original = ch::retained::Original::from_document(
        &std::fs::read(&original_path)?,
        pin("LOOKOUT_NATIVE_ORIGINAL_SHA256")?,
    )?;
    let journal = ManagedJournal::open(
        &PathBuf::from(std::env::var("LOOKOUT_NATIVE_ORIGINAL_JOURNAL")?),
        "native-remote",
    )?;
    let artifact = lookout_native::control_plan::qualification::Artifact::read(
        &PathBuf::from(std::env::var("LOOKOUT_NATIVE_QUALIFICATION_FILE")?),
        pin("LOOKOUT_NATIVE_QUALIFICATION_SHA256")?,
    )?;
    let (mut client, connection) = config.connect(NoTls).await?;
    let driver = tokio::spawn(connection);
    let tx = client.build_transaction().read_only(true).start().await?;
    tx.batch_execute(
        "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL ROLE team_dmz",
    )
    .await?;
    let pg = native_postgres::observe(&tx, "soc_api", "team_dmz").await?;
    let observed =
        lookout_native::native_wildcard::observe(&tx, &pg, &original.expected()?).await?;
    let table = ch::observe_table(&tx, &pg, &observed).await?;
    let participant = original.connect(
        config,
        table,
        process,
        Arc::new(Mutex::new(journal)),
        &artifact,
    )?;
    tx.rollback().await?;
    drop(client);
    driver.await??;
    Ok(Arc::new(participant))
}

struct Dispatch {
    operation: Operation,
    binding: lo_control::journal::Binding,
    ticket: lo_control::cas::Ticket,
    journal: Arc<Mutex<ManagedJournal>>,
    lab: lab::Lab,
}

async fn dispatch(
    plan: [u8; 32],
    sql: &str,
    directory: &std::path::Path,
    container: &str,
    material: Arc<native::Fixture>,
    clock: Arc<Clock>,
) -> Result<Dispatch> {
    let operation = Operation::new(
        plan,
        2,
        "tenant-a",
        "https://control.example",
        "POST",
        "https://participant.example/remote",
        Direction::Apply,
        sql.as_bytes().to_vec(),
    )?
    .with_control_revision("native-remote", 0)?;
    let lab = lab::Lab::for_operations(vec![operation.clone()], material, clock).await;
    let manager = lab::manager(&lab).await;
    let first = lab::publish(&lab, &manager, 0, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 0, Some(&first), lab.base).await;
    let adopted = lab::publish(&lab, &manager, 1, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 1, Some(&adopted), lab.base).await;
    let selected = manager.prepare_active("controller-a").await?;
    lab.policy.replace(
        lo_gnap_policy::PolicySnapshot::from_document(selected.control_document()?)?,
        lab.clock.now()?,
    )?;
    let token = lab.issue(&operation).await;
    let proof = lab
        .proof(
            "POST",
            &operation.endpoint(),
            Some(token.value.expose()),
            operation.body().to_vec(),
        )
        .await;
    let mut journal = ManagedJournal::provision(directory, "native-remote")?;
    let started = journal
        .dispatch(
            &operation,
            Authority {
                server: &lab.server,
                proof: &proof,
                clock: lab.clock.as_ref(),
                selected: &selected,
                provider: &lab.authority,
            },
            |_, _| Ok(()),
            |checked| {
                std::process::Command::new("/usr/bin/docker")
                    .args([
                        "--host",
                        "unix:///run/docker.sock",
                        "exec",
                        container,
                        "clickhouse-client",
                        "--query_id",
                        checked.id(),
                        "--query",
                        std::str::from_utf8(checked.body()).unwrap(),
                    ])
                    .spawn()
                    .unwrap()
            },
        )
        .await?;
    let binding = started.effect.binding;
    let ticket = started.effect.ticket;
    assert!(started.effect.value.wait_with_output()?.status.success());
    command(container, "SYSTEM FLUSH LOGS").await?;
    Ok(Dispatch {
        operation,
        binding,
        ticket,
        journal: Arc::new(Mutex::new(journal)),
        lab,
    })
}

fn pin(name: &str) -> Result<[u8; 32]> {
    let text = std::env::var(name)?;
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid independent native fixture pin".into());
    }
    Ok((0..32)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| "pin length")?)
}
