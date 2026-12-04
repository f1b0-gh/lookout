//! Same signed controller as the table fixture, operating on the real Iceberg policy.
use super::*;
use lookout_native::iceberg_catalog::CatalogReader;
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};
use tokio::time::Instant;

#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare(
    host: ch::LocalDocker,
    material: Arc<native::Fixture>,
    clock: Arc<Clock>,
    config: tokio_postgres::Config,
    container: &str,
    directory: &Path,
    release: bool,
) -> Result<Option<Arc<ch::ClickHouseParticipant>>> {
    if !release {
        crate::restart::save_material(directory, &material)?;
    }
    let deadline = || Instant::now() + Duration::from_secs(3);
    let host = host
        .with_engine_metadata()?
        .with_service_root(std::env::var("LOOKOUT_COLD_SERVICE_ROOT")?.into())?;
    let services = ch::IcebergServices::connect(
        host.clone(),
        serde_json::from_str(&std::env::var("LOOKOUT_COLD_SERVICES")?)?,
        deadline(),
    )
    .await
    .map_err(|e| format!("cold native service bootstrap: {e}"))?;
    let process = ch::ProcessObserver::connect(
        host,
        container,
        ch::ProcessEngine::Antalya,
        std::env::var("LOOKOUT_NATIVE_TEST_ADDRESS")?.parse()?,
    )
    .await?;
    let reader = CatalogReader::local_fixture(services.catalog_endpoint(), "probe-token")?;
    let (mut client, conn) = config.connect(NoTls).await?;
    let driver = tokio::spawn(conn);
    let tx = client.build_transaction().read_only(true).start().await?;
    tx.batch_execute(
        "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL ROLE team_dmz",
    )
    .await?;
    let pg = native_postgres::observe(&tx, "soc_api", "team_dmz").await?;
    let origin = ch::observe(&tx, &pg, "team_dmz").await?;
    let graph = ch::observe_iceberg_graph(
        &tx,
        &pg,
        &origin,
        &reader,
        services.storage_endpoint(),
        deadline(),
    )
    .await?;
    let policy_id = command(
        container,
        "SELECT toString(id) FROM system.row_policies WHERE database='ice' AND table='logs.events_cold' AND short_name='cap'",
    ).await?;
    let plan = Sha256::digest(serde_json::to_vec(&(
        directory,
        process.identity(),
        services.identity(),
        graph.digest()?,
        &policy_id,
    ))?)
    .into();
    let source = ch::IcebergSource::new(graph, services, reader.configuration())?;
    if release {
        let original = ch::retained::Original::from_document(
            &std::fs::read(std::env::var("LOOKOUT_NATIVE_ORIGINAL_FILE")?)?,
            pin("LOOKOUT_NATIVE_ORIGINAL_SHA256")?,
        )?;
        let journal = ManagedJournal::open(
            Path::new(&std::env::var("LOOKOUT_NATIVE_ORIGINAL_JOURNAL")?),
            "native-remote",
        )?;
        let source = original.observe_participant(
            config,
            ch::ObservedSource::Iceberg(Box::new(source)),
            process,
            Arc::new(Mutex::new(journal)),
        )?;
        let artifact = lookout_native::control_plan::qualification::Artifact::read(
            Path::new(&std::env::var("LOOKOUT_NATIVE_QUALIFICATION_FILE")?),
            pin("LOOKOUT_NATIVE_QUALIFICATION_SHA256")?,
        )?;
        tx.rollback().await?;
        drop(client);
        driver.await??;
        return Ok(Some(Arc::new(source.with_qualification(&artifact)?)));
    }
    let sql =
        "ALTER ROW POLICY cap ON ice.`logs.events_cold` USING host_group='dmz' AND tier='cold'";
    let Dispatch {
        operation,
        binding,
        ticket,
        journal,
        lab,
    } = dispatch(plan, sql, directory, container, material, clock).await?;
    let expected = ch::ExpectedAdoption {
        query_id: operation.id(),
        query: sql,
        command_user: "default",
        target: ch::PolicyTarget::IcebergCold,
        policy: "cap",
        policy_id: &policy_id,
        role: "team_dmz",
        select_filter: "(host_group = 'dmz') AND (tier = 'cold')",
    };
    let connect = || {
        ch::ClickHouseParticipant::connect_iceberg(
            config.clone(),
            &expected,
            source.clone(),
            process.clone(),
            journal.clone(),
            operation.clone(),
            &binding,
        )
    };
    assert!(connect().is_err());
    let evidence = ch::observe_iceberg_evidence(&tx, &pg, &expected, &source, &process)
        .await
        .map_err(|e| format!("original signed cold adoption evidence: {e}"))?;
    let terminal = evidence.terminal_digest(&operation)?;
    journal
        .lock()
        .unwrap()
        .complete(&ticket, Terminal::Applied, terminal)?;
    let path = directory.join("original.json");
    let original = json!({"version":1,"operation":{"plan":plan,"generation":2,"tenant":"tenant-a","audience":"https://control.example","method":"POST","target":"https://participant.example/remote","direction":"apply","command":sql,"control_domain":"native-remote","expected_revision":0},"adoption":{"target":"iceberg_cold","command_user":"default","policy":"cap","policy_id":policy_id,"role":"team_dmz","select_filter":expected.select_filter}});
    let bytes = serde_json::to_vec(&original)?;
    std::fs::write(&path, &bytes)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let participant =
        connect().map_err(|e| format!("reopen original applied cold participant: {e}"))?;
    assert!(participant.capabilities().is_err());
    let requirement = participant.requirement("remote");
    let fence = participant.fence()?;
    assert!(journal.try_lock().is_err());
    let observed = fence
        .current()
        .map_err(|e| format!("original cold participant fence: {e}"))?;
    assert_eq!(observed.target, requirement.target);
    drop(fence);
    let candidate = participant.qualification_candidate()?.descriptor()?;
    command(
        container,
        "CREATE ROW POLICY unexpected ON logs.events_ice_v USING true TO team_dmz",
    )
    .await?;
    assert!(participant.fence()?.current().is_err());
    command(container, "DROP ROW POLICY unexpected ON logs.events_ice_v").await?;
    assert!(participant.fence()?.current().is_err());
    assert_eq!(connect()?.fence()?.current()?.target, requirement.target);
    let record = json!({"candidate":candidate,"requirement":requirement,"observed":observed,"terminal_digest":terminal,
        "original_configuration":{"path":path,"sha256":format!("{:x}",Sha256::digest(bytes))},"original_journal":directory,
        "writer_excluded_while_fenced":true,"unknown_original_refused":true,"unqualified_release_refused":true,
        "policy_drift_refused":true,"restoration_did_not_revive_owner":true});
    std::fs::write(
        directory.join("native-participant-evidence.json"),
        serde_json::to_vec_pretty(&record)?,
    )?;
    tx.rollback().await?;
    drop(client);
    driver.await??;
    lab.store.close().await?;
    Ok(None)
}
