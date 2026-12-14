//! Verify the original analyst's SQL result, retained receipt, and actual TCP publication.
use super::{EnrolledLease, Result};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Prepare only the native binding before the branch moves. The signed HTTP
// test covers execution at the original head. This request spends its original
// proof on reading a retained, non-head snapshot and then publishing the rows.
async fn bind_head(
    lease: &EnrolledLease,
    config: &tokio_postgres::Config,
    target: &lookout_native::native_clickhouse::QueryTarget,
) -> Result<()> {
    let authority = lease.authority_evidence().await?;
    let (mut client, connection) = config.connect(tokio_postgres::NoTls).await?;
    let driver = tokio::spawn(connection);
    let tx = client.build_transaction().read_only(true).start().await?;
    tx.batch_execute(
        "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL ROLE team_dmz",
    )
    .await?;
    let pg = lookout_native::native_postgres::observe(&tx, "soc_api", "team_dmz").await?;
    let relation_kind = "SELECT relkind = 'f' FROM pg_catalog.pg_class \
                         WHERE oid = 'logs.events_ice_v'::regclass";
    let foreign = tx.query_one(relation_kind, &[]).await?.get(0);
    let prepared = lookout_native::native_clickhouse::prepare_query_target(
        &tx,
        &pg,
        &authority,
        Some(target),
        foreign,
        None,
        lease.work_deadline(),
    )
    .await?
    .ok_or("missing enrolled query target")?;
    lease.bind_snapshot(prepared.snapshot().ok_or("missing cold snapshot")?)?;
    tx.rollback().await?;
    drop(client);
    driver.await??;
    Ok(())
}

pub(super) async fn check(
    executor: &lookout_executor::Executor,
    lease: Arc<EnrolledLease>,
    body: &[u8],
    directory: &Path,
    config: &tokio_postgres::Config,
    target: &lookout_native::native_clickhouse::QueryTarget,
) -> Result<()> {
    let snapshot: i64 = std::env::var("LOOKOUT_COLD_SNAPSHOT")?.parse()?;
    let parent: i64 = std::env::var("LOOKOUT_COLD_PARENT")?.parse()?;
    let uri = std::env::var("LOOKOUT_COLD_TABLE_URI")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()?;
    bind_head(&lease, config, target).await?;
    assert_eq!(lease.snapshot_pin().unwrap().snapshot_id(), snapshot);
    let change = |required, updates| {
        let body = json!({"requirements":[{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":required}],"updates":updates});
        client
            .post(&uri)
            .bearer_auth("probe-token")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
    };
    // Reopen the original snapshot in the executor after the real REST commit.
    let move_head = json!([{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":parent}]);
    change(snapshot, move_head).await?.error_for_status()?;
    let completed = executor.execute(lease.clone(), body).await?;
    assert_eq!(
        completed.rows(),
        &[
            json!({"event_id":"1","owner":"alice"}),
            json!({"event_id":"2","owner":"alice"})
        ]
    );
    let receipt = completed.receipt().clone();
    assert_eq!(receipt["iceberg_snapshot"]["snapshot_id"], snapshot);
    assert_eq!(receipt["iceberg_snapshot"]["source"]["format_version"], 3);
    assert_eq!(receipt["request"]["owner"]["subject"], "alice");
    let bytes = serde_json::to_vec(completed.rows())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut socket = lookout_access::io::EnrolledSocket::new(stream, lease.clone());
    socket
        .write_all(&bytes)
        .await
        .map_err(|error| format!("retained snapshot socket write failed: {error}"))?;
    let mut received = vec![0; bytes.len()];
    peer.read_exact(&mut received).await?;
    assert_eq!(received, bytes);
    assert_eq!(lease.snapshot_pin().unwrap().snapshot_id(), snapshot);
    change(
        parent,
        json!([{"action":"remove-snapshots","snapshot-ids":[snapshot]}]),
    )
    .await?
    .error_for_status()?;
    let current: Value = serde_json::from_slice(
        &client
            .get(&uri)
            .bearer_auth("probe-token")
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?,
    )?;
    assert_eq!(current["metadata"]["current-snapshot-id"], parent);
    assert!(
        !current["metadata"]["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["snapshot-id"] == snapshot)
    );
    let denied = socket
        .write_all(&bytes)
        .await
        .expect_err("expired snapshot was delivered");
    assert_eq!(denied.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(lease.is_closed());
    let remaining = lease
        .work_deadline()
        .saturating_duration_since(tokio::time::Instant::now());
    assert!(!remaining.is_zero(), "lease expired before pin refusal");
    drop(socket);
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await?;
    assert!(extra.is_empty());
    std::fs::write(
        directory.join("cold-query.json"),
        serde_json::to_vec_pretty(
            &json!({"snapshot":snapshot,"new_head":parent,"read_after_head_change":completed.rows(),"rows":serde_json::from_slice::<Value>(&received)?,"withdrawn_bytes":extra.len(),"remaining_ms_after_refusal":remaining.as_millis(),"receipt":receipt}),
        )?,
    )?;
    Ok(())
}
