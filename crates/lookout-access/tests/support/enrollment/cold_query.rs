//! Verify the original analyst's SQL result, retained receipt, and actual TCP publication.
use super::{EnrolledLease, Result};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn check(
    executor: &lookout_executor::Executor,
    lease: Arc<EnrolledLease>,
    body: &[u8],
    directory: &Path,
) -> Result<()> {
    let snapshot: i64 = std::env::var("LOOKOUT_COLD_SNAPSHOT")?.parse()?;
    let parent: i64 = std::env::var("LOOKOUT_COLD_PARENT")?.parse()?;
    let uri = std::env::var("LOOKOUT_COLD_TABLE_URI")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()?;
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
    let change = |required, updates| {
        let body = json!({"requirements":[{"type":"assert-ref-snapshot-id","ref":"main","snapshot-id":required}],"updates":updates});
        client
            .post(&uri)
            .bearer_auth("probe-token")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
    };
    // Move the branch while retaining the original snapshot, then send already-executed rows.
    let move_head = json!([{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":parent}]);
    change(snapshot, move_head).await?.error_for_status()?;
    let replay = executor.execute(lease.clone(), body).await?;
    assert_eq!(replay.rows(), completed.rows());
    assert_eq!(
        replay.receipt()["iceberg_snapshot"],
        receipt["iceberg_snapshot"]
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let mut socket = lookout_access::io::EnrolledSocket::new(stream, lease.clone());
    socket.write_all(&bytes).await?;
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
    assert!(
        tokio::time::Instant::now() < lease.work_deadline(),
        "lease expired before pin refusal"
    );
    drop(socket);
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await?;
    assert!(extra.is_empty());
    std::fs::write(
        directory.join("cold-query.json"),
        serde_json::to_vec_pretty(
            &json!({"snapshot":snapshot,"new_head":parent,"read_after_head_change":replay.rows(),"rows":serde_json::from_slice::<Value>(&received)?,"withdrawn_bytes":extra.len(),"receipt":receipt}),
        )?,
    )?;
    Ok(())
}
