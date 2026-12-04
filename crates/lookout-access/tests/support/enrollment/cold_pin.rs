//! Exercise the real enrolled guard against the loss of its private catalog pin.
use super::super::Result;
use lookout_access::EnrolledLease;
use lookout_native::iceberg_catalog::{CatalogReader, SnapshotObserver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn withdraw_before_output(lease: EnrolledLease) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let reader = CatalogReader::local_fixture(listener.local_addr()?, "test-reader")?;
    let server = tokio::spawn(async move {
        let doc =
            include_str!("../../../../lookout-native/tests/fixtures/iceberg-catalog-before.json");
        while let Ok((mut connection, _)) = listener.accept().await {
            let mut request = [0; 4096];
            if connection.read(&mut request).await.is_err() {
                break;
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{doc}",
                doc.len()
            );
            if connection.write_all(response.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let deadline = lease.work_deadline();
    let pin = reader.observe(deadline).await?.select(None)?;
    let observer = SnapshotObserver::connect(reader.configuration(), pin, deadline)?;
    lease.bind_snapshot(observer)?;
    lease.publish(|guard| guard.check()).await?;
    server.abort();
    let _ = server.await;
    let mut delivered = false;
    assert!(
        lease
            .publish(|_| {
                delivered = true;
                Ok(())
            })
            .await
            .is_err()
    );
    assert!(!delivered, "lost catalog pin reached publication");
    assert!(lease.is_closed());
    Ok(())
}
