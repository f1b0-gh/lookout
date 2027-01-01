//! Exercise the real enrolled guard against the loss of its private catalog pin.
use super::super::Result;
use lookout_access::EnrolledLease;
use lookout_native::iceberg_catalog::{CatalogReader, SnapshotObserver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn withdraw_before_output(lease: EnrolledLease) -> Result<()> {
    // SnapshotObserver waits synchronously for a catalog reply. A mock on
    // the same executor can be queued behind the very check it must answer.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let reader = CatalogReader::local_fixture(listener.local_addr()?, "test-reader")?;
    let (shutdown, stop) = tokio::sync::oneshot::channel();
    let server = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?
            .block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                tokio::select! {
                    _ = stop => Ok(()),
                    result = serve(listener) => result,
                }
            })
    });
    let deadline = lease.work_deadline();
    let pin = reader.observe(deadline).await?.select(None)?;
    let observer = SnapshotObserver::connect(reader.configuration(), pin, deadline)?;
    lease.bind_snapshot(observer)?;
    lease.authority_evidence().await?;
    let _ = shutdown.send(());
    server.await??;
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

async fn serve(listener: tokio::net::TcpListener) -> std::io::Result<()> {
    let doc = include_str!("../../../../lookout-native/tests/fixtures/iceberg-catalog-before.json");
    loop {
        let (mut connection, _) = listener.accept().await?;
        let mut request = [0; 4096];
        connection.read(&mut request).await?;
        let response = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{doc}",
            doc.len()
        );
        connection.write_all(response.as_bytes()).await?;
    }
}
