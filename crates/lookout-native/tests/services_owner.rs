//! Actual RustFS/catalog/proxy processes; this does not qualify an Iceberg query.
use lookout_native::native_clickhouse::{IcebergServices, LocalDocker, ServiceSpec};
use std::{path::PathBuf, time::Duration};
use tokio::time::Instant;
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}
#[tokio::test]
#[ignore = "requires owned local Docker service fixtures"]
async fn service_group_checks_configuration_and_closes_on_cancellation() {
    let root = PathBuf::from(std::env::var("LOOKOUT_SERVICE_TEST_ROOT").unwrap());
    assert!(root.starts_with("/tmp/lookout/"));
    let specs: Vec<ServiceSpec> = serde_json::from_slice(
        &std::fs::read(std::env::var("LOOKOUT_SERVICE_TEST_SPECS").unwrap()).unwrap(),
    )
    .unwrap();
    assert!(
        specs
            .iter()
            .all(|s| s.container.starts_with("lookout-services-"))
    );
    let host = LocalDocker::new("/usr/bin/docker".into(), "/run/docker.sock".into())
        .unwrap()
        .with_service_root(root.clone())
        .unwrap();
    let group = IcebergServices::connect(host.clone(), specs.clone(), deadline())
        .await
        .unwrap();
    let via_api = IcebergServices::connect(
        host.clone().with_engine_metadata().unwrap(),
        specs.clone(),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(group.identity()).unwrap(),
        serde_json::to_value(via_api.identity()).unwrap(),
        "transport changed a service identity or mounted configuration digest"
    );
    group.current(deadline()).await.unwrap();
    let cancelled = IcebergServices::connect(host.clone(), specs.clone(), deadline())
        .await
        .unwrap();
    let alias = cancelled.clone();
    drop(cancelled.current(deadline()));
    assert!(
        alias.current(deadline()).await.is_err(),
        "cancelled original group reopened"
    );
    let original = std::fs::read(root.join("catalog.yaml")).unwrap();
    let mut changed = original.clone();
    changed.extend_from_slice(b"# changed configuration\n");
    std::fs::write(root.join("catalog.yaml"), &changed).unwrap();
    let cli = group.current(deadline()).await;
    let api = via_api.current(deadline()).await;
    std::fs::write(root.join("catalog.yaml"), &original).unwrap();
    assert!(cli.is_err(), "CLI missed the changed mount");
    assert!(api.is_err(), "Engine API missed the changed mount");
    assert!(
        group.current(deadline()).await.is_err(),
        "restored bytes reopened refused original owner"
    );
    let fresh = IcebergServices::connect(host, specs, deadline())
        .await
        .unwrap();
    fresh.current(deadline()).await.unwrap();
    let identity = serde_json::to_string(fresh.identity()).unwrap();
    assert!(!identity.contains("socprobe-secret") && !identity.contains("probe-token"));
}
