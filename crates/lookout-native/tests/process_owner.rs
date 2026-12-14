use lookout_native::native_clickhouse::{LocalDocker, ProcessEngine, ProcessObserver};
use std::{net::IpAddr, path::PathBuf, time::Duration};

async fn docker(arguments: &[&str]) {
    let status = tokio::process::Command::new("/usr/bin/docker")
        .args(["--host", "unix:///run/docker.sock"])
        .args(arguments)
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
#[ignore = "requires the owned local Docker/Antalya fixture"]
async fn rust_process_owner_detects_restart_and_cannot_reopen() {
    let container = std::env::var("ANTALYA_TEST_CONTAINER").unwrap();
    assert!(container.starts_with("antalya-rs-"));
    let address: IpAddr = std::env::var("LOOKOUT_NATIVE_TEST_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    let host = LocalDocker::new(
        PathBuf::from("/usr/bin/docker"),
        PathBuf::from("/run/docker.sock"),
    )
    .unwrap();
    let owner = ProcessObserver::connect(host.clone(), &container, ProcessEngine::Antalya, address)
        .await
        .unwrap();
    let cancelled =
        ProcessObserver::connect(host.clone(), &container, ProcessEngine::Antalya, address)
            .await
            .unwrap();
    let alias = cancelled.clone();
    drop(cancelled.current());
    assert!(
        alias.current().await.is_err(),
        "a cancelled observation reopened through a clone"
    );
    let unchanged_until_restart =
        ProcessObserver::connect(host.clone(), &container, ProcessEngine::Antalya, address)
            .await
            .unwrap();
    let before = serde_json::to_value(owner.identity()).unwrap();
    assert_eq!(
        serde_json::to_value(owner.current().await.unwrap()).unwrap(),
        before
    );
    assert!(before["identity"]["process"]["host_pid"].as_u64().unwrap() > 0);
    assert!(
        before["identity"]["process"]["namespace_pid"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        before["identity"]["process"]["start_ticks"]
            .as_u64()
            .unwrap()
            > 0
    );
    docker(&["stop", "--time", "2", &container]).await;
    assert!(owner.current().await.is_err());
    docker(&["start", &container]).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let restarted = loop {
        if let Ok(current) =
            ProcessObserver::connect(host.clone(), &container, ProcessEngine::Antalya, address)
                .await
        {
            break current;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "owned server did not restart"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let after = serde_json::to_value(restarted.identity()).unwrap();
    assert_eq!(
        before["id"], after["id"],
        "test must keep the same Docker container"
    );
    assert_ne!(before["identity"], after["identity"]);
    assert!(
        owner.current().await.is_err(),
        "a refused source owner reopened"
    );
    assert!(
        unchanged_until_restart.current().await.is_err(),
        "container ID hid a process restart"
    );
    restarted.current().await.unwrap();
}
