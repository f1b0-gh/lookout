//! Local, process-isolated LO protected custody and rendezvous qualification roles.
#![forbid(unsafe_code)]
mod bridge;
#[path = "../lo-hop/tests/wic_rendezvous_process/custody.rs"]
mod custody;
mod latency;
mod peers;
#[path = "../lo-hop/tests/wic_rendezvous_process/protection.rs"]
#[allow(
    dead_code,
    reason = "Only the shared custody pins and refusal codes are needed here."
)]
mod protection;
mod relay;
#[path = "../lo-hop/tests/wic_rendezvous_process/setup.rs"]
#[allow(
    dead_code,
    reason = "The single-pair fixture also exposes failure and restart helpers."
)]
mod setup;
#[path = "../lo-hop/tests/storage_support/status/read_only.rs"]
mod status;

use serde_json::{json, Value};
use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::timeout;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const ROLES: [&str; 4] = ["relay", "Y", "X1", "X2"];
const TENANTS: [&str; 2] = ["X1", "X2"];
const LIFETIME: Duration = Duration::from_secs(600);

fn write_json(path: impl AsRef<Path>, value: Value) {
    // Also called by the pinned upstream status fixture (infallible test callback).
    let path = path.as_ref();
    let mut file = lo_temp::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    file.write_all(&serde_json::to_vec(&value).unwrap())
        .unwrap();
    file.persist(path).unwrap();
}

fn read_json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

async fn wait_file(path: &Path) {
    while !path.exists() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "launched in a dedicated network namespace by network.py"]
async fn transport_role() -> Result<()> {
    let role = std::env::var("TRANSPORT_ROLE")?;
    if !ROLES.contains(&role.as_str()) {
        return Err("unknown transport role".into());
    }
    let dir = PathBuf::from(std::env::var("TRANSPORT_DIR")?);
    let custody = PathBuf::from(std::env::var("WIC_CUSTODY")?);
    let authority = PathBuf::from(std::env::var("CONSUMPTION_AUTHORITY")?);
    let pin: [u8; 32] = serde_json::from_str(&std::env::var("CONSUMPTION_PIN")?)?;
    let identity = custody::Identity::start(&custody, &role, authority, pin, None).await;
    let socket = custody.join("status.sock");
    let authority = status::Authority::start(&socket, identity.remote.history());
    write_json(
        dir.join("public.json"),
        json!({
            "source":identity.source, "aid":identity.workload.parent().0, "uri":identity.workload.uri(), "status":socket,
            "pid":std::process::id(), "netns":fs::read_link("/proc/self/ns/net")?, "consumption_pin":pin
        }),
    );
    timeout(LIFETIME, async {
        wait_file(&dir.join("pins.json")).await;
        let pins = read_json(dir.join("pins.json"));
        let result = if role == "relay" {
            relay::serve(&dir, &identity, &pins).await?
        } else {
            wait_file(&dir.join("address.json")).await;
            peers::serve(&dir, &role, &identity, &pins).await?
        };
        write_json(dir.join("result.json"), result);
        wait_file(&dir.join("stop")).await;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    })
    .await??;
    drop(authority);
    identity.close().await;
    Ok(())
}
