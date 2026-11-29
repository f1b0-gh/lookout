use super::*;
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

const CRASH: &str = "LO_TEST_BROKER_DISPATCH_CRASH_ROOT";
pub(super) fn after_dispatch() {
    if std::env::var_os(CRASH).is_some() {
        // Abrupt death after the real fsync barrier, before computation/result
        // publication. No timing dependency on a guest's pending implementation.
        std::process::exit(73);
    }
}
struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn broker(root: &Path) -> Broker {
    Broker::open(
        &root.join("control"),
        &root.join("artifacts"),
        &root.join("incoming"),
    )
    .unwrap()
}
fn original(pin: &str) -> launch::Start {
    serde_json::from_value(json!({"request": {
        "worker":"worker", "deployment":"fixed", "incarnation":"a".repeat(64), "sequence":1,
        "binding":{"task":"task", "invocation":"invocation", "attempt":1, "generation":1,
            "package":pin, "action":"alerts.review", "input_digest":crate::digest(b"{}"),
            "context_digest":"b".repeat(64), "not_after":4102444800_u64}}, "input":"{}"}))
    .unwrap()
}

#[test]
fn process_death_after_synced_dispatch_keeps_original_identity_occupied() {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/summary");
    let artifact: Value =
        serde_json::from_slice(&fs::read(source.join("artifact.json")).unwrap()).unwrap();
    let descriptor: Descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let pin = artifact["pin"].as_str().unwrap();
    let start = original(pin);
    if let Some(root) = std::env::var_os(CRASH) {
        let _ = broker(Path::new(&root)).execute(start);
        panic!("dispatch crash point was not reached");
    }
    let root = Root(std::env::temp_dir().join(format!("lo-broker-barrier-{}", std::process::id())));
    fs::create_dir(&root.0).unwrap();
    for name in ["control", "artifacts", "incoming"] {
        fs::create_dir(root.0.join(name)).unwrap();
    }
    let file = format!("{}.wasm", descriptor.component);
    fs::copy(
        source.join("components").join(&file),
        root.0.join("incoming").join(file),
    )
    .unwrap();
    broker(&root.0).lifecycle("d".repeat(64), false).unwrap();
    broker(&root.0).stage(descriptor, pin.into()).unwrap();
    let status = Command::new(std::env::current_exe().unwrap()).args(["--exact",
        "broker::store::tests::process_death_after_synced_dispatch_keeps_original_identity_occupied"])
        .env(CRASH, &root.0).status().unwrap();
    assert_eq!(status.code(), Some(73));
    let reopened = broker(&root.0);
    let digest = request_digest(&start).unwrap();
    assert_eq!(
        reopened.observe(&start.request, &digest).unwrap(),
        Record::Uncertain {
            request: start.request.clone(),
            request_digest: digest.clone(),
        }
    );
    assert!(reopened.execute(start.clone()).is_err());
    // Process death releases the writer lock but never its dispatch occupancy.
    reopened.lifecycle("e".repeat(64), true).unwrap();
    assert_eq!(
        reopened.observe(&start.request, &digest).unwrap(),
        Record::Uncertain {
            request: start.request,
            request_digest: digest,
        }
    );
}

#[test]
fn one_broker_cannot_upgrade_another_live_mutation_guard() {
    let root = Root(std::env::temp_dir().join(format!("lo-broker-lock-{}", std::process::id())));
    fs::create_dir(&root.0).unwrap();
    for name in ["control", "artifacts", "incoming"] {
        fs::create_dir(root.0.join(name)).unwrap();
    }
    let broker = broker(&root.0);
    broker.lifecycle("a".repeat(64), false).unwrap();
    let first = broker.mutation_guard().unwrap();
    let second = broker.mutation_guard().unwrap();
    assert_eq!(
        broker.lifecycle("b".repeat(64), true).unwrap_err(),
        "broker_busy"
    );
    drop(first);
    assert_eq!(
        broker.lifecycle("b".repeat(64), true).unwrap_err(),
        "broker_busy"
    );
    drop(second);
    assert!(matches!(
        broker.lifecycle("b".repeat(64), true).unwrap(),
        Reply::Lifecycle {
            accepting: false,
            ..
        }
    ));
}
