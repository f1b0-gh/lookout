//! Real isolated execution of the Task5 component, with an independent process oracle.
#![cfg(target_os = "linux")]
use lo_executor::{Descriptor, WorkerPackage};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::PathBuf};

struct Disk(PathBuf);
impl Drop for Disk {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn enrichment_component_executes_in_isolation_with_independent_process_counts() {
    use std::os::unix::fs::PermissionsExt;
    let disk = Disk(std::env::temp_dir().join(format!(
        "lo-enrichment-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&disk.0).unwrap();
    std::fs::set_permissions(&disk.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let fixture = PathBuf::from("tests/fixtures/enrichment");
    let artifact: Value =
        serde_json::from_slice(&std::fs::read(fixture.join("artifact.json")).unwrap()).unwrap();
    let descriptor: Descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let approved = artifact["pin"].as_str().unwrap();
    assert_eq!(descriptor.pin().unwrap(), approved);
    let launcher = disk.0.join("observe-worker.py");
    std::fs::copy(fixture.join("observe-worker.py"), &launcher).unwrap();
    std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o700)).unwrap();
    let log = disk.0.join("processes.jsonl");
    std::fs::write(
        disk.0.join("observer.json"),
        json!({"worker":env!("CARGO_BIN_EXE_lo-executor-worker"),"log":log}).to_string(),
    )
    .unwrap();
    let package =
        WorkerPackage::admit(&launcher, &fixture.join("components"), descriptor, approved).unwrap();
    let mut expected = Vec::new();
    let mut run = |action: &str, input: Value| {
        let input = input.to_string();
        expected.push((action.to_owned(), lo_executor::digest(input.as_bytes())));
        package.execute(action, input)
    };
    // Fixed truth table, independent of the component implementation. Cases
    // include a false incident with a true repetition signal.
    for (incident, repeated, risk, confidence, escalate) in [
        (false, false, 0, 10, false),
        (false, true, 0, 10, false),
        (true, false, 60, 70, true),
        (true, true, 90, 95, true),
    ] {
        let input = json!({"incident":incident,"repeated":repeated});
        for (action, field, expected) in [
            ("alert.risk", "risk", risk),
            ("alert.confidence", "confidence", confidence),
        ] {
            let actual: Value = serde_json::from_str(&run(action, input.clone()).unwrap()).unwrap();
            assert_eq!(actual, json!({(field):expected}));
        }
        let joined: Value = serde_json::from_str(
            &run("alert.join", json!({"risk":risk,"confidence":confidence})).unwrap(),
        )
        .unwrap();
        assert_eq!(joined, json!({"escalate":escalate}));
        let update: Value = serde_json::from_str(&run("case.update", joined).unwrap()).unwrap();
        assert_eq!(
            update,
            json!({"decision":if escalate {"escalate"} else {"observe"}})
        );
    }
    for (action, input) in [
        (
            "alert.risk",
            json!({"incident":true,"repeated":true,"raw_alert":"must-not-leak"}),
        ),
        (
            "alert.confidence",
            json!({"incident":true,"repeated":false,"credential":"must-not-leak"}),
        ),
        ("alert.join", json!({"risk":101,"confidence":95})),
        ("case.update", json!({"escalate":"true"})),
    ] {
        let failure = run(action, input).unwrap_err();
        assert!(!failure.contains("must-not-leak"));
    }
    // Host contract refusal must not start another worker.
    assert!(package.execute("case.delete", "{}".into()).is_err());
    assert!(package.execute("alert.risk", "x".repeat(8193)).is_err());
    let bytes = std::fs::read(&log).unwrap();
    let records: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let starts: Vec<_> = records
        .iter()
        .filter(|r| r["event"] == "spawned" && r["kind"] == "Execute")
        .collect();
    assert_eq!(starts.len(), 20);
    assert_eq!(starts.len(), expected.len());
    let pids: BTreeSet<_> = starts.iter().map(|r| r["pid"].as_u64().unwrap()).collect();
    assert_eq!(pids.len(), 20);
    for (record, (action, input)) in starts.iter().zip(expected) {
        assert_eq!(record["action"], action);
        assert_eq!(record["input_sha256"], input);
        assert_ne!(record["pid"], std::process::id());
        assert!(records.iter().any(|end| end["event"] == "exited"
            && end["pid"] == record["pid"]
            && end["exit_code"] == 0));
    }
    assert_eq!(
        records
            .iter()
            .filter(|r| r["event"] == "spawned" && r["kind"] == "Inspect")
            .count(),
        1
    );
    assert_eq!(records.len(), 42);
    assert!(!String::from_utf8(bytes).unwrap().contains("must-not-leak"));
}
