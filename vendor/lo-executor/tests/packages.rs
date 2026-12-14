use lo_executor::{digest, Descriptor, Package};
use std::collections::BTreeMap;

fn descriptor(bytes: &[u8]) -> Descriptor {
    Descriptor {
        format: 1,
        component: digest(bytes),
        actions: BTreeMap::from([("alerts.review".into(), "summarize".into())]),
    }
}
#[test]
fn rejects_substitution_and_missing_exports() {
    let bytes = b"(component)";
    let spec = descriptor(bytes);
    let pin = spec.pin().unwrap();
    assert!(Package::admit(b"changed", spec.clone(), &pin).is_err());
    assert!(Package::admit(bytes, spec, &pin).is_err());
}
#[test]
fn action_map_is_part_of_the_admitted_digest() {
    let mut spec = descriptor(b"(component)");
    let original = spec.pin().unwrap();
    spec.actions.insert("alerts.review".into(), "delete".into());
    assert_ne!(spec.pin().unwrap(), original);
    assert!(Package::admit(b"(component)", spec, &original).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn computed_append_source_executes_only_its_minimized_input() {
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/append-check");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.join("artifact.json")).unwrap()).unwrap();
    let descriptor: Descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let package = lo_executor::WorkerPackage::admit(
        std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &fixture.join("components"),
        descriptor,
        artifact["pin"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        package
            .execute("append", r#"{"text":"committed"}"#.into())
            .unwrap(),
        "{}"
    );
    for input in [
        r#"{"text":"substituted"}"#,
        r#"{"text":"committed","unapproved":"field"}"#,
        "{}",
    ] {
        assert_eq!(
            package.execute("append", input.into()).unwrap_err(),
            "unexpected_minimized_input"
        );
    }
}

#[test]
fn real_wasip3_transform_matches_independent_reference() {
    let (directory, spec, pin) = summary_fixture();
    let bytes = std::fs::read(directory.join(format!("{}.wasm", spec.component))).unwrap();
    let package = Package::admit(&bytes, spec, &pin).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for seed in lo_sim::campaign_seeds() {
        let mut rng = lo_sim::Rng::new(seed);
        let count = 1 + rng.below(8);
        let mut expected = 0;
        let mut alerts = Vec::new();
        let mut devices = Vec::new();
        for n in 0..count {
            let high = rng.below(2) == 0;
            let critical = rng.below(2) == 0;
            expected += u64::from(high && critical);
            alerts.push(serde_json::json!({"asset":format!("a{n}"),"severity":if high {"high"} else {"low"}}));
            devices
                .push(serde_json::json!({"asset_id":format!("a{n}"),"business_critical":critical}));
        }
        let input =
            serde_json::json!({"alerts":alerts,"inventory":{"devices":devices}}).to_string();
        let actual = runtime
            .block_on(package.execute("alerts.review", input))
            .unwrap();
        let actual: serde_json::Value = serde_json::from_str(&actual).unwrap();
        assert_eq!(actual["high_priority"], expected, "seed {seed}");
        assert_eq!(actual["matched_assets"], count, "seed {seed}");
    }
    assert!(runtime
        .block_on(package.execute("unknown", "{}".into()))
        .is_err());
    assert!(runtime
        .block_on(package.execute("alerts.review", "x".repeat(8193)))
        .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_worker_executes_pinned_artifact_and_refuses_replacement() {
    let (source, spec, pin) = summary_fixture();
    let temporary =
        std::env::temp_dir().join(format!("lo-executor-package-{}", std::process::id()));
    std::fs::create_dir(&temporary).unwrap();
    let directory = temporary.as_path();
    let name = format!("{}.wasm", spec.component);
    std::fs::copy(source.join(&name), directory.join(&name)).unwrap();
    let package = lo_executor::WorkerPackage::admit(
        std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        directory,
        spec.clone(),
        &pin,
    )
    .unwrap();
    let input = serde_json::json!({"alerts":[{"asset":"a","severity":"high"}],"inventory":{"devices":[{"asset_id":"a","business_critical":true}]}}).to_string();
    let actual = package.execute("alerts.review", input).unwrap();
    let actual: serde_json::Value = serde_json::from_str(&actual).unwrap();
    assert_eq!(actual["high_priority"], 1);
    std::fs::write(directory.join(&name), b"substituted bytes").unwrap();
    assert!(package.execute("alerts.review", "{}".into()).is_err());
    std::fs::remove_file(directory.join(&name)).unwrap();
    std::os::unix::fs::symlink(
        source.canonicalize().unwrap().join(&name),
        directory.join(&name),
    )
    .unwrap();
    assert!(package.execute("alerts.review", "{}".into()).is_err());
    std::fs::remove_file(directory.join(&name)).unwrap();
    std::fs::remove_dir(directory).unwrap();
    assert!(package.execute("alerts.delete", "{}".into()).is_err());
    assert!(package.execute("alerts.review", "x".repeat(8193)).is_err());
}

#[test]
fn rejects_sync_abi_and_extra_imports() {
    let bytes = br#"(component
        (core module $m (func (export "f")))
        (core instance $i (instantiate $m))
        (func $f (canon lift (core func $i "f")))
        (export "summarize" (func $f)))"#;
    let spec = descriptor(bytes);
    assert!(Package::admit(bytes, spec.clone(), &spec.pin().unwrap()).is_err());
    let mut spec = descriptor(bytes);
    spec.actions
        .insert("alerts.delete".into(), "summarize".into());
    assert!(
        spec.pin().is_err(),
        "aliases require an explicitly reviewed distinct contract"
    );
}

#[cfg(unix)]
#[test]
fn worker_deadline_covers_pipes_retained_after_parent_exit() {
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "sleep 6 & exit 0"]);
    let start = std::time::Instant::now();
    let result = lo_executor::process::run_command(command, b"", 128);
    assert!(result.is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}

fn summary_fixture() -> (std::path::PathBuf, Descriptor, String) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/summary");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("artifact.json")).unwrap()).unwrap();
    (
        root.join("components"),
        serde_json::from_value(artifact["descriptor"].clone()).unwrap(),
        artifact["pin"].as_str().unwrap().into(),
    )
}
