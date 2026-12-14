//! A real subprocess and retained filesystem; authority admission belongs to the
//! host adapter, not to this broker protocol qualification.
use lo_executor::{digest, Descriptor};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    descriptor: Descriptor,
    pin: String,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "lo-broker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for dir in ["control", "artifacts", "incoming"] {
            fs::create_dir(root.join(dir)).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/summary");
        let artifact: Value =
            serde_json::from_slice(&fs::read(source.join("artifact.json")).unwrap()).unwrap();
        let descriptor: Descriptor =
            serde_json::from_value(artifact["descriptor"].clone()).unwrap();
        let fixture = Self {
            root,
            descriptor,
            pin: artifact["pin"].as_str().unwrap().into(),
        };
        fixture
            .call(json!({"kind":"initialize", "token":"d".repeat(64)}))
            .unwrap();
        let bytes = fs::read(
            source
                .join("components")
                .join(format!("{}.wasm", fixture.descriptor.component)),
        )
        .unwrap();
        let mut upload = fixture.command("broker-upload");
        upload.arg(&fixture.descriptor.component);
        fixture.invoke(upload, &bytes).unwrap();
        fixture
    }
    fn call(&self, operation: Value) -> Result<Value, String> {
        let request = serde_json::to_vec(&json!({"format":1,"operation":operation})).unwrap();
        self.raw(&request)
    }
    fn command(&self, mode: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
        command
            .env_clear()
            .arg(mode)
            .arg(self.root.join("control"))
            .arg(self.root.join("artifacts"))
            .arg(self.root.join("incoming"));
        command
    }
    fn raw(&self, request: &[u8]) -> Result<Value, String> {
        self.invoke(self.command("broker"), request)
    }
    fn invoke(&self, mut command: Command, request: &[u8]) -> Result<Value, String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(request);
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "broker transport failed: {:?}",
            output
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn stage(&self) -> Value {
        self.call(json!({"kind":"stage","descriptor":self.descriptor,"approved":self.pin}))
            .unwrap()
    }
    fn start(&self) -> Value {
        let input = r#"{"alerts":[{"asset":"db","severity":"high"}],"inventory":{"devices":[{"asset_id":"db","business_critical":true}]}}"#;
        json!({
            "request": {
                "worker":"worker", "deployment":"fixed-runtime", "incarnation":"a".repeat(64), "sequence":1,
                "binding": {
                    "task":"task", "invocation":"invocation", "attempt":1, "generation":1,
                    "package":self.pin, "action":"alerts.review", "input_digest":digest(input.as_bytes()),
                    "context_digest":"b".repeat(64), "not_after":4102444800_u64
                }
            },
            "input":input
        })
    }
    fn execute(&self, start: Value) -> Result<Value, String> {
        self.call(json!({"kind":"execute","start":start}))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn stage_inspect_execute_and_reopen_preserve_the_original_result() {
    let f = Fixture::new();
    assert_eq!(f.stage()["pin"], f.pin);
    assert_eq!(
        f.call(json!({"kind":"inspect","pin":f.pin})).unwrap()["pin"],
        f.pin
    );
    let start = f.start();
    let completed = f.execute(start.clone()).unwrap();
    assert_eq!(completed["record"]["phase"], "completed");
    assert_eq!(completed["record"]["request"], start["request"]);
    let result: Result<String, String> =
        serde_json::from_value(completed["record"]["result"].clone()).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&result.unwrap()).unwrap(),
        json!({"high_priority":1,"matched_assets":1})
    );
    // Every call starts a new broker process: this lookup requires retained state.
    let recovered = f.call(json!({"kind":"observe","request":start["request"],"request_digest":completed["record"]["request_digest"]})).unwrap();
    assert_eq!(recovered, completed);
    assert!(f.execute(start).is_err());
}

#[test]
fn changed_content_cannot_reuse_a_consumed_assignment() {
    let f = Fixture::new();
    f.stage();
    let original = f.start();
    let completed = f.execute(original.clone()).unwrap();
    let mut changed = original.clone();
    changed["input"] = json!("{}");
    changed["request"]["binding"]["input_digest"] = json!(digest(b"{}"));
    assert!(f.execute(changed).is_err());
    let observed = f.call(json!({"kind":"observe","request":original["request"],"request_digest":completed["record"]["request_digest"]})).unwrap();
    assert_eq!(observed, completed);
}

#[test]
fn a_new_package_pin_does_not_replace_an_old_accepted_version() {
    let f = Fixture::new();
    f.stage();
    let accepted = f.start();
    let mut newer = f.descriptor.clone();
    newer.actions = [("alerts.review-v2".into(), "summarize".into())].into();
    let pin = newer.pin().unwrap();
    f.call(json!({"kind":"stage","descriptor":newer,"approved":pin}))
        .unwrap();
    assert_eq!(
        f.execute(accepted).unwrap()["record"]["request"]["binding"]["package"],
        f.pin
    );
    assert_eq!(
        f.call(json!({"kind":"inspect","pin":pin})).unwrap()["pin"],
        pin
    );
}

#[test]
fn staging_refuses_substituted_bytes_and_preserves_installed_packages() {
    let f = Fixture::new();
    f.stage();
    fs::write(
        f.root
            .join("incoming")
            .join(format!("{}.wasm", f.descriptor.component)),
        b"substituted",
    )
    .unwrap();
    let mut newer = f.descriptor.clone();
    newer.actions = [("alerts.review-v2".into(), "summarize".into())].into();
    assert!(f
        .call(json!({"kind":"stage","approved":newer.pin().unwrap(),"descriptor":newer}))
        .is_err());
    assert_eq!(
        f.execute(f.start()).unwrap()["record"]["phase"],
        "completed"
    );
}

#[test]
fn expired_or_changed_input_is_not_executed() {
    let f = Fixture::new();
    f.stage();
    let mut expired = f.start();
    expired["request"]["binding"]["not_after"] = json!(1);
    assert!(f.execute(expired).is_err());
    let mut substituted = f.start();
    substituted["input"] = json!("{}");
    assert!(f.execute(substituted).is_err());
    assert_eq!(fs::read_dir(f.root.join("control")).unwrap().count(), 1);
}

#[test]
fn malformed_and_duplicate_envelopes_have_no_storage_effects() {
    let f = Fixture::new();
    for bytes in [
        br#"{"format":1,"format":1,"operation":{"kind":"inspect","pin":"x"}}"#.as_slice(),
        br#"{"format":1,"operation":{"kind":"stage","path":"/tmp/invented"}}"#,
        br#"{"format":2,"operation":{"kind":"inspect","pin":"x"}}"#,
        br#"{"format":1,"operation":{"kind":"inspect","pin":"x"},"extra":true}"#,
    ] {
        assert!(f.raw(bytes).is_err());
    }
    assert!(f.raw(&vec![b' '; 16385]).is_err());
    for dir in ["artifacts", "control"] {
        assert_eq!(
            fs::read_dir(f.root.join(dir)).unwrap().count(),
            usize::from(dir == "control")
        );
    }
}

#[cfg(unix)]
#[test]
fn incoming_symlinks_and_partial_packages_are_never_installed() {
    let f = Fixture::new();
    let incoming = f
        .root
        .join("incoming")
        .join(format!("{}.wasm", f.descriptor.component));
    let actual = f.root.join("original.wasm");
    fs::rename(&incoming, &actual).unwrap();
    std::os::unix::fs::symlink(&actual, &incoming).unwrap();
    assert!(f
        .call(json!({"kind":"stage","descriptor":f.descriptor,"approved":f.pin}))
        .is_err());
    assert!(!f.root.join("artifacts").join(&f.pin).exists());
    let partial = f.root.join("artifacts").join(".partial-interrupted");
    fs::create_dir(&partial).unwrap();
    fs::copy(&actual, partial.join("component.wasm")).unwrap();
    assert!(f.call(json!({"kind":"inspect","pin":f.pin})).is_err());
    fs::remove_file(&incoming).unwrap();
    fs::rename(&actual, &incoming).unwrap();
    f.stage();
    assert_eq!(
        f.execute(f.start()).unwrap()["record"]["phase"],
        "completed"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires bubblewrap user namespaces; enforces real tmpfs hard caps"]
fn qualified_disk_exhaustion_preserves_packages_and_dispatch_history() {
    let status = Command::new("python3")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/broker_disk.py"))
        .arg(env!("CARGO_BIN_EXE_lo-executor-worker"))
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn sealing_preserves_results_and_permanently_refuses_new_mutations() {
    let f = Fixture::new();
    let token = "d".repeat(64);
    let initialized = f.call(json!({"kind":"initialize","token":token})).unwrap();
    assert_eq!(initialized, json!({"token":token,"accepting":true}));
    f.stage();
    let start = f.start();
    let completed = f.execute(start.clone()).unwrap();
    let sealed = f.call(json!({"kind":"seal","token":token})).unwrap();
    assert_eq!(sealed, json!({"token":token,"accepting":false}));
    assert_eq!(
        f.call(json!({"kind":"initialize","token":token})).unwrap(),
        sealed
    );
    assert_eq!(
        f.call(json!({"kind":"seal","token":token})).unwrap(),
        sealed
    );
    assert_eq!(
        f.call(json!({"kind":"inspect","pin":f.pin})).unwrap()["pin"],
        f.pin
    );
    assert_eq!(f.call(json!({"kind":"observe","request":start["request"],"request_digest":completed["record"]["request_digest"]})).unwrap(),completed);
    let mut next = start;
    next["request"]["sequence"] = json!(2);
    assert_eq!(f.execute(next).unwrap_err(), "broker_sealed");
    assert_eq!(
        f.call(json!({"kind":"stage","descriptor":f.descriptor,"approved":f.pin}))
            .unwrap_err(),
        "broker_sealed"
    );
}

#[test]
fn sealing_refuses_an_active_writer_without_waiting_or_creating_a_false_barrier() {
    let f = Fixture::new();
    let token = "e".repeat(64);
    f.call(json!({"kind":"initialize","token":token})).unwrap();
    let active = fs::File::open(f.root.join("control")).unwrap();
    rustix::fs::flock(&active, rustix::fs::FlockOperation::NonBlockingLockShared).unwrap();
    assert_eq!(
        f.call(json!({"kind":"seal","token":token})).unwrap_err(),
        "broker_busy"
    );
    assert!(f.root.join("control/.lifecycle/open").is_dir());
    drop(active);
    assert_eq!(
        f.call(json!({"kind":"seal","token":token})).unwrap()["accepting"],
        false
    );
}

#[test]
fn initialization_never_reopens_partial_lifecycle_or_migrates_occupied_control() {
    let f = Fixture::new();
    let lifecycle = f.root.join("control/.lifecycle");
    fs::remove_dir(lifecycle.join("open")).unwrap();
    assert_eq!(
        f.call(json!({"kind":"initialize", "token":"a".repeat(64)}))
            .unwrap()["accepting"],
        false
    );
    assert_eq!(f.execute(f.start()).unwrap_err(), "broker_sealed");
    fs::remove_dir(&lifecycle).unwrap();
    fs::create_dir(f.root.join("control/incomplete-original-dispatch")).unwrap();
    assert_eq!(
        f.call(json!({"kind":"initialize", "token":"a".repeat(64)}))
            .unwrap_err(),
        "broker_initialization_nonempty"
    );
    assert!(!lifecycle.exists());
    assert_eq!(f.execute(f.start()).unwrap_err(), "broker_uninitialized");
}

#[test]
fn seal_refuses_substituted_marker_and_malformed_token() {
    let f = Fixture::new();
    assert_eq!(
        f.call(json!({"kind":"seal", "token":"not-a-token"}))
            .unwrap_err(),
        "broker_lifecycle_token"
    );
    let marker = f.root.join("control/.lifecycle/open");
    fs::remove_dir(&marker).unwrap();
    std::os::unix::fs::symlink(f.root.join("incoming"), &marker).unwrap();
    assert!(f
        .call(json!({"kind":"seal", "token":"a".repeat(64)}))
        .is_err());
    assert!(f
        .call(json!({"kind":"initialize", "token":"a".repeat(64)}))
        .is_err());
    assert!(marker.symlink_metadata().unwrap().is_symlink());
}

#[test]
fn sandbox_adapter_observes_only_the_original_execute_without_replay() {
    let f = Fixture::new();
    f.stage();
    let original = json!({"format":1,"operation":{"kind":"execute","start":f.start()}});
    let bytes = serde_json::to_vec(&original).unwrap();
    let completed = f.invoke(f.command("sandbox-execute"), &bytes).unwrap();
    let observed = f.invoke(f.command("sandbox-observe"), &bytes).unwrap();
    assert_eq!(completed, observed);
    assert!(f.invoke(f.command("sandbox-execute"), &bytes).is_err());
    for request in [
        json!({"format":1,"operation":{"kind":"initialize","token":"e".repeat(64)}}),
        json!({"format":1,"operation":{"kind":"stage","descriptor":f.descriptor,"approved":f.pin}}),
        json!({"format":1,"operation":{"kind":"seal","token":"e".repeat(64)}}),
        json!({"format":1,"operation":{"kind":"observe","request":f.start()["request"],"request_digest":"f".repeat(64)}}),
    ] {
        assert!(f
            .invoke(
                f.command("sandbox-observe"),
                &serde_json::to_vec(&request).unwrap()
            )
            .is_err());
    }
    let mut changed = original;
    changed["operation"]["start"]["input"] = json!("substituted input");
    assert!(f
        .invoke(
            f.command("sandbox-observe"),
            &serde_json::to_vec(&changed).unwrap()
        )
        .is_err());
    assert_eq!(
        f.invoke(f.command("sandbox-observe"), &bytes).unwrap(),
        completed
    );
    assert!(f.root.join("control/.lifecycle/open").is_dir());
}

#[test]
fn sandbox_control_is_versioned_and_sealing_does_not_reopen_work() {
    let f = Fixture::new();
    let control = |value: Value| -> std::process::Output {
        let mut child = f
            .command("sandbox-control")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&value).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let reply = |input: Value| -> Value {
        let out = control(input);
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert_eq!(
        reply(json!({"format":1,"action":"probe"})),
        json!({"format":1,"protocol":"ladyshell-worker-v1"})
    );
    for input in [
        json!({"format":2,"action":"probe"}),
        json!({"format":1,"action":"probe","extra":true}),
        json!({"format":1,"action":"execute"}),
        json!({"format":1,"action":"seal","token":"A".repeat(64)}),
    ] {
        assert!(!control(input).status.success());
    }
    f.stage();
    let original = json!({"format":1,"operation":{"kind":"execute","start":f.start()}});
    let bytes = serde_json::to_vec(&original).unwrap();
    let completed = f.invoke(f.command("sandbox-execute"), &bytes).unwrap();
    let token = "a".repeat(64);
    assert_eq!(
        reply(json!({"format":1,"action":"seal","token":token})),
        json!({"format":1,"token":token,"accepting":false})
    );
    assert_eq!(
        reply(json!({"format":1,"action":"initialize","token":token}))["accepting"],
        false
    );
    assert_eq!(
        f.invoke(f.command("sandbox-observe"), &bytes).unwrap(),
        completed
    );
    let content = b"new sealed intake";
    let mut upload = f.command("sandbox-upload");
    upload.arg(digest(content));
    assert!(f.invoke(upload, content).is_err());
    assert!(!f.root.join("control/.lifecycle/open").exists());
}
