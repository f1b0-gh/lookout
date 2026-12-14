//! Run synthetic configuration in a fresh process: never mutate shared test env.
use lo_executor::typed::{Host, HostFuture, ToolRef, TypedDescriptor, WorkerPackage};
use lo_mcp_wit::{CallOutcome, ToolResult};
use lookout_generation::{Column, GenerationInput};
use lookout_generation_component::{Payload, Prepared, prepare};
use std::{path::PathBuf, process::Command, sync::Mutex, time::Duration};

#[test]
fn provider_configuration_never_enters_real_worker_or_typed_exchange() {
    use std::os::unix::fs::PermissionsExt;
    let run = std::env::temp_dir().join(format!("secret-isolation-{}", std::process::id()));
    assert!(run.starts_with("/tmp/lookout"));
    std::fs::create_dir(&run).unwrap();
    let metadata = std::fs::symlink_metadata(&run).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert!(!metadata.file_type().is_symlink());
    assert_eq!(
        metadata.uid(),
        std::fs::metadata("/proc/self").unwrap().uid()
    );
    let worker = std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_lookout-generation-worker")));
    let marker = run.join("worker-env-checked");
    let wrapper = run.join("worker-wrapper.py");
    let script = format!(
        "#!/usr/bin/python3\nimport os, sys\nfrom pathlib import Path\nif any(key.startswith('LOOKOUT_GENERATION_') for key in os.environ):\n    raise SystemExit(42)\nPath({}).write_text('provider configuration absent\\n')\nos.execv({}, [{}] + sys.argv[1:])\n",
        serde_json::to_string(marker.to_str().unwrap()).unwrap(),
        serde_json::to_string(worker.to_str().unwrap()).unwrap(),
        serde_json::to_string(worker.to_str().unwrap()).unwrap()
    );
    std::fs::write(&wrapper, script).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_records_real_typed_exchange",
            "--nocapture",
        ])
        .env("LOOKOUT_GENERATION_SECRET_PROBE", "1")
        .env("LOOKOUT_GENERATION_WORKER", &wrapper)
        .env("LOOKOUT_GENERATION_API_KEY", "synthetic-key-never-disclose")
        .env("LOOKOUT_GENERATION_MODEL", "synthetic-model-never-disclose")
        .env("LOOKOUT_GENERATION_REASONING_EFFORT", "none")
        .env(
            "LOOKOUT_GENERATION_ENDPOINT",
            "https://synthetic-provider.invalid/private",
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated child test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        marker.exists(),
        "real worker wrapper must verify environment"
    );
    std::fs::remove_dir_all(&run).unwrap();
    let combined = [output.stdout, output.stderr].concat();
    for forbidden in [
        "synthetic-key-never-disclose",
        "synthetic-model-never-disclose",
        "synthetic-provider.invalid",
    ] {
        assert!(
            !String::from_utf8_lossy(&combined).contains(forbidden),
            "provider configuration leaked to output"
        );
    }
}
struct RecordingHost {
    expected: Prepared,
    captured: Mutex<Vec<Vec<u8>>>,
}
impl Host for RecordingHost {
    fn call<'a>(&'a self, slot: &'a str, _tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            assert_eq!(slot, "provider");
            let payload: Payload = serde_json::from_slice(input).unwrap();
            let prepared: Prepared = serde_json::from_str(&payload.payload).unwrap();
            assert_eq!(prepared, self.expected);
            self.captured.lock().unwrap().push(input.to_vec());
            Ok(CallOutcome::Complete(ToolResult {
                content: vec![],
                structured: Some(serde_json::Value::String(
                    r#"{"kind":"candidate","sql":"SELECT COUNT(*) FROM logs","assumptions":[]}"#
                        .into(),
                )),
            }))
        })
    }
}
#[test]
fn child_records_real_typed_exchange() {
    if std::env::var("LOOKOUT_GENERATION_SECRET_PROBE").as_deref() != Ok("1") {
        return;
    }
    let directory = PathBuf::from(
        std::env::var_os("LOOKOUT_GENERATION_TEST_ARTIFACT_DIRECTORY")
            .expect("built artifacts required"),
    );
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.join("artifact.json")).unwrap()).unwrap();
    let descriptor: TypedDescriptor =
        serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let worker = PathBuf::from(std::env::var("LOOKOUT_GENERATION_WORKER").unwrap());
    let package = WorkerPackage::admit(
        &worker,
        &directory.join("components"),
        descriptor,
        artifact["pin"].as_str().unwrap(),
    )
    .unwrap()
    .with_host_timeout(Duration::from_secs(8))
    .unwrap();
    let input = GenerationInput {
        context: Default::default(),
        question: "count logs".into(),
        from: "2026-11-14T00:00:00Z".into(),
        to: "2026-11-15T00:00:00Z".into(),
        reference_time: "2026-11-14T12:00:00Z".into(),
        columns: vec![Column {
            name: "ts".into(),
            data_type: "timestamp".into(),
            description: "UTC event time".into(),
        }],
    };
    let host = RecordingHost {
        expected: prepare(input.clone()).unwrap(),
        captured: Mutex::new(vec![]),
    };
    let wire = serde_json::to_vec(&Payload {
        payload: serde_json::to_string(&input).unwrap(),
    })
    .unwrap();
    let outcome = package.execute_with_host("generate", &wire, &host).unwrap();
    assert!(matches!(outcome, CallOutcome::Complete(_)));
    let captured = host.captured.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let output = serde_json::to_vec(&outcome).unwrap();
    for name in [
        "LOOKOUT_GENERATION_API_KEY",
        "LOOKOUT_GENERATION_MODEL",
        "LOOKOUT_GENERATION_ENDPOINT",
    ] {
        let secret = std::env::var(name).unwrap();
        for bytes in [&captured[0], &output, &wire] {
            assert!(
                !String::from_utf8_lossy(bytes).contains(&secret),
                "provider configuration crossed typed boundary"
            );
        }
    }
}
