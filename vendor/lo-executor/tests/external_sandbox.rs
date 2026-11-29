//! The explicit outer-sandbox primitive still inspects exact pure components.
//! These process tests do not establish an OpenShell deployment's containment.
use serde_json::{json, Value};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

fn fixture() -> (PathBuf, Value) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/summary");
    let artifact: Value =
        serde_json::from_slice(&std::fs::read(root.join("artifact.json")).unwrap()).unwrap();
    let request = json!({
        "descriptor": artifact["descriptor"],
        "approved": artifact["pin"],
        "operation": {"kind":"Execute", "action":"alerts.review", "input":
            r#"{"alerts":[{"asset":"db","severity":"high"}],"inventory":{"devices":[{"asset_id":"db","business_critical":true}]}}"#}
    });
    (root.join("components"), request)
}

fn exchange(mode: &str, request: &[u8]) -> Output {
    let (directory, _) = fixture();
    let mut child = Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
        .env_clear()
        .arg(mode)
        .arg(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let write = child.stdin.take().unwrap().write_all(request);
    let output = child.wait_with_output().unwrap();
    if let Err(error) = write {
        // The unbound local launcher refuses before reading IPC. Depending on
        // scheduling, the writer can observe its closed pipe first. Preserve
        // strict writes for every external-entry request and every other error.
        assert_eq!(mode, "run");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("worker_parent_binding"));
    }
    output
}

#[test]
fn explicit_external_entry_executes_the_original_pinned_component() {
    let (_, request) = fixture();
    let output = exchange("compute-external", &serde_json::to_vec(&request).unwrap());
    assert!(output.status.success(), "{:?}", output);
    let value: Result<String, String> = serde_json::from_slice(&output.stdout).unwrap();
    let result: Value = serde_json::from_str(&value.unwrap()).unwrap();
    assert_eq!(result, json!({"high_priority":1,"matched_assets":1}));
}

#[test]
fn external_entry_refuses_a_different_approved_package() {
    let (_, mut request) = fixture();
    request["approved"] = json!("a".repeat(64));
    let output = exchange("compute-external", &serde_json::to_vec(&request).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("worker_request_binding"));
}

#[test]
fn external_entry_refuses_oversized_domain_input() {
    let (_, mut request) = fixture();
    request["operation"]["input"] = json!("x".repeat(8193));
    let output = exchange("compute-external", &serde_json::to_vec(&request).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn external_entry_preserves_component_errors_as_structured_results() {
    let (_, mut request) = fixture();
    request["operation"]["input"] = json!("{}");
    let output = exchange("compute-external", &serde_json::to_vec(&request).unwrap());
    assert!(output.status.success(), "{:?}", output);
    let result: Result<String, String> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result, Err("input_contract".into()));
}

#[test]
fn external_entry_does_not_accept_malformed_or_duplicate_request_fields() {
    for bytes in [b"{".as_slice(), br#"{"approved":"a","approved":"b"}"#] {
        let output = exchange("compute-external", bytes);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn a_local_worker_failure_does_not_select_external_execution() {
    let (_, request) = fixture();
    // The ordinary launcher requires the original live parent binding. Clearing
    // it must refuse; it must not execute through an unbound external primitive.
    let output = exchange("run", &serde_json::to_vec(&request).unwrap());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn both_profiles_reject_unapproved_imports_with_the_expected_abi() {
    use lo_executor::{digest, runtime::Profile, Descriptor, Package};
    let bytes = br#"(component
        (import "unapproved" (func))
        (core module $m
            (memory (export "memory") 1)
            (func (export "realloc") (param i32 i32 i32 i32) (result i32) unreachable)
            (func (export "f") (param i32 i32) (result i32) unreachable)
            (func (export "callback") (param i32 i32 i32) (result i32) unreachable))
        (core instance $i (instantiate $m))
        (func $f async (param "input" string) (result (result string (error string)))
            (canon lift (core func $i "f") async (callback (core func $i "callback"))
                (memory (core memory $i "memory")) (realloc (core func $i "realloc"))))
        (export "summarize" (func $f)))"#;
    let descriptor = Descriptor {
        format: 1,
        component: digest(bytes),
        actions: [("alerts.review".into(), "summarize".into())].into(),
    };
    wasmtime::component::Component::new(&lo_executor::runtime::engine().unwrap(), bytes).unwrap();
    for profile in [Profile::Local, Profile::OuterSandbox] {
        assert_eq!(
            Package::admit_with_profile(
                bytes,
                descriptor.clone(),
                &descriptor.pin().unwrap(),
                profile
            )
            .err()
            .as_deref(),
            Some("unexpected_import"),
        );
    }
}
