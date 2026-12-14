use lo_executor::{
    digest,
    typed::{ToolRef, TypedDescriptor, TypedPackage},
};
use lo_mcp_wit::{Binding, CallOutcome, ToolResult};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const REVIEW: &[u8] = include_bytes!("fixtures/typed/binding.json");
fn fixture() -> (Vec<u8>, Binding, TypedDescriptor) {
    let artifact: Value =
        serde_json::from_slice(include_bytes!("fixtures/typed/artifact.json")).unwrap();
    let binding = Binding::compile(REVIEW).unwrap();
    assert_eq!(artifact["binding"], binding.pin());
    let bytes = std::fs::read(format!(
        "tests/fixtures/typed/components/{}.wasm",
        artifact["component"].as_str().unwrap()
    ))
    .unwrap();
    let descriptor = TypedDescriptor {
        format: 1,
        component: digest(&bytes),
        imports: BTreeMap::new(),
        exports: BTreeMap::from([(
            "arithmetic.add".into(),
            ToolRef {
                binding: binding.pin().into(),
                tool: "arithmetic.add".into(),
            },
        )]),
    };
    (bytes, binding, descriptor)
}

#[test]
fn real_async_typed_export_keeps_structured_data_and_error_categories() {
    let (bytes, binding, descriptor) = fixture();
    let package = TypedPackage::admit(
        &bytes,
        descriptor.clone(),
        vec![binding],
        &descriptor.pin().unwrap(),
    )
    .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let call = |kind| {
        json!({"left":17,"right":25,"kind":kind})
            .to_string()
            .into_bytes()
    };
    assert_eq!(
        runtime
            .block_on(package.execute("arithmetic.add", &call(0)))
            .unwrap(),
        CallOutcome::Complete(ToolResult {
            content: vec!["computed".into()],
            structured: Some(json!(42))
        })
    );
    assert_eq!(
        runtime
            .block_on(package.execute("arithmetic.add", &call(1)))
            .unwrap(),
        CallOutcome::ToolError(ToolResult {
            content: vec!["tool failed".into()],
            structured: Some(json!(0))
        })
    );
    assert_eq!(
        runtime
            .block_on(package.execute("arithmetic.add", &call(2)))
            .unwrap(),
        CallOutcome::ProtocolError {
            code: -32602,
            message: "bad call".into()
        }
    );
    assert!(matches!(
        runtime
            .block_on(package.execute("arithmetic.add", &call(3)))
            .unwrap(),
        CallOutcome::Trap(_)
    ));
    for (kind, expected) in [
        (4, CallOutcome::Cancelled),
        (5, CallOutcome::Unknown),
        (6, CallOutcome::UnsupportedResult),
    ] {
        assert_eq!(
            runtime
                .block_on(package.execute("arithmetic.add", &call(kind)))
                .unwrap(),
            expected
        );
    }
    assert!(runtime
        .block_on(package.execute("unknown", &call(0)))
        .is_err());
    assert!(
        runtime
            .block_on(package.execute(
                "arithmetic.add",
                br#"{"left":1.00000000000000001,"right":2,"kind":0}"#
            ))
            .is_err(),
        "typed execution rounded a non-integral JSON argument"
    );
    assert!(runtime
        .block_on(package.execute(
            "arithmetic.add",
            br#"{"left":1,"right":2,"kind":0,"endpoint":"guest"}"#
        ))
        .is_err());
    assert!(
        runtime
            .block_on(package.execute("arithmetic.add", br#"{"left":1000,"right":1,"kind":0}"#))
            .is_err(),
        "component signature does not enforce output bounds"
    );
}

#[test]
fn component_mapping_and_action_substitutions_cannot_reuse_approval() {
    let (bytes, binding, descriptor) = fixture();
    let approved = descriptor.pin().unwrap();
    assert!(TypedPackage::admit(&bytes, descriptor.clone(), vec![], &approved).is_err());
    let mut declared_import = descriptor.clone();
    declared_import.imports.insert(
        "upstream".into(),
        descriptor.exports["arithmetic.add"].clone(),
    );
    let import_approval = declared_import.pin().unwrap();
    assert_eq!(
        TypedPackage::admit(
            &bytes,
            declared_import,
            vec![binding.clone()],
            &import_approval
        )
        .err()
        .as_deref(),
        Some("typed_import_set")
    );
    assert!(TypedPackage::admit(
        b"changed",
        descriptor.clone(),
        vec![binding.clone()],
        &approved
    )
    .is_err());
    let mut changed = descriptor.clone();
    changed
        .exports
        .insert("alias".into(), changed.exports["arithmetic.add"].clone());
    assert!(
        changed.pin().is_err(),
        "same interface cannot have two action aliases"
    );
    let mut changed = descriptor.clone();
    let tool = changed.exports.remove("arithmetic.add").unwrap();
    changed.exports.insert("other.action".into(), tool);
    assert_ne!(changed.pin().unwrap(), approved);
    assert!(TypedPackage::admit(&bytes, changed, vec![binding.clone()], &approved).is_err());
    let mut review: Value = serde_json::from_slice(REVIEW).unwrap();
    review["revision"] = json!("review-2");
    let replacement = Binding::compile(&serde_json::to_vec(&review).unwrap()).unwrap();
    assert!(TypedPackage::admit(
        &bytes,
        descriptor.clone(),
        vec![replacement.clone()],
        &approved
    )
    .is_err());
    let mut changed = descriptor.clone();
    changed.exports.get_mut("arithmetic.add").unwrap().binding = replacement.pin().into();
    let new_approval = changed.pin().unwrap();
    assert!(
        TypedPackage::admit(&bytes, changed, vec![replacement], &new_approval).is_err(),
        "new mapping approval cannot relabel actual old interface"
    );
    assert!(TypedPackage::admit(
        &bytes,
        descriptor.clone(),
        vec![binding.clone(), binding],
        &approved
    )
    .is_err());
}

#[test]
fn matching_digests_cannot_hide_a_wrong_actual_interface() {
    let (_, binding, mut descriptor) = fixture();
    let locator = binding.tools()[0].locator();
    let wrong = format!(
        r#"(component
      (core module $m (func (export "f")))
      (core instance $i (instantiate $m))
      (func $f (canon lift (core func $i "f")))
      (instance $exports (export "invoke" (func $f)))
      (export "{locator}" (instance $exports)))"#
    );
    descriptor.component = digest(wrong.as_bytes());
    let approved = descriptor.pin().unwrap();
    assert!(TypedPackage::admit(wrong.as_bytes(), descriptor, vec![binding], &approved).is_err());
}

#[test]
fn all_named_types_cannot_disguise_a_synchronous_invoke() {
    let (_, binding, mut descriptor) = fixture();
    let locator = binding.tools()[0].locator();
    let wat = format!(
        r#"(component
      (type $kind u64) (type $left s64) (type $right s64)
      (type $input (record (field "v-kind" $kind) (field "v-left" $left) (field "v-right" $right)))
      (type $output s64)
      (type $texts (list string))
      (type $optional (option $output))
      (type $protocol (record (field "code" s64) (field "message" string)))
      (type $tool (record (field "content" $texts) (field "structured" $optional)))
      (type $response (record (field "content" $texts) (field "structured" $output)))
      (type $error (variant (case "protocol" $protocol) (case "tool" $tool) (case "trap" string) (case "cancelled") (case "unknown") (case "unsupported-result")))
      (type $result (result $response (error $error)))
      (core module $m
        (memory (export "memory") 1)
        (func (export "f") (param i64 i64 i64) (result i32) i32.const 0))
      (core instance $i (instantiate $m))
      (func $f (param "arguments" $input) (result $result)
        (canon lift (core func $i "f") (memory (core memory $i "memory"))))
      (instance $exports
        (export "v-input-field-v-kind" (type $kind))
        (export "v-input-field-v-left" (type $left))
        (export "v-input-field-v-right" (type $right))
        (export "v-input" (type $input))
        (export "v-output" (type $output))
        (export "protocol-failure" (type $protocol))
        (export "tool-failure" (type $tool))
        (export "response" (type $response))
        (export "bridge-error" (type $error))
        (export "invoke" (func $f)))
      (export "{locator}" (instance $exports)))"#
    );
    // Require a real valid component, so a parser error cannot satisfy refusal.
    let engine = lo_executor::runtime::engine().unwrap();
    wasmtime::component::Component::new(&engine, &wat).unwrap();
    descriptor.component = digest(wat.as_bytes());
    let result = TypedPackage::admit(
        wat.as_bytes(),
        descriptor.clone(),
        vec![binding],
        &descriptor.pin().unwrap(),
    );
    assert_eq!(result.err().as_deref(), Some("typed_interface_contract"));
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_typed_worker_runs_fresh_processes_and_rechecks_installed_files() {
    use std::os::unix::fs::PermissionsExt;
    let (bytes, binding, descriptor) = fixture();
    let directory = std::env::temp_dir().join(format!("lo-typed-worker-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let catalog = directory.join("components");
    std::fs::create_dir(&catalog).unwrap();
    let component = catalog.join(format!("{}.wasm", descriptor.component));
    let mapping = catalog.join(format!("{}.binding.json", binding.pin()));
    std::fs::write(&component, &bytes).unwrap();
    std::fs::write(&mapping, REVIEW).unwrap();
    let log = directory.join("processes");
    let wrapper = directory.join("worker");
    let quote = |p: &std::path::Path| format!("'{}'", p.to_str().unwrap().replace('\'', "'\\''"));
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\necho \"$$ $1\" >> {}\nexec {} \"$@\"\n",
            quote(&log),
            quote(std::path::Path::new(env!(
                "CARGO_BIN_EXE_lo-executor-worker"
            )))
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let worker = lo_executor::typed::WorkerPackage::admit(
        &wrapper,
        &catalog,
        descriptor.clone(),
        &descriptor.pin().unwrap(),
    )
    .unwrap();
    let input = br#"{"left":17,"right":25,"kind":0}"#;
    assert_eq!(
        worker.execute("arithmetic.add", input).unwrap(),
        CallOutcome::Complete(ToolResult {
            content: vec!["computed".into()],
            structured: Some(json!(42))
        })
    );
    let observed = std::fs::read_to_string(&log).unwrap();
    let processes: Vec<_> = observed.lines().collect();
    assert_eq!(processes.len(), 2);
    assert!(processes.iter().all(|p| p.ends_with(" run-typed")));
    assert_ne!(
        processes[0].split_whitespace().next(),
        processes[1].split_whitespace().next()
    );
    assert!(worker.execute("other.action", input).is_err());
    assert!(worker
        .execute("arithmetic.add", br#"{"left":1001,"right":0,"kind":0}"#)
        .is_err());
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        observed,
        "invalid input started a worker"
    );
    std::fs::write(&component, b"substituted component").unwrap();
    assert!(worker.execute("arithmetic.add", input).is_err());
    std::fs::write(&component, &bytes).unwrap();
    let mut replacement: Value = serde_json::from_slice(REVIEW).unwrap();
    replacement["revision"] = json!("changed");
    std::fs::write(&mapping, serde_json::to_vec(&replacement).unwrap()).unwrap();
    assert!(worker.execute("arithmetic.add", input).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}
