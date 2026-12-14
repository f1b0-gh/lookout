//! Explicit artifact-pair qualification; no deployment or rolling-HA claim.
#![cfg(target_os = "linux")]
use lo_executor::{
    digest,
    typed::{ToolRef, TypedDescriptor, WorkerPackage},
};
use lo_mcp_wit::{Binding, CallOutcome, ToolResult};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf};

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires two explicitly pinned, distinct executor artifacts"]
fn qualified_runtime_pair_retains_typed_contract_and_outcome() {
    let paths: Vec<PathBuf> = ["LO_RUNTIME_PAIR_A", "LO_RUNTIME_PAIR_B"]
        .into_iter()
        .map(|name| {
            std::env::var_os(name)
                .expect("explicit runtime artifact required")
                .into()
        })
        .collect();
    let hashes: Vec<_> = paths
        .iter()
        .map(|path| digest(&std::fs::read(path).unwrap()))
        .collect();
    assert_ne!(hashes[0], hashes[1], "distinct runtime artifacts required");
    let review = include_bytes!("fixtures/typed/binding.json");
    let artifact: Value =
        serde_json::from_slice(include_bytes!("fixtures/typed/artifact.json")).unwrap();
    let binding = Binding::compile(review).unwrap();
    assert_eq!(artifact["binding"], binding.pin());
    let component = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/typed/components")
            .join(format!("{}.wasm", artifact["component"].as_str().unwrap())),
    )
    .unwrap();
    assert_eq!(digest(&component), artifact["component"]);
    let descriptor = TypedDescriptor {
        format: 1,
        component: digest(&component),
        imports: BTreeMap::new(),
        exports: BTreeMap::from([(
            "arithmetic.add".into(),
            ToolRef {
                binding: binding.pin().into(),
                tool: "arithmetic.add".into(),
            },
        )]),
    };
    let pin = descriptor.pin().unwrap();
    let directory = Directory(std::env::temp_dir().join(format!(
            "lo-runtime-pair-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    std::fs::create_dir(&directory.0).unwrap();
    std::fs::write(
        directory.0.join(format!("{}.wasm", descriptor.component)),
        &component,
    )
    .unwrap();
    std::fs::write(
        directory.0.join(format!("{}.binding.json", binding.pin())),
        review,
    )
    .unwrap();
    for (path, expected_hash) in paths.iter().zip(hashes) {
        let package = WorkerPackage::admit(path, &directory.0, descriptor.clone(), &pin).unwrap();
        assert_eq!(package.pin(), pin);
        assert_eq!(
            package
                .execute("arithmetic.add", br#"{"left":17,"right":25,"kind":0}"#)
                .unwrap(),
            CallOutcome::Complete(ToolResult {
                content: vec!["computed".into()],
                structured: Some(json!(42))
            })
        );
        assert_eq!(digest(&std::fs::read(path).unwrap()), expected_hash);
    }
}
