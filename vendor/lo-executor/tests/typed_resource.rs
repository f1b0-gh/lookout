use lo_executor::{
    digest,
    typed::{ToolRef, TypedDescriptor, TypedPackage, WorkerPackage},
};
use lo_mcp_wit::Binding;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};
use wasmtime::component::{types::ComponentItem, Component};

/// An otherwise valid typed proxy must not acquire an unreviewed resource
/// constructor, borrowed method or destructor through an extra import.
#[test]
fn resource_handle_import_is_refused_before_host_or_guest_execution() {
    let root = Path::new("tests/fixtures/typed-resource");
    let artifact: Value =
        serde_json::from_slice(&std::fs::read(root.join("artifact.json")).unwrap()).unwrap();
    let review = std::fs::read(root.join("binding.json")).unwrap();
    let binding = Binding::compile(&review).unwrap();
    let bytes = std::fs::read(root.join(format!(
        "components/{}.wasm",
        artifact["component"].as_str().unwrap()
    )))
    .unwrap();
    assert_eq!(artifact["component"], digest(&bytes));
    assert_eq!(artifact["binding"], binding.pin());

    // Independently establish that this is a valid executable component with
    // a real resource import, rather than rejection of corrupt fixture bytes.
    let engine = lo_executor::runtime::engine().unwrap();
    let component = Component::new(&engine, &bytes).unwrap();
    let component_type = component.component_type();
    let (_, imported) = component_type
        .imports(&engine)
        .find(|(name, _)| name.contains("/resource-host@"))
        .unwrap();
    let ComponentItem::ComponentInstance(interface) = imported.ty else {
        panic!("missing resource interface")
    };
    assert!(interface
        .exports(&engine)
        .any(|(name, item)| name == "ticket" && matches!(item.ty, ComponentItem::Resource(_))));
    let exports: Vec<_> = interface
        .exports(&engine)
        .map(|(name, _)| name.to_owned())
        .collect();
    assert!(exports.iter().any(|n| n == "ticket"));
    assert!(exports.iter().any(|n| n == "[constructor]ticket"));
    assert!(exports.iter().any(|n| n == "[method]ticket.read"));

    let reference = ToolRef {
        binding: binding.pin().into(),
        tool: "arithmetic.add".into(),
    };
    let descriptor = TypedDescriptor {
        format: 1,
        component: digest(&bytes),
        imports: BTreeMap::from([("upstream".into(), reference.clone())]),
        exports: BTreeMap::from([("proxy".into(), reference)]),
    };
    let pin = descriptor.pin().unwrap();
    assert_eq!(
        TypedPackage::admit(&bytes, descriptor.clone(), vec![binding.clone()], &pin)
            .err()
            .as_deref(),
        Some("unexpected_import")
    );

    let path = std::env::temp_dir().join(format!("lo-resource-refusal-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let catalog = Cleanup(path);
    std::fs::write(
        catalog.0.join(format!("{}.wasm", descriptor.component)),
        &bytes,
    )
    .unwrap();
    std::fs::write(
        catalog.0.join(format!("{}.binding.json", binding.pin())),
        review,
    )
    .unwrap();
    assert!(WorkerPackage::admit(
        Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &catalog.0,
        descriptor,
        &pin
    )
    .is_err());
}
