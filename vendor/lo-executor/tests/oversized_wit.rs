//! Large replies must release their execution slot even when WIT validation fails.
use lo_executor::{
    digest,
    typed::{ToolRef, TypedDescriptor, TypedPackage},
};
use lo_mcp_wit::{Binding, CallOutcome};
use std::collections::BTreeMap;

#[test]
fn oversized_lifted_replies_refuse_and_return_execution_capacity() {
    let artifact: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/typed/oversized-artifact.json")).unwrap();
    let review = include_bytes!("fixtures/typed/binding.json");
    let binding = Binding::compile(review).unwrap();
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
    let pin = descriptor.pin().unwrap();
    let package =
        TypedPackage::admit(&bytes, descriptor.clone(), vec![binding.clone()], &pin).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let large = br#"{"left":17,"right":25,"kind":0}"#;
    let small = br#"{"left":17,"right":25,"kind":1}"#;
    // More refusals than the 16-slot quota: a rejected lifted value must drop
    // together with its Store before the next execution can acquire its slot.
    for _ in 0..20 {
        assert_eq!(
            runtime.block_on(package.execute("arithmetic.add", large)),
            Err("typed_output_contract".into())
        );
    }
    assert!(matches!(
        runtime
            .block_on(package.execute("arithmetic.add", small))
            .unwrap(),
        CallOutcome::ToolError(_)
    ));

    #[cfg(target_os = "linux")]
    {
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let path = std::env::temp_dir().join(format!("lo-large-wit-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let directory = Directory(path);
        std::fs::write(
            directory.0.join(format!("{}.wasm", descriptor.component)),
            bytes,
        )
        .unwrap();
        std::fs::write(
            directory.0.join(format!("{}.binding.json", binding.pin())),
            review,
        )
        .unwrap();
        let worker = lo_executor::typed::WorkerPackage::admit(
            std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            &directory.0,
            descriptor,
            &pin,
        )
        .unwrap();
        assert_eq!(
            worker.execute("arithmetic.add", large),
            Err("typed_output_contract".into())
        );
        assert!(matches!(
            worker.execute("arithmetic.add", small).unwrap(),
            CallOutcome::ToolError(_)
        ));
    }
}
