//! Opt-in measurement in its own process: package slots are process-wide.
use lo_executor::typed::{ToolRef, TypedDescriptor, TypedPackage};
use lo_mcp_wit::Binding;
use std::{collections::BTreeMap, sync::Arc, time::Instant};

fn fixture() -> (&'static [u8], Binding, TypedDescriptor) {
    let bytes = include_bytes!("fixtures/typed/components/65d209210480254645b3b0b408fb62efec9907d9acdf5ccb16505feece164980.wasm");
    let binding = Binding::compile(include_bytes!("fixtures/typed/binding.json")).unwrap();
    let descriptor = TypedDescriptor {
        format: 1,
        component: lo_executor::digest(bytes),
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
fn memory(phase: &str) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status
            .lines()
            .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
        {
            eprintln!("{phase} {line}");
        }
    }
}

#[test]
#[ignore = "explicit compilation/reuse measurement; run alone with --ignored --nocapture"]
fn measure_readmission_against_explicit_shared_package_ownership() {
    let (bytes, binding, descriptor) = fixture();
    let approved = descriptor.pin().unwrap();
    let admit = || TypedPackage::admit(bytes, descriptor.clone(), vec![binding.clone()], &approved);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let execute = |package: &TypedPackage| {
        runtime
            .block_on(package.execute("arithmetic.add", br#"{"left":17,"right":25,"kind":0}"#))
            .unwrap()
    };
    let warm = admit().unwrap();
    let expected = execute(&warm);
    drop(warm);
    memory("warm_dropped");
    let start = Instant::now();
    for _ in 0..20 {
        std::hint::black_box(admit().unwrap());
    }
    let compilation = start.elapsed();
    memory("readmissions_dropped");
    let package = Arc::new(admit().unwrap());
    let weak = Arc::downgrade(&package);
    let start = Instant::now();
    for _ in 0..10000 {
        std::hint::black_box(package.clone());
    }
    let reuse = start.elapsed();
    let readers: Vec<_> = (0..1024).map(|_| package.clone()).collect();
    assert!(readers.iter().all(|reader| Arc::ptr_eq(reader, &package)));
    assert_eq!(execute(&readers[0]), expected);
    assert_eq!(execute(&readers[1023]), expected);
    eprintln!("component_bytes={} readmit_20_us={} arc_clone_drop_10000_us={} unique_packages_with_1024_readers=1", bytes.len(), compilation.as_micros(), reuse.as_micros());
    memory("one_package_1024_readers");
    let other: Vec<_> = (0..31).map(|_| admit().unwrap()).collect();
    assert!(matches!(admit(), Err(error) if error == "native_package_capacity"));
    memory("32_unique_packages");
    let last_reader = readers[0].clone();
    drop(package);
    drop(readers);
    assert!(weak.upgrade().is_some());
    assert!(matches!(admit(), Err(error) if error == "native_package_capacity"));
    drop(last_reader);
    assert!(weak.upgrade().is_none());
    let replacement = admit().unwrap();
    assert_eq!(execute(&replacement), expected);
    drop(replacement);
    drop(other);
    memory("all_packages_dropped");
}
