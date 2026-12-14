//! A separate process deliberately exhausts the native package budget.
use lo_executor::{package::Descriptor, Package};
use std::collections::BTreeMap;

#[test]
fn retained_packages_bound_native_compilation_and_release_on_drop() {
    let bytes = include_bytes!("fixtures/summary/components/0dc67c2ca509b1f3308d6e63defca8278ca173461247bd5dff0242d57939b50c.wasm");
    let descriptor = Descriptor {
        format: 1,
        component: lo_executor::digest(bytes),
        actions: BTreeMap::from([("alerts.review".into(), "summarize".into())]),
    };
    let pin = descriptor.pin().unwrap();
    let mut packages = Vec::new();
    let mut refusal = None;
    for _ in 0..33 {
        match Package::admit(bytes, descriptor.clone(), &pin) {
            Ok(package) => packages.push(package),
            Err(error) => {
                refusal = Some(error);
                break;
            }
        }
    }
    let admitted = packages.len();
    drop(packages);
    assert_eq!(refusal.as_deref(), Some("native_package_capacity"));
    assert_eq!(admitted, 32);
    assert!(Package::admit(bytes, descriptor, &pin).is_ok());
}
