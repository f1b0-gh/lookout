//! Isolated test process: pending imports retain native stores and host values.
use lo_executor::typed::{Host, HostFuture, ToolRef, TypedDescriptor, TypedPackage};
use lo_mcp_wit::{Binding, CallOutcome};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

struct PendingHost {
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    blocked: AtomicBool,
}
impl Host for PendingHost {
    fn call<'a>(&'a self, _: &'a str, _: &'a ToolRef, _: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            let _ = self.entered.send(());
            if self.blocked.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Ok(CallOutcome::Unknown)
        })
    }
}

#[test]
fn pending_imports_keep_execution_admission_until_store_drop() {
    let bytes = include_bytes!("fixtures/typed-import/components/1cbde1d48e53bdefdae5d75b41bc3c54fc37981da522d81573f9e56a24bd71fd.wasm");
    let binding = Binding::compile(include_bytes!("fixtures/typed-import/binding.json")).unwrap();
    let reference = ToolRef {
        binding: binding.pin().into(),
        tool: "arithmetic.add".into(),
    };
    let descriptor = TypedDescriptor {
        format: 1,
        component: lo_executor::digest(bytes),
        imports: BTreeMap::from([("upstream".into(), reference.clone())]),
        exports: BTreeMap::from([("proxy".into(), reference)]),
    };
    let pin = descriptor.pin().unwrap();
    let package = Arc::new(TypedPackage::admit(bytes, descriptor, vec![binding], &pin).unwrap());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (entered, mut wait) = tokio::sync::mpsc::unbounded_channel();
        let host = Arc::new(PendingHost {
            entered,
            blocked: AtomicBool::new(true),
        });
        let mut calls = Vec::new();
        let input = br#"{"kind":0,"left":17,"right":25}"#;
        for _ in 0..16 {
            let package = package.clone();
            let host = host.clone();
            calls.push(tokio::spawn(async move {
                package.execute_with_host("proxy", input, host).await
            }));
            tokio::time::timeout(std::time::Duration::from_secs(3), wait.recv())
                .await
                .unwrap()
                .unwrap();
        }
        let extra = package
            .execute_with_host("proxy", input, host.clone())
            .await;
        for call in &calls {
            call.abort();
        }
        for call in calls {
            let _ = call.await;
        }
        assert_eq!(extra, Err("native_execution_capacity".into()));
        host.blocked.store(false, Ordering::SeqCst);
        assert_eq!(
            package
                .execute_with_host("proxy", input, host)
                .await
                .unwrap(),
            CallOutcome::Unknown
        );
    });
}
