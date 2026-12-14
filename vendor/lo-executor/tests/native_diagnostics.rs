#![cfg(target_os = "linux")]
use lo_executor::{
    digest,
    launch::Binding,
    native::{Descriptor, WorkerPackage},
    native_journal::Journal,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_stderr_failure_overflow_and_restart_preserve_bounded_evidence() {
    let base = PathBuf::from(std::env::var_os("LO_NATIVE_JOURNAL_TEST_ROOT").unwrap());
    let cgroup = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").unwrap());
    for (name, script, overflow) in [
        (
            "failure",
            "printf 'native failure details' >&2; exit 7",
            false,
        ),
        ("overflow", "head -c 70000 /dev/zero >&2; printf '{}'", true),
    ] {
        let root = base.join(format!("diagnostics-{name}-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let descriptor = Descriptor {
            format: 1,
            executable: digest(&std::fs::read("/bin/sh").unwrap()),
            actions: BTreeMap::from([("compute".into(), vec!["-c".into(), script.into()])]),
        };
        let pin = descriptor.pin().unwrap();
        let package = WorkerPackage::admit(
            Path::new("/bin/sh"),
            Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            &cgroup,
            descriptor,
            &pin,
        )
        .unwrap();
        let mut journal = Journal::open(&root, "agent", "deployment", 2).unwrap();
        let binding = Binding {
            task: name.into(),
            invocation: name.into(),
            attempt: 1,
            generation: 1,
            package: pin,
            action: "compute".into(),
            input_digest: digest(b"{}"),
            context_digest: "b".repeat(64),
            resource_profile: None,
            not_after: u64::MAX / 1000,
        };
        let request = journal.prepare(binding, "{}".into()).unwrap().request;
        let terminal = journal
            .execute(&request, &package, &cgroup, |_| {})
            .unwrap();
        assert!(terminal.closed && terminal.cleaned);
        let value = serde_json::to_value(&terminal).unwrap();
        let logs = &value["diagnostics"];
        assert_eq!(logs["sealed"], true);
        assert_eq!(logs["eof"], true);
        let hex = logs["hex"].as_str().unwrap();
        if overflow {
            assert_eq!(hex.len(), 65536 * 2);
            assert_eq!(logs["dropped_bytes"], 70000 - 65536);
        } else {
            assert!(terminal.result.as_ref().unwrap().is_err());
            assert_eq!(hex, "6e6174697665206661696c7572652064657461696c73");
        }
        drop(journal);
        let journal = Journal::open(&root, "agent", "deployment", 2).unwrap();
        assert_eq!(journal.status(&request).unwrap(), terminal);
    }
}
