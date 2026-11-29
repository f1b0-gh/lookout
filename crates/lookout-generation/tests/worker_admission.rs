//! Exercise the real pinned component and isolated worker, including startup delay.
#![cfg(target_os = "linux")]
use lo_executor::typed::{TypedDescriptor, WorkerPackage};
use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};

fn artifacts() -> (PathBuf, TypedDescriptor, String) {
    let directory =
        PathBuf::from(std::env::var_os("LOOKOUT_GENERATION_TEST_ARTIFACT_DIRECTORY").unwrap());
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.join("artifact.json")).unwrap()).unwrap();
    (
        directory.join("components"),
        serde_json::from_value(artifact["descriptor"].clone()).unwrap(),
        artifact["pin"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn configured_inspection_allows_slow_startup_and_short_timeout_reaps_worker() {
    let (components, descriptor, pin) = artifacts();
    let worker = PathBuf::from(std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER").unwrap());
    let root = std::env::temp_dir().join(format!("admission-budget-{}", std::process::id()));
    assert!(root.starts_with("/tmp/lookout"));
    std::fs::create_dir(&root).unwrap();
    let wrapper = root.join("slow-worker");
    let pidfile = root.join("pid");
    std::fs::write(
        &wrapper,
        format!(
            "#!/usr/bin/python3\nimport os,sys,time\nwith open({pid:?},'w') as f: f.write(str(os.getpid()))\ntime.sleep(4.2)\nos.execv({worker:?},[{worker:?}]+sys.argv[1:])\n",
            pid = pidfile.to_str().unwrap(),
            worker = worker.to_str().unwrap(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    // The unchanged default is too short even before the real worker starts.
    let denied = WorkerPackage::admit(&wrapper, &components, descriptor.clone(), &pin);
    assert_eq!(denied.err().unwrap(), "worker_deadline");
    let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().parse().unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    std::fs::remove_file(&pidfile).unwrap();
    let denied = WorkerPackage::admit_with_inspection_timeout(
        &wrapper,
        &components,
        descriptor.clone(),
        &pin,
        Duration::from_secs(2),
    );
    assert_eq!(denied.err().unwrap(), "worker_deadline");
    let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().parse().unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    // This must traverse the real isolated inspection, not just a simulated reply.
    let package = WorkerPackage::admit_with_inspection_timeout(
        &wrapper,
        &components,
        descriptor.clone(),
        &pin,
        Duration::from_secs(30),
    )
    .unwrap();
    assert_eq!(package.pin(), pin);
    let pid: u32 = std::fs::read_to_string(&pidfile).unwrap().parse().unwrap();
    assert!(!PathBuf::from(format!("/proc/{pid}")).exists());
    // Invalid budgets must fail before reading deployment files or spawning.
    for timeout in [
        Duration::ZERO,
        Duration::from_nanos(999999),
        Duration::from_millis(30001),
    ] {
        assert_eq!(
            WorkerPackage::admit_with_inspection_timeout(
                &root.join("absent"),
                &root.join("absent"),
                descriptor.clone(),
                &pin,
                timeout,
            )
            .err()
            .unwrap(),
            "typed_inspection_timeout_configuration"
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn isolated_worker_refuses_inspection_budget_on_execution() {
    let (components, descriptor, pin) = artifacts();
    let worker = PathBuf::from(std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER").unwrap());
    for timeout in [0, 30001, 15000] {
        let mut command = std::process::Command::new(&worker);
        command
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .arg("run-typed")
            .arg(&components);
        let request = serde_json::to_vec(&serde_json::json!({
            "descriptor":descriptor, "approved":pin,
            "operation":{"kind":"Execute","action":"generate","input":"{}"},
            "inspection_timeout_ms":timeout
        }))
        .unwrap();
        assert!(
            lo_executor::process::run_command_with_limits(
                command,
                &request,
                65536,
                Duration::from_secs(30)
            )
            .is_err()
        );
    }
}
