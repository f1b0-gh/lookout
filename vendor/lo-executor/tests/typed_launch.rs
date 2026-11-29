#![cfg(target_os = "linux")]
use lo_executor::{
    digest,
    launch::{Binding as LaunchBinding, Error, Session, Start},
    typed::{ToolRef, TypedDescriptor, WorkerPackage},
};
use lo_mcp_wit::{Binding, CallOutcome, ToolResult};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const REVIEW: &[u8] = include_bytes!("fixtures/typed/binding.json");
const INPUT: &str = r#"{"kind":0,"left":17,"right":25}"#;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    descriptor: TypedDescriptor,
    pin: String,
}
impl Fixture {
    fn new() -> Self {
        let artifact: Value =
            serde_json::from_slice(include_bytes!("fixtures/typed/artifact.json")).unwrap();
        let binding = Binding::compile(REVIEW).unwrap();
        let root = std::env::temp_dir().join(format!(
            "lo-typed-launch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let catalog = root.join("components");
        std::fs::create_dir(&catalog).unwrap();
        let component = artifact["component"].as_str().unwrap().to_owned();
        std::fs::copy(
            format!("tests/fixtures/typed/components/{component}.wasm"),
            catalog.join(format!("{component}.wasm")),
        )
        .unwrap();
        std::fs::write(
            catalog.join(format!("{}.binding.json", binding.pin())),
            REVIEW,
        )
        .unwrap();
        let descriptor = TypedDescriptor {
            format: 1,
            component,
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
        let quote = |p: &Path| format!("'{}'", p.to_str().unwrap().replace('\'', "'\\''"));
        std::fs::write(
            root.join("worker"),
            format!(
                "#!/bin/sh\necho \"$$ $1\" >> {}\nexec {} \"$@\"\n",
                quote(&root.join("processes")),
                quote(Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")))
            ),
        )
        .unwrap();
        std::fs::set_permissions(root.join("worker"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        Self {
            root,
            descriptor,
            pin,
        }
    }
    fn package(&self) -> WorkerPackage {
        WorkerPackage::admit(
            &self.root.join("worker"),
            &self.root.join("components"),
            self.descriptor.clone(),
            &self.pin,
        )
        .unwrap()
    }
    fn supervised(&self, root: &Path) -> Result<WorkerPackage, String> {
        // The supervisor helper must be the actual worker binary, not a shell.
        WorkerPackage::admit_supervised(
            Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            &self.root.join("components"),
            self.descriptor.clone(),
            &self.pin,
            root,
        )
    }
    fn binding(&self, input: &str) -> LaunchBinding {
        LaunchBinding {
            task: "task-1".into(),
            invocation: "invocation-1".into(),
            attempt: 1,
            generation: 1,
            package: self.pin.clone(),
            action: "arithmetic.add".into(),
            input_digest: digest(input.as_bytes()),
            context_digest: digest(b"original task context"),
            resource_profile: None,
            not_after: 100,
        }
    }
    fn processes(&self) -> usize {
        std::fs::read_to_string(self.root.join("processes")).map_or(0, |s| s.lines().count())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn typed_launch_consumes_exact_request_once_and_can_retire_after_success() {
    let fixture = Fixture::new();
    let package = fixture.package();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let start = Start {
        request: request.clone(),
        input: INPUT.into(),
    };
    let launch = session.consume(start.clone(), || Ok(50)).unwrap();
    assert!(session.consume(start, || Ok(50)).is_err());
    assert_eq!(
        launch.execute_typed(&package, || Ok(51)).unwrap(),
        CallOutcome::Complete(ToolResult {
            content: vec!["computed".into()],
            structured: Some(json!(42))
        })
    );
    assert_eq!(
        fixture.processes(),
        2,
        "inspection plus exactly one execution"
    );
    assert!(session.retire().unwrap().unwrap().covers(&request));
}

#[test]
fn typed_launch_refuses_stale_clock_wrong_package_and_invalid_schema_before_spawning() {
    let fixture = Fixture::new();
    let package = fixture.package();
    for case in [
        "expired",
        "regressed",
        "wrong-package",
        "invalid-schema",
        "unknown-action",
    ] {
        let input = if case == "invalid-schema" {
            r#"{"kind":0,"left":1.00000000000000001,"right":2}"#
        } else {
            INPUT
        };
        let mut binding = fixture.binding(input);
        if case == "wrong-package" {
            binding.package = digest(b"other package");
        }
        if case == "unknown-action" {
            binding.action = "other.action".into();
        }
        let session = Session::new("worker", "deployment", 1).unwrap();
        let request = session.request(binding).unwrap();
        let launch = session
            .consume(
                Start {
                    request: request.clone(),
                    input: input.into(),
                },
                || Ok(50),
            )
            .unwrap();
        let now = match case {
            "expired" => 100,
            "regressed" => 49,
            _ => 51,
        };
        let error = launch.execute_typed(&package, || Ok(now)).unwrap_err();
        match case {
            "expired" | "regressed" => assert!(matches!(error, Error::Expired)),
            "wrong-package" => assert!(matches!(error, Error::Correlation)),
            _ => assert!(matches!(error, Error::Execution(_))),
        }
        assert!(session.retire().unwrap().unwrap().covers(&request));
        assert_eq!(fixture.processes(), 1, "refused {case} spawned work");
    }
}

#[test]
fn typed_backend_failure_withholds_retirement_but_reported_trap_does_not_mean_orphan() {
    let fixture = Fixture::new();
    let package = fixture.package();
    let input = r#"{"kind":3,"left":0,"right":0}"#;
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(input)).unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: input.into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(matches!(
        launch.execute_typed(&package, || Ok(51)).unwrap(),
        CallOutcome::Trap(_)
    ));
    assert!(
        session.retire().unwrap().unwrap().covers(&request),
        "local process closure is separate from effect outcome"
    );
    std::fs::write(
        fixture
            .root
            .join("components")
            .join(format!("{}.wasm", fixture.descriptor.component)),
        b"substituted",
    )
    .unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let launch = session
        .consume(
            Start {
                request,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(matches!(
        launch.execute_typed(&package, || Ok(51)),
        Err(Error::Execution(_))
    ));
    assert!(
        session.retire().unwrap().is_none(),
        "unqualified worker failure minted closure evidence"
    );
}

#[test]
fn typed_registration_requires_real_supervision_and_never_forges_callbacks() {
    let fixture = Fixture::new();
    let package = fixture.package();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let mut events = Vec::new();
    assert!(matches!(
        launch.execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                events.push(event);
                Ok(())
            }
        ),
        Err(Error::Execution(_))
    ));
    assert!(events.is_empty());
    assert_eq!(fixture.processes(), 1);
    assert!(session.retire().unwrap().unwrap().covers(&request));
    let fake = fixture.root.join("fake-cgroup");
    std::fs::create_dir(&fake).unwrap();
    std::fs::write(fake.join("cgroup.kill"), b"untouched").unwrap();
    assert!(fixture.supervised(&fake).is_err());
    assert_eq!(
        std::fs::read(fake.join("cgroup.kill")).unwrap(),
        b"untouched"
    );
    assert_eq!(std::fs::read_dir(&fake).unwrap().count(), 1);
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_typed_launch_retains_registration_before_release_and_closure_before_retirement() {
    let root = PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("explicit delegated root"),
    );
    let fixture = Fixture::new();
    let package = fixture.supervised(&root).unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let mut events = Vec::new();
    let outcome = launch
        .execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                assert_eq!(event.request(), &request);
                let snapshot: Value = serde_json::from_str(event.snapshot()).unwrap();
                let path = root.join(snapshot["name"].as_str().unwrap());
                let populated = std::fs::read_to_string(path.join("cgroup.events")).unwrap();
                assert!(populated.lines().any(|line| line
                    == if event.closed() {
                        "populated 0"
                    } else {
                        "populated 1"
                    }));
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
    assert!(matches!(outcome, CallOutcome::Complete(_)));
    assert_eq!(events.len(), 2);
    assert!(!events[0].closed() && events[1].closed());
    assert_eq!(events[0].snapshot(), events[1].snapshot());
    let snapshot: Value = serde_json::from_str(events[0].snapshot()).unwrap();
    assert!(!root.join(snapshot["name"].as_str().unwrap()).exists());
    assert!(session.retire().unwrap().unwrap().covers(&request));
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_typed_backend_failure_has_real_closure_before_retirement() {
    let root = PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("explicit delegated root"),
    );
    let fixture = Fixture::new();
    let package = fixture.supervised(&root).unwrap();
    std::fs::write(
        fixture
            .root
            .join("components")
            .join(format!("{}.wasm", fixture.descriptor.component)),
        b"substituted",
    )
    .unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let mut events = Vec::new();
    assert!(matches!(
        launch.execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                events.push(event);
                Ok(())
            }
        ),
        Err(Error::Execution(_))
    ));
    assert_eq!(events.len(), 2);
    assert!(!events[0].closed() && events[1].closed());
    let snapshot: Value = serde_json::from_str(events[0].snapshot()).unwrap();
    assert!(!root.join(snapshot["name"].as_str().unwrap()).exists());
    assert!(session.retire().unwrap().unwrap().covers(&request));
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_typed_registration_expiry_and_failed_closure_preserve_recovery_identity() {
    use lo_executor::supervisor::Recovery;
    let root = PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("explicit delegated root"),
    );
    for expiry in [true, false] {
        let fixture = Fixture::new();
        let package = fixture.supervised(&root).unwrap();
        let session = Session::new("worker", "deployment", 1).unwrap();
        let request = session.request(fixture.binding(INPUT)).unwrap();
        let launch = session
            .consume(
                Start {
                    request: request.clone(),
                    input: INPUT.into(),
                },
                || Ok(50),
            )
            .unwrap();
        let mut clocks = 0;
        let mut events = Vec::new();
        let result = launch.execute_typed_registered(
            &package,
            || {
                clocks += 1;
                Ok(if expiry && clocks > 1 { 100 } else { 51 })
            },
            |event| {
                if !event.closed() {
                    // Local trusted callback persistence oracle; original task
                    // journal integration is qualified separately by its adapter.
                    let mut file =
                        std::fs::File::create(fixture.root.join("retained-scope")).unwrap();
                    use std::io::Write;
                    file.write_all(event.snapshot().as_bytes()).unwrap();
                    file.sync_all().unwrap();
                }
                let closed = event.closed();
                events.push(event);
                if closed {
                    Err("closure persistence unavailable".into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(matches!(result, Err(Error::Execution(_))));
        assert_eq!(clocks, 2);
        assert_eq!(events.len(), if expiry { 1 } else { 2 });
        let retained = std::fs::read_to_string(fixture.root.join("retained-scope")).unwrap();
        let snapshot: Value = serde_json::from_str(&retained).unwrap();
        let path = root.join(snapshot["name"].as_str().unwrap());
        assert!(std::fs::read_to_string(path.join("cgroup.events"))
            .unwrap()
            .contains("populated 0"));
        assert!(session.retire().unwrap().unwrap().covers(&request));
        let mut recovery = Recovery::open(&root, &retained).unwrap();
        assert_eq!(
            recovery
                .terminate(std::time::Duration::from_secs(2))
                .unwrap()
                .snapshot(),
            Some(retained.as_str())
        );
        std::fs::write(fixture.root.join("closure-committed"), retained.as_bytes()).unwrap();
        recovery.remove_closed().unwrap();
        assert!(!path.exists());
    }
}

#[path = "typed_launch/promise.rs"]
mod promise;
#[path = "typed_launch/scope_channel.rs"]
mod scope_channel;
