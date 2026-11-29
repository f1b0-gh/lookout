//! Explicit native-process contracts; qualified cases require delegated cgroups.
#![cfg(target_os = "linux")]
use lo_executor::{
    digest,
    launch::{Binding, Session, Start},
    native::{Descriptor, WorkerPackage},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "native-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn descriptor(executable: &Path, args: Vec<String>) -> Descriptor {
    Descriptor {
        format: 1,
        executable: digest(&std::fs::read(executable).unwrap()),
        actions: BTreeMap::from([("evaluate".into(), args)]),
    }
}
fn root() -> PathBuf {
    std::env::var_os("LO_EXECUTOR_CGROUP_ROOT")
        .expect("explicit delegated cgroup")
        .into()
}
fn helper() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
}
fn launch(pin: &str) -> (Session, lo_executor::launch::Launch) {
    launch_deadline(pin, 100)
}
fn launch_deadline(pin: &str, not_after: u64) -> (Session, lo_executor::launch::Launch) {
    let session = Session::new("native-worker", "native-test", 1).unwrap();
    let request = session
        .request(Binding {
            task: "native".into(),
            invocation: "evaluate".into(),
            attempt: 1,
            generation: 1,
            package: pin.into(),
            action: "evaluate".into(),
            input_digest: digest(b"{\"value\":42}"),
            context_digest: digest(b"approved-context"),
            resource_profile: None,
            not_after,
        })
        .unwrap();
    let launch = session
        .consume(
            Start {
                request,
                input: "{\"value\":42}".into(),
            },
            || Ok(10),
        )
        .unwrap();
    (session, launch)
}
#[test]
fn native_descriptor_pins_executable_and_arguments_and_rejects_unbounded_contracts() {
    let original = descriptor(Path::new("/bin/cat"), vec![]);
    let pin = original.pin().unwrap();
    let mut changed = original.clone();
    changed
        .actions
        .get_mut("evaluate")
        .unwrap()
        .push("--help".into());
    assert_ne!(changed.pin().unwrap(), pin);
    changed = original.clone();
    changed.executable = digest(b"replacement");
    assert_ne!(changed.pin().unwrap(), pin);
    changed = original.clone();
    changed
        .actions
        .get_mut("evaluate")
        .unwrap()
        .push("x".repeat(1025));
    assert!(changed.pin().is_err());
    changed = original.clone();
    changed
        .actions
        .get_mut("evaluate")
        .unwrap()
        .push("bad\0arg".into());
    assert!(changed.pin().is_err());
    changed = original.clone();
    changed.actions.clear();
    assert!(changed.pin().is_err());
    changed = original;
    changed.format = 2;
    assert!(changed.pin().is_err());
}
#[test]
fn native_process_refuses_ordinary_directory_as_containment() {
    let fixture = Fixture::new();
    let d = descriptor(Path::new("/bin/cat"), vec![]);
    let pin = d.pin().unwrap();
    assert!(WorkerPackage::admit(Path::new("/bin/cat"), helper(), &fixture.0, d, &pin).is_err());
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_registered_execution_rechecks_identity_and_closes_before_return() {
    let fixture = Fixture::new();
    let binary = fixture.0.join("worker");
    std::fs::copy("/bin/cat", &binary).unwrap();
    let d = descriptor(&binary, vec![]);
    let pin = d.pin().unwrap();
    let package = WorkerPackage::admit(&binary, helper(), &root(), d, &pin).unwrap();
    let (session, call) = launch(&pin);
    let mut events = vec![];
    assert!(session.retire().unwrap().is_none());
    let output = call.execute_native_registered(
        &package,
        || Ok(10),
        |event| {
            events.push(event.closed());
            Ok(())
        },
    );
    assert!(output.is_err());
    assert!(events.is_empty());
    assert!(session.retire().unwrap().is_some());
    let (session, call) = launch(&pin);
    let mut events = vec![];
    let output = call
        .execute_native_registered(
            &package,
            || Ok(10),
            |event| {
                events.push(event.closed());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(output, "{\"value\":42}");
    assert_eq!(events, vec![false, true]);
    assert!(session.retire().unwrap().is_some());
    std::fs::write(&binary, b"substituted executable").unwrap();
    let (_, call) = launch(&pin);
    let mut observed = false;
    assert!(call
        .execute_native_registered(
            &package,
            || Ok(10),
            |_| {
                observed = true;
                Ok(())
            }
        )
        .is_err());
    assert!(!observed);
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_lost_closure_acknowledgement_retains_recovery_scope() {
    let d = descriptor(Path::new("/bin/cat"), vec![]);
    let pin = d.pin().unwrap();
    let root = root();
    let package = WorkerPackage::admit(Path::new("/bin/cat"), helper(), &root, d, &pin).unwrap();
    let (session, call) = launch(&pin);
    let mut snapshot = String::new();
    assert!(call
        .execute_native_registered(
            &package,
            || Ok(10),
            |event| {
                snapshot = event.snapshot().into();
                if event.closed() {
                    Err("lost closure acknowledgement".into())
                } else {
                    Ok(())
                }
            }
        )
        .is_err());
    let retirement = session.retire().unwrap();
    let mut recovery = lo_executor::supervisor::Recovery::open(&root, &snapshot).unwrap();
    let proof = recovery.terminate(Duration::from_secs(2)).unwrap();
    assert_eq!(proof.snapshot(), Some(snapshot.as_str()));
    recovery.remove_closed().unwrap();
    assert!(
        retirement.is_none(),
        "lost closure acknowledgement must retain session uncertainty"
    );
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_reply_does_not_leave_a_descendant_alive() {
    let d = descriptor(
        Path::new("/bin/sh"),
        vec![
            "-c".into(),
            "cat >/dev/null; sleep 60 >/dev/null 2>&1 & printf '{\"descendant\":%s}' \"$!\"".into(),
        ],
    );
    let pin = d.pin().unwrap();
    let package = WorkerPackage::admit(Path::new("/bin/sh"), helper(), &root(), d, &pin).unwrap();
    let (_, call) = launch(&pin);
    let output = call
        .execute_native_registered(&package, || Ok(10), |_| Ok(()))
        .unwrap();
    let value: serde_json::Value = serde_json::from_str(&output).unwrap();
    let pid = value["descendant"].as_u64().unwrap();
    // A reparented killed process can briefly remain a zombie; no live descendant is allowed.
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        assert_eq!(
            stat.rsplit_once(')').unwrap().1.split_whitespace().next(),
            Some("Z")
        );
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_managed_attempt_preserves_reservation_until_trusted_closure_retirement() {
    use lo_executor::promise;
    use lo_promise::{
        execution::{Command, Outcome, Policy, Resources},
        machine::{Calendar, Config, Machine},
        protocol::{Id, Request},
    };
    struct NoCalendar;
    impl Calendar for NoCalendar {
        fn next(&self, _: &str, _: u64) -> Result<u64, lo_promise::machine::Error> {
            panic!("no calendar")
        }
        fn occurrences(
            &self,
            _: &str,
            _: u64,
            _: u64,
        ) -> Result<Vec<u64>, lo_promise::machine::Error> {
            panic!("no calendar")
        }
        fn expand(&self, _: &Id, _: &Id, _: u64) -> Result<Id, lo_promise::machine::Error> {
            panic!("no calendar")
        }
    }
    fn apply(m: &mut Machine, c: Command) -> Outcome {
        let outcome = m.prepare_execution(&c, 10_000).unwrap().commit();
        m.state().validate().unwrap();
        outcome
    }
    let root = root();
    let d = descriptor(Path::new("/bin/cat"), vec![]);
    let pin = d.pin().unwrap();
    let package = WorkerPackage::admit(Path::new("/bin/cat"), helper(), &root, d, &pin).unwrap();
    for lose_closure in [false, true] {
        let (_, call) = launch(&pin);
        let request = call.request().clone();
        let id = Id::new("native").unwrap();
        let mut machine = Machine::new(Config::default());
        let resources = Resources {
            slots: 1,
            ..Default::default()
        };
        apply(
            &mut machine,
            Command::Configure {
                capacity: resources,
            },
        );
        let create:Request=serde_json::from_value(serde_json::json!({"kind":"promise.create","data":{"id":"native","timeoutAt":100_000,"param":{"data":"fixture"},"tags":{"resonate:target":"native"}}})).unwrap();
        machine
            .prepare(&create, 10_000, &NoCalendar)
            .unwrap()
            .commit();
        apply(
            &mut machine,
            Command::Register {
                id: id.clone(),
                input: request.binding.input_digest.clone(),
                policy: Policy {
                    max_overlap: 1,
                    max_attempts: 2,
                    retry_delay: 1,
                    requires_stop: true,
                    resources,
                },
            },
        );
        apply(&mut machine, promise::bind(&request).unwrap());
        let acquire = promise::acquire(&machine.state().executions[&id], &request, 30_000).unwrap();
        assert!(matches!(apply(&mut machine, acquire), Outcome::Acquired(_)));
        let output = call.execute_native_registered(
            &package,
            || Ok(10),
            |event| {
                assert_eq!(machine.state().execution_usage().unwrap().slots, 1);
                assert!(promise::retire(&machine.state().executions[&id], &id, 1).is_err());
                if event.closed() && lose_closure {
                    return Err("lost persisted closure acknowledgement".into());
                }
                let command = promise::observe(&machine.state().executions[&id], &event, &root)?;
                assert_eq!(apply(&mut machine, command), Outcome::ScopeObserved);
                Ok(())
            },
        );
        assert_eq!(output.is_err(), lose_closure);
        let mut state = machine.state().clone();
        let bytes = serde_json::to_vec(&state.executions[&id]).unwrap();
        state
            .executions
            .insert(id.clone(), serde_json::from_slice(&bytes).unwrap());
        let mut machine = Machine::restore(Config::default(), state).unwrap();
        assert_eq!(machine.state().execution_usage().unwrap().slots, 1);
        if lose_closure {
            assert!(promise::retire(&machine.state().executions[&id], &id, 1).is_err());
            let snapshot = machine.state().executions[&id].attempts[&1]
                .containment
                .as_ref()
                .unwrap()
                .snapshot
                .clone();
            let mut recovery = lo_executor::supervisor::Recovery::open(&root, &snapshot).unwrap();
            let proof = recovery.terminate(Duration::from_secs(2)).unwrap();
            let command =
                promise::terminated(&machine.state().executions[&id], &id, 1, &proof).unwrap();
            assert_eq!(apply(&mut machine, command), Outcome::ScopeObserved);
            assert_eq!(machine.state().execution_usage().unwrap().slots, 1);
            recovery.remove_closed().unwrap();
        }
        let command = promise::retire(&machine.state().executions[&id], &id, 1).unwrap();
        assert_eq!(apply(&mut machine, command), Outcome::Stopped);
        assert_eq!(machine.state().execution_usage().unwrap().slots, 0);
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_registration_failure_and_revocation_never_release_application() {
    for mode in ["lost-ack", "retired", "expired", "panic"] {
        let fixture = Fixture::new();
        let marker = fixture.0.join("started");
        let d = descriptor(
            Path::new("/bin/sh"),
            vec![
                "-c".into(),
                "printf started >\"$1\"; printf '{}'".into(),
                "native".into(),
                marker.to_str().unwrap().into(),
            ],
        );
        let pin = d.pin().unwrap();
        let root = root();
        let package = WorkerPackage::admit(Path::new("/bin/sh"), helper(), &root, d, &pin).unwrap();
        let (session, call) = launch(&pin);
        let mut snapshot = String::new();
        let clock = std::cell::Cell::new(10);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            call.execute_native_registered(
                &package,
                || Ok(clock.get()),
                |event| {
                    if !event.closed() {
                        snapshot = event.snapshot().into();
                        match mode {
                            "lost-ack" => return Err("registration acknowledgement lost".into()),
                            "retired" => assert!(session.retire().unwrap().is_none()),
                            "expired" => clock.set(100),
                            "panic" => panic!("persistence callback interrupted"),
                            _ => unreachable!(),
                        }
                    }
                    Ok(())
                },
            )
        }));
        assert!(outcome.is_err() || outcome.unwrap().is_err());
        assert!(!marker.exists(), "application released after {mode}");
        assert!(!snapshot.is_empty());
        let mut recovery = lo_executor::supervisor::Recovery::open(&root, &snapshot).unwrap();
        recovery.terminate(Duration::from_secs(2)).unwrap();
        recovery.remove_closed().unwrap();
        if mode == "panic" {
            assert!(
                session.retire().unwrap().is_none(),
                "panic cannot fabricate session proof"
            );
        }
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_expiry_before_observer_delivery_removes_unpublished_scope() {
    use std::os::unix::fs::PermissionsExt;
    fn leaves(root: &Path) -> std::collections::BTreeSet<PathBuf> {
        std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_dir())
            .collect()
    }
    let fixture = Fixture::new();
    let delayed = fixture.0.join("delayed-helper");
    std::fs::write(
        &delayed,
        format!(
            "#!/bin/sh\n/bin/sleep 1.2\nexec '{}' \"$@\"\n",
            helper().display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&delayed, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = root();
    let descriptor = descriptor(Path::new("/bin/cat"), vec![]);
    let pin = descriptor.pin().unwrap();
    let package =
        WorkerPackage::admit(Path::new("/bin/cat"), &delayed, &root, descriptor, &pin).unwrap();
    let before = leaves(&root);
    let (session, call) = launch_deadline(&pin, 11);
    let mut observed = false;
    assert!(call
        .execute_native_registered(
            &package,
            || Ok(10),
            |_| {
                observed = true;
                Ok(())
            }
        )
        .is_err());
    assert!(!observed);
    let leaked: Vec<_> = leaves(&root).difference(&before).cloned().collect();
    // Negative-control cleanup owns only these newly introduced, empty scopes.
    // It creates no authority receipt; retain the observation before cleanup.
    for path in &leaked {
        assert!(std::fs::read_to_string(path.join("cgroup.events"))
            .unwrap()
            .contains("populated 0"));
        std::fs::remove_dir(path).unwrap();
    }
    assert!(
        leaked.is_empty(),
        "unpublished expired scope must not leak: {leaked:?}"
    );
    assert!(session.retire().unwrap().is_some());
}
