#![cfg(target_os = "linux")]
use lo_executor::{launch::Binding, native_journal::Journal};
use std::path::PathBuf;
fn root(name: &str) -> PathBuf {
    let base = std::env::var_os("LO_NATIVE_JOURNAL_TEST_ROOT").expect("owned test root");
    let path = PathBuf::from(base).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    path
}
fn binding() -> Binding {
    Binding {
        task: "run:stage".into(),
        invocation: "run:stage".into(),
        attempt: 1,
        generation: 1,
        package: "a".repeat(64),
        action: "compute".into(),
        input_digest: lo_executor::digest(b"{}"),
        context_digest: "b".repeat(64),
        resource_profile: None,
        not_after: u64::MAX / 1000,
    }
}
#[test]
fn prepare_replay_and_restart_keep_original_request_and_never_recreate_session() {
    let root = root("prepare");
    let request = {
        let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
        let first = journal.prepare(binding(), "{}".into()).unwrap();
        let mut other = binding();
        other.not_after -= 1;
        let repeated = journal.prepare(other, "{}".into()).unwrap();
        assert_eq!(first, repeated);
        assert!(Journal::open(&root, "agent-a", "deployment-a", 3).is_err());
        first.request
    };
    let mut reopened = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    assert_eq!(
        reopened.prepare(binding(), "{}".into()).unwrap().request,
        request
    );
    let recovered = reopened.recover(&request, &root, |_| Ok(())).unwrap();
    assert!(recovered.never_started && recovered.cleaned);
    assert_eq!(reopened.status(&request).unwrap(), recovered);
}
#[test]
fn corrupted_assignment_is_not_reinitialized() {
    let root = root("corrupt");
    let request = {
        let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
        journal.prepare(binding(), "{}".into()).unwrap().request
    };
    for entry in std::fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            std::fs::write(path.join("assignment.json"), b"broken").unwrap();
        }
    }
    let mut reopened = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    assert!(reopened.status(&request).is_err());
    assert!(reopened.prepare(binding(), "{}".into()).is_err());
}

#[test]
fn closure_flags_cannot_replace_registered_and_closed_events() {
    let root = root("forged-closure");
    let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    let mut receipt = journal.prepare(binding(), "{}".into()).unwrap();
    receipt.snapshot = Some("{}".into());
    receipt.closed = true;
    receipt.cleaned = true;
    assert!(receipt.validate(&receipt.request, None).is_err());
}

#[test]
fn remote_retirement_refuses_cleanup_for_another_scope() {
    use lo_executor::{
        native_journal::{Event, Phase, Receipt},
        promise,
    };
    use lo_promise::{
        execution::{Command, Policy, Resources},
        machine::{Calendar, Config, Machine},
        protocol::{Id, Request},
    };
    struct NoCalendar;
    impl Calendar for NoCalendar {
        fn next(&self, _: &str, _: u64) -> Result<u64, lo_promise::machine::Error> {
            unreachable!()
        }
        fn occurrences(
            &self,
            _: &str,
            _: u64,
            _: u64,
        ) -> Result<Vec<u64>, lo_promise::machine::Error> {
            unreachable!()
        }
        fn expand(&self, _: &Id, _: &Id, _: u64) -> Result<Id, lo_promise::machine::Error> {
            unreachable!()
        }
    }
    let root = root("remote-retire");
    let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    let request = journal.prepare(binding(), "{}".into()).unwrap().request;
    let id = Id::new(&request.binding.task).unwrap();
    let mut machine = Machine::new(Config::default());
    let create:Request=serde_json::from_value(serde_json::json!({"kind":"promise.create","data":{"id":id,"timeoutAt":u64::MAX,"param":{"data":"{}"},"tags":{"resonate:target":"native"}}})).unwrap();
    machine.prepare(&create, 1, &NoCalendar).unwrap().commit();
    let apply = |m: &mut Machine, c: Command| {
        m.prepare_execution(&c, 1).unwrap().commit();
    };
    apply(
        &mut machine,
        Command::Configure {
            capacity: Resources {
                slots: 1,
                ..Resources::default()
            },
        },
    );
    apply(
        &mut machine,
        Command::Register {
            id: id.clone(),
            input: request.binding.input_digest.clone(),
            policy: Policy {
                max_overlap: 1,
                max_attempts: 3,
                retry_delay: 1,
                requires_stop: true,
                resources: Resources {
                    slots: 1,
                    ..Resources::default()
                },
            },
        },
    );
    apply(&mut machine, promise::bind(&request).unwrap());
    let acquire = promise::acquire(&machine.state().executions[&id], &request, 1000).unwrap();
    apply(&mut machine, acquire);
    let scope = serde_json::to_string(&request).unwrap();
    for closed in [false, true] {
        apply(
            &mut machine,
            Command::ObserveScope {
                id: id.clone(),
                version: 1,
                scope: scope.clone(),
                snapshot: "scope-b".into(),
                closed,
            },
        );
    }
    let phases = [
        Phase::Prepared,
        Phase::LaunchIntent,
        Phase::ScopeRegistered,
        Phase::ScopeClosed,
        Phase::Cleaned,
        Phase::Completed,
    ];
    let receipt = Receipt {
        format: 1,
        diagnostics: None,
        request: request.clone(),
        phase: Phase::Completed,
        snapshot: Some("scope-a".into()),
        closed: true,
        cleaned: true,
        never_started: false,
        result: Some(Ok("42".into())),
        events: phases
            .into_iter()
            .enumerate()
            .map(|(i, phase)| Event {
                sequence: i as u64 + 1,
                observed_at: 1,
                phase,
                code: None,
            })
            .collect(),
    };
    let admitted =
        promise::remote::Observation::admit(&receipt, &request, None, |_| Ok(())).unwrap();
    assert!(admitted.commands(&machine.state().executions[&id]).is_err());
    assert!(admitted.retire(&machine.state().executions[&id]).is_err());
}

#[test]
fn interrupted_unpublished_event_preserves_committed_prefix() {
    let root = root("pending-event");
    let request = {
        let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
        journal.prepare(binding(), "{}".into()).unwrap().request
    };
    let directory = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    let partial = directory.join(".partial-1-0");
    std::fs::create_dir(&partial).unwrap();
    std::fs::write(partial.join("record.json"), b"{partial").unwrap();
    let mut reopened = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    assert_eq!(reopened.status(&request).unwrap().events.len(), 1);
    let recovered = reopened.recover(&request, &root, |_| Ok(())).unwrap();
    assert!(recovered.never_started && recovered.cleaned);
}

#[test]
fn successful_output_can_be_retained_while_cleanup_is_unconfirmed() {
    use lo_executor::native_journal::{Event, Phase, Receipt};
    let root = root("cleanup-output");
    let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    let request = journal.prepare(binding(), "{}".into()).unwrap().request;
    let phases = [
        Phase::Prepared,
        Phase::LaunchIntent,
        Phase::ScopeRegistered,
        Phase::ScopeClosed,
        Phase::Completed,
    ];
    let receipt = Receipt {
        format: 1,
        diagnostics: None,
        request: request.clone(),
        phase: Phase::Completed,
        snapshot: Some("scope-a".into()),
        closed: true,
        cleaned: false,
        never_started: false,
        result: Some(Ok("42".into())),
        events: phases
            .into_iter()
            .enumerate()
            .map(|(i, phase)| Event {
                sequence: i as u64 + 1,
                observed_at: 1,
                phase,
                code: None,
            })
            .collect(),
    };
    assert!(receipt.validate(&request, None).is_ok());
}

#[test]
fn uncertain_recovery_keeps_diagnostic_without_inventing_closure() {
    use lo_executor::native_journal::{Event, Phase};
    let root = root("recovery-error");
    let mut journal = Journal::open(&root, "agent-a", "deployment-a", 3).unwrap();
    let mut receipt = journal.prepare(binding(), "{}".into()).unwrap();
    receipt.phase = Phase::LaunchIntent;
    receipt.events.push(Event {
        sequence: 2,
        observed_at: 1,
        phase: Phase::LaunchIntent,
        code: None,
    });
    let directory = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    std::fs::write(
        directory.join("0001.json"),
        serde_json::to_vec(&receipt).unwrap(),
    )
    .unwrap();
    assert!(journal
        .recover(&receipt.request, &root, |_| Ok(()))
        .is_err());
    let retained = journal.status(&receipt.request).unwrap();
    assert!(retained
        .events
        .last()
        .unwrap()
        .code
        .as_ref()
        .is_some_and(|c| c.contains("recovery_required")));
    assert!(!retained.closed && !retained.cleaned && !retained.never_started);
    assert!(journal
        .recover(&receipt.request, &root, |_| Ok(()))
        .is_err());
    assert_eq!(
        journal.status(&receipt.request).unwrap(),
        retained,
        "repeated failure must not exhaust the bounded journal"
    );
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_native_journal_keeps_output_across_cleanup_failure_and_restart() {
    use lo_executor::{
        native::{Descriptor, WorkerPackage},
        native_journal::Phase,
    };
    let custody = root("cleanup-retained");
    let cgroup = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").unwrap());
    let descriptor = Descriptor {
        format: 1,
        executable: lo_executor::digest(&std::fs::read("/bin/cat").unwrap()),
        actions: std::collections::BTreeMap::from([("compute".into(), vec![])]),
    };
    let pin = descriptor.pin().unwrap();
    let package = WorkerPackage::admit(
        std::path::Path::new("/bin/cat"),
        std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &cgroup,
        descriptor,
        &pin,
    )
    .unwrap();
    let mut journal = Journal::open(&custody, "agent-a", "deployment-a", 3).unwrap();
    let mut binding = binding();
    binding.package = pin;
    let request = journal.prepare(binding, "{}".into()).unwrap().request;
    let mut blocker = None;
    let result = journal.execute(&request, &package, &cgroup, |receipt| {
        if receipt.phase == Phase::ScopeClosed {
            let snapshot: serde_json::Value =
                serde_json::from_str(receipt.snapshot.as_ref().unwrap()).unwrap();
            let path = cgroup
                .join(snapshot["name"].as_str().unwrap())
                .join("cleanup-blocker");
            std::fs::create_dir(&path).unwrap();
            blocker = Some(path);
        }
    });
    if let Some(path) = blocker {
        std::fs::remove_dir(path).unwrap();
    }
    let retained = result.unwrap();
    // Crash immediately after the cleanup diagnostic, before the terminal
    // summary: only that committed prefix would be present after restart.
    let directory = std::fs::read_dir(&custody)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    std::fs::remove_file(directory.join(format!("{:04}.json", retained.events.len() - 1))).unwrap();
    drop(journal);
    let mut journal = Journal::open(&custody, "agent-a", "deployment-a", 3).unwrap();
    let recovered = journal
        .recover(
            &request,
            &cgroup,
            |_| Err("disconnected coordinator".into()),
        )
        .unwrap();
    assert!(retained.closed && !retained.cleaned);
    assert!(retained
        .events
        .iter()
        .any(|e| e.phase == Phase::CleanupFailed && e.code.is_some()));
    assert_eq!(retained.result, Some(Ok("{}".into())));
    assert_eq!(recovered.result, retained.result);
    assert!(recovered.cleaned);
    assert_eq!(recovered, journal.status(&request).unwrap());
}
