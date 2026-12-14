use super::*;
use lo_executor::promise;
use lo_promise::{
    execution::{Command, Operation, Outcome, Policy, Resources, ResultRef},
    machine::{Calendar, Config, Machine},
    protocol::{Id, Request},
};

struct NoCalendar;
impl Calendar for NoCalendar {
    fn next(&self, _: &str, _: u64) -> Result<u64, lo_promise::machine::Error> {
        unreachable!()
    }
    fn occurrences(&self, _: &str, _: u64, _: u64) -> Result<Vec<u64>, lo_promise::machine::Error> {
        unreachable!()
    }
    fn expand(&self, _: &Id, _: &Id, _: u64) -> Result<Id, lo_promise::machine::Error> {
        unreachable!()
    }
}
fn run(m: &mut Machine, c: Command) -> Outcome {
    run_at(m, c, 50_000)
}
fn run_at(m: &mut Machine, c: Command, now: u64) -> Outcome {
    let result = m.prepare_execution(&c, now).unwrap().commit();
    m.state().validate().unwrap();
    result
}

#[test]
fn individual_discard_preserves_other_launches_and_releases_exact_attempt_once() {
    let fixture = Fixture::new();
    let session = Session::new("worker", "deployment", 4).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let unrelated = session.request(fixture.binding(INPUT)).unwrap();
    let mut m = setup(&request);
    let command = promise::acquire(managed(&m), &request, 10_000).unwrap();
    run(&mut m, command);
    let id = Id::new(&request.binding.task).unwrap();
    let receipt = session.discard(&request).unwrap().unwrap();
    assert!(session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into()
            },
            || Ok(50)
        )
        .is_err());
    assert!(session.discard(&request).unwrap().is_none());
    let command = promise::discarded(managed(&m), &id, 1, &receipt).unwrap();
    assert_eq!(run(&mut m, command.clone()), Outcome::ScopeObserved);
    assert_eq!(run(&mut m, command), Outcome::ScopeObserved);
    let command = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run(&mut m, command.clone()), Outcome::Stopped);
    assert_eq!(run(&mut m, command), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
    let live = session
        .consume(
            Start {
                request: unrelated,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let wrong = live.discard().unwrap();
    assert!(promise::discarded(managed(&m), &id, 1, &wrong).is_err());
    assert!(session.request(fixture.binding(INPUT)).is_ok());
}

#[test]
fn individual_discard_races_consumption_with_one_winner() {
    let fixture = Fixture::new();
    for _ in 0..32 {
        let session = std::sync::Arc::new(Session::new("worker", "deployment", 2).unwrap());
        let request = session.request(fixture.binding(INPUT)).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let other = session.clone();
        let copy = request.clone();
        let ready = barrier.clone();
        let consume = std::thread::spawn(move || {
            ready.wait();
            other.consume(
                Start {
                    request: copy,
                    input: INPUT.into(),
                },
                || Ok(50),
            )
        });
        barrier.wait();
        let discarded = session.discard(&request).unwrap();
        let launch = consume.join().unwrap();
        assert_ne!(discarded.is_some(), launch.is_ok());
        if let Ok(launch) = launch {
            assert!(launch.discard().unwrap().covers(&request));
        }
        let other_session = Session::new("worker", "deployment", 2).unwrap();
        assert!(other_session.discard(&request).is_err());
    }
}

#[test]
fn discarding_old_pending_attempt_keeps_live_replacement_charged_and_authoritative() {
    let fixture = Fixture::new();
    let session = Session::new("worker", "deployment", 4).unwrap();
    let old = session.request(fixture.binding(INPUT)).unwrap();
    let id = Id::new(&old.binding.task).unwrap();
    let mut m = setup(&old);
    let command = promise::acquire(managed(&m), &old, 10_000).unwrap();
    run(&mut m, command);
    m.prepare_internal(
        &lo_promise::machine::Internal::LeaseTimeout(id.clone()),
        60_000,
        &NoCalendar,
    )
    .unwrap()
    .commit();
    let mut binding = fixture.binding(INPUT);
    binding.attempt = 2;
    binding.generation = 2;
    let new = session.request(binding).unwrap();
    let command = promise::acquire(managed(&m), &new, 10_000).unwrap();
    assert!(matches!(
        run_at(&mut m, command, 60_001),
        Outcome::Acquired(_)
    ));
    let live = session
        .consume(
            Start {
                request: new.clone(),
                input: INPUT.into(),
            },
            || Ok(61),
        )
        .unwrap();
    let receipt = session.discard(&old).unwrap().unwrap();
    let command = promise::discarded(managed(&m), &id, 1, &receipt).unwrap();
    run_at(&mut m, command, 61_000);
    let command = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run_at(&mut m, command, 61_000), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    assert!(!managed(&m).fence.revoked);
    assert_eq!(managed(&m).fence.version, 2);
    assert!(session.discard(&new).unwrap().is_none());
    assert!(matches!(
        live.execute_typed(&fixture.package(), || Ok(61)).unwrap(),
        CallOutcome::Complete(_)
    ));
    // Execution success is not a host-retained closure observation.
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    assert!(promise::discarded(managed(&m), &id, 2, &receipt).is_err());
}

#[test]
fn resource_profile_is_immutable_and_cannot_launch_on_an_unlimited_package() {
    for tasks in [None, Some(64)] {
        immutable_resource_profile(tasks);
    }
}

fn immutable_resource_profile(tasks: Option<u64>) {
    use lo_executor::resources::{Mapping, Profile};
    let fixture = Fixture::new();
    let package = fixture.package();
    let resources = Resources {
        slots: 1,
        cpu: 1,
        memory: 512,
        io: 0,
        staging: 0,
    };
    let profile = Profile::new(
        "native-small",
        resources,
        Mapping {
            cpu_quota_per_unit_us: 100_000,
            cpu_period_us: 100_000,
            memory_bytes_per_unit: 1024 * 1024,
        },
    )
    .unwrap();
    let profile = match tasks {
        Some(tasks) => profile.with_task_limit(tasks).unwrap(),
        None => profile,
    };
    let mut binding = fixture.binding(INPUT);
    binding.resource_profile = Some(profile.into());
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(binding).unwrap();
    let copied = request.clone();
    assert!(std::sync::Arc::ptr_eq(
        request.binding.resource_profile.as_ref().unwrap(),
        copied.binding.resource_profile.as_ref().unwrap()
    ));
    let restored: lo_executor::launch::Request =
        serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
    assert_eq!(restored, request);
    let initial = setup(&request);
    let mut insufficient = initial.state().clone();
    insufficient
        .executions
        .get_mut(&Id::new("task-1").unwrap())
        .unwrap()
        .policy
        .resources = Resources {
        slots: 1,
        ..Resources::default()
    };
    let m = Machine::restore(Config::default(), insufficient).unwrap();
    assert!(
        promise::acquire(managed(&m), &request, 10_000).is_err(),
        "reservation must cover profile"
    );
    let mut state = m.state().clone();
    state.execution_capacity = resources.checked_add(resources);
    state
        .executions
        .get_mut(&Id::new("task-1").unwrap())
        .unwrap()
        .policy
        .resources = resources;
    let mut m = Machine::restore(Config::default(), state).unwrap();
    let command = promise::acquire(managed(&m), &request, 10_000).unwrap();
    assert!(matches!(run(&mut m, command), Outcome::Acquired(_)));
    if let Some(tasks) = tasks {
        let mut changed = request.clone();
        let profile = request.binding.resource_profile.as_ref().unwrap();
        changed.binding.resource_profile = Some(
            profile
                .as_ref()
                .clone()
                .with_task_limit(tasks + 1)
                .unwrap()
                .into(),
        );
        assert!(matches!(
            session.consume(
                Start {
                    request: changed,
                    input: INPUT.into(),
                },
                || Ok(50),
            ),
            Err(Error::Correlation)
        ));
    }
    let mut stripped = request.clone();
    stripped.binding.resource_profile = None;
    assert!(session
        .consume(
            Start {
                request: stripped,
                input: INPUT.into()
            },
            || Ok(50)
        )
        .is_err());
    let live = session
        .consume(
            Start {
                request,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(matches!(
        live.execute_typed(&package, || Ok(51)),
        Err(Error::Correlation)
    ));
    assert_eq!(fixture.processes(), 1, "only admission inspection ran");
    assert_eq!(m.state().execution_usage().unwrap(), resources);
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_promise_replacement_accepts_while_old_scope_is_still_alive() {
    replacement_with_profile(false, false, None);
}

#[test]
#[ignore = "requires delegated cpu and memory controllers"]
fn qualified_profiled_replacement_retains_limits_across_reopen_and_overlap() {
    replacement_with_profile(true, false, None);
}

#[test]
#[ignore = "requires delegated cpu, memory and io controllers"]
fn qualified_io_profile_replacement_retains_binding_across_reopen_and_overlap() {
    replacement_with_profile(true, true, None);
}

#[test]
#[ignore = "requires delegated cpu, memory and pids controllers"]
fn qualified_task_profile_replacement_retains_limits_across_reopen_and_overlap() {
    replacement_with_profile(true, false, Some(64));
}

fn replacement_with_profile(profiled: bool, with_io: bool, tasks: Option<u64>) {
    let root = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"));
    let fixture = Fixture::new();
    let profile = profiled
        .then(|| {
            use lo_executor::resources::{Device, IoMapping, Mapping, Profile};
            use std::os::unix::fs::MetadataExt;
            let reserved = Resources {
                slots: 1,
                cpu: 1,
                memory: 512,
                io: u64::from(with_io),
                staging: 0,
            };
            let mapping = Mapping {
                cpu_quota_per_unit_us: 100_000,
                cpu_period_us: 100_000,
                memory_bytes_per_unit: 1024 * 1024,
            };
            if with_io {
                let dev = std::fs::metadata(std::env::temp_dir()).unwrap().dev();
                Profile::new_with_io(
                    "overlap",
                    reserved,
                    mapping,
                    IoMapping {
                        device: Device {
                            major: rustix::fs::major(dev),
                            minor: rustix::fs::minor(dev),
                        },
                        // Leave room for cold runtime inspection within the fixed deadline.
                        read_bytes_per_unit: 64 * 1024 * 1024,
                        write_bytes_per_unit: 64 * 1024 * 1024,
                        read_ops_per_unit: 10000,
                        write_ops_per_unit: 10000,
                    },
                )
                .unwrap()
            } else {
                Profile::new("overlap", reserved, mapping).unwrap()
            }
        })
        .map(|profile| match tasks {
            Some(tasks) => profile.with_task_limit(tasks).unwrap(),
            None => profile,
        })
        .map(std::sync::Arc::new);
    let package = if let Some(profile) = &profile {
        WorkerPackage::admit_profiled(
            Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            &fixture.root.join("components"),
            fixture.descriptor.clone(),
            &fixture.pin,
            &root,
            profile.clone(),
        )
        .unwrap()
    } else {
        fixture.supervised(&root).unwrap()
    };
    let session = Session::new("worker", "deployment", 2).unwrap();
    let mut binding = fixture.binding(INPUT);
    binding.resource_profile = profile.clone();
    let original = session.request(binding).unwrap();
    let id = Id::new(&original.binding.task).unwrap();
    let mut m = setup(&original);
    let command = promise::acquire(managed(&m), &original, 10_000).unwrap();
    run(&mut m, command);
    let launch = session
        .consume(
            Start {
                request: original,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let old_result = launch
        .execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                let command = promise::observe(managed(&m), &event, &root)?;
                let observed_at = if event.closed() { 61_001 } else { 50_001 };
                assert_eq!(run_at(&mut m, command, observed_at), Outcome::ScopeObserved);
                if !event.closed() {
                    if profiled {
                        let snapshot: serde_json::Value =
                            serde_json::from_str(event.snapshot()).unwrap();
                        let group = root.join(snapshot["name"].as_str().unwrap());
                        assert_eq!(
                            std::fs::read_to_string(group.join("memory.max"))
                                .unwrap()
                                .trim(),
                            "536870912"
                        );
                        assert_eq!(
                            std::fs::read_to_string(group.join("cpu.max"))
                                .unwrap()
                                .trim(),
                            "100000 100000"
                        );
                        m = Machine::restore(Config::default(), m.state().clone()).unwrap();
                        assert_eq!(m.state().execution_usage().unwrap().memory, 512);
                        if with_io {
                            let io = profile.as_ref().unwrap().limits().unwrap().io.unwrap();
                            assert!(std::fs::read_to_string(group.join("io.max"))
                                .unwrap()
                                .contains(&format!(
                                    "{} rbps=67108864 wbps=67108864 riops=10000 wiops=10000",
                                    io.device
                                )));
                            assert_eq!(m.state().execution_usage().unwrap().io, 1);
                        }
                    }
                    // The old scope has joined, and its worker waits for this trusted
                    // registration callback. Keep it alive through replacement commit.
                    m.prepare_internal(
                        &lo_promise::machine::Internal::LeaseTimeout(id.clone()),
                        60_000,
                        &NoCalendar,
                    )
                    .unwrap()
                    .commit();
                    let mut binding = fixture.binding(INPUT);
                    binding.resource_profile = profile.clone();
                    binding.attempt = 2;
                    binding.generation = 2;
                    let replacement = session.request(binding).unwrap();
                    let command = promise::acquire(managed(&m), &replacement, 10_000)?;
                    assert!(matches!(
                        run_at(&mut m, command, 60_001),
                        Outcome::Acquired(_)
                    ));
                    let replacement = session
                        .consume(
                            Start {
                                request: replacement,
                                input: INPUT.into(),
                            },
                            || Ok(61),
                        )
                        .unwrap();
                    assert!(matches!(
                        replacement
                            .execute_typed_registered(
                                &package,
                                || Ok(61),
                                |new_event| {
                                    let command = promise::observe(managed(&m), &new_event, &root)?;
                                    assert_eq!(
                                        run_at(&mut m, command, 61_000),
                                        Outcome::ScopeObserved
                                    );
                                    assert!(
                                        !managed(&m).attempts[&1]
                                            .containment
                                            .as_ref()
                                            .unwrap()
                                            .closed
                                    );
                                    assert_eq!(m.state().execution_usage().unwrap().slots, 2);
                                    if let Some(tasks) = tasks.filter(|_| !new_event.closed()) {
                                        // Both registered workers are alive while the
                                        // replacement retains the same approved profile.
                                        for snapshot in [event.snapshot(), new_event.snapshot()] {
                                            let snapshot: serde_json::Value =
                                                serde_json::from_str(snapshot).unwrap();
                                            let group =
                                                root.join(snapshot["name"].as_str().unwrap());
                                            assert_eq!(
                                                std::fs::read_to_string(group.join("pids.max"))
                                                    .unwrap()
                                                    .trim(),
                                                tasks.to_string()
                                            );
                                            let current: u64 =
                                                std::fs::read_to_string(group.join("pids.current"))
                                                    .unwrap()
                                                    .trim()
                                                    .parse()
                                                    .unwrap();
                                            assert!(current > 0 && current <= tasks);
                                        }
                                    }
                                    Ok(())
                                }
                            )
                            .unwrap(),
                        CallOutcome::Complete(_)
                    ));
                    assert!(matches!(
                        run_at(
                            &mut m,
                            Command::Publish {
                                id: id.clone(),
                                version: 2,
                                input: digest(INPUT.as_bytes()),
                                result: ResultRef {
                                    reference: "replacement:42".into(),
                                    digest: digest(b"42")
                                },
                            },
                            61_000
                        ),
                        Outcome::Accepted(_)
                    ));
                    let retire = promise::retire(managed(&m), &id, 2)?;
                    assert_eq!(run_at(&mut m, retire, 61_000), Outcome::Stopped);
                    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
                }
                Ok(())
            },
        )
        .unwrap();
    assert!(matches!(old_result, CallOutcome::Complete(_)));
    assert_eq!(
        run_at(
            &mut m,
            Command::Publish {
                id: id.clone(),
                version: 1,
                input: digest(INPUT.as_bytes()),
                result: ResultRef {
                    reference: "old:42".into(),
                    digest: digest(b"42")
                },
            },
            61_001
        ),
        Outcome::Rejected(409)
    );
    assert_eq!(managed(&m).accepted.as_ref().unwrap().version, 2);
    let retire = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run_at(&mut m, retire, 61_001), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
}
fn managed(m: &Machine) -> &Operation {
    &m.state().executions[&Id::new("task-1").unwrap()]
}
fn setup(request: &lo_executor::launch::Request) -> Machine {
    setup_with_stop(request, false)
}

#[test]
fn external_acceptance_and_recovered_result_keep_promise_occupancy_after_restart() {
    for lose_reply in [false, true] {
        let fixture = Fixture::new();
        let session = Session::new("worker", "deployment", 1).unwrap();
        let request = session.request(fixture.binding(INPUT)).unwrap();
        let id = Id::new(&request.binding.task).unwrap();
        let mut machine = setup_with_stop(&request, true);
        let acquire = promise::acquire(managed(&machine), &request, 10_000).unwrap();
        assert!(matches!(run(&mut machine, acquire), Outcome::Acquired(_)));
        assert_eq!(machine.state().execution_usage().unwrap().slots, 1);
        let launch = session
            .consume(
                Start {
                    request: request.clone(),
                    input: INPUT.into(),
                },
                || Ok(50),
            )
            .unwrap();
        let mut accepted = None;
        let reply = launch.deliver_external(
            || Ok(50),
            |start| {
                accepted = Some(start.clone());
                if lose_reply {
                    Err("lost receiving reply".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(reply.is_err(), lose_reply);
        assert_eq!(accepted.unwrap().request, request);
        assert!(session.retire().unwrap().is_none());
        assert!(promise::retire(managed(&machine), &id, 1).is_err());
        let mut reopened = Machine::restore(Config::default(), machine.state().clone()).unwrap();
        assert_eq!(reopened.state().execution_usage().unwrap().slots, 1);
        assert!(matches!(
            run(
                &mut reopened,
                Command::Publish {
                    id: id.clone(),
                    version: 1,
                    input: request.binding.input_digest.clone(),
                    result: ResultRef {
                        reference: "broker:original-result".into(),
                        digest: digest(b"42")
                    },
                }
            ),
            Outcome::Accepted(_)
        ));
        assert_eq!(
            reopened.state().execution_usage().unwrap().slots,
            1,
            "result acceptance is separate from resource retirement"
        );
        assert!(promise::retire(managed(&reopened), &id, 1).is_err());
        let new_session = Session::new("worker", "deployment", 1).unwrap();
        assert!(new_session
            .consume(
                Start {
                    request,
                    input: INPUT.into()
                },
                || Ok(50)
            )
            .is_err());
    }
}
fn setup_with_stop(request: &lo_executor::launch::Request, requires_stop: bool) -> Machine {
    let resources = request
        .binding
        .resource_profile
        .as_ref()
        .map(|profile| profile.reserved())
        .unwrap_or(Resources {
            slots: 1,
            ..Resources::default()
        });
    let mut m = Machine::new(Config::default());
    run(
        &mut m,
        Command::Configure {
            capacity: resources.checked_add(resources).unwrap(),
        },
    );
    let id = Id::new(&request.binding.task).unwrap();
    let req: Request = serde_json::from_value(json!({"kind":"promise.create","data":{
        "id":id,"timeoutAt":100_000,"param":{"data":INPUT},"tags":{"resonate:target":"native"}}}))
    .unwrap();
    m.prepare(&req, 50_000, &NoCalendar).unwrap().commit();
    run(
        &mut m,
        Command::Register {
            id,
            input: request.binding.input_digest.clone(),
            policy: Policy {
                max_overlap: 2,
                max_attempts: 4,
                retry_delay: 1,
                requires_stop,
                resources,
            },
        },
    );
    assert!(matches!(
        run(&mut m, promise::bind(request).unwrap()),
        Outcome::Operation(_)
    ));
    m
}

#[test]
fn promise_native_discarded_launch_retires_only_with_matching_session_evidence() {
    let fixture = Fixture::new();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let id = Id::new(&request.binding.task).unwrap();
    let mut m = setup_with_stop(&request, true);
    let acquire = promise::acquire(managed(&m), &request, 10_000).unwrap();
    assert!(matches!(run(&mut m, acquire), Outcome::Acquired(_)));
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(
        session.retire().unwrap().is_none(),
        "a live handle cannot establish quiescence"
    );
    assert!(promise::retire(managed(&m), &id, 1).is_err());
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    drop(launch);
    let evidence = session.retire().unwrap().unwrap();
    let unrelated = Session::new("worker", "deployment", 2).unwrap();
    unrelated.request(fixture.binding(INPUT)).unwrap();
    let wrong = unrelated.retire().unwrap().unwrap();
    assert!(promise::retired(managed(&m), &id, 1, &wrong).is_err());
    let observation = promise::retired(managed(&m), &id, 1, &evidence).unwrap();
    assert_eq!(run(&mut m, observation.clone()), Outcome::ScopeObserved);
    assert_eq!(run(&mut m, observation), Outcome::ScopeObserved);
    assert_eq!(
        m.state().execution_usage().unwrap().slots,
        1,
        "observation precedes retirement"
    );
    assert!(managed(&m).attempts[&1].containment.is_none());
    let snapshot = serde_json::to_vec(managed(&m)).unwrap();
    let mut state = m.state().clone();
    state
        .executions
        .insert(id.clone(), serde_json::from_slice(&snapshot).unwrap());
    let mut m = Machine::restore(Config::default(), state).unwrap();
    let stop = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run(&mut m, stop.clone()), Outcome::Stopped);
    assert_eq!(run(&mut m, stop), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
    assert!(managed(&m).attempts[&1].staging_released.is_none());
    let next = Session::new("worker", "deployment", 1).unwrap();
    let mut binding = fixture.binding(INPUT);
    binding.attempt = 2;
    binding.generation = 2;
    let replacement = next.request(binding).unwrap();
    let acquire = promise::acquire(managed(&m), &replacement, 10_000).unwrap();
    assert!(matches!(
        run_at(&mut m, acquire, 50_001),
        Outcome::Acquired(_)
    ));
    assert_eq!(managed(&m).attempts.len(), 2);
    assert_eq!(fixture.processes(), 0);
}

#[test]
fn promise_replacement_refuses_unavailable_pinned_artifact_and_changed_input() {
    let fixture = Fixture::new();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let original = session.request(fixture.binding(INPUT)).unwrap();
    let id = Id::new(&original.binding.task).unwrap();
    let mut m = setup_with_stop(&original, true);
    let acquire = promise::acquire(managed(&m), &original, 10_000).unwrap();
    run(&mut m, acquire);
    let evidence = session.retire().unwrap().unwrap();
    let observe = promise::retired(managed(&m), &id, 1, &evidence).unwrap();
    run(&mut m, observe);
    let stop = promise::retire(managed(&m), &id, 1).unwrap();
    run(&mut m, stop);

    let session = Session::new("worker", "deployment", 1).unwrap();
    let mut binding = fixture.binding(INPUT);
    binding.attempt = 2;
    binding.generation = 2;
    let replacement = session.request(binding).unwrap();
    let acquire = promise::acquire(managed(&m), &replacement, 10_000).unwrap();
    assert!(matches!(
        run_at(&mut m, acquire, 50_001),
        Outcome::Acquired(_)
    ));
    assert!(matches!(
        session.consume(
            Start {
                request: replacement.clone(),
                input: "newer input".into()
            },
            || Ok(51)
        ),
        Err(Error::Correlation)
    ));

    let component = fixture
        .root
        .join("components")
        .join(format!("{}.wasm", fixture.descriptor.component));
    // A different catalog entry cannot substitute for the missing pinned artifact.
    std::fs::rename(
        &component,
        component.with_file_name(format!("{}.wasm", digest(b"newer component"))),
    )
    .unwrap();
    assert!(WorkerPackage::admit(
        &fixture.root.join("worker"),
        &fixture.root.join("components"),
        fixture.descriptor.clone(),
        &fixture.pin
    )
    .is_err());
    assert!(managed(&m).accepted.is_none());
    assert_eq!(managed(&m).input, digest(INPUT.as_bytes()));
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    // Admission failure is still not stop evidence. Only the private receipt releases it.
    assert!(promise::retire(managed(&m), &id, 2).is_err());
    let evidence = session.retire().unwrap().unwrap();
    let observe = promise::retired(managed(&m), &id, 2, &evidence).unwrap();
    run_at(&mut m, observe, 50_002);
    let stop = promise::retire(managed(&m), &id, 2).unwrap();
    run_at(&mut m, stop, 50_002);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
}

#[test]
fn promise_native_reservation_pins_full_definition_and_refuses_changed_attempt_inputs() {
    let fixture = Fixture::new();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let mut m = setup(&request);
    for field in [
        "input",
        "task",
        "package",
        "context",
        "invocation",
        "action",
        "deployment",
        "generation",
        "attempt",
        "deadline",
    ] {
        let mut changed = request.clone();
        match field {
            "task" => changed.binding.task = "another-task".into(),
            "input" => changed.binding.input_digest = digest(b"changed"),
            "package" => changed.binding.package = digest(b"other-package"),
            "context" => changed.binding.context_digest = digest(b"other-context"),
            "invocation" => changed.binding.invocation = "another-operation".into(),
            "action" => changed.binding.action = "arithmetic.subtract".into(),
            "deployment" => changed.deployment = "another-deployment".into(),
            "generation" => changed.binding.generation = 2,
            "attempt" => changed.binding.attempt = 2,
            _ => changed.binding.not_after = 101,
        }
        assert!(
            promise::acquire(managed(&m), &changed, 10_000).is_err(),
            "{field}"
        );
    }
    let command = promise::acquire(managed(&m), &request, 10_000).unwrap();
    assert!(matches!(run(&mut m, command), Outcome::Acquired(_)));
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    let id = Id::new(&request.binding.task).unwrap();
    assert!(
        promise::retire(managed(&m), &id, 1).is_err(),
        "reservation is not termination evidence"
    );
    let retained = &m.state().executions[&id].attempts[&1];
    assert_eq!(
        serde_json::from_str::<lo_executor::launch::Request>(&retained.scope).unwrap(),
        request
    );
    assert!(retained.containment.is_none());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_promise_scope_observations_bind_real_execution_and_release_only_after_retirement() {
    let root = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"));
    let fixture = Fixture::new();
    let package = fixture.supervised(&root).unwrap();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let mut m = setup(&request);
    let command = promise::acquire(managed(&m), &request, 10_000).unwrap();
    run(&mut m, command);
    let id = Id::new(&request.binding.task).unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let result = launch
        .execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                let command = promise::observe(managed(&m), &event, &root)?;
                assert_eq!(run(&mut m, command), Outcome::ScopeObserved);
                assert_eq!(m.state().execution_usage().unwrap().slots, 1);
                assert_eq!(promise::retire(managed(&m), &id, 1).is_ok(), event.closed());
                let mut wrong = m.state().clone();
                wrong
                    .executions
                    .get_mut(&id)
                    .unwrap()
                    .attempts
                    .get_mut(&1)
                    .unwrap()
                    .scope = "different launch".into();
                assert!(promise::observe(&wrong.executions[&id], &event, &root).is_err());
                Ok(())
            },
        )
        .unwrap();
    assert!(matches!(result, CallOutcome::Complete(_)));
    assert!(
        m.state().executions[&id].attempts[&1]
            .containment
            .as_ref()
            .unwrap()
            .closed
    );
    assert!(matches!(
        run(
            &mut m,
            Command::Publish {
                id: id.clone(),
                version: 1,
                input: request.binding.input_digest.clone(),
                result: ResultRef {
                    reference: "immutable:42".into(),
                    digest: digest(b"42")
                }
            }
        ),
        Outcome::Accepted(_)
    ));
    let command = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run(&mut m, command), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
    let reopened = Machine::restore(Config::default(), m.state().clone()).unwrap();
    assert!(promise::retire(managed(&reopened), &id, 1).is_ok());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_promise_recovery_requires_typed_termination_for_the_retained_scope() {
    use lo_executor::supervisor::Recovery;
    use std::time::Duration;
    let root = PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"));
    let fixture = Fixture::new();
    let package = fixture.supervised(&root).unwrap();
    let session = Session::new("worker", "deployment", 2).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let id = Id::new(&request.binding.task).unwrap();
    let mut m = setup(&request);
    let command = promise::acquire(managed(&m), &request, 10_000).unwrap();
    run(&mut m, command);
    let launch = session
        .consume(
            Start {
                request,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(launch
        .execute_typed_registered(
            &package,
            || Ok(51),
            |event| {
                if event.closed() {
                    return Err("closure acknowledgement lost".into());
                }
                let command = promise::observe(managed(&m), &event, &root)?;
                assert_eq!(run(&mut m, command), Outcome::ScopeObserved);
                Ok(())
            }
        )
        .is_err());
    let mut m = Machine::restore(Config::default(), m.state().clone()).unwrap();
    assert!(promise::retire(managed(&m), &id, 1).is_err());
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    let snapshot = managed(&m).attempts[&1]
        .containment
        .as_ref()
        .unwrap()
        .snapshot
        .clone();
    let mut recovery = Recovery::open(&root, &snapshot).unwrap();
    let stopped = recovery.terminate(Duration::from_secs(2)).unwrap();
    let mut wrong = managed(&m).clone();
    wrong
        .attempts
        .get_mut(&1)
        .unwrap()
        .containment
        .as_mut()
        .unwrap()
        .snapshot = "different-scope".into();
    assert!(promise::terminated(&wrong, &id, 1, &stopped).is_err());
    let command = promise::terminated(managed(&m), &id, 1, &stopped).unwrap();
    assert_eq!(run(&mut m, command), Outcome::ScopeObserved);
    assert_eq!(m.state().execution_usage().unwrap().slots, 1);
    let command = promise::retire(managed(&m), &id, 1).unwrap();
    assert_eq!(run(&mut m, command), Outcome::Stopped);
    assert_eq!(m.state().execution_usage().unwrap().slots, 0);
    recovery.remove_closed().unwrap();
    assert!(Recovery::open(&root, &snapshot).is_err());
    assert!(
        promise::retire(managed(&m), &id, 1).is_ok(),
        "durable historical closure survives unlink"
    );
}
