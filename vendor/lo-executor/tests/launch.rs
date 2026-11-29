use lo_executor::digest;
use lo_executor::launch::{Binding, Session, Start};
use std::sync::Arc;

fn binding() -> Binding {
    Binding {
        task: "task-1".into(),
        invocation: "invocation-1".into(),
        attempt: 1,
        generation: 1,
        package: digest(b"package"),
        action: "alerts.review".into(),
        input_digest: digest(b"{}"),
        context_digest: digest(b"approved context and restrictions"),
        resource_profile: None,
        not_after: 100,
    }
}

#[test]
fn concurrent_duplicate_responses_launch_once() {
    let session = Arc::new(Session::new("worker-1", "deployment-1", 4).unwrap());
    let request = session.request(binding()).unwrap();
    let start = Start {
        request,
        input: "{}".into(),
    };
    let threads: Vec<_> = (0..16)
        .map(|_| {
            let session = Arc::clone(&session);
            let start = start.clone();
            std::thread::spawn(move || usize::from(session.consume(start, || Ok(50)).is_ok()))
        })
        .collect();
    let launches: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(launches, 1);
}

#[test]
fn substitution_expiry_restart_and_cancel_do_not_launch() {
    let session = Session::new("worker-1", "deployment-1", 1).unwrap();
    let request = session.request(binding()).unwrap();
    let start = Start {
        request: request.clone(),
        input: "{}".into(),
    };
    let mut variants = Vec::new();
    let mut changed = start.clone();
    changed.input = "changed".into();
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.worker = "other".into();
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.deployment = "other".into();
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.binding.action = "delete".into();
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.binding.package = digest(b"other");
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.binding.context_digest = digest(b"other");
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.binding.generation += 1;
    variants.push(changed);
    let mut changed = start.clone();
    changed.request.binding.attempt += 1;
    variants.push(changed);
    for changed in variants {
        assert!(session.consume(changed, || Ok(50)).is_err());
    }
    assert!(session.consume(start.clone(), || Ok(100)).is_err());
    let restarted = Session::new("worker-1", "deployment-1", 1).unwrap();
    assert_ne!(
        restarted.request(binding()).unwrap().incarnation,
        request.incarnation
    );
    assert!(restarted.consume(start.clone(), || Ok(50)).is_err());
    assert!(session.cancel(&request).unwrap());
    assert!(!session.cancel(&request).unwrap());
    assert!(session.consume(start, || Ok(50)).is_err());
    let replacement = session.request(binding()).unwrap();
    assert_ne!(request.sequence, replacement.sequence);
}

#[test]
fn bounded_pending_requests_and_invalid_bindings() {
    assert!(Session::new("worker", "deployment", 0).is_err());
    assert!(Session::new("worker", "deployment", 1025).is_err());
    let session = Session::new("worker", "deployment", 1).unwrap();
    let mut invalid = binding();
    invalid.package = "not a digest".into();
    assert!(session.request(invalid).is_err());
    let request = session.request(binding()).unwrap();
    assert!(session.request(binding()).is_err());
    let start = Start {
        request: request.clone(),
        input: "{}".into(),
    };
    // Dropping a consumed launch (or failing before physical start) does not
    // restore its request. Replacement requires fresh authority admission.
    drop(session.consume(start.clone(), || Ok(50)).unwrap());
    assert!(session.consume(start, || Ok(50)).is_err());
    assert_ne!(
        session.request(binding()).unwrap().sequence,
        request.sequence
    );
}

#[test]
fn clock_rounding_and_read_latency_never_extend_launch_admission() {
    use lo_executor::launch::{time_upper_bound, Error};
    use std::time::Duration;
    assert_eq!(
        time_upper_bound(Duration::from_millis(99_900), Duration::ZERO).unwrap(),
        100
    );
    assert_eq!(
        time_upper_bound(Duration::from_secs(99), Duration::ZERO).unwrap(),
        99
    );
    assert_eq!(
        time_upper_bound(Duration::from_millis(99_100), Duration::from_millis(950)).unwrap(),
        101
    );
    assert!(time_upper_bound(Duration::MAX, Duration::from_secs(1)).is_err());
    assert!(time_upper_bound(Duration::from_secs(u64::MAX), Duration::from_nanos(1)).is_err());
    let session = Session::new("worker", "deployment", 1).unwrap();
    let start = Start {
        request: session.request(binding()).unwrap(),
        input: "{}".into(),
    };
    // Even a slow local clock implementation cannot restart the monotonic
    // interval after returning the sample it captured when called.
    assert!(matches!(
        session.consume(start, || {
            std::thread::sleep(Duration::from_millis(1100));
            Ok(99)
        }),
        Err(Error::Expired)
    ));
}

#[test]
fn launch_clock_bounds_match_independent_time_intervals() {
    use lo_executor::launch::time_upper_bound;
    use std::time::Duration;
    for seed in lo_sim::campaign_seeds() {
        let mut rng = lo_sim::Rng::new(seed);
        let millis = 89_000 + rng.below(13_000);
        let skew = rng.below(1000);
        let session = Session::new("worker", "deployment", 1).unwrap();
        let start = Start {
            request: session.request(binding()).unwrap(),
            input: "{}".into(),
        };
        let admitted = session
            .consume(start, || {
                time_upper_bound(Duration::from_millis(millis), Duration::from_millis(skew))
            })
            .is_ok();
        // An integer upper bound is strictly below 100 precisely when the
        // latest possible time lies at or before the end of second 99.
        assert_eq!(admitted, millis + skew <= 99_000, "seed {seed}");
    }
}

#[test]
fn launch_consumption_matches_independent_delivery_model() {
    for seed in lo_sim::campaign_seeds() {
        let session = Session::new("worker", "deployment", 4).unwrap();
        let mut rng = lo_sim::Rng::new(seed);
        let mut starts = Vec::new();
        let mut events = Vec::new();
        for _ in 0..4 {
            starts.push(Start {
                request: session.request(binding()).unwrap(),
                input: "{}".into(),
            });
        }
        for _ in 0..100 {
            let slot = rng.below(4) as usize;
            let cancel = rng.below(3) == 0;
            // Oracle derives eligibility from the full delivery/cancellation
            // history, independently of the production pending-request map.
            let eligible = !events.iter().any(|(prior, _)| *prior == slot);
            let actual = if cancel {
                session.cancel(&starts[slot].request).unwrap()
            } else {
                session.consume(starts[slot].clone(), || Ok(50)).is_ok()
            };
            assert_eq!(actual, eligible, "seed {seed}, events {events:?}");
            events.push((slot, cancel));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn consumed_launch_uses_isolated_pinned_package_and_failure_stays_consumed() {
    use lo_executor::{Descriptor, WorkerPackage};
    use std::path::Path;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/summary");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.join("artifact.json")).unwrap()).unwrap();
    let descriptor: Descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let directory = fixture.join("components");
    let pin = descriptor.pin().unwrap();
    let package = WorkerPackage::admit(
        Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &directory,
        descriptor,
        &pin,
    )
    .unwrap();
    let input = serde_json::json!({"alerts":[{"asset":"a","severity":"high"}],"inventory":{"devices":[{"asset_id":"a","business_critical":true}]}}).to_string();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let mut selected = binding();
    selected.package = pin;
    selected.input_digest = digest(input.as_bytes());
    let start = Start {
        request: session.request(selected).unwrap(),
        input,
    };
    let output = session
        .consume(start.clone(), || Ok(50))
        .unwrap()
        .execute(&package, || Ok(50))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&output).unwrap()["high_priority"],
        1
    );
    assert!(session.consume(start, || Ok(50)).is_err());

    let start = Start {
        request: session.request(binding()).unwrap(),
        input: "{}".into(),
    };
    assert!(session
        .consume(start.clone(), || Ok(50))
        .unwrap()
        .execute(&package, || Ok(50))
        .is_err());
    assert!(session.consume(start, || Ok(50)).is_err());

    let mut delayed = binding();
    delayed.package = package.pin().into();
    let start = Start {
        request: session.request(delayed).unwrap(),
        input: "{}".into(),
    };
    let launch = session.consume(start.clone(), || Ok(99)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(matches!(
        launch.execute(&package, || Ok(99)),
        Err(lo_executor::launch::Error::Expired)
    ));
    assert!(session.consume(start, || Ok(99)).is_err());

    let jumped = Session::new("worker", "deployment", 1).unwrap();
    let mut selected = binding();
    selected.package = package.pin().into();
    let start = Start {
        request: jumped.request(selected).unwrap(),
        input: "{}".into(),
    };
    let launch = jumped.consume(start, || Ok(50)).unwrap();
    assert!(matches!(
        launch.execute(&package, || {
            std::thread::sleep(std::time::Duration::from_millis(1100));
            Ok(99)
        }),
        Err(lo_executor::launch::Error::Expired)
    ));

    for now in [98, 100] {
        let mut selected = binding();
        selected.package = package.pin().into();
        let start = Start {
            request: session.request(selected).unwrap(),
            input: "{}".into(),
        };
        let launch = session.consume(start, || Ok(99)).unwrap();
        // A regressing clock or a forward wall-clock correction is refused
        // even though the local monotonic interval has not elapsed.
        assert!(matches!(
            launch.execute(&package, || Ok(now)),
            Err(lo_executor::launch::Error::Expired)
        ));
    }
    assert!(
        session.retire().unwrap().is_some(),
        "successful execution and pre-launch refusals are quiescent"
    );

    let blocked = Session::new("worker", "deployment", 1).unwrap();
    let mut selected = binding();
    selected.package = package.pin().into();
    let launch = blocked
        .consume(
            Start {
                request: blocked.request(selected).unwrap(),
                input: "{}".into(),
            },
            || Ok(50),
        )
        .unwrap();
    std::thread::scope(|scope| {
        let (entered, observing) = std::sync::mpsc::sync_channel(1);
        let (resume, resumed) = std::sync::mpsc::sync_channel(1);
        let package = &package;
        let execution = scope.spawn(move || {
            launch.execute(package, || {
                entered.send(()).unwrap();
                resumed.recv().unwrap();
                Ok(50)
            })
        });
        observing.recv().unwrap();
        assert!(blocked.retire().unwrap().is_none());
        resume.send(()).unwrap();
        assert!(matches!(
            execution.join().unwrap(),
            Err(lo_executor::launch::Error::Retired)
        ));
    });
    assert!(blocked.retire().unwrap().is_some());

    let uncertain = Session::new("worker", "deployment", 1).unwrap();
    let mut selected = binding();
    selected.package = package.pin().into();
    selected.input_digest = digest(b"not-json");
    let launch = uncertain
        .consume(
            Start {
                request: uncertain.request(selected).unwrap(),
                input: "not-json".into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(matches!(
        launch.execute(&package, || Ok(50)),
        Err(lo_executor::launch::Error::Execution(_))
    ));
    assert!(
        uncertain.retire().unwrap().is_none(),
        "an undifferentiated backend failure cannot prove child termination"
    );
    assert!(uncertain.retire().unwrap().is_none());
}

#[test]
fn retired_session_waits_for_consumed_handles_and_never_reopens() {
    let session = Session::new("worker", "deployment", 2).unwrap();
    let first = session.request(binding()).unwrap();
    let pending = session.request(binding()).unwrap();
    let launch = session
        .consume(
            Start {
                request: first.clone(),
                input: "{}".into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(
        session.retire().unwrap().is_none(),
        "a live consumed handle is not termination evidence"
    );
    assert!(session.request(binding()).is_err());
    assert!(session
        .consume(
            Start {
                request: pending.clone(),
                input: "{}".into()
            },
            || Ok(50)
        )
        .is_err());
    drop(launch);
    let proof = session
        .retire()
        .unwrap()
        .expect("discarded launch cannot run");
    assert!(proof.covers(&first));
    assert!(proof.covers(&pending));
    let replacement = Session::new("worker", "deployment", 1)
        .unwrap()
        .request(binding())
        .unwrap();
    assert!(!proof.covers(&replacement));
    let mut invented = first.clone();
    invented.sequence = pending.sequence + 1;
    assert!(!proof.covers(&invented));
    assert!(session.request(binding()).is_err());
    assert!(session
        .consume(
            Start {
                request: first,
                input: "{}".into()
            },
            || Ok(50)
        )
        .is_err());
}
