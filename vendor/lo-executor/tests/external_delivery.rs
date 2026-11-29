use lo_executor::{
    digest,
    launch::{Binding, Error, Session, Start},
};
use std::cell::Cell;

fn start(session: &Session) -> Start {
    Start {
        request: session
            .request(Binding {
                task: "task".into(),
                invocation: "invocation".into(),
                attempt: 1,
                generation: 1,
                package: digest(b"package"),
                action: "review".into(),
                input_digest: digest(b"{}"),
                context_digest: digest(b"context"),
                resource_profile: None,
                not_after: 100,
            })
            .unwrap(),
        input: "{}".into(),
    }
}

#[test]
fn exact_external_delivery_consumes_launch_without_minting_retirement() {
    let session = Session::new("worker", "deployment", 1).unwrap();
    let original = start(&session);
    let launch = session.consume(original.clone(), || Ok(50)).unwrap();
    let reply = launch
        .deliver_external(
            || Ok(51),
            |delivered| {
                assert_eq!(delivered, &original);
                assert!(session.retire().unwrap().is_none());
                Ok("receiver-accepted")
            },
        )
        .unwrap();
    assert_eq!(reply, "receiver-accepted");
    assert!(session.consume(original, || Ok(52)).is_err());
    assert!(
        session.retire().unwrap().is_none(),
        "remote acceptance cannot prove quiescence"
    );
}

#[test]
fn failed_or_panicking_delivery_keeps_uncertainty() {
    let session = Session::new("worker", "deployment", 1).unwrap();
    let original = start(&session);
    let launch = session.consume(original.clone(), || Ok(50)).unwrap();
    let reply = launch.deliver_external::<()>(|| Ok(51), |_| Err("lost acknowledgement".into()));
    assert!(matches!(reply, Err(Error::Execution(_))));
    assert!(session.consume(original, || Ok(52)).is_err());
    assert!(session.retire().unwrap().is_none());

    let session = Session::new("worker", "deployment", 1).unwrap();
    let launch = session.consume(start(&session), || Ok(50)).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = launch.deliver_external::<()>(|| Ok(51), |_| panic!("interrupted transport"));
    }));
    assert!(result.is_err());
    assert!(session.retire().unwrap().is_none());
}

#[test]
fn expiry_clock_regression_and_retirement_refuse_before_delivery() {
    for now in [49, 100] {
        let session = Session::new("worker", "deployment", 1).unwrap();
        let launch = session.consume(start(&session), || Ok(50)).unwrap();
        let called = Cell::new(false);
        assert!(matches!(
            launch.deliver_external(
                || Ok(now),
                |_| {
                    called.set(true);
                    Ok(())
                }
            ),
            Err(Error::Expired)
        ));
        assert!(!called.get());
        assert!(session.retire().unwrap().is_some());
    }
    let session = Session::new("worker", "deployment", 1).unwrap();
    let launch = session.consume(start(&session), || Ok(50)).unwrap();
    assert!(session.retire().unwrap().is_none());
    let called = Cell::new(false);
    assert!(matches!(
        launch.deliver_external(
            || Ok(51),
            |_| {
                called.set(true);
                Ok(())
            }
        ),
        Err(Error::Retired)
    ));
    assert!(!called.get());
    assert!(session.retire().unwrap().is_some());
}
