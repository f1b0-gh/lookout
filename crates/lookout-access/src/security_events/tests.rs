use super::*;
use lo_gnap_jwt::set::{SetClaims, SetSigner};
use serde_json::json;
use std::collections::BTreeMap;

fn signer() -> SetSigner {
    SetSigner::from_seed(&[53; 32], "https://gnap.example", "events", "lookout").unwrap()
}
fn token(signer: &SetSigner, id: &str, event: &str) -> String {
    signer
        .sign(&SetClaims {
            iss: "https://gnap.example".into(),
            aud: "lookout".into(),
            jti: id.into(),
            iat: 100,
            events: BTreeMap::from([(
                event.into(),
                json!({"sub_id":{"format":"opaque","id":"grant"},"event_timestamp":100}),
            )]),
        })
        .unwrap()
}
#[test]
fn signed_revocation_invalidates_existing_work_but_never_issues_authority() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let watch = receiver.watch().unwrap();
    watch.check().unwrap();
    receiver
        .receive(
            &token(
                &signer,
                "one",
                "https://logusoperandi.org/events/grant-revoked",
            ),
            100,
        )
        .unwrap();
    assert!(watch.check().is_err());
    // A new watch is only a change detector; the caller must authorize anew.
    receiver.watch().unwrap().check().unwrap();
    assert!(watch.check().is_err());
}
#[test]
fn duplicate_delivery_does_not_cancel_newly_authorized_work() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let jwt = token(
        &signer,
        "one",
        "https://logusoperandi.org/events/policy-changed",
    );
    receiver.receive(&jwt, 100).unwrap();
    let watch = receiver.watch().unwrap();
    receiver.receive(&jwt, 101).unwrap();
    watch.check().unwrap();
}
#[test]
fn forged_event_does_not_change_state_and_conflicting_signed_id_invalidates() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let other =
        SetSigner::from_seed(&[54; 32], "https://gnap.example", "events", "lookout").unwrap();
    let watch = receiver.watch().unwrap();
    assert!(
        receiver
            .receive(
                &token(
                    &other,
                    "one",
                    "https://logusoperandi.org/events/grant-revoked"
                ),
                100
            )
            .is_err()
    );
    watch.check().unwrap();
    receiver
        .receive(
            &token(
                &signer,
                "one",
                "https://logusoperandi.org/events/session-started",
            ),
            100,
        )
        .unwrap();
    watch.check().unwrap();
    assert!(
        receiver
            .receive(
                &token(
                    &signer,
                    "one",
                    "https://logusoperandi.org/events/grant-revoked"
                ),
                100
            )
            .is_err()
    );
    assert!(watch.check().is_err());
}
#[test]
fn unknown_authenticated_events_invalidate_and_old_events_are_deliverable() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let watch = receiver.watch().unwrap();
    receiver
        .receive(
            &token(&signer, "one", "https://gnap.example/new-event"),
            1_000_000,
        )
        .unwrap();
    assert!(watch.check().is_err());
}
#[test]
fn restarted_receiver_does_not_restore_old_watches_or_ignore_replayed_revocations() {
    let signer = signer();
    let first = Receiver::new(signer.verifier());
    let old = first.watch().unwrap();
    let jwt = token(
        &signer,
        "one",
        "https://logusoperandi.org/events/grant-revoked",
    );
    first.receive(&jwt, 100).unwrap();
    let restarted = Receiver::new(signer.verifier());
    let fresh = restarted.watch().unwrap();
    restarted.receive(&jwt, 101).unwrap();
    assert!(old.check().is_err());
    assert!(fresh.check().is_err());
}

#[test]
fn future_issuance_and_wrong_audience_do_not_invalidate() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let watch = receiver.watch().unwrap();
    assert!(
        receiver
            .receive(
                &token(
                    &signer,
                    "one",
                    "https://logusoperandi.org/events/grant-revoked"
                ),
                99
            )
            .is_err()
    );
    let other =
        SetSigner::from_seed(&[53; 32], "https://gnap.example", "events", "another").unwrap();
    let jwt = other
        .sign(&SetClaims {
            iss: "https://gnap.example".into(),
            aud: "another".into(),
            jti: "two".into(),
            iat: 100,
            events: BTreeMap::from([(
                "https://logusoperandi.org/events/grant-revoked".into(),
                json!({}),
            )]),
        })
        .unwrap();
    assert!(receiver.receive(&jwt, 100).is_err());
    watch.check().unwrap();
}

#[test]
fn an_acknowledged_event_prevents_all_later_output_polls() {
    let signer = signer();
    let receiver = Arc::new(Receiver::new(signer.verifier()));
    let watch = receiver.watch().unwrap();
    let jwt = token(
        &signer,
        "one",
        "https://logusoperandi.org/events/grant-revoked",
    );
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (ack_tx, ack_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let poll_watch = watch.clone();
        let output = scope.spawn(move || {
            poll_watch.with_current(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                poll_watch.check()?;
                Ok("already in progress")
            })
        });
        entered_rx.recv().unwrap();
        let receiver = receiver.clone();
        let event = scope.spawn(move || {
            receiver.receive(&jwt, 100).unwrap();
            ack_tx.send(()).unwrap();
        });
        assert!(ack_rx.try_recv().is_err());
        release_tx.send(()).unwrap();
        assert_eq!(output.join().unwrap().unwrap(), "already in progress");
        event.join().unwrap();
        ack_rx.recv().unwrap();
        let mut exposed = false;
        assert!(
            watch
                .with_current(|| {
                    exposed = true;
                    Ok(())
                })
                .is_err()
        );
        assert!(!exposed);
    });
}
#[test]
fn removing_the_receiver_invalidates_retained_work() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let watch = receiver.watch().unwrap();
    drop(receiver);
    assert!(watch.check().is_err());
}
#[test]
fn verification_capacity_stays_with_the_worker() {
    let signer = signer();
    let receiver = Receiver::new(signer.verifier());
    let permits: Vec<_> = (0..4)
        .map(|_| receiver.verification_permit().unwrap())
        .collect();
    assert!(receiver.verification_permit().is_err());
    drop(permits);
    assert!(receiver.verification_permit().is_ok());
}
