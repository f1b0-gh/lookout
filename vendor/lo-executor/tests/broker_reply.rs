use lo_executor::{
    broker::{self, Operation},
    digest,
    launch::Start,
    Descriptor,
};
use serde_json::{json, Value};

fn start() -> Start {
    serde_json::from_value(json!({"request":{"worker":"worker", "deployment":"deployment",
        "incarnation":"a".repeat(64), "sequence":1, "binding":{"task":"task", "invocation":"invocation",
        "attempt":1, "generation":1, "package":"b".repeat(64), "action":"review",
        "input_digest":digest(b"{}"), "context_digest":"c".repeat(64), "not_after":100}}, "input":"{}"})).unwrap()
}

#[test]
fn execution_replies_refuse_malformed_duplicate_extra_and_substituted_fields() {
    let start = start();
    let operation = Operation::Execute {
        start: start.clone(),
    };
    let reply = json!({"Ok":{"record":{"phase":"completed", "request":start.request,
        "request_digest":broker::request_digest(&start).unwrap(), "result":{"Ok":"{}"}}}});
    let bytes = serde_json::to_vec(&reply).unwrap();
    assert!(broker::reply_for(&operation, &bytes).is_ok());
    for (pointer, value) in [
        ("/Ok/record/request/sequence", json!(2)),
        ("/Ok/record/request/binding/package", json!("d".repeat(64))),
        ("/Ok/record/request_digest", json!("e".repeat(64))),
        ("/Ok/record/phase", json!("retired")),
    ] {
        let mut changed = reply.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(
            broker::reply_for(&operation, &serde_json::to_vec(&changed).unwrap()).is_err(),
            "{pointer}"
        );
    }
    let mut extra = reply.clone();
    extra["Ok"]["scope_closed"] = json!(true);
    assert!(broker::reply_for(&operation, &serde_json::to_vec(&extra).unwrap()).is_err());
    let text = String::from_utf8(bytes).unwrap().replace(
        "\"phase\":\"completed\"",
        "\"phase\":\"uncertain\",\"phase\":\"completed\"",
    );
    assert!(broker::reply_for(&operation, text.as_bytes()).is_err());
    for bytes in [b"{".as_slice(), b"null", &vec![b' '; 16385]] {
        assert!(broker::reply_for(&operation, bytes).is_err());
    }
    let mut uncertain = reply;
    uncertain["Ok"]["record"]["phase"] = json!("uncertain");
    uncertain["Ok"]["record"]
        .as_object_mut()
        .unwrap()
        .remove("result");
    let observe = Operation::Observe {
        request: start.request.clone(),
        request_digest: broker::request_digest(&start).unwrap(),
    };
    assert!(broker::reply_for(&observe, &serde_json::to_vec(&uncertain).unwrap()).is_ok());
}

#[test]
fn package_replies_are_bound_to_original_stage_or_inspect_without_activation_rights() {
    let descriptor: Descriptor =
        serde_json::from_value(json!({"format":1, "component":"a".repeat(64),
        "actions":{"review":"evaluate"}}))
        .unwrap();
    let pin = descriptor.pin().unwrap();
    let reply = json!({"Ok":{"pin":pin, "descriptor":descriptor}});
    let bytes = serde_json::to_vec(&reply).unwrap();
    for operation in [
        Operation::Stage {
            descriptor: descriptor.clone(),
            approved: pin.clone(),
        },
        Operation::Inspect { pin: pin.clone() },
    ] {
        assert!(broker::reply_for(&operation, &bytes).is_ok());
    }
    assert!(broker::reply_for(
        &Operation::Inspect {
            pin: "b".repeat(64)
        },
        &bytes
    )
    .is_err());
    assert!(broker::reply_for(&Operation::Execute { start: start() }, &bytes).is_err());
    let mut changed: Value = reply;
    changed["Ok"]["descriptor"]["actions"]["other"] = json!("evaluate");
    assert!(broker::reply_for(
        &Operation::Inspect { pin },
        &serde_json::to_vec(&changed).unwrap()
    )
    .is_err());
}

#[test]
fn lifecycle_replies_bind_original_token_and_seal_requires_no_more_writes() {
    let token = "a".repeat(64);
    for kind in ["initialize", "seal"] {
        let operation: Operation =
            serde_json::from_value(json!({"kind":kind,"token":token})).unwrap();
        let sealed = json!({"Ok":{"token":token,"accepting":false}});
        assert!(broker::reply_for(&operation, &serde_json::to_vec(&sealed).unwrap()).is_ok());
        let wrong = json!({"Ok":{"token":"b".repeat(64),"accepting":false}});
        assert!(broker::reply_for(&operation, &serde_json::to_vec(&wrong).unwrap()).is_err());
        let open = json!({"Ok":{"token":token,"accepting":true}});
        assert_eq!(
            broker::reply_for(&operation, &serde_json::to_vec(&open).unwrap()).is_ok(),
            kind == "initialize"
        );
        let extra = json!({"Ok":{"token":token,"accepting":false,"retired":true}});
        assert!(broker::reply_for(&operation, &serde_json::to_vec(&extra).unwrap()).is_err());
    }
}
