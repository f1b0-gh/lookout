use super::*;
use crate::native::tests::Directory;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::json;

#[test]
fn holder_initializes_once_and_keeps_the_same_public_key() {
    let dir = Directory::new();
    let marker = dir.file("marker", b"test");
    let path = marker.path.parent().unwrap();
    let first = public_key(path).unwrap();
    assert_eq!(first, public_key(path).unwrap());
    assert_eq!(B64.decode(first).unwrap().len(), 97);
    assert_eq!(private_read(&path.join("appkey.scalar")).unwrap().len(), 48);
    assert!(!path.join("enrollment.json").exists());
}

#[test]
fn rejects_noncanonical_nonce_and_ambiguous_request() {
    let good = B64.encode([8; 32]);
    assert!(nonce(&good).is_ok());
    assert!(nonce("eA").is_err());
    assert!(nonce(&(good + "=")).is_err());
    assert!(
        crate::native::files::decode::<Challenge>(br#"{"challenge":"a","challenge":"b"}"#).is_err()
    );
}

#[test]
fn validates_role_and_resource_binding_before_entering_key_custody() {
    let mut slot = json!({"id":"lookout-s-client","site":"s","application":"lookout","role":"client","cluster":"az","namespace":"workloads","deployment":"lookout-owner","binding":{"application_id":"lookout","binding_id":"lookout-s-read","audience":"https://home.example/lookout","resource_id":"lookout:tenant:A:site:s:alerts","action":"read"}});
    let parse = |value: &serde_json::Value| serde_json::from_value::<Slot>(value.clone()).unwrap();
    assert!(parse(&slot).validate("A", Role::Client).is_ok());
    assert!(parse(&slot).validate("A", Role::ResourceServer).is_err());
    slot["binding"]["action"] = json!("write");
    assert!(parse(&slot).validate("A", Role::Client).is_err());
}

#[test]
fn renewed_proof_names_and_signs_the_exact_initial_bytes() {
    let key = lo_sig::SigningKey::es384("test-credential", [3; 48]).unwrap();
    let binding = lo_appkey::Binding::es384(
        lo_kernel::Aid([4; 32]),
        lo_appkey::Purpose::Application,
        DOMAIN,
        0,
        1,
        1000,
        key.public_key().try_into().unwrap(),
    )
    .unwrap();
    let assignment:Assignment=serde_json::from_value(json!({"tenant":"A","deployment_uid":"b16b290c-934e-4702-a87b-5beefea22732",
        "slot":{"id":"lookout-lab-client","site":"lab","application":"lookout","role":"client","cluster":"lab","namespace":"workloads","deployment":"lookout-owner",
        "binding":{"binding_id":"lookout-lab-read","application_id":"lookout","audience":"https://home.example/lookout","resource_id":"lookout:tenant:A:site:lab:alerts","action":"read"}},
        "custody":{"role":"client","trust":{"path":"/private/trust","sha256":"1".repeat(64)},"scalar_file":"/private/appkey.scalar"}})).unwrap();
    let first = Challenge {
        challenge: B64.encode([4; 32]),
        dossier: None,
    };
    let raw = signed_evidence(&assignment, first, &binding, &key, None).unwrap();
    let renew = |nonce: u8, dossier: &[u8]| Challenge {
        challenge: B64.encode([nonce; 32]),
        dossier: Some(B64.encode(dossier)),
    };
    let doc: Value = serde_json::from_slice(
        &signed_evidence(&assignment, renew(5, &raw), &binding, &key, None).unwrap(),
    )
    .unwrap();
    let signed = B64.decode(doc["statement"].as_str().unwrap()).unwrap();
    let body: Value = serde_json::from_slice(&signed).unwrap();
    assert_eq!(body["evidence_sha256"], hex::encode(Sha256::digest(&raw)));
    let verifier = lo_sig::VerificationKey::es384("test-credential", key.public_key()).unwrap();
    let signature = B64.decode(doc["signature"].as_str().unwrap()).unwrap();
    assert!(
        verifier
            .try_verify(&proof_bytes(REFRESH, &signed), &signature)
            .unwrap()
    );
    assert!(
        !verifier
            .try_verify(&proof_bytes(POP, &signed), &signature)
            .unwrap()
    );
    assert!(signed_evidence(&assignment, renew(4, &raw), &binding, &key, None).is_err());
    let mut broken: Value = serde_json::from_slice(&raw).unwrap();
    broken["evidence"]["signature"] = json!(B64.encode([0; 96]));
    assert!(
        signed_evidence(
            &assignment,
            renew(5, &serde_json::to_vec(&broken).unwrap()),
            &binding,
            &key,
            None
        )
        .is_err()
    );
    assert!(
        signed_evidence(
            &assignment,
            renew(5, &raw),
            &binding,
            &key,
            Some("another-role")
        )
        .is_err()
    );
}

pub(super) const ALERT_ID: &str = "aaaaaaaa-1020-4030-8040-05060708090a";

pub(super) fn site_assignment(source: bool) -> Value {
    let event = "b".repeat(64);
    let base = "lookout:tenant:A:site:site-a1:alerts";
    let (id, binding, resource) = if source {
        let binding = format!("lookout-site-a1-source-{event}-read");
        (
            format!("{binding}-client"),
            binding,
            format!("{base}:{ALERT_ID}:source-event:{event}"),
        )
    } else {
        (
            "lookout-site-a1-client".into(),
            ALERT_BINDING.into(),
            base.into(),
        )
    };
    json!({
        "tenant":"A","deployment_uid":"b16b290c-934e-4702-a87b-5beefea22732",
        "slot":{
            "id":id,"site":"site-a1","application":"lookout","role":"client","cluster":"lab","namespace":"test","deployment":"lookout",
            "binding":{"binding_id":binding,"application_id":"lookout","audience":AUDIENCE,"resource_id":resource,"action":"read"}
        },
        "custody":{"role":"client","trust":{"path":"/private/trust","sha256":"e".repeat(64)},"scalar_file":"/private/appkey.scalar"}
    })
}

#[test]
fn source_enrollment_checks_the_two_resource_segments_role_binding_and_audience() {
    let mut assignment = site_assignment(true);
    let check = |value: &Value, role| {
        let assignment: Assignment = serde_json::from_value(value.clone()).unwrap();
        assignment
            .slot
            .validate(&assignment.tenant, role)
            .map(Route::path)
    };
    let event = "b".repeat(64);
    for role in [Role::Client, Role::ResourceServer] {
        let suffix = if role == Role::Client {
            "client"
        } else {
            "resource-server"
        };
        assignment["slot"]["role"] = json!(role);
        assignment["slot"]["id"] = json!(format!("lookout-site-a1-source-{event}-read-{suffix}"));
        assert_eq!(
            check(&assignment, role).unwrap(),
            format!("/api/alerts/{ALERT_ID}/source-events/{event}")
        );
        let resource = assignment["slot"]["binding"]["resource_id"]
            .as_str()
            .unwrap();
        for other in [
            resource.replace(":site-a1:", ":site-a2:"),
            resource.replace(":A:", ":B:"),
            resource.replace(ALERT_ID, &ALERT_ID.to_uppercase()),
            resource.replace(ALERT_ID, &"1".repeat(64)),
            resource.replace(&event, &event.to_uppercase()),
            resource.replace("source-event:", "source-events:"),
            format!("{resource}:extra"),
        ] {
            let mut bad = assignment.clone();
            bad["slot"]["binding"]["resource_id"] = json!(other);
            assert!(check(&bad, role).is_err());
        }
        for (field, value) in [
            ("audience", "https://home.gnappy.org/elastic"),
            ("action", "write"),
            ("binding_id", ALERT_BINDING),
        ] {
            let mut bad = assignment.clone();
            bad["slot"]["binding"][field] = json!(value);
            assert!(check(&bad, role).is_err());
        }
    }
}

#[test]
fn source_client_requires_the_same_appointed_workload_and_key() {
    let dir = Directory::new();
    let marker = dir.file("marker", b"test");
    let path = marker.path.parent().unwrap();
    let mut base = site_assignment(false);
    let mut source = site_assignment(true);
    for document in [&mut base, &mut source] {
        document["custody"]["scalar_file"] = json!(path.join("appkey.scalar"));
    }
    let base: Assignment = serde_json::from_value(base).unwrap();
    let verify = |value: &Value| {
        dir.file(
            "source-assignment.json",
            &serde_json::to_vec(value).unwrap(),
        );
        routes::client_source(path, &base)
    };
    assert!(verify(&source).is_ok());
    for pointer in [
        "/slot/cluster",
        "/slot/deployment",
        "/deployment_uid",
        "/custody/scalar_file",
        "/custody/trust/path",
    ] {
        let mut bad = source.clone();
        *bad.pointer_mut(pointer).unwrap() = json!("other");
        assert!(verify(&bad).is_err());
    }
}

#[test]
fn source_presenter_matches_both_configured_ids_and_its_own_binding() {
    let mut assigned = site_assignment(true);
    let event = "b".repeat(64);
    let binding = format!("lookout-site-a1-source-{event}-read");
    assigned["slot"]["id"] = json!(format!("{binding}-resource-server"));
    assigned["slot"]["role"] = json!("resource_server");
    let slot: Slot = serde_json::from_value(assigned["slot"].clone()).unwrap();
    let route = slot.validate("A", Role::ResourceServer).unwrap();
    let key = json!({"file":"/private/key","not_before":1,"not_after":2});
    let config = json!({
        "authority_origin":AUTHORITY,"authority_ca_file":"/private/ca","resource_server":"same-alias",
        "resource_id":"lookout:tenant:A:site:site-a1:alerts","audience":AUDIENCE,"resource_uri":format!("{AUDIENCE}/api/alerts"),
        "source_profile":"/private/site","source_sha256":"a".repeat(64),"applicant_issuer":"https://issuer.example/A",
        "reviewed_binding_id":ALERT_BINDING, "presenter":key,"holder":key,
        "source_event":{"binding_id":binding,"alert_id":ALERT_ID,"source_event_id":event,"file":"/private/event","sha256":"d".repeat(64)}
    });
    let matches =
        |value| route.matches_profile(&slot, "A", &serde_json::from_value(value).unwrap());
    assert!(matches(config.clone()));
    for pointer in [
        "/reviewed_binding_id",
        "/resource_id",
        "/source_event/binding_id",
        "/source_event/alert_id",
        "/source_event/source_event_id",
    ] {
        let mut bad = config.clone();
        *bad.pointer_mut(pointer).unwrap() = json!("other");
        assert!(!matches(bad));
    }
}
