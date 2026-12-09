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
