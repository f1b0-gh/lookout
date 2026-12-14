//! Public output of a disposable hybrid WIC with an ES384 operational delegation.
use super::{Checkpoint, ClientConfig};
use crate::native::tests::Directory;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use lo_appkey::{ApplicationProfile, Binding, KeySet};
use lo_crypto_profiles::policy::{Decision, Operation, Request, Role};
use lo_gnap_client::SoftwareSigner;
use lo_gnap_db::{
    Admission, Aes256Gcm, SlateGnapStore, StoreClock, StoreError, StoreOptions,
    object_store::memory::InMemory,
};
use lo_gnap_http::RequestEnvelope;
use std::sync::Arc;

struct Fixed(u64);
impl StoreClock for Fixed {
    fn now(&self) -> Result<u64, StoreError> {
        Ok(self.0)
    }
}

#[tokio::test]
async fn verifies_a_signed_request_with_the_guarded_operational_packet_and_independent_head() {
    let dir = Directory::new();
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("trust-fixtures/wic-operational.json")).unwrap();
    let decode = |key: &str| B64.decode(fixture[key].as_str().unwrap()).unwrap();
    let bytes = decode("binding");
    let binding = Binding::decode(&bytes).unwrap();
    let head: [u8; 32] = hex::decode(fixture["head_said"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let parent: lo_did::Did = fixture["actor"].as_str().unwrap().parse().unwrap();
    let now = binding.not_before() + 15;
    let clock = Arc::new(Fixed(now));
    let packet = include_bytes!("trust-fixtures/wic-operational.packet");
    let mut profile = ClientConfig {
        version: 2,
        checkpoint_file: None,
        binding: dir.file("binding", &bytes),
        keyset: dir.file("keys", &decode("keyset")),
        events: vec![],
        operational_packet: Some(dir.file("packet", packet)),
        checkpoint: Checkpoint {
            aid: parent.aid().0,
            sequence: fixture["head_sn"].as_u64().unwrap(),
            digest: head,
            observed_at: now - 1,
            valid_until: now + 300,
        },
    };
    let load = |p: &ClientConfig| p.load_profile(clock.as_ref(), ApplicationProfile::Es384);
    let admitted = load(&profile).unwrap();
    assert_eq!(fixture["key_id"].as_str(), Some(admitted.key_id.as_str()));
    assert_eq!(binding.public_key(), decode("point"));
    let req = RequestEnvelope::new(
        "GET",
        "https://home.gnappy.org/lookout/api/alerts",
        vec![("authorization".into(), b"GNAP test-token".to_vec())],
        vec![],
    )
    .unwrap();
    let signer = SoftwareSigner::from_es384_scalar(&[7; 48], &bytes).unwrap();
    let signed = signer
        .sign_envelope(&req, now, now + 25, "operational-packet-fixture")
        .unwrap();
    let store = SlateGnapStore::provision_admitted(
        "wic-packet-fixture",
        Arc::new(InMemory::new()),
        Arc::new(Aes256Gcm::new([2; 32]).unwrap()),
        clock.clone(),
        StoreOptions::default(),
        Admission::default(),
        [3; 32],
    )
    .await
    .unwrap();
    let gate = Arc::new(|r: Request| {
        if r.algorithm == lo_crypto_profiles::Algorithm::Es384
            && r.operation == Operation::AcceptLive
            && matches!(r.role, Role::Possession | Role::HttpMessage)
        {
            Decision::Accept
        } else {
            Decision::Reject
        }
    });
    let auth = admitted
        .client
        .authenticate_with_gate(signed.clone(), clock.as_ref(), &store, gate.clone())
        .await
        .unwrap();
    assert_eq!(auth.key_id(), signer.key_id());
    assert!(
        admitted
            .client
            .authenticate_with_gate(signed, clock.as_ref(), &store, gate)
            .await
            .is_err()
    );
    store.close().await.unwrap();
    assert!(
        profile
            .load_profile(&Fixed(now + 300), ApplicationProfile::Es384)
            .is_err()
    );
    profile.checkpoint.digest[0] ^= 0x80;
    assert!(load(&profile).is_err());
    profile.checkpoint.digest = head;
    profile.checkpoint.aid[0] ^= 1;
    assert!(load(&profile).is_err());
    profile.checkpoint.aid = parent.aid().0;
    let correct = profile.keyset.clone();
    profile.keyset = dir.file("empty-keyset", &KeySet::new(parent.aid()).encode());
    assert!(load(&profile).is_err());
    profile.keyset = correct;
    let mut damaged = packet.to_vec();
    let last = damaged.last_mut().unwrap();
    *last ^= 1;
    profile.operational_packet = Some(dir.file("damaged", &damaged));
    assert!(load(&profile).is_err());
}
