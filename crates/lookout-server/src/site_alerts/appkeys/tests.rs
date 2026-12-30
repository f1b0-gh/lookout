use super::*;
use crate::{native::tests::Directory, state::event};
use lo_appkey::{Binding, KeySet};
use lo_gnap_db::{Admission, Aes256Gcm, StoreClock, StoreOptions};
use lo_gnap_http::ProofMethod;
use lo_kernel::{event::decode_event, signing::SlhDsaShake128sKey};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{Value, json};

struct Identity {
    trust: PinnedFile,
    scalar: PinnedFile,
    signer: SoftwareSigner,
}

fn pin(file: PinnedFile) -> Value {
    json!({"path": file.path, "sha256": file.sha256})
}

fn enroll(dir: &Directory, name: &str, seed: u8, now: u64) -> Identity {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut first = SlhDsaShake128sKey::generate(&mut rng);
    let mut second = SlhDsaShake128sKey::generate(&mut rng);
    let third = SlhDsaShake128sKey::generate(&mut rng);
    let inception = first
        .sign_event(&event(
            0,
            [0; 32],
            first.key_digest(),
            second.key_digest(),
            [0; 32],
        ))
        .unwrap();
    let decoded = decode_event(&inception).unwrap();
    let aid = decoded.inception_aid().unwrap();
    let scalar = [seed; 48];
    let key = lo_sig::SigningKey::es384("test", scalar).unwrap();
    let binding = Binding::es384(
        aid,
        Purpose::Application,
        b"hsig-lo-http-v1:gnap.example",
        0,
        now - 60,
        now + 1800,
        key.public_key().try_into().unwrap(),
    )
    .unwrap();
    let mut keyset = KeySet::new(aid);
    keyset.grant(binding.clone()).unwrap();
    let anchor = second
        .sign_event(&event(
            1,
            decoded.said(),
            second.key_digest(),
            third.key_digest(),
            keyset.commitment(),
        ))
        .unwrap();
    let head = decode_event(&anchor).unwrap().said();
    let file = |suffix: &str, bytes: &[u8]| dir.file(&format!("{name}-{suffix}"), bytes);
    let config = json!({
        "version":1, "binding":pin(file("binding",&binding.encode())), "keyset":pin(file("keyset",&keyset.encode())),
        "events":[pin(file("inception",&inception)),pin(file("anchor",&anchor))],
        "checkpoint":{"aid":aid.0,"sequence":1,"digest":head,"observed_at":now-60,"valid_until":now+1800}
    });
    Identity {
        trust: file("trust", &serde_json::to_vec(&config).unwrap()),
        scalar: file("scalar", &scalar),
        signer: SoftwareSigner::from_es384_scalar(&scalar, &binding.encode()).unwrap(),
    }
}

#[tokio::test]
async fn verifies_anchored_holder_and_an_independent_introspection_presenter() {
    let dir = Directory::new();
    let issued = SystemClock.now().unwrap();
    let rs = enroll(&dir, "resource", 0x75, issued);
    let app = enroll(&dir, "application", 0x76, issued);
    let store = Arc::new(
        lo_gnap_db::LedgerFixture::start("site-proof-test")
            .await
            .unwrap()
            .into_store(
                Arc::new(Aes256Gcm::new([2; 32]).unwrap()),
                Arc::new(SystemClock),
                StoreOptions::default(),
                Admission::default(),
                [3; 32],
            )
            .await
            .unwrap(),
    );
    let origin = url::Url::parse("https://gnap.example").unwrap();
    let load_roles =
        |presenter: &Identity, scalar: &Path, holder: &PinnedFile, domain: &url::Url| {
            load(&presenter.trust, scalar, holder, domain, store.clone())
        };
    let (verify_holder, sign_rs) = load_roles(&rs, &rs.scalar.path, &app.trust, &origin).unwrap();
    assert!(load_roles(&rs, &app.scalar.path, &app.trust, &origin).is_err());
    assert!(load_roles(&app, &app.scalar.path, &app.trust, &origin).is_err());
    let foreign = url::Url::parse("https://foreign.example").unwrap();
    assert!(load_roles(&rs, &rs.scalar.path, &app.trust, &foreign).is_err());

    let mut wrong_pin = app.trust.clone();
    wrong_pin.sha256[0] ^= 0xff;
    assert!(load_roles(&rs, &rs.scalar.path, &wrong_pin, &origin).is_err());

    let mut forked: Value = serde_json::from_slice(&app.trust.read(65_536).unwrap()).unwrap();
    forked["checkpoint"]["digest"] = json!(vec![0u8; 32]);
    let fork = dir.file("wrong-kel-head", &serde_json::to_vec(&forked).unwrap());
    assert!(load_roles(&rs, &rs.scalar.path, &fork, &origin).is_err());

    let wire = RequestEnvelope::new(
        "GET",
        "https://home.example/lookout/api/alerts",
        vec![("authorization".into(), b"GNAP test-token".to_vec())],
        vec![],
    )
    .unwrap();
    let now = SystemClock.now().unwrap();
    let get = app
        .signer
        .sign_envelope(&wire, now, now + 25, "site-holder-get")
        .unwrap();
    let proof = verify_holder.authenticate(get.clone()).await.unwrap();
    assert_eq!(proof.proof_method(), ProofMethod::Appkey);
    assert_eq!(proof.key_id(), app.signer.key_id());
    assert!(verify_holder.authenticate(get).await.is_err());
    let authority = lo_gnap_client::IntrospectionClient::new_pinned(
        "https://gnap.example/gnap/introspect",
        "https://gnap.example/gnap/grant",
        "https://home.example/lookout",
        "test-rs",
        sign_rs.clone(),
        lo_gnap_client::HttpOptions {
            ca_pem: Some(
                include_bytes!("../../../../lookout-auth/tests/support/test-only-cert.pem")
                    .to_vec(),
            ),
            ..Default::default()
        },
    )
    .unwrap();
    let now = SystemClock.now().unwrap();
    let introspection = authority
        .prepare("test-token", None, now)
        .unwrap()
        .sign(&sign_rs, now, now + 25, "site-rs-introspect")
        .unwrap();
    let rs_trust = trusted(&rs.trust, b"hsig-lo-http-v1:gnap.example").unwrap();
    let rs_verifier = HolderVerifier {
        gate: gate(&rs_trust, Operation::AcceptLive, SystemClock),
        trust: rs_trust,
        replay: store.clone(),
    };
    assert!(
        verify_holder
            .authenticate(introspection.clone())
            .await
            .is_err()
    );
    assert_eq!(
        rs_verifier
            .authenticate(introspection)
            .await
            .unwrap()
            .key_id(),
        rs.signer.key_id()
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn operational_client_uses_only_current_observations_of_its_enrolled_head() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    struct Fixed(u64);
    impl StoreClock for Fixed {
        fn now(&self) -> std::result::Result<u64, lo_gnap_db::StoreError> {
            Ok(self.0)
        }
    }
    let dir = Directory::new();
    let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../native/trust-fixtures/wic-operational.json"
    ))
    .unwrap();
    let bytes = B64.decode(fixture["binding"].as_str().unwrap()).unwrap();
    let binding = Binding::decode(&bytes).unwrap();
    let start = binding.not_before() + 10;
    let now = start + 35;
    let pin = |name, bytes: &[u8]| {
        let file = dir.file(name, bytes);
        json!({"path":file.path,"sha256":file.sha256})
    };
    let anchor = json!({"aid":binding.aid().0,"sequence":fixture["head_sn"],
        "digest":hex::decode(fixture["head_said"].as_str().unwrap()).unwrap(),
        "observed_at":start, "valid_until":start+30});
    let observation = dir.file("last-observation", &serde_json::to_vec(&anchor).unwrap());
    let write = |head: &serde_json::Value| {
        std::fs::write(&observation.path, serde_json::to_vec(head).unwrap()).unwrap()
    };
    let profile = json!({"version":3,"binding":pin("binding",&bytes),
        "keyset":pin("keys",&B64.decode(fixture["keyset"].as_str().unwrap()).unwrap()),
        "operational_packet":pin("packet",include_bytes!("../../native/trust-fixtures/wic-operational.packet")),
        "checkpoint":anchor,"checkpoint_file":observation.path});
    let config_file = dir.file("trust", &serde_json::to_vec(&profile).unwrap());
    let config = ClientConfig::read(&config_file).expect("current operational observation profile");
    let trust = Arc::new(
        config
            .load_profile(&Fixed(start), ApplicationProfile::Es384)
            .unwrap()
            .client,
    );
    let signer = SoftwareSigner::from_es384_scalar(&[7; 48], &bytes).unwrap();
    let presenter = SoftwareSigner::from_es384_scalar(&[7; 48], &bytes)
        .unwrap()
        .with_algorithm_gate(gate(&trust, Operation::Sign, Fixed(now)));
    let req = RequestEnvelope::new(
        "GET",
        "https://home.gnappy.org/lookout/api/alerts",
        vec![],
        vec![],
    )
    .unwrap();
    let signed = || {
        signer
            .sign_envelope(&req, now, now + 25, "after-observation-renewal")
            .unwrap()
    };
    let store = lo_gnap_db::LedgerFixture::start("wic-renewal-test")
        .await
        .unwrap()
        .into_store(
            Arc::new(Aes256Gcm::new([2; 32]).unwrap()),
            Arc::new(Fixed(now)),
            StoreOptions::default(),
            Admission::default(),
            [3; 32],
        )
        .await
        .unwrap();
    let accept = gate(&trust, Operation::AcceptLive, Fixed(now));
    let clock = Fixed(now);
    let verify = || trust.authenticate_with_gate(signed(), &clock, &store, accept.clone());
    let sign = || presenter.sign_envelope(&req, now, now + 25, "observe-sign");
    assert!(sign().is_err());
    assert!(verify().await.is_err());
    let mut fresh = anchor.clone();
    fresh["observed_at"] = json!(now);
    fresh["valid_until"] = json!(now + 60);
    for (field, invalid) in [
        ("aid", json!(vec![1; 32])),
        ("sequence", json!(0)),
        ("digest", json!(vec![0; 32])),
        ("observed_at", json!(now + 1)),
        ("valid_until", json!(now + 301)),
    ] {
        let mut bad = fresh.clone();
        bad[field] = invalid;
        write(&bad);
        assert!(sign().is_err(), "{field}");
        assert!(verify().await.is_err(), "{field}");
    }
    write(&fresh);
    assert!(sign().is_ok());
    assert_eq!(verify().await.unwrap().key_id(), signer.key_id());
    assert!(
        config
            .load_profile(&clock, ApplicationProfile::Es384)
            .is_ok()
    );
    // A formerly valid head observation cannot roll back the process floor.
    fresh["observed_at"] = json!(now - 1);
    write(&fresh);
    assert!(sign().is_err());
    std::fs::remove_file(&observation.path).unwrap();
    assert!(sign().is_err());
    store.close().await.unwrap();
}
