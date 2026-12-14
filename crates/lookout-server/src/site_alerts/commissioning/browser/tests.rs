use super::super::tests::{ALERT_ID, site_assignment};
use super::*;
use serde_json::Value;

#[test]
fn holder_receives_the_full_finish_query_with_bounded_ipc() {
    let wire = |operation, source_event| {
        serde_json::to_vec(&HolderRequest {
            session: "a".repeat(64),
            operation,
            source_event,
        })
        .unwrap()
    };
    let query = "\\".repeat(MAX_FINISH_QUERY_BYTES);
    let valid = wire(Operation::Finish(query.clone()), None);
    assert!(matches!(
        decode_browser_request(&valid).unwrap().operation,
        Operation::Finish(actual) if actual == query
    ));
    let too_long = wire(Operation::Finish(query + "x"), None);
    assert!(decode_browser_request(&too_long).is_err());
    let oversized_read = wire(Operation::Read, Some("x".repeat(MAX_OPERATION_BYTES)));
    assert!(decode_browser_request(&oversized_read).is_err());
}

fn test_owner(origin: String, http: HttpTransport) -> (Owner, lo_sig::VerificationKey) {
    let at = clock().unwrap();
    let scalar = [0x27; 48];
    let key = lo_sig::SigningKey::es384("test", scalar).unwrap();
    let binding = lo_appkey::Binding::es384(
        lo_kernel::Aid([8; 32]),
        lo_appkey::Purpose::Application,
        DOMAIN,
        0,
        at - 60,
        at + 600,
        key.public_key().try_into().unwrap(),
    )
    .unwrap();
    let signer = SoftwareSigner::from_es384_scalar(&scalar, &binding.encode()).unwrap();
    let verifier = lo_sig::VerificationKey::es384(&signer.key_id(), key.public_key()).unwrap();
    let target = |source, digit: &str| {
        Target::new(
            &serde_json::from_value(site_assignment(source)).unwrap(),
            &format!("rr1:{}", digit.repeat(64)),
        )
        .unwrap()
    };
    let owner = Owner {
        redirect_finish: false,
        source_redirect_finish: false,
        signer,
        origin,
        http,
        alerts: target(false, "1"),
        source: Some(target(true, "2")),
        combined_result: false,
        flows: BTreeMap::new(),
        cooldowns: BTreeMap::new(),
    };
    (owner, verifier)
}

#[tokio::test]
async fn separate_grants_for_one_session_sign_only_the_appointed_source_uri() {
    let at = clock().unwrap();
    let (mut owner, verifier) = test_owner(
        AUTHORITY.into(),
        HttpTransport::new(HttpOptions::default()).unwrap(),
    );
    let session = "c".repeat(64);
    let path = format!("/api/alerts/{ALERT_ID}/source-events/{}", "b".repeat(64));
    let read = |selected: Option<&str>| HolderRequest {
        session: session.clone(),
        operation: Operation::Read,
        source_event: selected.map(str::to_owned),
    };
    let mut alerts = owner.begin(&owner.alerts, at, false).unwrap();
    let issued = |right: &Access, token| {
        serde_json::to_vec(&json!({
            "access_token":{"value":token, "access":[right],"expires_in":120}
        }))
        .unwrap()
    };
    assert!(matches!(
        alerts
            .receive(
                &owner.alerts,
                AUTHORITY,
                200,
                &issued(&owner.alerts.right, "inbox"),
                at
            )
            .unwrap(),
        Reply::Ready
    ));
    owner.flows.insert((session.clone(), Scope::Alerts), alerts);
    assert!(matches!(
        owner.dispatch(read(Some(&path))).await.unwrap(),
        Reply::Required
    ));

    let target = owner.source.as_ref().unwrap();
    let mut wrong = owner.begin(target, at, false).unwrap();
    assert!(matches!(
        wrong
            .receive(
                target,
                AUTHORITY,
                200,
                &issued(&owner.alerts.right, "inbox"),
                at
            )
            .unwrap(),
        Reply::Refused
    ));
    let mut grant = owner.begin(target, at, false).unwrap();
    let request = &grant.retry.as_ref().unwrap().envelope().body;
    assert_eq!(
        serde_json::from_slice::<Value>(request).unwrap()["access_token"]["access"],
        json!([target.reference])
    );
    assert!(matches!(
        grant
            .receive(target, AUTHORITY, 200, &issued(&target.right, "event"), at)
            .unwrap(),
        Reply::Ready
    ));
    owner.flows.insert((session.clone(), Scope::Source), grant);

    assert!(matches!(
        owner
            .dispatch(read(Some(&(path.clone() + "?x"))))
            .await
            .unwrap(),
        Reply::Refused
    ));
    assert!(matches!(
        owner
            .dispatch(read(Some(
                &path.replace(ALERT_ID, "bbbbbbbb-1020-4030-8040-05060708090a")
            )))
            .await
            .unwrap(),
        Reply::Refused
    ));
    let Reply::Proof { headers } = owner.dispatch(read(Some(&path))).await.unwrap() else {
        panic!("source proof required")
    };
    let headers: BTreeMap<_, _> = headers.into_iter().collect();
    assert_eq!(headers["authorization"], "GNAP event");
    let limits = lo_sig::Limits::default();
    let wire = &headers["signature-input"];
    let input =
        lo_sig::SignatureInput::parse(wire, wire.split_once('=').unwrap().0, &limits).unwrap();
    let verify = |target: &str| {
        let mut message =
            lo_sig::Message::request("GET", "https", "home.gnappy.org", target).unwrap();
        for (name, value) in &headers {
            message.add_header(name, value.as_bytes()).unwrap();
        }
        lo_sig::verify_crypto(&message, &input, &headers["signature"], &verifier, &limits)
    };
    assert!(verify(&format!("/lookout{path}")).is_ok());
    assert!(verify("/lookout/api/alerts").is_err());
    let Reply::Proof { headers } = owner.dispatch(read(None)).await.unwrap() else {
        panic!("inbox proof required")
    };
    assert!(headers.contains(&("authorization".into(), "GNAP inbox".into())));
}

#[test]
fn management_reference_selects_only_token_zero_on_the_enrolled_authority() {
    let grant_id = "a".repeat(64);
    let path = format!("/gnap/token/{grant_id}/0");
    let want = "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb";
    assert_eq!(
        management_reference(AUTHORITY, &format!("{AUTHORITY}{path}")).as_deref(),
        Some(want)
    );
    for uri in [
        format!("https://other.invalid{path}"),
        format!("{AUTHORITY}.other.invalid{path}"),
        format!("{AUTHORITY}@other.invalid{path}"),
        format!("{AUTHORITY}{path}?a=b"),
        format!("{AUTHORITY}{path}#x"),
        format!("{AUTHORITY}/gnap/token/{grant_id}/1"),
        format!("{AUTHORITY}/gnap/token/{grant_id}%2f0"),
        format!("{AUTHORITY}/gnap/token/{}/0", grant_id.to_uppercase()),
        format!("{AUTHORITY}/gnap/token/../{grant_id}/0"),
    ] {
        assert!(management_reference(AUTHORITY, &uri).is_none());
    }
}

mod management;

mod quota;

async fn test_authority() -> (
    tokio::net::TcpListener,
    tokio_rustls::TlsAcceptor,
    String,
    HttpTransport,
) {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(cert.der())
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let http = HttpTransport::new_pinned(HttpOptions {
        ca_pem: Some(pem.into_bytes()),
        timeout: Duration::from_secs(5),
        response_limit: 4096,
    })
    .unwrap();
    (listener, Arc::new(config).into(), origin, http)
}

#[test]
fn primary_return_preserves_polling_and_binds_the_configured_callback() {
    let (mut owner, _) = test_owner(
        AUTHORITY.into(),
        HttpTransport::new(HttpOptions::default()).unwrap(),
    );
    let at = clock().unwrap();
    owner.redirect_finish = true;
    for (target, redirect, expected) in [
        (&owner.alerts, true, true),
        (&owner.alerts, false, false),
        (owner.source.as_ref().unwrap(), true, false),
    ] {
        let grant = owner.begin(target, at, redirect).unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&grant.retry.as_ref().unwrap().envelope().body).unwrap();
        assert_eq!(body.pointer("/interact/finish").is_some(), expected);
        if expected {
            assert_eq!(body["interact"]["finish"]["method"], "redirect");
            assert_eq!(body["interact"]["finish"]["uri"], ALERT_FINISH);
            assert!(body["interact"]["finish"]["nonce"].as_str().unwrap().len() >= 32);
        }
    }
    owner.redirect_finish = false;
    assert!(
        owner
            .begin(&owner.alerts, at, true)
            .unwrap()
            .finish
            .is_none()
    );
}

#[tokio::test]
async fn forged_returns_and_a_different_browser_leave_the_interaction_pending() {
    let (mut owner, _) = test_owner(
        AUTHORITY.into(),
        HttpTransport::new(HttpOptions::default()).unwrap(),
    );
    let at = clock().unwrap();
    owner.redirect_finish = true;
    let mut grant = owner.begin(&owner.alerts, at, true).unwrap();
    let pending = json!({
        "continue": {"uri":format!("{AUTHORITY}/gnap/continue/{}", "4".repeat(64)),
                     "access_token":{"value":"continuation","access":["control"]},"wait":0},
        "interact":{"redirect":format!("{AUTHORITY}/gnap/interact/{}", "2".repeat(64)),
                    "finish":"nonce-from-authenticated-server"}
    });
    let interaction = grant
        .receive(
            &owner.alerts,
            AUTHORITY,
            200,
            &serde_json::to_vec(&pending).unwrap(),
            at,
        )
        .unwrap();
    assert!(matches!(
        interaction,
        Reply::Interaction {
            returns_to_app: true,
            ..
        }
    ));
    let owner_session = "c".repeat(64);
    owner
        .flows
        .insert((owner_session.clone(), Scope::Alerts), grant);
    let callback = |session: &str, query: &str| HolderRequest {
        session: session.into(),
        operation: Operation::Finish(query.into()),
        source_event: None,
    };
    assert!(matches!(
        owner
            .dispatch(callback(&"a".repeat(64), "hash=x&interact_ref=y"))
            .await
            .unwrap(),
        Reply::Required
    ));
    for query in [
        "hash=x&interact_ref=y",
        "hash=x&hash=x&interact_ref=y",
        "interact_ref=y",
    ] {
        assert!(matches!(
            owner
                .dispatch(callback(&owner_session, query))
                .await
                .unwrap(),
            Reply::Refused
        ));
    }
    let pending = &owner.flows[&(owner_session, Scope::Alerts)];
    assert!(
        !pending.issued
            && pending.finish.as_ref().unwrap().accepted.is_none()
            && pending.retry.is_none()
    );
}

#[tokio::test]
async fn source_return_completes_only_its_own_flow_and_reuses_the_token() {
    let (listener, tls, origin, http) = test_authority().await;
    let (mut owner, _) = test_owner(origin.clone(), http);
    owner.redirect_finish = true;
    owner.source_redirect_finish = true;
    let session = "a".repeat(64);
    let now = clock().unwrap();
    let target = owner.source.as_ref().unwrap();
    let path = target.uri.strip_prefix(AUDIENCE).unwrap().to_owned();
    let token =
        json!({"access_token":{"value":"source-token","access":[target.right],"expires_in":120}});
    let mut source = owner.begin(target, now, true).unwrap();
    let pending = serde_json::to_vec(&json!({"continue":{"uri":format!("{origin}/gnap/continue/{}","4".repeat(64)),"access_token":{"value":"cont","access":["control"]},"wait":0},"interact":{"redirect":format!("{origin}/gnap/interact/{}","b".repeat(64)),"finish":"source-server-nonce"}})).unwrap();
    assert!(matches!(
        source.receive(target, &origin, 200, &pending, now).unwrap(),
        Reply::Interaction {
            returns_to_app: true,
            ..
        }
    ));
    let reference = lo_gnap_core::InteractionRef("source-reference".into());
    let hash = lo_gnap_core::interaction_hash(
        source
            .finish
            .as_ref()
            .unwrap()
            .source_context
            .as_ref()
            .unwrap(),
        &reference,
    )
    .unwrap();
    let query = format!("interact_ref={}&hash={hash}", reference.0);
    owner.flows.insert((session.clone(), Scope::Source), source);
    let mut alerts = owner.begin(&owner.alerts, now, true).unwrap();
    alerts
        .receive(&owner.alerts, &origin, 200, &pending, now)
        .unwrap();
    owner.flows.insert((session.clone(), Scope::Alerts), alerts);
    let callback = |sess: &str, q: &str| HolderRequest {
        session: sess.into(),
        operation: Operation::Finish(q.into()),
        source_event: None,
    };
    assert!(matches!(
        owner
            .dispatch(callback(&"c".repeat(64), &query))
            .await
            .unwrap(),
        Reply::Required
    ));
    for wrong in [
        query.clone() + "&hash=another",
        query.replace(&hash, "forged"),
    ] {
        assert!(matches!(
            owner.dispatch(callback(&session, &wrong)).await.unwrap(),
            Reply::Refused
        ));
    }
    let server = tokio::spawn(quota::respond(
        listener,
        tls,
        [("200 OK", "", token.to_string())],
    ));
    for _ in 0..2 {
        assert!(
            matches!(owner.dispatch(callback(&session,&query)).await.unwrap(),Reply::SourceReturn{path:returned} if returned==path)
        );
        let read = HolderRequest {
            session: session.clone(),
            operation: Operation::Read,
            source_event: Some(path.clone()),
        };
        assert!(
            matches!(owner.dispatch(read).await.unwrap(),Reply::Proof{headers} if headers.contains(&("authorization".into(),"GNAP source-token".into())))
        );
    }
    let wire = server.await.unwrap();
    assert_eq!(wire.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&wire[0].3).unwrap(),
        json!({"interact_ref":"source-reference"})
    );
    let alerts = &owner.flows[&(session, Scope::Alerts)];
    assert!(!alerts.issued && alerts.finish.as_ref().unwrap().accepted.is_none());
}

#[tokio::test]
async fn one_result_decision_signs_both_reads_and_cannot_sign_a_different_log() {
    let (_, _, origin, http) = test_authority().await;
    let (mut owner, _) = test_owner(origin.clone(), http);
    let mut slot = site_assignment(true);
    let occurrence = "b".repeat(64);
    let result = lookout_api::alert_result::AlertResult::new(ALERT_ID, &occurrence).unwrap();
    slot["slot"]["binding"]["resource_id"] = json!(result.resource());
    slot["slot"]["binding"]["binding_id"] = json!(result.binding());
    slot["slot"]["id"] = json!(format!("{}-client", result.binding()));
    let old_alert_right = owner.alerts.right.clone();
    let target = Target::new(
        &serde_json::from_value(slot).unwrap(),
        &format!("rr1:{}", "9".repeat(64)),
    )
    .unwrap();
    let path = target.uri.strip_prefix(AUDIENCE).unwrap().to_owned();
    owner.alerts.reference.clone_from(&target.reference);
    owner.alerts.right = target.right.clone();
    owner.source = Some(target);
    owner.combined_result = true;
    let now = clock().unwrap();
    let issued = |right: &Access| {
        serde_json::to_vec(
            &json!({"access_token":{"value":"result-token","access":[right],"expires_in":120}}),
        )
        .unwrap()
    };
    let mut legacy = owner.begin(&owner.alerts, now, false).unwrap();
    assert!(matches!(
        legacy
            .receive(&owner.alerts, &origin, 200, &issued(&old_alert_right), now)
            .unwrap(),
        Reply::Refused
    ));
    let mut flow = owner.begin(&owner.alerts, now, false).unwrap();
    assert!(matches!(
        flow.receive(&owner.alerts, &origin, 200, &issued(&result.right()), now)
            .unwrap(),
        Reply::Ready
    ));
    let alice = "a".repeat(64);
    owner.flows.insert((alice.clone(), Scope::Alerts), flow);
    let read = |s: &str, path: Option<String>| HolderRequest {
        session: s.to_owned(),
        operation: Operation::Read,
        source_event: path,
    };
    for uri in [None, Some(path.clone()), Some(path.clone())] {
        let Reply::Proof { headers } = owner.dispatch(read(&alice, uri)).await.unwrap() else {
            panic!("expected signed result token");
        };
        assert!(headers.contains(&("authorization".into(), "GNAP result-token".into())));
    }
    assert_eq!(owner.flows.len(), 1);
    assert!(matches!(
        owner
            .dispatch(read(&"c".repeat(64), Some(path.clone())))
            .await
            .unwrap(),
        Reply::Required
    ));
    assert!(matches!(
        owner
            .dispatch(read(
                &alice,
                Some(path.replace(&occurrence, &"c".repeat(64)))
            ))
            .await
            .unwrap(),
        Reply::Refused
    ));
    owner
        .flows
        .get_mut(&(alice.clone(), Scope::Alerts))
        .unwrap()
        .revocation = Revocation::Confirmed;
    for uri in [None, Some(path)] {
        assert!(matches!(
            owner.dispatch(read(&alice, uri)).await.unwrap(),
            Reply::Required
        ));
    }
}
