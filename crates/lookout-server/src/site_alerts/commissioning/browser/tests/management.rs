use super::*;
use crate::site_alerts::commissioning::control::{Request, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::Arc;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

fn issue(
    owner: &mut Owner,
    session: &str,
    scope: Scope,
    digit: &str,
    lifetime: Option<u64>,
) -> (String, String, Option<u64>) {
    let at = clock().unwrap() - 10;
    let target = match scope {
        Scope::Alerts => &owner.alerts,
        Scope::Source => owner.source.as_ref().unwrap(),
    };
    let mut grant = owner.begin(target, at).unwrap();
    let id = digit.repeat(64);
    let interact = format!("{}/gnap/interact/{id}", owner.origin);
    let uri = format!("{}/gnap/token/{id}/0", owner.origin);
    let pending = json!({
        "continue": {"uri":format!("{}/gnap/continue/{id}",owner.origin),
                     "access_token":{"value":"continuation","access":["control"]},"wait":1},
        "interact":{"redirect":interact}
    });
    let Reply::Interaction { redirect } = grant
        .receive(
            target,
            &owner.origin,
            200,
            &serde_json::to_vec(&pending).unwrap(),
            at,
        )
        .unwrap()
    else {
        panic!("interactive approval required")
    };
    grant.flow.poll(at + 1).unwrap();
    let mut body = json!({"access_token":{
        "value":format!("data-{digit}"),"access":[target.right],
        "manage":{"uri":uri,"access_token":{"value":format!("manage-{digit}"),"access":["control"]}}
    }});
    if let Some(seconds) = lifetime {
        body["access_token"]["expires_in"] = json!(seconds);
    }
    assert!(matches!(
        grant
            .receive(
                target,
                &owner.origin,
                200,
                &serde_json::to_vec(&body).unwrap(),
                at + 1
            )
            .unwrap(),
        Reply::Ready
    ));
    owner.flows.insert((session.to_owned(), scope), grant);
    (
        fingerprint(&redirect),
        fingerprint(&id),
        lifetime.map(|seconds| (at + 1 + seconds).min(at + TTL)),
    )
}

fn revoke(session: &str, scope: Scope, interaction: &str, expected: &str) -> Request {
    Request::Revoke {
        session_ref: session.into(),
        scope,
        interaction_ref: interaction.into(),
        expected_grant_ref: expected.into(),
    }
}
fn receipt(session: &str, scope: Scope, interaction: &str) -> Request {
    Request::GrantReceipt {
        session_ref: session.into(),
        scope,
        interaction_ref: interaction.into(),
    }
}

async fn signed_deletes(
    listener: TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    verifier: lo_sig::VerificationKey,
) {
    let authority = listener.local_addr().unwrap().to_string();
    let mut previous_id = None;
    for (digit, status) in [
        ("a", Some("200 OK")),
        ("a", None),
        ("a", Some("204 No Content")),
        ("b", Some("204 No Content")),
    ] {
        let (socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(tls.accept(socket).await.unwrap());
        let target = format!("/gnap/token/{}/0", digit.repeat(64));
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("DELETE {target} HTTP/1.1\r\n"));
        let mut headers = BTreeMap::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (k, v) = line.trim_end().split_once(':').unwrap();
            assert!(
                headers
                    .insert(k.to_lowercase(), v.trim().to_owned())
                    .is_none()
            );
        }
        let mut message = lo_sig::Message::request("DELETE", "https", &authority, &target).unwrap();
        for (k, v) in &headers {
            message.add_header(k, v.as_bytes()).unwrap();
        }
        let wire = &headers["signature-input"];
        let limits = lo_sig::Limits::default();
        let input =
            lo_sig::SignatureInput::parse(wire, wire.split_once('=').unwrap().0, &limits).unwrap();
        lo_sig::verify_crypto(&message, &input, &headers["signature"], &verifier, &limits).unwrap();
        assert_eq!(headers["authorization"], format!("GNAP manage-{digit}"));
        let operation = &headers["gnap-operation-id"];
        assert!(routes::canonical_digest(operation));
        if let Some(previous) = &previous_id {
            assert_eq!(previous == operation, digit == "a");
        }
        previous_id = Some(operation.clone());
        if let Some(status) = status {
            reader
                .get_mut()
                .write_all(
                    format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
        }
    }
}

#[tokio::test]
async fn private_control_binds_the_signed_delete_to_one_interaction_and_recovers_its_receipt() {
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
    let (mut owner, verifier) = test_owner(origin, http);
    let as_server = tokio::spawn(signed_deletes(listener, Arc::new(config).into(), verifier));
    let session = "1".repeat(64);
    let other = "2".repeat(64);
    let (ai, ar, ae) = issue(&mut owner, &session, Scope::Alerts, "a", Some(120));
    let (si, sr, se) = issue(&mut owner, &session, Scope::Source, "b", Some(1200));
    let (oi, or, _) = issue(&mut owner, &other, Scope::Alerts, "c", None);
    for (scope, i, r, e) in [(Scope::Alerts, &ai, &ar, ae), (Scope::Source, &si, &sr, se)] {
        assert!(
            matches!(owner.manage(receipt(&session,scope,i)).await.unwrap(),Response::Issued{grant_ref,expires_at} if &grant_ref==r && expires_at==e)
        );
    }
    for bad in [
        revoke(&other, Scope::Alerts, &ai, &ar),
        revoke(&session, Scope::Alerts, &si, &sr),
        revoke(&session, Scope::Source, &ai, &ar),
        revoke(&session, Scope::Alerts, &ai, &sr),
        revoke(&session, Scope::Source, &si, ""),
        revoke(&session, Scope::Alerts, &oi, &or),
    ] {
        assert!(owner.manage(bad).await.is_err());
    }
    let read = |key: &str, scope| HolderRequest {
        session: key.to_owned(),
        operation: Operation::Read,
        source_event: match scope {
            Scope::Alerts => None,
            Scope::Source => Some(format!(
                "/api/alerts/{ALERT_ID}/source-events/{}",
                "b".repeat(64)
            )),
        },
    };
    assert!(matches!(
        owner.dispatch(read(&session, Scope::Alerts)).await.unwrap(),
        Reply::Proof { .. }
    ));
    // A non-204 HTTP response and a lost reply both leave the result unconfirmed.
    for _ in 0..2 {
        assert!(
            owner
                .manage(revoke(&session, Scope::Alerts, &ai, &ar))
                .await
                .is_err()
        );
        assert!(matches!(
            owner.dispatch(read(&session, Scope::Alerts)).await.unwrap(),
            Reply::Unavailable
        ));
        assert!(
            owner
                .manage(receipt(&session, Scope::Alerts, &ai))
                .await
                .is_err()
        );
    }
    assert!(
        matches!(owner.manage(revoke(&session,Scope::Alerts,&ai,&ar)).await.unwrap(),Response::Revoked{grant_ref} if grant_ref==ar)
    );
    assert!(matches!(
        owner.dispatch(read(&session, Scope::Alerts)).await.unwrap(),
        Reply::Required
    ));
    assert!(matches!(
        owner.dispatch(read(&session, Scope::Source)).await.unwrap(),
        Reply::Proof { .. }
    ));
    assert!(
        matches!(owner.manage(receipt(&session,Scope::Source,&si)).await.unwrap(),Response::Issued{grant_ref,expires_at} if grant_ref==sr && expires_at==se)
    );
    assert!(
        matches!(owner.manage(revoke(&session,Scope::Alerts,&ai,&ar)).await.unwrap(),Response::Revoked{grant_ref} if grant_ref==ar)
    );
    assert!(
        matches!(owner.manage(revoke(&session,Scope::Source,&si,&sr)).await.unwrap(),Response::Revoked{grant_ref} if grant_ref==sr)
    );
    assert!(
        matches!(owner.manage(receipt(&other,Scope::Alerts,&oi)).await.unwrap(),Response::Issued{grant_ref,expires_at:None} if grant_ref==or)
    );
    assert!(matches!(
        owner.dispatch(read(&session, Scope::Source)).await.unwrap(),
        Reply::Required
    ));
    assert!(matches!(
        owner.dispatch(read(&other, Scope::Alerts)).await.unwrap(),
        Reply::Proof { .. }
    ));
    as_server.await.unwrap();
}
