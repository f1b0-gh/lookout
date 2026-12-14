use super::super::quota::{Cooldown, Quota};
use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

type CapturedRequest = (String, String, Option<String>, Vec<u8>);

pub(super) async fn respond(
    listener: tokio::net::TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    responses: impl IntoIterator<Item = (&'static str, &'static str, String)>,
) -> Vec<CapturedRequest> {
    let mut received = Vec::new();
    for (status, extra, body) in responses {
        let (socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(tls.accept(socket).await.unwrap());
        let mut first = String::new();
        reader.read_line(&mut first).await.unwrap();
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        assert!(headers.contains_key("signature") && headers.contains_key("signature-input"));
        let length = headers
            .get("content-length")
            .map_or(0, |v| v.parse().unwrap());
        let mut payload = vec![0; length];
        reader.read_exact(&mut payload).await.unwrap();
        let extra = extra.replace("{operation}", &headers["gnap-operation-id"]);
        received.push((
            first,
            headers["gnap-operation-id"].clone(),
            headers.get("authorization").cloned(),
            payload,
        ));
        let reply = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
        reader.get_mut().shutdown().await.unwrap();
    }
    received
}

#[tokio::test]
async fn throttled_start_resumes_the_same_operation_without_crossing_scopes() {
    let (listener, tls, origin, http) = test_authority().await;
    let (mut owner, _) = test_owner(origin.clone(), http);
    let session = "c".repeat(64);
    let operation = |op, source: bool| HolderRequest {
        session: session.clone(),
        operation: op,
        source_event: source.then(owner_source),
    };
    let interaction = format!("{origin}/gnap/interact/{}", "a".repeat(64));
    let continuation = format!("{origin}/gnap/continue/{}", "a".repeat(64));
    let successor = format!("{origin}/gnap/continue/{}", "b".repeat(64));
    let approved = json!({"continue":{"uri":continuation,"access_token":{"value":"first","access":["control"]},"wait":0},"interact":{"redirect":interaction}});
    let replace = json!({"error":"too_fast","continue":{"uri":successor,"access_token":{"value":"second","access":["control"]},"wait":1}});
    let responses = [
        ("429 Too Many Requests", "Retry-After: 1\r\n", String::new()),
        ("503 Service Unavailable", "", String::new()),
        ("200 OK", "", approved.to_string()),
        (
            "429 Too Many Requests",
            "Retry-After: 1\r\n",
            replace.to_string(),
        ),
        (
            "429 Too Many Requests",
            "",
            json!({"error":"user_denied"}).to_string(),
        ),
    ];
    let server = tokio::spawn(respond(listener, tls, responses));
    let wire = |reply| serde_json::to_value(reply).unwrap();
    let limited = json!({"state":"rate_limited","retry_after":1});
    assert_eq!(
        wire(
            owner
                .dispatch(operation(Operation::Start, false))
                .await
                .unwrap()
        ),
        limited
    );
    assert_eq!(
        wire(
            owner
                .dispatch(operation(Operation::Continue, false))
                .await
                .unwrap()
        ),
        limited
    );
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Read, false))
            .await
            .unwrap(),
        Reply::Pending
    ));
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue, true))
            .await
            .unwrap(),
        Reply::Required
    ));
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Start, true))
            .await
            .unwrap(),
        Reply::Unavailable
    ));
    tokio::time::sleep(Duration::from_millis(1050)).await;
    assert!(
        matches!(owner.dispatch(operation(Operation::Continue,false)).await.unwrap(), Reply::Interaction{redirect,..} if redirect==interaction)
    );
    assert_eq!(
        wire(
            owner
                .dispatch(operation(Operation::Continue, false))
                .await
                .unwrap()
        ),
        limited
    );
    assert_eq!(
        wire(
            owner
                .dispatch(operation(Operation::Start, false))
                .await
                .unwrap()
        ),
        limited
    );
    tokio::time::sleep(Duration::from_millis(1050)).await;
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue, false))
            .await
            .unwrap(),
        Reply::Refused
    ));
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue, false))
            .await
            .unwrap(),
        Reply::Required
    ));
    let requests = server.await.unwrap();
    assert_eq!(requests[0], requests[2]);
    assert_ne!(requests[0].1, requests[1].1);
    assert_ne!(requests[0].3, requests[1].3);
    assert_ne!(requests[3].0, requests[4].0);
    assert_ne!(requests[3].1, requests[4].1);
    assert_eq!(requests[3].2.as_deref(), Some("GNAP first"));
    assert_eq!(requests[4].2.as_deref(), Some("GNAP second"));
}

fn owner_source() -> String {
    format!("/api/alerts/{ALERT_ID}/source-events/{}", "b".repeat(64))
}

#[test]
fn protocol_errors_do_not_replay_consumed_authority_or_accept_a_token() {
    let (owner, _) = test_owner(
        AUTHORITY.into(),
        HttpTransport::new(HttpOptions::default()).unwrap(),
    );
    let at = clock().unwrap();
    let response = |body: Value| lo_gnap_client::HttpResponse {
        status: 429,
        headers: vec![("content-type".into(), b"application/json".to_vec())],
        body: serde_json::to_vec(&body).unwrap(),
    };
    for code in ["too_fast", "too_many_attempts"] {
        let mut grant = owner.begin(&owner.alerts, at, false).unwrap();
        assert!(matches!(
            grant
                .slow_down(&response(json!({"error":code})), at)
                .unwrap(),
            Quota::End
        ));
        assert!(grant.retry.is_none() && !grant.issued);
    }
    let mut grant = owner.begin(&owner.alerts, at, false).unwrap();
    let bad = response(json!({"access_token":{"value":"fake","access":[owner.alerts.right]}}));
    assert!(grant.slow_down(&bad, at).is_err());
    assert!(!grant.issued);
    let unknown = response(
        json!({"error":"too_fast","continue":{"uri":"https://other.invalid/new",
        "access_token":{"value":"wrong-origin","access":["control"]}}}),
    );
    assert!(grant.slow_down(&unknown, at).is_err());
}

#[tokio::test]
async fn cooldown_can_outlast_grant_expiry_without_retaining_credentials() {
    let (mut owner, _) = test_owner(
        AUTHORITY.into(),
        HttpTransport::new(HttpOptions::default()).unwrap(),
    );
    let id = "3".repeat(64);
    let key = (id.clone(), Scope::Alerts);
    let at = clock().unwrap();
    let mut grant = owner.begin(&owner.alerts, at, false).unwrap();
    grant.expires = at;
    owner.flows.insert(key.clone(), grant);
    let response = lo_gnap_client::HttpResponse {
        status: 429,
        headers: vec![("retry-after".into(), b"900".to_vec())],
        body: Vec::new(),
    };
    owner
        .cooldowns
        .insert(key, Cooldown::from_response(&response, 0));
    let req = |operation| HolderRequest {
        session: id.clone(),
        operation,
        source_event: None,
    };
    assert!(matches!(
        owner.dispatch(req(Operation::Start)).await.unwrap(),
        Reply::RateLimited { retry_after: 900 }
    ));
    assert!(matches!(
        owner.dispatch(req(Operation::Read)).await.unwrap(),
        Reply::Required
    ));
    assert!(owner.flows.is_empty());
}

#[tokio::test]
async fn a_conflicting_continuation_can_only_resume_its_original_operation() {
    let (listener, tls, origin, http) = test_authority().await;
    let (mut owner, _) = test_owner(origin.clone(), http);
    let redirect = format!("{origin}/gnap/interact/{}", "a".repeat(64));
    let continuation = format!("{origin}/gnap/continue/{}", "a".repeat(64));
    let pending = json!({"continue":{"uri":continuation,"access_token":{"value":"original","access":["control"]},"wait":0}});
    let mut interact = pending.clone();
    interact["interact"] = json!({"redirect":redirect});
    let responses = [
        ("200 OK", "", interact.to_string()),
        ("409 Conflict", "", String::new()),
        ("409 Conflict", "", String::new()),
        ("200 OK", "", pending.to_string()),
        (
            "200 OK",
            "GNAP-Operation-ID: other\r\n",
            pending.to_string(),
        ),
        (
            "200 OK",
            "GNAP-Operation-ID: {operation}\r\nGNAP-Operation-ID: {operation}\r\n",
            pending.to_string(),
        ),
        (
            "200 OK",
            "GNAP-Operation-ID: {operation}\r\n",
            pending.to_string(),
        ),
        (
            "403 Forbidden",
            "",
            json!({"error":"user_denied"}).to_string(),
        ),
    ];
    let server = tokio::spawn(respond(listener, tls, responses));
    let operation = |op| HolderRequest {
        session: "d".repeat(64),
        operation: op,
        source_event: None,
    };
    assert!(matches!(
        owner.dispatch(operation(Operation::Start)).await.unwrap(),
        Reply::Interaction { .. }
    ));
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue))
            .await
            .unwrap(),
        Reply::Conflict
    ));
    for _ in 0..3 {
        assert!(matches!(
            owner
                .dispatch(operation(Operation::Continue))
                .await
                .unwrap(),
            Reply::Unavailable
        ));
        assert!(matches!(
            owner.dispatch(operation(Operation::Read)).await.unwrap(),
            Reply::Pending
        ));
    }
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue))
            .await
            .unwrap(),
        Reply::Pending
    ));
    assert!(matches!(
        owner
            .dispatch(operation(Operation::Continue))
            .await
            .unwrap(),
        Reply::Refused
    ));
    assert!(matches!(
        owner.dispatch(operation(Operation::Read)).await.unwrap(),
        Reply::Required
    ));
    let requests = server.await.unwrap();
    assert!(requests[1..7].iter().all(|request| request == &requests[1]));
    assert_eq!(requests[1].2.as_deref(), Some("GNAP original"));
    assert_ne!(requests[0].1, requests[1].1);
    assert_ne!(requests[1].1, requests[7].1);
}
