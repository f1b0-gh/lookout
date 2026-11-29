//! GNAP-authenticated push endpoint; browser cookies confer no SET authority.
use crate::{Reply, error};
use http::{Method, Request, StatusCode};
use lookout_access::security_events::Receiver;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const PATH: &str = "/api/security-events";

pub(crate) async fn receive(receiver: Option<Arc<Receiver>>, request: Request<Vec<u8>>) -> Reply {
    let Some(receiver) = receiver else {
        return error(404, "not_found");
    };
    if request.method() != Method::POST
        || request.uri().query().is_some()
        || request
            .headers()
            .get_all(http::header::CONTENT_TYPE)
            .iter()
            .count()
            != 1
        || request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            != Some("application/secevent+jwt")
        || request.body().is_empty()
        || request.body().len() > 65536
    {
        return error(400, "invalid_security_event");
    }
    let jwt = match String::from_utf8(request.into_body()) {
        Ok(jwt) => jwt,
        Err(_) => return error(400, "invalid_security_event"),
    };
    let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(now) => now.as_secs(),
        Err(_) => return error(503, "unavailable"),
    };
    // Admission capacity belongs to the blocking verifier even if HTTP is cancelled.
    let permit = match receiver.verification_permit() {
        Ok(permit) => permit,
        Err(_) => return error(429, "capacity"),
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        receiver.receive(&jwt, now)
    })
    .await;
    match result {
        Ok(Ok(())) => Reply {
            status: StatusCode::ACCEPTED,
            body: Vec::new(),
            lease: None,
            headers: None,
            _cause: None,
        },
        Ok(Err(_)) => error(400, "invalid_security_event"),
        Err(_) => error(503, "unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lo_gnap_jwt::set::{SetClaims, SetSigner};
    use serde_json::json;
    use std::collections::BTreeMap;
    #[tokio::test]
    async fn native_signed_push_needs_no_browser_cookie_and_acknowledges_after_invalidation() {
        let signer =
            SetSigner::from_seed(&[53; 32], "https://gnap.example", "set", "lookout").unwrap();
        let receiver = Arc::new(Receiver::new(signer.verifier()));
        let watch = receiver.watch().unwrap();
        let jwt = signer
            .sign(&SetClaims {
                iss: "https://gnap.example".into(),
                aud: "lookout".into(),
                jti: "event".into(),
                iat: 100,
                events: BTreeMap::from([(
                    "https://logusoperandi.org/events/policy-changed".into(),
                    json!({"sub_id":{"format":"opaque","id":"policy"}}),
                )]),
            })
            .unwrap();
        let request = Request::post(PATH)
            .header("content-type", "application/secevent+jwt")
            .body(jwt.into_bytes())
            .unwrap();
        let response = receive(Some(receiver.clone()), request).await;
        assert_eq!(response.status, StatusCode::ACCEPTED);
        assert!(response.body.is_empty());
        assert!(watch.check().is_err());
    }
    #[tokio::test]
    async fn browser_json_cookie_and_wrong_methods_cannot_invalidate() {
        let signer =
            SetSigner::from_seed(&[53; 32], "https://gnap.example", "set", "lookout").unwrap();
        let receiver = Arc::new(Receiver::new(signer.verifier()));
        let watch = receiver.watch().unwrap();
        for (method, content, path, body) in [
            ("POST", "application/json", PATH, b"{}".as_slice()),
            ("GET", "application/secevent+jwt", PATH, b"invalid"),
            (
                "POST",
                "application/secevent+jwt",
                "/api/security-events?x=1",
                b"invalid",
            ),
            ("POST", "application/secevent+jwt", PATH, b"invalid"),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", content)
                .header("cookie", "lookout=fake")
                .body(body.to_vec())
                .unwrap();
            assert_eq!(
                receive(Some(receiver.clone()), request).await.status,
                StatusCode::BAD_REQUEST
            );
            watch.check().unwrap();
        }
        assert_eq!(
            receive(None, Request::post(PATH).body(vec![]).unwrap())
                .await
                .status,
            StatusCode::NOT_FOUND
        );
    }
}
