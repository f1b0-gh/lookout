use super::*;
use std::time::{Duration, Instant};

const LOGIN: &str = "/internal/local-auth/session";
const USERS: &str = "/internal/local-admin/users";

#[test]
fn only_synthetic_admin_can_authenticate_and_events_contain_no_credentials() {
    let mut engine = Engine::new("test-deployment").unwrap();
    let now = Instant::now();
    for body in [
        br#"{"username":"superadmin","password":"admin"}"#.as_slice(),
        br#"{"username":"superadmin","password":"sentinel-secret"}"#,
        br#"{"username":"admin","password":"sentinel-secret"}"#,
        br#"{"username":"unknown","password":"sentinel-secret"}"#,
    ] {
        let result = engine.handle_at("POST", LOGIN, None, body, now).unwrap();
        assert_eq!(result.status, 401);
        assert!(result.body.get("session").is_none());
        assert!(
            !serde_json::to_string(&result.events)
                .unwrap()
                .contains("sentinel-secret")
        );
    }
    let result = engine
        .handle_at(
            "POST",
            LOGIN,
            None,
            br#"{"username":"admin","password":"admin"}"#,
            now,
        )
        .unwrap();
    assert_eq!(result.status, 201);
    let token = result.body["session"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    let events = serde_json::to_string(&result.events).unwrap();
    assert!(!events.contains(token));
    assert!(!events.contains("password"));
    assert!(events.contains("decoy.admin_login_succeeded"));
    assert_eq!(
        engine
            .handle_at("GET", USERS, Some(token), b"", now)
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        engine
            .handle_at("GET", USERS, Some("real-oidc-token"), b"", now)
            .unwrap()
            .status,
        401
    );
}

#[test]
fn expiry_logout_capacity_and_mutations_never_create_extra_authority() {
    let mut engine = Engine::new("test").unwrap();
    let now = Instant::now();
    let result = engine
        .handle_at(
            "POST",
            LOGIN,
            None,
            br#"{"username":"admin","password":"admin"}"#,
            now,
        )
        .unwrap();
    let token = result.body["session"].as_str().unwrap();
    for (method, path) in [
        ("PATCH", "/internal/local-admin/users/superadmin/role"),
        (
            "POST",
            "/internal/local-admin/users/superadmin/reset-password",
        ),
    ] {
        assert_eq!(
            engine
                .handle_at(method, path, Some(token), b"{}", now)
                .unwrap()
                .status,
            403
        );
    }
    assert_eq!(
        engine
            .handle_at(
                "GET",
                "/internal/local-admin/users/superadmin",
                Some(token),
                b"",
                now
            )
            .unwrap()
            .status,
        404
    );
    assert_eq!(
        engine
            .handle_at("DELETE", LOGIN, Some(token), b"", now)
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        engine
            .handle_at("GET", USERS, Some(token), b"", now)
            .unwrap()
            .status,
        401
    );
    for _ in 0..MAX_SESSIONS {
        assert_eq!(
            engine
                .handle_at(
                    "POST",
                    LOGIN,
                    None,
                    br#"{"username":"admin","password":"admin"}"#,
                    now
                )
                .unwrap()
                .status,
            201
        );
    }
    assert_eq!(
        engine
            .handle_at(
                "POST",
                LOGIN,
                None,
                br#"{"username":"admin","password":"admin"}"#,
                now
            )
            .unwrap()
            .status,
        503
    );
    assert_eq!(
        engine
            .handle_at(
                "GET",
                USERS,
                Some(token),
                b"",
                now + Duration::from_secs(SESSION_TTL)
            )
            .unwrap()
            .status,
        401
    );
    assert_eq!(
        engine
            .handle_at(
                "POST",
                LOGIN,
                None,
                br#"{"username":"admin","password":"admin"}"#,
                now + Duration::from_secs(SESSION_TTL)
            )
            .unwrap()
            .status,
        201
    );
}

#[test]
fn malformed_inputs_and_unknown_routes_are_bounded_and_do_not_echo() {
    let mut engine = Engine::new("test").unwrap();
    let now = Instant::now();
    for body in [
        br#"{"username":"admin","password":"admin","role":"superadmin"}"#.as_slice(),
        b"{",
        br#"{"username":"admin","username":"admin","password":"admin"}"#,
    ] {
        assert_eq!(
            engine
                .handle_at("POST", LOGIN, None, body, now)
                .unwrap()
                .status,
            400
        );
    }
    assert_eq!(
        engine
            .handle_at("POST", LOGIN, None, &vec![b'x'; MAX_BODY + 1], now)
            .unwrap()
            .status,
        413
    );
    for path in [
        "/auth/login",
        "/api/cases",
        "/internal/local-auth/session/extra",
        "/internal/local-admin/users/sentinel-secret",
    ] {
        let result = engine.handle_at("GET", path, None, b"", now).unwrap();
        assert_eq!(result.status, 404);
        assert!(
            !serde_json::to_string(&result.events)
                .unwrap()
                .contains("sentinel-secret")
        );
    }
    assert_eq!(
        engine
            .handle_at("PUT", LOGIN, None, b"", now)
            .unwrap()
            .status,
        405
    );
}

#[test]
fn session_correlation_requires_a_valid_presented_synthetic_handle() {
    let mut engine = Engine::new("test").unwrap();
    let now = Instant::now();
    let login = engine
        .handle_at(
            "POST",
            LOGIN,
            None,
            br#"{"username":"admin","password":"admin"}"#,
            now,
        )
        .unwrap();
    let token = login.body["session"].as_str().unwrap();
    let original = login.events.last().unwrap().session_id.clone().unwrap();
    let failed = engine
        .handle_at(
            "POST",
            LOGIN,
            Some(token),
            br#"{"username":"superadmin","password":"admin"}"#,
            now,
        )
        .unwrap();
    assert_eq!(
        failed.events.last().unwrap().session_id.as_deref(),
        Some(original.as_str())
    );
    let unrelated = engine
        .handle_at(
            "POST",
            LOGIN,
            None,
            br#"{"username":"superadmin","password":"admin"}"#,
            now,
        )
        .unwrap();
    assert!(
        unrelated
            .events
            .iter()
            .all(|event| event.session_id.is_none())
    );
}

#[test]
fn active_session_expires_at_exact_monotonic_boundary() {
    let mut engine = Engine::new("test").unwrap();
    let now = Instant::now();
    let login = engine
        .handle_at(
            "POST",
            LOGIN,
            None,
            br#"{"username":"admin","password":"admin"}"#,
            now,
        )
        .unwrap();
    let token = login.body["session"].as_str().unwrap();
    assert_eq!(
        engine
            .handle_at(
                "GET",
                USERS,
                Some(token),
                b"",
                now + Duration::from_secs(SESSION_TTL - 1)
            )
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        engine
            .handle_at(
                "GET",
                USERS,
                Some(token),
                b"",
                now + Duration::from_secs(SESSION_TTL)
            )
            .unwrap()
            .status,
        401
    );
}
