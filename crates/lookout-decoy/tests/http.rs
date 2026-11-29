use lookout_decoy::{Engine, capture::Capture, transport};
use serde_json::Value;
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

#[derive(Clone)]
struct Output(Arc<Mutex<Vec<u8>>>);
impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct Fixture {
    address: std::net::SocketAddr,
    server: JoinHandle<io::Result<()>>,
    output: Output,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let capture = Capture::start(output.clone(), "http-test").unwrap();
        let server = tokio::spawn(transport::serve(
            listener,
            Engine::new("http-test").unwrap(),
            capture,
        ));
        Self {
            address,
            server,
            output,
        }
    }
    async fn raw(&self, bytes: &[u8]) -> String {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(bytes).await.unwrap();
        let mut result = Vec::new();
        tokio::time::timeout(Duration::from_secs(7), stream.read_to_end(&mut result))
            .await
            .unwrap()
            .unwrap();
        let response = String::from_utf8(result).unwrap();
        for marker in [
            "decoy",
            "synthetic",
            "simulator",
            "honeypot",
            "sensor",
            "capture",
        ] {
            assert!(
                !response.to_ascii_lowercase().contains(marker),
                "exposed internal naming: {marker}"
            );
        }
        response
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, Value) {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer real-secret-sentinel\r\nCookie: real-session=real-cookie-sentinel\r\n{}\r\n{body}",
            body.len(),
            token
                .map(|token| format!("X-Local-Session: {token}\r\n"))
                .unwrap_or_default()
        );
        let response = self.raw(request.as_bytes()).await;
        assert!(!response.to_lowercase().contains("set-cookie:"));
        assert!(
            !response
                .to_lowercase()
                .contains("access-control-allow-origin:")
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        (
            head.split_whitespace().nth(1).unwrap().parse().unwrap(),
            serde_json::from_str(body).unwrap(),
        )
    }
    async fn events(&self) -> Vec<Value> {
        for _ in 0..100 {
            if self.output.0.lock().unwrap().ends_with(b"\n") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Allow the single bounded writer to drain the small test sequence.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let data = self.output.0.lock().unwrap().clone();
        String::from_utf8(data)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}
const SESSION: &str = "/internal/local-auth/session";
const USERS: &str = "/internal/local-admin/users";

#[tokio::test]
async fn actual_http_sequence_has_only_synthetic_authority_and_redacted_events() {
    let service = Fixture::new().await;
    assert_eq!(service.request("GET", USERS, None, "").await.0, 401);
    let (status, login) = service
        .request(
            "POST",
            SESSION,
            None,
            r#"{"username":"admin","password":"admin"}"#,
        )
        .await;
    assert_eq!(status, 201);
    let token = login["session"].as_str().unwrap();
    assert_eq!(
        service.request("GET", SESSION, Some(token), "").await.1["username"],
        "admin"
    );
    let (status, users) = service.request("GET", USERS, Some(token), "").await;
    assert_eq!(status, 200);
    assert_eq!(users["users"][1]["username"], "superadmin");
    assert_eq!(
        service
            .request(
                "POST",
                SESSION,
                Some(token),
                r#"{"username":"superadmin","password":"password-sentinel"}"#
            )
            .await
            .0,
        401
    );
    assert_eq!(
        service
            .request(
                "PATCH",
                "/internal/local-admin/users/superadmin/role",
                Some(token),
                r#"{"role":"superadmin"}"#
            )
            .await
            .0,
        403
    );
    assert_eq!(
        service
            .request(
                "POST",
                "/internal/local-admin/users/superadmin/reset-password",
                Some(token),
                r#"{"password":"reset-sentinel"}"#
            )
            .await
            .0,
        403
    );
    assert_eq!(
        service
            .request("GET", "/api/cases", Some(token), "")
            .await
            .0,
        404
    );
    assert_eq!(
        service.request("DELETE", SESSION, Some(token), "").await.0,
        200
    );
    assert_eq!(service.request("GET", USERS, Some(token), "").await.0, 401);
    let events = service.events().await;
    let captured = serde_json::to_string(&events).unwrap();
    for secret in [
        token,
        "real-secret-sentinel",
        "real-cookie-sentinel",
        "password-sentinel",
        "reset-sentinel",
    ] {
        assert!(!captured.contains(secret));
    }
    let names: Vec<_> = events.iter().map(|e| e["name"].as_str().unwrap()).collect();
    for name in [
        "decoy.admin_login_succeeded",
        "decoy.accounts_listed",
        "decoy.superadmin_login_rejected",
        "decoy.admin_change_attempted",
    ] {
        assert!(names.contains(&name));
    }
    let login = events
        .iter()
        .find(|e| e["name"] == "decoy.admin_login_succeeded")
        .unwrap();
    let denied = events
        .iter()
        .find(|e| e["name"] == "decoy.superadmin_login_rejected")
        .unwrap();
    assert_eq!(login["session_id"], denied["session_id"]);
    let mut ids = std::collections::HashSet::new();
    for event in &events {
        assert!(ids.insert(event["event_id"].as_str().unwrap()));
        assert!(event["received_at_ms"].as_u64().unwrap() > 0);
    }
}

#[tokio::test]
async fn ambiguous_and_oversized_requests_are_refused_without_reflection() {
    let service = Fixture::new().await;
    for headers in [
        "Content-Length: 0\r\nContent-Length: 0",
        "Transfer-Encoding: chunked",
        "Content-Length: 2049",
        "X-Local-Session: secret",
    ] {
        let request = format!(
            "POST {SESSION} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{headers}\r\n\r\n"
        );
        let response = service.raw(request.as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 400") || response.starts_with("HTTP/1.1 413"),
            "{response}"
        );
        assert!(!response.contains("secret"));
    }
    let body = r#"{"username":"admin","password":"admin"}"#;
    let duplicate = format!(
        "POST {SESSION} HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(
        service
            .raw(duplicate.as_bytes())
            .await
            .starts_with("HTTP/1.1 400")
    );
    let request = format!(
        "GET {USERS} HTTP/1.1\r\nHost: localhost\r\nX-Padding: {}",
        "x".repeat(4100)
    );
    assert!(
        service
            .raw(request.as_bytes())
            .await
            .starts_with("HTTP/1.1 431")
    );
}

#[tokio::test]
async fn partial_request_deadline_releases_connection_capacity() {
    let service = Fixture::new().await;
    let mut slow = Vec::new();
    for _ in 0..64 {
        let mut stream = TcpStream::connect(service.address).await.unwrap();
        stream
            .write_all(b"POST /internal/local-auth/session HTTP/1.1\r\n")
            .await
            .unwrap();
        slow.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(5200)).await;
    let response = service.request("GET", SESSION, None, "").await;
    assert_eq!(response.0, 401);
    assert!(
        service
            .events()
            .await
            .iter()
            .any(|e| e["result"] == "deadline_exceeded")
    );
}

#[tokio::test]
async fn retired_header_does_not_authenticate() {
    let service = Fixture::new().await;
    let (_, login) = service
        .request(
            "POST",
            SESSION,
            None,
            r#"{"username":"admin","password":"admin"}"#,
        )
        .await;
    let token = login["session"].as_str().unwrap();
    let request =
        format!("GET {USERS} HTTP/1.1\r\nHost: localhost\r\nX-Decoy-Session: {token}\r\n\r\n");
    assert!(
        service
            .raw(request.as_bytes())
            .await
            .starts_with("HTTP/1.1 401")
    );
    assert_eq!(service.request("GET", USERS, Some(token), "").await.0, 200);
}

#[tokio::test]
async fn collector_failure_returns_a_generic_service_error() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let capture = Capture::start(Broken, "test").unwrap();
    let server = tokio::spawn(transport::serve(
        listener,
        Engine::new("test").unwrap(),
        capture.clone(),
    ));
    let service = Fixture {
        address,
        server,
        output: Output(Arc::new(Mutex::new(Vec::new()))),
    };
    service.request("GET", SESSION, None, "").await;
    for _ in 0..100 {
        if !capture.healthy() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!capture.healthy());
    let (status, body) = service.request("GET", SESSION, None, "").await;
    assert_eq!(status, 503);
    assert_eq!(body["error"], "service_unavailable");
}
