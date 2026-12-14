//! Typed IPC with the separate holder for a single site alert inbox.
use crate::{Reply, error, unavailable};
use http::{HeaderValue, Method, Request, StatusCode};
use lookout_auth::{BrowserAuth, Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Upper bound on the raw query forwarded by the authenticated finish endpoint.
pub const MAX_FINISH_QUERY_BYTES: usize = 4096;

#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Start,
    StartRedirect,
    Continue,
    Finish(String),
    Read,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HolderRequest {
    pub session: String,
    pub operation: Operation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_event: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HolderResponse {
    SourceReturn {
        path: String,
    },
    Required,
    Pending,
    FinishWait {
        retry_after: u64,
    },
    Ready,
    Refused,
    Unavailable,
    Conflict,
    RateLimited {
        retry_after: u64,
    },
    Interaction {
        redirect: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        returns_to_app: bool,
    },
    Proof {
        headers: Vec<(String, String)>,
    },
}

fn browser_operation<'a>(
    method: &Method,
    path: &str,
    registered_source: Option<&'a str>,
) -> Option<(Operation, Option<&'a str>)> {
    let source = match (method, path) {
        (&Method::GET, "/api/alerts") => return Some((Operation::Read, None)),
        (&Method::POST, "/api/site-grant/start") => return Some((Operation::Start, None)),
        (&Method::POST, "/api/site-grant/continue") => return Some((Operation::Continue, None)),
        _ => registered_source?,
    };
    let operation = match (method, path.strip_prefix(source)?) {
        (&Method::GET, "") => Operation::Read,
        (&Method::POST, "/grant/start") => Operation::Start,
        (&Method::POST, "/grant/continue") => Operation::Continue,
        _ => return None,
    };
    Some((operation, Some(source)))
}

pub struct SiteBrowser(PathBuf);

// The holder, rather than the browser, is the GNAP client on this request.
#[derive(Clone, Debug)]
pub(super) struct HolderPresentation;
impl SiteBrowser {
    pub fn new(path: &Path) -> std::io::Result<Self> {
        if !path.is_absolute()
            || path.file_name().and_then(|v| v.to_str()) != Some("site-browser.sock")
        {
            return Err(std::io::Error::other(
                "expected an absolute site-browser socket path",
            ));
        }
        Ok(Self(path.into()))
    }

    async fn exchange(
        &self,
        operation: &Operation,
        source_event: Option<&str>,
        session: &Session,
    ) -> Result<HolderResponse, Reply> {
        let wire = serde_json::to_vec(&HolderRequest {
            session: format!("{:x}", Sha256::digest(session.token().expose().as_bytes())),
            operation: operation.clone(),
            source_event: source_event.map(str::to_owned),
        })
        .map_err(|_| unavailable(false))?;
        let mut socket = tokio::net::UnixStream::connect(&self.0)
            .await
            .map_err(|_| unavailable(false))?;
        socket
            .write_all(&wire)
            .await
            .map_err(|_| unavailable(false))?;
        socket.shutdown().await.map_err(|_| unavailable(false))?;
        let mut raw = vec![];
        socket
            .take(16385)
            .read_to_end(&mut raw)
            .await
            .map_err(|_| unavailable(false))?;
        if raw.len() > 16384 {
            return Err(unavailable(false));
        }
        serde_json::from_slice(&raw).map_err(|_| unavailable(false))
    }

    pub(super) async fn prepare(
        &self,
        auth: &std::sync::Arc<BrowserAuth>,
        session: &Session,
        request: &mut Request<Vec<u8>>,
        registered_source: Option<&str>,
        includes_source_log: bool,
    ) -> Result<Option<Reply>, Reply> {
        let path = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or_default();
        let (operation, source) = if request.method() == Method::GET
            && request.uri().path() == lookout_auth::http::SITE_GRANT_FINISH
        {
            let query = request
                .uri()
                .query()
                .filter(|q| !q.is_empty() && q.len() <= MAX_FINISH_QUERY_BYTES)
                .ok_or_else(|| error(400, "invalid_request"))?;
            (Operation::Finish(query.to_owned()), None)
        } else {
            let (operation, source) = browser_operation(request.method(), path, registered_source)
                .ok_or_else(|| error(403, "denied"))?;
            if matches!(operation, Operation::Start)
                && request
                    .headers()
                    .get("lookout-interaction-finish")
                    .is_some_and(|v| v == "redirect")
            {
                (Operation::StartRedirect, source)
            } else {
                (operation, source)
            }
        };
        if matches!(operation, Operation::Read)
            && PROOF_HEADERS
                .iter()
                .any(|name| request.headers().contains_key(*name))
        {
            return Ok(None);
        }
        if !request.body().is_empty() {
            return Err(error(400, "invalid_request"));
        }
        let reply = self.exchange(&operation, source, session).await?;
        auth.with_session(session, || ())
            .map_err(|_| error(401, "invalid_session"))?;
        match (operation, reply) {
            (Operation::Read, HolderResponse::Proof { headers }) => {
                let mut seen = std::collections::BTreeSet::new();
                for (name, value) in headers {
                    let allowed = PROOF_HEADERS
                        .iter()
                        .find(|h| **h == name)
                        .ok_or_else(|| unavailable(false))?;
                    if !seen.insert(*allowed) {
                        return Err(unavailable(false));
                    }
                    request.headers_mut().insert(
                        *allowed,
                        HeaderValue::from_str(&value).map_err(|_| unavailable(false))?,
                    );
                }
                if !["authorization", "signature", "signature-input"]
                    .iter()
                    .all(|n| seen.contains(n))
                {
                    return Err(unavailable(false));
                }
                request.extensions_mut().insert(HolderPresentation);
                Ok(None)
            }
            (
                Operation::Start
                | Operation::StartRedirect
                | Operation::Continue
                | Operation::Finish(_),
                HolderResponse::RateLimited { retry_after },
            ) => {
                let mut reply = error(429, "site_grant_rate_limited");
                let headers = reply.headers.get_or_insert_with(Default::default);
                headers.insert(http::header::RETRY_AFTER, HeaderValue::from(retry_after));
                Err(reply)
            }
            (
                Operation::Start
                | Operation::StartRedirect
                | Operation::Continue
                | Operation::Finish(_),
                HolderResponse::Conflict,
            ) => Err(error(409, "site_grant_conflict")),
            (Operation::Finish(_), HolderResponse::FinishWait { retry_after })
                if retry_after > 0 =>
            {
                // Refresh the same GET when the AS permits continuation. The interaction
                // reference stays in this browser, and the holder remains available.
                let body = format!(
                    r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="{retry_after}"><title>Returning to Lookout</title><p role="status">Returning to Lookout when authorization is ready.</p></html>"#
                );
                let mut document =
                    finish_document(auth, session, StatusCode::ACCEPTED, body.into_bytes());
                document
                    .headers
                    .get_or_insert_with(Default::default)
                    .insert(http::header::RETRY_AFTER, HeaderValue::from(retry_after));
                Ok(Some(document))
            }
            (
                Operation::Finish(_),
                response @ (HolderResponse::Ready
                | HolderResponse::Pending
                | HolderResponse::SourceReturn { .. }),
            ) => {
                let location = if let HolderResponse::SourceReturn { path } = response {
                    if Some(path.as_str()) != registered_source {
                        return Err(error(403, "denied"));
                    }
                    HeaderValue::from_str(&format!("https://home.gnappy.org/lookout/#source{path}"))
                        .map_err(|_| error(403, "denied"))?
                } else {
                    HeaderValue::from_static("https://home.gnappy.org/lookout/")
                };
                let mut headers = http::HeaderMap::new();
                headers.insert(http::header::LOCATION, location);
                headers.insert(
                    http::header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                Ok(Some(Reply {
                    status: StatusCode::SEE_OTHER,
                    body: Vec::new(),
                    headers: Some(Box::new(headers)),
                    lease: Some(crate::ReplyLease::Browser(auth.clone(), session.clone())),
                    _cause: None,
                }))
            }
            (_, HolderResponse::Required) if includes_source_log => {
                let mut reply = error(403, "site_grant_required");
                reply.body =
                    br#"{"error":"site_grant_required","access":"alert_and_linked_log"}"#.to_vec();
                Err(reply)
            }
            (_, HolderResponse::Required) => Err(error(403, "site_grant_required")),
            (Operation::Read, HolderResponse::Pending | HolderResponse::Interaction { .. }) => {
                Err(error(403, "site_grant_pending"))
            }
            (_, HolderResponse::Refused) => Err(error(403, "denied")),
            (
                Operation::Start | Operation::StartRedirect | Operation::Continue,
                status @ (HolderResponse::Ready
                | HolderResponse::Pending
                | HolderResponse::Interaction { .. }),
            ) => {
                let body = serde_json::to_vec(&status).map_err(|_| unavailable(false))?;
                Ok(Some(Reply {
                    status: StatusCode::OK,
                    body,
                    lease: Some(crate::ReplyLease::Browser(auth.clone(), session.clone())),
                    headers: None,
                    _cause: None,
                }))
            }
            _ => Err(unavailable(false)),
        }
    }
}

pub(super) fn is_finish_document(request: &Request<Vec<u8>>) -> bool {
    request.method() == Method::GET
        && request.uri().path() == lookout_auth::http::SITE_GRANT_FINISH
        && request
            .headers()
            .get("sec-fetch-dest")
            .is_some_and(|dest| dest == "document")
}

pub(super) fn finish_unavailable(auth: &std::sync::Arc<BrowserAuth>, session: &Session) -> Reply {
    // An empty relative reference resolves to this exact callback, including its
    // query. No parameters need to be written into the page or sent as a referrer.
    let body =
        br#"<!doctype html><html lang="en"><meta charset="utf-8"><title>Return to Lookout</title>
<h1>Return to Lookout</h1><p>The access service is temporarily unavailable.</p>
<p><a href="">Retry return to Lookout</a></p></html>"#;
    finish_document(
        auth,
        session,
        StatusCode::SERVICE_UNAVAILABLE,
        body.to_vec(),
    )
}

fn finish_document(
    auth: &std::sync::Arc<BrowserAuth>,
    session: &Session,
    status: StatusCode,
    body: Vec<u8>,
) -> Reply {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        http::header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; base-uri 'none'; frame-ancestors 'none'"),
    );
    Reply {
        status,
        body,
        headers: Some(Box::new(headers)),
        lease: Some(crate::ReplyLease::BrowserFinishDocument(
            auth.clone(),
            session.clone(),
        )),
        _cause: None,
    }
}
const PROOF_HEADERS: [&str; 4] = [
    "authorization",
    "signature",
    "signature-input",
    "content-digest",
];

/// Recheck the session while writing the user-specific interaction URL to its original socket.
pub(super) async fn deliver(
    stream: tokio::net::TcpStream,
    auth: &BrowserAuth,
    session: &Session,
    header: &[u8],
    body: &[u8],
) -> std::io::Result<()> {
    for mut bytes in [header, body] {
        while !bytes.is_empty() {
            stream.writable().await?;
            match auth
                .with_session(session, || stream.try_write(bytes))
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::PermissionDenied))?
            {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(sent) => bytes = &bytes[sent..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_top_level_finish_navigation_gets_document_recovery() -> Result<(), http::Error> {
        let callback = "/_gnap/finish?hash=test&interact_ref=test";
        for (method, path, destination, expected) in [
            ("GET", callback, Some("document"), true),
            ("GET", callback, Some("empty"), false),
            ("GET", callback, None, false),
            ("POST", callback, Some("document"), false),
            ("GET", "/api/alerts", Some("document"), false),
        ] {
            let mut request = Request::builder().method(method).uri(path);
            if let Some(value) = destination {
                request = request.header("sec-fetch-dest", value);
            }
            assert_eq!(is_finish_document(&request.body(Vec::new())?), expected);
        }
        Ok(())
    }

    #[test]
    fn only_the_registered_occurrence_selects_its_own_grant() {
        let source = "/api/alerts/card/source-events/occurrence";
        let start = format!("{source}/grant/start");
        let check = format!("{source}/grant/continue");
        for (method, path) in [
            (&Method::GET, source),
            (&Method::POST, start.as_str()),
            (&Method::POST, check.as_str()),
        ] {
            assert!(
                matches!(browser_operation(method, path, Some(source)), Some((_, Some(selected))) if selected == source)
            );
            assert!(browser_operation(method, path, None).is_none());
        }
        for (method, path) in [
            (&Method::GET, start.as_str()),
            (&Method::POST, source),
            (&Method::HEAD, source),
            (&Method::GET, "/api/alerts/card/source-events/other"),
            (&Method::POST, "/grant/start"),
        ] {
            assert!(browser_operation(method, path, Some(source)).is_none());
        }
        assert!(matches!(
            browser_operation(&Method::GET, "/api/alerts", Some(source)),
            Some((Operation::Read, None))
        ));
    }
}
