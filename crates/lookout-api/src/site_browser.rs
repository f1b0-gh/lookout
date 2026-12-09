//! Typed IPC with the separate holder for a single site alert inbox.
use crate::{Reply, error, unavailable};
use http::{HeaderValue, Method, Request, StatusCode};
use lookout_auth::{BrowserAuth, Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Start,
    Continue,
    Read,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HolderRequest {
    pub session: String,
    pub operation: Operation,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HolderResponse {
    Required,
    Pending,
    Ready,
    Refused,
    Unavailable,
    Interaction { redirect: String },
    Proof { headers: Vec<(String, String)> },
}

pub struct SiteBrowser(PathBuf);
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
        operation: Operation,
        session: &Session,
    ) -> Result<HolderResponse, Reply> {
        let wire = serde_json::to_vec(&HolderRequest {
            session: format!("{:x}", Sha256::digest(session.token().expose().as_bytes())),
            operation,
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
        auth: &BrowserAuth,
        session: &Session,
        request: &mut Request<Vec<u8>>,
    ) -> Result<Option<Reply>, Reply> {
        let path = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or_default();
        let operation = match (request.method(), path) {
            (&Method::POST, "/api/site-grant/start") => Operation::Start,
            (&Method::POST, "/api/site-grant/continue") => Operation::Continue,
            (&Method::GET, "/api/alerts")
                if PROOF_HEADERS
                    .iter()
                    .any(|name| request.headers().contains_key(*name)) =>
            {
                return Ok(None);
            }
            (&Method::GET, "/api/alerts") => Operation::Read,
            _ => return Err(error(403, "denied")),
        };
        if !request.body().is_empty() {
            return Err(error(400, "invalid_request"));
        }
        let reply = self.exchange(operation, session).await?;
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
                Ok(None)
            }
            (_, HolderResponse::Required) => Err(error(403, "site_grant_required")),
            (Operation::Read, HolderResponse::Pending | HolderResponse::Interaction { .. }) => {
                Err(error(403, "site_grant_pending"))
            }
            (_, HolderResponse::Refused) => Err(error(403, "denied")),
            (
                Operation::Start | Operation::Continue,
                status @ (HolderResponse::Ready
                | HolderResponse::Pending
                | HolderResponse::Interaction { .. }),
            ) => {
                let body = serde_json::to_vec(&status).map_err(|_| unavailable(false))?;
                Ok(Some(Reply {
                    status: StatusCode::OK,
                    body,
                    lease: None,
                    headers: None,
                    _cause: None,
                }))
            }
            _ => Err(unavailable(false)),
        }
    }
}
const PROOF_HEADERS: [&str; 4] = [
    "authorization",
    "signature",
    "signature-input",
    "content-digest",
];
