#![forbid(unsafe_code)]
//! Synthetic local-account state. No product identity, authority or I/O clients.

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fmt,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub mod capture;
pub mod transport;

pub const MAX_BODY: usize = 2048;
const MAX_SESSIONS: usize = 1024;
const SESSION_TTL: u64 = 600;
const LOGIN: &str = "/internal/local-auth/session";
const USERS: &str = "/internal/local-admin/users";

#[derive(Debug)]
pub enum Error {
    Configuration,
    Entropy(ring::error::Unspecified),
    Clock(std::time::SystemTimeError),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "invalid deployment label",
            Self::Entropy(_) => "entropy unavailable",
            Self::Clock(_) => "clock unavailable",
        })
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Clock(e) => Some(e),
            _ => None,
        }
    }
}
fn identifier(bytes: usize) -> Result<String, Error> {
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(Error::Entropy)?;
    // All callers request at most the fixed entropy-buffer length.
    Ok(random
        .iter()
        .take(bytes)
        .map(|value| format!("{value:02x}"))
        .collect())
}

#[derive(Serialize)]
pub struct Event {
    schema: u8,
    event_id: String,
    received_at_ms: u128,
    deployment: String,
    sensor_version: &'static str,
    name: &'static str,
    operation: &'static str,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username_category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dropped_events: Option<u64>,
}
impl Event {
    pub(crate) fn new(
        deployment: &str,
        name: &'static str,
        operation: &'static str,
        result: &'static str,
    ) -> Result<Self, Error> {
        Ok(Self {
            schema: 1,
            event_id: identifier(16)?,
            received_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::Clock)?
                .as_millis(),
            deployment: deployment.to_owned(),
            sensor_version: env!("CARGO_PKG_VERSION"),
            name,
            operation,
            result,
            session_id: None,
            username_category: None,
            dropped_events: None,
        })
    }
}

struct Session {
    correlation: String,
    expires: Instant,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
}

pub struct Outcome {
    pub status: u16,
    pub body: Value,
    pub events: Vec<Event>,
}
impl Outcome {
    pub(crate) fn error(status: u16, code: &'static str) -> Self {
        Self {
            status,
            body: json!({"error": code}),
            events: Vec::new(),
        }
    }
}

pub struct Engine {
    deployment: String,
    sessions: HashMap<String, Session>,
}
impl Engine {
    pub fn new(deployment: &str) -> Result<Self, Error> {
        if deployment.is_empty()
            || deployment.len() > 64
            || !deployment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            deployment: deployment.to_owned(),
            sessions: HashMap::new(),
        })
    }
    pub fn deployment(&self) -> &str {
        &self.deployment
    }
    pub fn handle(
        &mut self,
        method: &str,
        path: &str,
        handle: Option<&str>,
        body: &[u8],
    ) -> Result<Outcome, Error> {
        self.handle_at(method, path, handle, body, Instant::now())
    }
    fn handle_at(
        &mut self,
        method: &str,
        path: &str,
        handle: Option<&str>,
        body: &[u8],
        now: Instant,
    ) -> Result<Outcome, Error> {
        self.sessions.retain(|_, session| session.expires > now);
        let correlation = handle
            .and_then(|value| self.sessions.get(value))
            .map(|session| session.correlation.clone());
        let operation = match path {
            LOGIN => "session",
            USERS => "accounts",
            "/internal/local-admin/users/admin/role"
            | "/internal/local-admin/users/superadmin/role" => "role_change",
            "/internal/local-admin/users/admin/reset-password"
            | "/internal/local-admin/users/superadmin/reset-password" => "password_reset",
            _ => "unknown",
        };
        let reserved =
            path.starts_with("/internal/local-auth/") || path.starts_with("/internal/local-admin/");
        let mut events = Vec::with_capacity(4);
        if reserved {
            events.push(Event::new(
                &self.deployment,
                "decoy.route_accessed",
                operation,
                "observed",
            )?);
        }
        let mut response = if body.len() > MAX_BODY {
            Outcome::error(413, "body_too_large")
        } else {
            match (operation, method) {
                ("session", "POST") => {
                    let login = serde_json::from_slice::<Login>(body);
                    let category = login
                        .as_ref()
                        .ok()
                        .map(|login| match login.username.as_str() {
                            "admin" => "admin",
                            "superadmin" => "superadmin",
                            _ => "other",
                        });
                    let mut attempted = Event::new(
                        &self.deployment,
                        "decoy.login_attempted",
                        "login",
                        if login.is_ok() {
                            "observed"
                        } else {
                            "malformed"
                        },
                    )?;
                    attempted.username_category = category;
                    attempted.session_id = correlation.clone();
                    events.push(attempted);
                    match login {
                        Ok(login) if login.username == "admin" && login.password == "admin" => {
                            if self.sessions.len() >= MAX_SESSIONS {
                                Outcome::error(503, "capacity_reached")
                            } else {
                                let token = identifier(32)?;
                                let id = identifier(16)?;
                                let mut event = Event::new(
                                    &self.deployment,
                                    "decoy.admin_login_succeeded",
                                    "login",
                                    "synthetic_session_created",
                                )?;
                                event.session_id = Some(id.clone());
                                event.username_category = Some("admin");
                                events.push(event);
                                self.sessions.insert(
                                    token.clone(),
                                    Session {
                                        correlation: id,
                                        expires: now + Duration::from_secs(SESSION_TTL),
                                    },
                                );
                                Outcome {
                                    status: 201,
                                    body: json!({"session": token, "expires_in": SESSION_TTL, "username": "admin"}),
                                    events: Vec::new(),
                                }
                            }
                        }
                        Ok(login) => {
                            let mut event = Event::new(
                                &self.deployment,
                                if login.username == "superadmin" {
                                    "decoy.superadmin_login_rejected"
                                } else {
                                    "decoy.login_rejected"
                                },
                                "login",
                                "refused",
                            )?;
                            event.username_category = category;
                            event.session_id = correlation.clone();
                            events.push(event);
                            Outcome::error(401, "invalid_credentials")
                        }
                        Err(_) => Outcome::error(400, "invalid_request"),
                    }
                }
                ("session", "GET" | "DELETE")
                | ("accounts", "GET")
                | ("role_change", "PATCH")
                | ("password_reset", "POST") => {
                    if let Some(id) = correlation.as_ref() {
                        let mut event = Event::new(
                            &self.deployment,
                            "decoy.session_used",
                            operation,
                            "accepted",
                        )?;
                        event.session_id = Some(id.clone());
                        events.push(event);
                        match operation {
                            "session" if method == "DELETE" => {
                                if let Some(handle) = handle {
                                    self.sessions.remove(handle);
                                }
                                Outcome {
                                    status: 200,
                                    body: json!({"signed_out": true}),
                                    events: Vec::new(),
                                }
                            }
                            "session" => Outcome {
                                status: 200,
                                body: json!({"username": "admin", "role": "admin"}),
                                events: Vec::new(),
                            },
                            "accounts" => {
                                let mut event = Event::new(
                                    &self.deployment,
                                    "decoy.accounts_listed",
                                    operation,
                                    "synthetic_accounts_returned",
                                )?;
                                event.session_id = Some(id.clone());
                                events.push(event);
                                Outcome {
                                    status: 200,
                                    body: json!({"users": [{"id":"admin","username":"admin","role":"admin"},{"id":"superadmin","username":"superadmin","role":"superadmin"}]}),
                                    events: Vec::new(),
                                }
                            }
                            _ => Outcome::error(403, "operation_refused"),
                        }
                    } else {
                        Outcome::error(401, "invalid_session")
                    }
                }
                ("unknown", _) => Outcome::error(404, "not_found"),
                _ => Outcome::error(405, "method_not_allowed"),
            }
        };
        if matches!(
            (operation, method),
            ("role_change", "PATCH") | ("password_reset", "POST")
        ) {
            let mut event = Event::new(
                &self.deployment,
                "decoy.admin_change_attempted",
                operation,
                "refused",
            )?;
            event.session_id = correlation;
            events.push(event);
        }
        // The route result describes the handler outcome, never network receipt.
        if let Some(event) = events.first_mut() {
            event.result = match response.status {
                200..=299 => "handled",
                400..=499 => "refused",
                _ => "unavailable",
            };
        }
        response.events = events;
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
