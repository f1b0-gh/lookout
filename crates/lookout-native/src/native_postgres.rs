//! Historical metadata from the actual restricted PostgreSQL transaction.
//! This observes the PostgreSQL leg, including when it routes through an FDW;
//! it does not identify the remote engine or establish native policy adoption.
use serde::Serialize;
use std::{fmt, time::Duration};
use tokio_postgres::Transaction;

mod adoption;
pub use adoption::{AdoptionObservation, ExpectedAdoption, observe_adoption};
mod participant;
pub use participant::PostgresParticipant;
mod query_target;
pub mod retained;
pub use query_target::{verify_named_query_target, verify_query_target};

// Qualify types and operators as well as functions: an explicitly reordered
// search_path must not substitute the role rows used for privilege checks.
const OBSERVE: &str = "SELECT pg_catalog.current_database(), SESSION_USER::pg_catalog.text,
CURRENT_USER::pg_catalog.text, pg_catalog.pg_postmaster_start_time()::pg_catalog.text,
pg_catalog.pg_backend_pid(), pg_catalog.inet_server_addr()::pg_catalog.text,
pg_catalog.inet_server_port(),
pg_catalog.current_setting('transaction_read_only')::pg_catalog.bool,
pg_catalog.current_setting('row_security')::pg_catalog.bool,
s.rolsuper OR s.rolbypassrls, r.rolsuper OR r.rolbypassrls
FROM pg_catalog.pg_roles s CROSS JOIN pg_catalog.pg_roles r
WHERE s.rolname OPERATOR(pg_catalog.=) SESSION_USER
  AND r.rolname OPERATOR(pg_catalog.=) CURRENT_USER";

#[derive(Debug)]
pub enum Error {
    Database(tokio_postgres::Error),
    Deadline(tokio::time::error::Elapsed),
    Refused(&'static str),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(f, "PostgreSQL observation: {error}"),
            Self::Deadline(error) => write!(f, "PostgreSQL observation deadline: {error}"),
            Self::Refused(reason) => f.write_str(reason),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Deadline(error) => Some(error),
            Self::Refused(_) => None,
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}

/// No document constructor: these fields come from a live driver query.
/// Retention never keeps the connection alive or proves its continued identity.
/// The host authenticates the connection; a timestamp is not a cluster identity
/// certificate, schema/adoption proof, distributed fence or delivery permission.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Observation {
    version: u8,
    database: String,
    session_role: String,
    request_role: String,
    postmaster_started_at: String,
    backend_pid: i32,
    server_address: String,
    server_port: i32,
    transaction_read_only: bool,
    row_security: bool,
}

impl Observation {
    pub(crate) fn request_role(&self) -> &str {
        &self.request_role
    }

    pub(crate) fn same_service_and_roles(&self, other: &Self) -> bool {
        self.incarnation() == other.incarnation()
            && self.session_role == other.session_role
            && self.request_role == other.request_role
    }

    pub(crate) async fn verify_current(&self, tx: &Transaction<'_>) -> Result<(), Error> {
        if observe(tx, &self.session_role, &self.request_role).await? != *self {
            return Err(Error::Refused(
                "Original PostgreSQL observation no longer matches this transaction",
            ));
        }
        Ok(())
    }

    pub(crate) fn incarnation(&self) -> (&str, &str, i32, &str) {
        (
            &self.database,
            &self.server_address,
            self.server_port,
            &self.postmaster_started_at,
        )
    }

    pub fn reader_roles(&self) -> (&str, &str) {
        (&self.session_role, &self.request_role)
    }
}

/// Expected roles are trusted connection/request configuration, never analyst
/// input. Call through the same original-authority guard as other native work.
/// The local I/O bound cannot extend the caller's earlier request deadline.
pub async fn observe(
    transaction: &Transaction<'_>,
    session_role: &str,
    request_role: &str,
) -> Result<Observation, Error> {
    let row = tokio::time::timeout(
        crate::observation_timeout(Duration::from_secs(2)),
        transaction.query_typed_one(OBSERVE, &[]),
    )
    .await
    .map_err(Error::Deadline)??;
    let actual_session: String = row.try_get(1)?;
    let actual_role: String = row.try_get(2)?;
    let read_only: bool = row.try_get(7)?;
    let row_security: bool = row.try_get(8)?;
    if actual_session != session_role || actual_role != request_role {
        return Err(Error::Refused(
            "PostgreSQL role differs from the original request",
        ));
    }
    if !read_only || !row_security || row.try_get::<_, bool>(9)? || row.try_get::<_, bool>(10)? {
        return Err(Error::Refused(
            "PostgreSQL session is not a restricted read-only reader",
        ));
    }
    let server_address = row
        .try_get::<_, Option<String>>(5)?
        .ok_or(Error::Refused("PostgreSQL TCP address is unavailable"))?;
    let server_port = row
        .try_get::<_, Option<i32>>(6)?
        .filter(|port| *port > 0)
        .ok_or(Error::Refused("PostgreSQL TCP port is unavailable"))?;
    Ok(Observation {
        version: 1,
        database: row.try_get(0)?,
        session_role: actual_session,
        request_role: actual_role,
        postmaster_started_at: row.try_get(3)?,
        backend_pid: row.try_get(4)?,
        server_address,
        server_port,
        transaction_read_only: read_only,
        row_security,
    })
}
