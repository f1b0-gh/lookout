//! Historical native metadata read through the current role's actual HTTP FDW.
//! This is not adoption evidence, a process incarnation or fresh authorization.
//! serverUUID persists across restarts: a real process observer remains required.
use crate::{
    native_postgres,
    route::{ROUTE_SQL, Route},
};
use serde::Serialize;
use serde_json::Value;
use std::{fmt, time::Duration};
use tokio_postgres::{Transaction, types::Type};

mod adoption;
pub use adoption::{AdoptionObservation, ExpectedAdoption, PolicyTarget, observe_adoption};
mod rank;
mod table;
pub use rank::{HuntRankSnapshot, rank_shape};
pub use table::{TableObservation, observe_table};
mod process;
pub use process::{
    IcebergServices, LocalDocker, ProcessEngine, ProcessIdentity, ProcessObserver, ServiceIdentity,
    ServiceKind, ServiceSpec,
};

mod bundle;
pub(crate) use bundle::query as metadata_snapshot_sql;
#[cfg(test)]
mod diagnostics;
mod iceberg_graph;
pub use iceberg_graph::{IcebergGraphObservation, observe_iceberg_graph};
mod evidence;
mod source;
pub use source::{IcebergSource, Source as ObservedSource};
#[cfg(test)]
#[path = "native_clickhouse/iceberg_graph/tests.rs"]
mod iceberg_graph_tests;
pub use evidence::{NativeEvidence, observe_evidence, observe_iceberg_evidence};
mod participant;
pub mod retained;
pub use participant::ClickHouseParticipant;
mod query_target;
pub use query_target::{PreparedQueryTarget, QueryTarget, prepare_query_target};

const REMOTE: &str = "SELECT toString(serverUUID()),hostName(),version(),currentUser(),currentDatabase(),toInt32(getSetting('readonly')),toJSONString(getSetting('additional_table_filters'))";
const QUERY: &str = "SELECT * FROM public.clickhouse_query($1,$2) AS observation(server_uuid text,hostname text,native_version text,native_user text,native_database text,readonly integer,additional_filters text)";

#[derive(Debug)]
pub enum Error {
    Database(tokio_postgres::Error),
    Postgres(native_postgres::Error),
    Encoding(serde_json::Error),
    Deadline(tokio::time::error::Elapsed),
    Refused(&'static str),
    Wildcard(Box<dyn std::error::Error + Send + Sync>),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "HTTP FDW observation: {e}"),
            Self::Postgres(e) => write!(f, "HTTP FDW connection: {e}"),
            Self::Encoding(e) => write!(f, "HTTP FDW metadata: {e}"),
            Self::Deadline(e) => write!(f, "HTTP FDW observation deadline: {e}"),
            Self::Refused(e) => f.write_str(e),
            Self::Wildcard(e) => write!(f, "Wildcard native observation: {e}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(e) => Some(e),
            Self::Postgres(e) => Some(e),
            Self::Encoding(e) => Some(e),
            Self::Deadline(e) => Some(e),
            Self::Wildcard(e) => Some(e.as_ref()),
            Self::Refused(_) => None,
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        Self::Database(e)
    }
}
impl From<native_postgres::Error> for Error {
    fn from(e: native_postgres::Error) -> Self {
        Self::Postgres(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Encoding(e)
    }
}

/// Private construction from actual restricted queries. Stored claims cannot
/// construct a current observation or replace its original live source owner.
#[derive(Clone, Serialize)]
pub struct Observation {
    pub(crate) version: u8,
    pub(crate) postgres: native_postgres::Observation,
    pub(crate) route: Route,
    pub(crate) server_uuid: String,
    pub(crate) hostname: String,
    pub(crate) native_version: String,
    pub(crate) native_user: String,
    pub(crate) native_database: String,
    pub(crate) readonly: i32,
    pub(crate) additional_filters: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) wildcard: Option<crate::native_wildcard::Profile>,
}
impl Observation {
    /// Refresh the same service/account/route. Another backend connection in the
    /// same PG service is allowed, but it must be independently observed first.
    /// This cannot detect a remote restart with unchanged persistent UUID.
    pub async fn refresh(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
    ) -> Result<Self, Error> {
        if !self.postgres.same_service_and_roles(pg) {
            return Err(Error::Refused(
                "Original PostgreSQL service or role changed",
            ));
        }
        let fresh = bounded(tx, pg, &self.native_user, Some(&self.route)).await?;
        if fresh.server_uuid != self.server_uuid
            || fresh.hostname != self.hostname
            || fresh.native_version != self.native_version
            || fresh.native_database != self.native_database
            || fresh.additional_filters != self.additional_filters
            || fresh.wildcard != self.wildcard
        {
            return Err(Error::Refused(
                "Original native service or execution settings changed",
            ));
        }
        Ok(fresh)
    }
}

pub async fn observe(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    principal: &str,
) -> Result<Observation, Error> {
    bounded(tx, pg, principal, None).await
}
async fn bounded(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    principal: &str,
    expected: Option<&Route>,
) -> Result<Observation, Error> {
    tokio::time::timeout(
        crate::observation_timeout(Duration::from_secs(2)),
        read(tx, pg, principal, expected),
    )
    .await
    .map_err(Error::Deadline)?
}
fn text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
async fn route(tx: &Transaction<'_>, principal: &str) -> Result<Route, Error> {
    if crate::native_wildcard::uses_wildcard(tx).await? {
        return crate::native_wildcard::observe_route(tx, principal).await;
    }
    let rows = tx.query_typed(ROUTE_SQL, &[]).await?;
    if rows.len() != 1 {
        return Err(Error::Refused(
            "One explicit current-role HTTP route is required",
        ));
    }
    let value: Value = rows[0].try_get(0)?;
    if serde_json::to_vec(&value)?.len() > 8192 {
        return Err(Error::Refused("HTTP route metadata exceeds budget"));
    }
    let route: Route = serde_json::from_value(value)?;
    if route.native_user != principal
        || !text(&route.server_name, 63)
        || !route
            .server_options
            .keys()
            .map(String::as_str)
            .eq(["dbname", "driver", "host", "port"])
        || !route.foreign_options.keys().map(String::as_str).eq([
            "database",
            "engine",
            "table_name",
        ])
        || route.server_options["driver"] != "http"
        || route.server_options["dbname"] != "logs"
        || route.server_options["port"] != "8123"
        || route.server_options["host"]
            .parse::<std::net::IpAddr>()
            .is_err()
        || route.foreign_options["database"] != "logs"
        || route.foreign_options["table_name"] != "events_ice_v"
        || !matches!(
            route.foreign_options["engine"].as_str(),
            "MergeTree" | "View"
        )
    {
        return Err(Error::Refused("Unsupported native route/account profile"));
    }
    Ok(route)
}
async fn read(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    principal: &str,
    expected: Option<&Route>,
) -> Result<Observation, Error> {
    if !text(principal, 63) || pg.request_role() != principal {
        return Err(Error::Refused(
            "Native account differs from original request role",
        ));
    }
    pg.verify_current(tx).await?;
    let isolation: String = tx
        .query_typed_one(
            "SELECT pg_catalog.current_setting('transaction_isolation')",
            &[],
        )
        .await?
        .try_get(0)?;
    if isolation != "read committed" {
        return Err(Error::Refused(
            "Current remote routing requires READ COMMITTED",
        ));
    }
    let original_route = route(tx, principal).await?;
    if expected.is_some_and(|route| route != &original_route) {
        return Err(Error::Refused("Original HTTP FDW route changed"));
    }
    if original_route.wildcard.is_some() {
        if expected.is_none() {
            return Err(Error::Refused(
                "Wildcard startup requires its explicit original-adoption profile",
            ));
        }
        return crate::native_wildcard::read(tx, pg, principal, original_route, None).await;
    }
    let rows = tx
        .query_typed(
            QUERY,
            &[
                (&original_route.server_name, Type::TEXT),
                (&REMOTE, Type::TEXT),
            ],
        )
        .await?;
    if rows.len() != 1 {
        return Err(Error::Refused("One native service observation is required"));
    }
    let row = &rows[0];
    let uuid: String = row.try_get(0)?;
    let hostname: String = row.try_get(1)?;
    let native_version: String = row.try_get(2)?;
    let native_user: String = row.try_get(3)?;
    let native_database: String = row.try_get(4)?;
    let readonly: i32 = row.try_get(5)?;
    let filters: String = row.try_get(6)?;
    if uuid.len() != 36
        || !uuid.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || uuid == "00000000-0000-0000-0000-000000000000"
        || !text(&hostname, 255)
        || !text(&native_version, 64)
        || native_user != principal
        || native_database != "logs"
        || readonly != 1
        || filters.len() > 4096
    {
        return Err(Error::Refused(
            "Native identity or readonly observation is invalid",
        ));
    }
    let filters: Value = serde_json::from_str(&filters)?;
    if !filters.is_object() {
        return Err(Error::Refused("Native filters are not a settings map"));
    }
    if route(tx, principal).await? != original_route {
        return Err(Error::Refused("HTTP FDW route changed during observation"));
    }
    pg.verify_current(tx).await?;
    Ok(Observation {
        version: 1,
        postgres: pg.clone(),
        route: original_route,
        server_uuid: uuid,
        hostname,
        native_version,
        native_user,
        native_database,
        readonly,
        additional_filters: filters,
        wildcard: None,
    })
}
