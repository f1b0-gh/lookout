//! Explicit pg_wildcard metadata, schema and bounded scan contract.
//!
//! Metadata is read through the data relation's actual bearer mapping. Fixed
//! foreign-table SQL is independently checked; it is never an arbitrary-query
//! endpoint. These observations grant no request or enrollment authority.
use crate::{
    native_clickhouse::{self as ch, Error, ExpectedAdoption, PolicyTarget},
    route::Route,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio_postgres::Transaction;

mod route;
#[cfg(test)]
mod tests;
pub(crate) use route::{Binding, observe_route, uses_wildcard};

/// This first profile deliberately fixes the existing logical demo schema.
/// Wider or nullable schemas need independent policy/type qualification.
const COLUMNS: [(&str, &str); 7] = [
    ("host_group", "String"),
    ("id", "Int64"),
    ("message", "String"),
    ("owner", "String"),
    ("src_ip", "String"),
    ("tier", "String"),
    ("ts", "DateTime64(6, 'UTC')"),
];
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Profile {
    columns: Vec<(String, String)>,
    limits: Limits,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Limits(u64, u64, u64, u64, u64, u64, String, String, u64);
impl Profile {
    fn decode(columns: &str, limits: &str) -> Result<Self, Error> {
        if columns.len() > 4096 || limits.len() > 2048 {
            return Err(Error::Refused(
                "Wildcard metadata exceeds its bounded profile",
            ));
        }
        let value = Self {
            columns: serde_json::from_str(columns)?,
            limits: serde_json::from_str(limits)?,
        };
        let Limits(
            rows,
            bytes,
            result_rows,
            result_bytes,
            memory,
            seconds,
            read_mode,
            result_mode,
            concurrent,
        ) = &value.limits;
        if !value
            .columns
            .iter()
            .map(|(n, t)| (n.as_str(), t.as_str()))
            .eq(COLUMNS)
            || !(1..=10000).contains(rows)
            || !(1..=4194304).contains(bytes)
            || *result_rows != 1000000
            || *result_bytes != 67108864
            || !(1..=67108864).contains(memory)
            || !(1..=5).contains(seconds)
            || read_mode != "throw"
            || result_mode != "throw"
            || !(1..=2).contains(concurrent)
        {
            return Err(Error::Refused(
                "Unsupported wildcard native schema or resource limits",
            ));
        }
        Ok(value)
    }
    pub(crate) fn filters(&self) -> Value {
        schema_filters()
    }
    pub(crate) fn scan_rows(&self) -> u64 {
        self.limits.0
    }
    pub(crate) fn qualify(&self, columns: &BTreeMap<String, bool>) -> Result<(), Error> {
        if columns.len() > 7
            || columns
                .keys()
                .any(|name| !self.columns.iter().any(|(n, t)| n == name && t == "String"))
        {
            return Err(Error::Refused(
                "Wildcard policy requires its guarded native String attributes",
            ));
        }
        Ok(())
    }
}

/// Operator provisioning must install this exact native user setting, with
/// readonly=1. The original participant binds it and each request reobserves it.
/// The guard executes in the actual data scan even after preflight type drift.
pub fn schema_filters() -> Value {
    let guards = COLUMNS
        .iter()
        .map(|(name, ty)| {
            format!(
                "throwIf(toTypeName(`{name}`) != {}, 'LOOKOUT_WILDCARD_TYPE') = 0",
                quote(ty)
            )
        })
        .collect::<Vec<_>>()
        .join(" AND ");
    json!({"logs.events_ice_v":guards})
}
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// Exact table option for lookout_native.snapshot, on the same foreign server
/// as logs.events_ice_v. The original operation, not a caller, chooses its ID.
pub fn metadata_source_sql(expected: &ExpectedAdoption<'_>) -> Result<String, Error> {
    if expected.target != PolicyTarget::LogicalLogs
        || expected.query_id.is_empty()
        || expected.query_id.len() > 128
        || expected.query_id.chars().any(char::is_control)
    {
        return Err(Error::Refused(
            "Wildcard metadata requires an original logical-logs adoption",
        ));
    }
    Ok(format!(
        "({} UNION ALL \
        (SELECT toInt32(4) AS section,toJSONString(groupArray(tuple(name,type))) AS document FROM (SELECT name,type FROM system.columns WHERE database='logs' AND table='events_ice_v' ORDER BY name LIMIT 33)) UNION ALL \
        (SELECT toInt32(5) AS section,toJSONString(tuple(accurateCast(getSetting('max_rows_to_read'),'UInt32'),accurateCast(getSetting('max_bytes_to_read'),'UInt32'),accurateCast(getSetting('max_result_rows'),'UInt32'),accurateCast(getSetting('max_result_bytes'),'UInt32'),accurateCast(getSetting('max_memory_usage'),'UInt32'),accurateCast(getSetting('max_execution_time'),'UInt32'),toString(getSetting('read_overflow_mode')),toString(getSetting('result_overflow_mode')),accurateCast(getSetting('max_concurrent_queries_for_user'),'UInt32'))) AS document))",
        ch::metadata_snapshot_sql(expected)
    ))
}

pub(crate) struct Snapshot {
    pub documents: Vec<(i32, String)>,
    pub profile: Profile,
}
pub(crate) async fn snapshot(tx: &Transaction<'_>, route: &Route) -> Result<Snapshot, Error> {
    if route.wildcard.is_none() {
        return Err(Error::Refused(
            "Wildcard metadata requires its exact FDW binding",
        ));
    }
    let rows = tx
        .query_typed("SELECT section,document FROM lookout_native.snapshot", &[])
        .await?;
    if rows.len() != 6 {
        return Err(Error::Refused(
            "Wildcard native metadata is absent or ambiguous",
        ));
    }
    let mut documents = Vec::new();
    let mut columns = None;
    let mut limits = None;
    let mut total = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    for row in rows {
        let section: i32 = row.try_get(0)?;
        let document: String = row.try_get(1)?;
        total = total
            .checked_add(document.len())
            .filter(|n| *n <= 65536)
            .ok_or(Error::Refused("Wildcard metadata exceeds budget"))?;
        if !seen.insert(section) {
            return Err(Error::Refused("Duplicate wildcard metadata section"));
        }
        match section {
            0..=3 => documents.push((section, document)),
            4 => columns = Some(document),
            5 => limits = Some(document),
            _ => return Err(Error::Refused("Unknown wildcard metadata section")),
        }
    }
    let profile = Profile::decode(
        columns
            .as_deref()
            .ok_or(Error::Refused("Missing wildcard schema"))?,
        limits
            .as_deref()
            .ok_or(Error::Refused("Missing wildcard limits"))?,
    )?;
    Ok(Snapshot { documents, profile })
}

pub(crate) fn document(snapshot: &Snapshot, section: i32) -> Result<&str, Error> {
    snapshot
        .documents
        .iter()
        .find_map(|(s, d)| (*s == section).then_some(d.as_str()))
        .ok_or(Error::Refused("Missing wildcard metadata section"))
}

/// Explicit startup entry point. Ordinary pg_clickhouse observation never
/// silently changes adapter merely because a foreign table was replaced.
pub async fn observe(
    tx: &Transaction<'_>,
    pg: &crate::native_postgres::Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<ch::Observation, Error> {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let route = observe_route(tx, expected.role).await?;
        let metadata = metadata_source_sql(expected)?;
        if route
            .wildcard
            .as_ref()
            .is_none_or(|binding| binding.snapshot_source != metadata)
        {
            return Err(Error::Refused(
                "Wildcard metadata source differs from original adoption",
            ));
        }
        read(tx, pg, expected.role, route, None).await
    })
    .await
    .map_err(Error::Deadline)?
}

pub(crate) async fn read(
    tx: &Transaction<'_>,
    pg: &crate::native_postgres::Observation,
    principal: &str,
    route: Route,
    expected: Option<&Profile>,
) -> Result<ch::Observation, Error> {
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
            "Wildcard observations require READ COMMITTED",
        ));
    }
    if pg.request_role() != principal {
        return Err(Error::Refused(
            "Wildcard reader differs from original PostgreSQL role",
        ));
    }
    let read = snapshot(tx, &route).await?;
    if expected.is_some_and(|p| p != &read.profile) {
        return Err(Error::Refused("Original wildcard schema or limits changed"));
    }
    let (uuid, hostname, version, user, database, readonly, filters): (
        String,
        String,
        String,
        String,
        String,
        i32,
        String,
    ) = serde_json::from_str(document(&read, 0)?)?;
    let filters: Value = serde_json::from_str(&filters)?;
    if uuid.len() != 36
        || uuid == "00000000-0000-0000-0000-000000000000"
        || hostname.is_empty()
        || hostname.len() > 255
        || version != "26.8.34.20001.altinityantalya"
        || user != principal
        || database != "logs"
        || readonly != 1
        || filters != read.profile.filters()
    {
        return Err(Error::Refused(
            "Unsupported wildcard native identity or type guards",
        ));
    }
    if observe_route(tx, principal).await? != route {
        return Err(Error::Refused(
            "Wildcard route changed during native observation",
        ));
    }
    pg.verify_current(tx).await?;
    Ok(ch::Observation {
        version: 1,
        postgres: pg.clone(),
        route,
        server_uuid: uuid,
        hostname,
        native_version: version,
        native_user: user,
        native_database: database,
        readonly,
        additional_filters: filters,
        wildcard: Some(read.profile),
    })
}
