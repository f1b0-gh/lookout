//! Historical native command and current single-policy evidence. This does not
//! settle a controller journal or authenticate process incarnation. The host
//! must additionally bind the actual process, original operation and source fence.
use super::{Error, Observation, text};
use crate::native_postgres;
use serde::{Deserialize, Serialize};
use tokio_postgres::{Transaction, types::Type};

#[cfg(test)]
mod tests;

/// Closed demo-owned policy locations. Analysts cannot supply identifiers here.
/// Cold adoption alone never qualifies an external source graph.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTarget {
    #[default]
    LogicalLogs,
    IcebergCold,
}
impl PolicyTarget {
    fn location(self) -> (&'static str, &'static str) {
        match self {
            Self::LogicalLogs => ("logs", "events_ice_v"),
            Self::IcebergCold => ("ice", "logs.events_cold"),
        }
    }
    fn from_location(database: &str, table: &str) -> Result<Self, Error> {
        match (database, table) {
            ("logs", "events_ice_v") => Ok(Self::LogicalLogs),
            ("ice", "logs.events_cold") => Ok(Self::IcebergCold),
            _ => Err(Error::Refused("Unsupported native policy table target")),
        }
    }
    /// Inventory the complete supported graph, including wildcard policies.
    /// An extra view policy must cause ambiguity, not disappear from the read.
    pub(super) fn inventory_selector(self) -> &'static str {
        match self {
            Self::LogicalLogs => "database IN ('logs','*','') AND table IN ('events_ice_v','*','')",
            Self::IcebergCold => {
                "((database IN ('logs','*','') AND table IN ('events_ice_v','*','')) OR (database IN ('ice','*','') AND table IN ('logs.events_cold','*','')))"
            }
        }
    }
}

/// Original controller inputs, never analyst supplied. The qualified profile is
/// one permissive policy for this exact native table and reader. Metadata access
/// must expose the whole inventory; restrictive metadata views are unsupported.
pub struct ExpectedAdoption<'a> {
    pub query_id: &'a str,
    pub query: &'a str,
    pub command_user: &'a str,
    pub target: PolicyTarget,
    pub policy: &'a str,
    pub policy_id: &'a str,
    pub role: &'a str,
    pub select_filter: &'a str,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Terminal {
    query_id: String,
    query: String,
    user: String,
    #[serde(rename = "type")]
    kind: String,
    exception_code: i32,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    short_name: String,
    id: String,
    database: String,
    table: String,
    select_filter: String,
    is_restrictive: i32,
    apply_to_all: i32,
    apply_to_list: Vec<String>,
    apply_to_except: Vec<String>,
}

/// Constructed only by restricted native reads. Query logs can be missing or
/// retained across restart; this record alone cannot prove current adoption.
#[derive(Clone, Serialize)]
pub struct AdoptionObservation {
    version: u8,
    observation: Observation,
    terminal: Terminal,
    policy: Policy,
}

impl AdoptionObservation {
    pub fn expected(&self) -> Result<ExpectedAdoption<'_>, lo_control::cas::Error> {
        let [role] = self.policy.apply_to_list.as_slice() else {
            return Err("One original native policy role required".into());
        };
        Ok(ExpectedAdoption {
            query_id: &self.terminal.query_id,
            query: &self.terminal.query,
            command_user: &self.terminal.user,
            target: PolicyTarget::from_location(&self.policy.database, &self.policy.table)?,
            policy: &self.policy.short_name,
            policy_id: &self.policy.id,
            role,
            select_filter: &self.policy.select_filter,
        })
    }
    pub fn native(&self) -> &Observation {
        &self.observation
    }
    pub fn policy_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&self.policy)
    }
    pub fn terminal_bytes(
        &self,
        operation: &lo_control::Operation,
    ) -> Result<Vec<u8>, lo_control::cas::Error> {
        if self.terminal.query_id != operation.id()
            || self.terminal.query.as_bytes() != operation.body()
        {
            return Err("Native terminal does not bind the original signed command".into());
        }
        Ok(serde_json::to_vec(&self.terminal)?)
    }
}

pub(super) fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn policy_query(target: PolicyTarget) -> String {
    format!(
        "SELECT short_name,toString(id),database,table,ifNull(select_filter,''),toInt32(is_restrictive),toInt32(apply_to_all),toJSONString(apply_to_list),toJSONString(apply_to_except) FROM system.row_policies WHERE {} LIMIT 2",
        target.inventory_selector()
    )
}
const POLICY_ROWS: &str = "SELECT * FROM public.clickhouse_query($1,$2) AS policy(short_name text,id text,database text,table_name text,select_filter text,is_restrictive integer,apply_to_all integer,apply_to_list text,apply_to_except text)";
const TERMINAL_ROWS: &str = "SELECT * FROM public.clickhouse_query($1,$2) AS terminal(query_id text,query text,command_user text,event_type text,exception_code integer)";

async fn policy(
    tx: &Transaction<'_>,
    server: &str,
    expected: &ExpectedAdoption<'_>,
) -> Result<Policy, Error> {
    let sql = policy_query(expected.target);
    let rows = tx
        .query_typed(POLICY_ROWS, &[(&server, Type::TEXT), (&sql, Type::TEXT)])
        .await?;
    let [row] = rows.as_slice() else {
        return Err(Error::Refused(
            "One complete native policy profile is required",
        ));
    };
    let included: String = row.try_get(7)?;
    let excluded: String = row.try_get(8)?;
    if included.len() > 4096 || excluded.len() > 4096 {
        return Err(Error::Refused("Native policy role metadata exceeds budget"));
    }
    let policy = Policy {
        short_name: row.try_get(0)?,
        id: row.try_get(1)?,
        database: row.try_get(2)?,
        table: row.try_get(3)?,
        select_filter: row.try_get(4)?,
        is_restrictive: row.try_get(5)?,
        apply_to_all: row.try_get(6)?,
        apply_to_list: serde_json::from_str(&included)?,
        apply_to_except: serde_json::from_str(&excluded)?,
    };
    verify_policy(&policy, expected)?;
    Ok(policy)
}

/// Observe under the caller's original authority/deadline. No retry, log flush,
/// write, or unknown-to-success conversion. A missing terminal remains a refusal.
pub async fn observe_adoption(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<AdoptionObservation, Error> {
    tokio::time::timeout(
        crate::observation_timeout(std::time::Duration::from_secs(2)),
        async {
            let observed = original.refresh(tx, pg).await?;
            let mut value = read_profile(tx, &observed, expected).await?;
            value.observation = original.refresh(tx, pg).await?;
            Ok(value)
        },
    )
    .await
    .map_err(Error::Deadline)?
}

/// Internal read under the caller's full current service/process envelope.
/// The two policy observations still surround the original terminal lookup.
pub(super) async fn read_profile(
    tx: &Transaction<'_>,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<AdoptionObservation, Error> {
    validate_expected(original, expected)?;
    if original.wildcard.is_some() {
        return super::bundle::observe_wildcard(tx, &original.postgres, original, expected)
            .await
            .map_err(Error::Wildcard);
    }
    let server = &original.route.server_name;
    let before = policy(tx, server, expected).await?;
    // Include every terminal kind: a failure or duplicate is not silently
    // discarded merely because another QueryFinish happens to match.
    let query = format!(
        "SELECT query_id,query,user,toString(type),toInt32(exception_code) FROM system.query_log WHERE query_id={} AND type!='QueryStart' LIMIT 2",
        quote(expected.query_id)
    );
    let rows = tx
        .query_typed(
            TERMINAL_ROWS,
            &[(&server, Type::TEXT), (&query, Type::TEXT)],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err(Error::Refused(
            "Exact native terminal is absent or ambiguous",
        ));
    };
    let terminal = Terminal {
        query_id: row.try_get(0)?,
        query: row.try_get(1)?,
        user: row.try_get(2)?,
        kind: row.try_get(3)?,
        exception_code: row.try_get(4)?,
    };
    verify_terminal(&terminal, expected)?;
    if before != policy(tx, server, expected).await? {
        return Err(Error::Refused("Native policy changed during observation"));
    }
    Ok(AdoptionObservation {
        version: 1,
        observation: original.clone(),
        terminal,
        policy: before,
    })
}

fn verify_policy(policy: &Policy, expected: &ExpectedAdoption<'_>) -> Result<(), Error> {
    let (database, table) = expected.target.location();
    if policy.short_name != expected.policy
        || policy.id != expected.policy_id
        || policy.database != database
        || policy.table != table
        || policy.select_filter != expected.select_filter
        || policy.is_restrictive != 0
        || policy.apply_to_all != 0
        || policy.apply_to_list != [expected.role]
        || !policy.apply_to_except.is_empty()
    {
        return Err(Error::Refused(
            "Current native policy differs from original adoption",
        ));
    }
    Ok(())
}

pub(super) fn validate_expected(
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<(), Error> {
    if !text(expected.query_id, 128)
        || !text(expected.query, 16384)
        || !text(expected.command_user, 63)
        || !text(expected.policy, 63)
        || !text(expected.role, 63)
        || !text(expected.select_filter, 4096)
        || expected.policy_id.len() != 36
        || expected.role != original.native_user
        || match &original.wildcard {
            Some(profile) => original.additional_filters != profile.filters(),
            None => !original
                .additional_filters
                .as_object()
                .is_some_and(|map| map.is_empty()),
        }
    {
        return Err(Error::Refused(
            "Unsupported native adoption expectation or metadata filter",
        ));
    }
    Ok(())
}

fn verify_terminal(terminal: &Terminal, expected: &ExpectedAdoption<'_>) -> Result<(), Error> {
    if terminal.query_id != expected.query_id
        || terminal.query != expected.query
        || terminal.user != expected.command_user
        || terminal.kind != "QueryFinish"
        || terminal.exception_code != 0
    {
        return Err(Error::Refused(
            "Native terminal differs from original command",
        ));
    }
    Ok(())
}

/// Private construction from a freshly read, bounded native metadata bundle.
pub(super) fn from_parts(
    observation: Observation,
    expected: &ExpectedAdoption<'_>,
    policy: Policy,
    terminal: Terminal,
) -> Result<AdoptionObservation, Error> {
    validate_expected(&observation, expected)?;
    verify_policy(&policy, expected)?;
    verify_terminal(&terminal, expected)?;
    Ok(AdoptionObservation {
        version: 1,
        observation,
        policy,
        terminal,
    })
}
