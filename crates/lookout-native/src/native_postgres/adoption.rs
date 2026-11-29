//! Read the existing controller's atomic DDL/marker protocol. This is historical
//! native evidence, not permission, journal settlement or a participant fence.
use super::{Error, Observation, observe};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio_postgres::Transaction;

/// Trusted original controller inputs; never take these from analyst SQL.
/// This narrow profile supports one permissive ALL policy with one role and no
/// WITH CHECK, on an ordinary table with enabled and forced RLS. Other native
/// profiles require their own qualified reader rather than partial acceptance.
pub struct ExpectedAdoption<'a> {
    pub query_id: &'a str,
    pub sql_sha256: &'a str,
    pub schema: &'a str,
    pub table: &'a str,
    pub relation_oid: u32,
    pub policy: &'a str,
    pub role: &'a str,
    pub using_expression: &'a str,
}

impl ExpectedAdoption<'_> {
    pub(crate) fn validate(&self) -> Result<(), lo_control::cas::Error> {
        if [
            (self.query_id, 128),
            (self.sql_sha256, 64),
            (self.schema, 63),
            (self.table, 63),
            (self.policy, 63),
            (self.role, 63),
            (self.using_expression, 4096),
        ]
        .iter()
        .any(|(s, n)| s.is_empty() || s.len() > *n || s.chars().any(char::is_control))
            || self.relation_oid == 0
        {
            return Err("Invalid native observer profile".into());
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    query_id: String,
    sql_sha256: String,
    terminal: String,
}

/// Private construction from fresh native metadata and an exact committed marker.
/// An external writer can still change the table after observation. The host
/// must authenticate this connection and the marker's writer, retain the original
/// controller fence and require settled work before forming an LO participant.
/// A receipt from a previous boot is never authority to open a new boot.
#[derive(Serialize)]
pub struct AdoptionObservation {
    version: u8,
    observation: Observation,
    receipt: Receipt,
    schema: String,
    table: String,
    relation_oid: u32,
    policy: String,
    role: String,
    using_expression: String,
}

impl AdoptionObservation {
    /// Exact evidence for the raw-SQL controller profile: the marker ID must be
    /// the signed operation ID and its SQL hash must match the approved bytes.
    /// Backend PID is a connection observation, not the service incarnation, so
    /// independent metadata connections can reconcile the same native effect.
    pub fn terminal_digest(
        &self,
        operation: &lo_control::Operation,
    ) -> Result<[u8; 32], lo_control::cas::Error> {
        use sha2::{Digest, Sha256};
        if self.receipt.query_id != operation.id()
            || self.receipt.sql_sha256 != hex_digest(operation.body())
        {
            return Err("Native receipt does not bind the original SQL operation".into());
        }
        Ok(Sha256::digest(serde_json::to_vec(&(
            "soc-postgres-atomic-terminal-v1",
            operation.id(),
            self.incarnation(),
            &self.receipt,
            self.profile_digest()?,
        ))?)
        .into())
    }

    fn incarnation(&self) -> (&str, &str, i32, &str) {
        self.observation.incarnation()
    }

    pub(super) fn profile_digest(&self) -> Result<[u8; 32], lo_control::cas::Error> {
        profile_digest(
            &self.schema,
            &self.table,
            self.relation_oid,
            &self.policy,
            &self.role,
            &self.using_expression,
        )
    }

    pub(super) fn target(
        &self,
        operation: &lo_control::Operation,
    ) -> Result<lo_pdp_sdk::ExecutionTarget, lo_control::cas::Error> {
        use lo_pdp_sdk::{ExecutionTarget, TargetGeneration};
        let observed = |source: &str, bytes: Vec<u8>| TargetGeneration::Observed {
            source: source.to_owned(),
            value: hex_digest(&bytes),
        };
        Ok(ExecutionTarget {
            // The managed administration endpoint. Native address/process and
            // metadata account observations are independently bound below.
            endpoint: operation.target().to_owned(),
            controller_generation: operation.generation(),
            native_incarnation: observed(
                "postgresql:service-metadata",
                serde_json::to_vec(&self.incarnation())?,
            ),
            account_mapping: observed(
                "postgresql:metadata-reader-and-policy-role",
                serde_json::to_vec(&(
                    &self.observation.session_role,
                    &self.observation.request_role,
                    &self.role,
                ))?,
            ),
            semantic_profile: observed(
                "postgresql:single-policy-v1",
                self.profile_digest()?.to_vec(),
            ),
        })
    }
}

pub(super) fn profile_digest(
    schema: &str,
    table: &str,
    relation_oid: u32,
    policy: &str,
    role: &str,
    using_expression: &str,
) -> Result<[u8; 32], lo_control::cas::Error> {
    use sha2::{Digest, Sha256};
    Ok(Sha256::digest(serde_json::to_vec(&(
        "soc-postgres-single-policy-v1",
        schema,
        table,
        relation_oid,
        policy,
        role,
        using_expression,
    ))?)
    .into())
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// One statement snapshot for the receipt and complete supported policy profile.
// CASE bounds wire/allocation sizes before receipt JSON is decoded. LIMIT also
// refuses unexpected duplicate native rows rather than selecting an arbitrary one.
// Explicit system operators/types/aggregates prevent search_path substitution,
// including a user-defined oid[] equality overriding generic array equality.
const READ: &str = "SELECT
  CASE WHEN pg_catalog.octet_length(m.receipt::pg_catalog.text) OPERATOR(pg_catalog.<=) 4096
       THEN m.receipt::pg_catalog.text END,
  CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_expr(p.polqual,p.polrelid)) OPERATOR(pg_catalog.<=) 4096
       THEN pg_catalog.pg_get_expr(p.polqual,p.polrelid) END,
  c.oid,
  c.relkind OPERATOR(pg_catalog.=) 'r' AND c.relrowsecurity AND c.relforcerowsecurity
    AND p.polpermissive AND p.polcmd OPERATOR(pg_catalog.=) '*' AND p.polwithcheck IS NULL
    AND p.polroles OPERATOR(pg_catalog.=) ARRAY[
      (SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) $4)]
    AND (SELECT pg_catalog.count(*) FROM pg_catalog.pg_policy all_p
         WHERE all_p.polrelid OPERATOR(pg_catalog.=) c.oid) OPERATOR(pg_catalog.=) 1,
  pg_catalog.current_setting('transaction_isolation') OPERATOR(pg_catalog.=) 'read committed'
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace
JOIN pg_catalog.pg_policy p ON p.polrelid OPERATOR(pg_catalog.=) c.oid
JOIN policy.managed_receipts m ON m.id OPERATOR(pg_catalog.=) $5
WHERE n.nspname OPERATOR(pg_catalog.=) $1 AND c.relname OPERATOR(pg_catalog.=) $2
  AND p.polname OPERATOR(pg_catalog.=) $3 AND c.oid OPERATOR(pg_catalog.=) $6
LIMIT 2";

/// Call under the original request/controller deadline, without extending it.
/// `original` binds the backend and restricted metadata roles; the READ COMMITTED
/// requirement prevents accepting a deliberately stale transaction snapshot.
pub async fn observe_adoption(
    transaction: &Transaction<'_>,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<AdoptionObservation, Error> {
    let text = |value: &str, max| {
        !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
    };
    if !text(expected.query_id, 128)
        || expected.sql_sha256.len() != 64
        || !expected
            .sql_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || [
            expected.schema,
            expected.table,
            expected.policy,
            expected.role,
        ]
        .iter()
        .any(|value| !text(value, 63))
        || expected.relation_oid == 0
        || !text(expected.using_expression, 4096)
    {
        return Err(Error::Refused("Invalid PostgreSQL adoption expectation"));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        let observation =
            observe(transaction, &original.session_role, &original.request_role).await?;
        if &observation != original {
            return Err(Error::Refused("PostgreSQL original connection changed"));
        }
        let rows = transaction
            .query(
                READ,
                &[
                    &expected.schema,
                    &expected.table,
                    &expected.policy,
                    &expected.role,
                    &expected.query_id,
                    &expected.relation_oid,
                ],
            )
            .await?;
        let [row] = rows.as_slice() else {
            return Err(Error::Refused(
                "PostgreSQL exact adoption evidence is absent",
            ));
        };
        if row.try_get::<_, Option<bool>>(3)? != Some(true) || !row.try_get::<_, bool>(4)? {
            return Err(Error::Refused(
                "PostgreSQL policy profile or snapshot changed",
            ));
        }
        let receipt_text = row
            .try_get::<_, Option<String>>(0)?
            .ok_or(Error::Refused("PostgreSQL adoption receipt exceeds budget"))?;
        let receipt: Receipt = serde_json::from_str(&receipt_text)
            .map_err(|_| Error::Refused("Invalid PostgreSQL adoption receipt"))?;
        let using_expression = row
            .try_get::<_, Option<String>>(1)?
            .ok_or(Error::Refused("PostgreSQL policy expression unavailable"))?;
        if receipt.query_id != expected.query_id
            || receipt.sql_sha256 != expected.sql_sha256
            || receipt.terminal != "committed"
            || using_expression != expected.using_expression
        {
            return Err(Error::Refused(
                "PostgreSQL adoption or current policy differs",
            ));
        }
        Ok(AdoptionObservation {
            version: 1,
            observation,
            receipt,
            schema: expected.schema.to_owned(),
            table: expected.table.to_owned(),
            relation_oid: row.try_get(2)?,
            policy: expected.policy.to_owned(),
            role: expected.role.to_owned(),
            using_expression,
        })
    })
    .await
    .map_err(Error::Deadline)?
}
