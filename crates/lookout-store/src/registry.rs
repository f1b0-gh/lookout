//! Operational exceptions and immutable deployment records for trusted adapters.
//! Adapters supply an already authenticated actor, and enforce their own admission
//! and deployment authority. The store rechecks registry authority in PostgreSQL.
mod deployment;
mod site;
pub use site::{
    ExceptionMode, RegistryContext, SiteExceptionRevision, SiteQualification, SiteSnapshot,
};
mod wire;
mod workflow;
pub use workflow::{AnalystProposal, ProposalTest, SiteAnalystProposal};

pub use deployment::{Deployment, RegistryStatus};
pub use wire::{
    ExceptionRevision, MAX_LEASE_SECONDS, MAX_PACKAGE_BYTES, PackageMetadata, Scope, Snapshot,
};

use crate::{Store, digest};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fmt;
use tokio_postgres::Transaction;
use wire::{MAX_ITEMS, MAX_YAML_BYTES, identifier};

#[derive(Debug)]
pub enum RegistryError {
    Denied,
    Conflict,
    StaleRegistry,
    Expired,
    Invalid(&'static str),
    Database(tokio_postgres::Error),
    Json(serde_json::Error),
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied => f.write_str("Registry access denied"),
            Self::Conflict => f.write_str("Registry operation conflicts"),
            Self::StaleRegistry => f.write_str("Registry generation changed"),
            Self::Expired => f.write_str("Registry operation is outside the validity interval"),
            Self::Invalid(field) => write!(f, "Invalid {field}"),
            Self::Database(error) => write!(f, "Registry database: {error}"),
            Self::Json(error) => write!(f, "Registry JSON: {error}"),
        }
    }
}

impl std::error::Error for RegistryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<tokio_postgres::Error> for RegistryError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}

impl From<serde_json::Error> for RegistryError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub type RegistryResult<T> = Result<T, RegistryError>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Revoke,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExceptionDecision {
    pub tenant: String,
    pub id: String,
    pub revision: i64,
    pub decision: Decision,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryMutation {
    pub generation: i64,
}

impl Store {
    /// Append an attributed candidate. The current approved revision is kept
    /// until an explicit decision replaces or revokes it.
    pub async fn propose_exception(
        &mut self,
        actor: &str,
        request_key: &str,
        expected_generation: i64,
        revision: &ExceptionRevision,
    ) -> RegistryResult<RegistryMutation> {
        self.propose_site_exception(actor, request_key, expected_generation, revision)
            .await
    }

    /// Approve the latest proposal or revoke the currently approved revision.
    /// Both actions retain the decision and its actor even after supersession.
    pub async fn decide_exception(
        &mut self,
        actor: &str,
        request_key: &str,
        expected_generation: i64,
        command: &ExceptionDecision,
    ) -> RegistryResult<RegistryMutation> {
        identifier(request_key)?;
        identifier(&command.tenant)?;
        identifier(&command.id)?;
        if command.revision <= 0 {
            return Err(RegistryError::Invalid("exception revision"));
        }
        let request = request_digest(&("decide", expected_generation, command))?;
        let tx = self.client.transaction().await?;
        let generation = authorize_tenant(&tx, actor, &command.tenant).await?;
        if let Some(receipt) = replay(&tx, actor, &command.tenant, request_key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        check_generation(generation, expected_generation)?;
        let row = tx
            .query_opt(
                "SELECT h.latest_revision,h.approved_revision,r.body,
                    EXISTS(SELECT 1 FROM lookout.registry_exception_decision d
                           WHERE d.tenant=h.tenant AND d.exception_id=h.exception_id
                               AND d.revision=$3 AND d.decision='approved')
             FROM lookout.registry_exception h
             JOIN lookout.registry_exception_revision r USING (tenant,exception_id)
             WHERE h.tenant=$1 AND h.exception_id=$2 AND r.revision=$3",
                &[&command.tenant, &command.id, &command.revision],
            )
            .await?
            .ok_or(RegistryError::Conflict)?;
        let latest: i64 = row.try_get(0)?;
        let approved: Option<i64> = row.try_get(1)?;
        let has_approval: bool = row.try_get(3)?;

        let (current, decision) = match command.decision {
            Decision::Approve if latest == command.revision && !has_approval => {
                let body: serde_json::Value = row.try_get(2)?;
                let candidate: ExceptionRevision = serde_json::from_value(body)?;
                candidate.validate()?;
                site::check_site_approval(&tx, actor, command).await?;
                authorize_scope(&tx, &command.tenant, None, None).await?;
                if candidate.valid_until <= database_now(&tx).await? {
                    return Err(RegistryError::Expired);
                }
                (Some(command.revision), "approved")
            }
            Decision::Revoke if approved == Some(command.revision) => (None, "revoked"),
            _ => return Err(RegistryError::Conflict),
        };
        let receipt = advance(&tx, &command.tenant, generation).await?;
        tx.execute(
            "INSERT INTO lookout.registry_exception_decision (tenant,exception_id,revision,generation,actor_id,decision)
             VALUES ($1,$2,$3,$4,$5::text::uuid,$6)",
            &[&command.tenant, &command.id, &command.revision, &receipt.generation, &actor,&decision],
        ).await?;
        tx.execute(
            "UPDATE lookout.registry_exception SET approved_revision=$3 WHERE tenant=$1 AND exception_id=$2",
            &[&command.tenant, &command.id, &current],
        ).await?;
        remember(&tx, actor, &command.tenant, request_key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// Export a time-bounded scope projection using PostgreSQL's clock.
    pub async fn registry_snapshot(
        &mut self,
        actor: &str,
        scope: &Scope,
        lease_seconds: i64,
    ) -> RegistryResult<Snapshot> {
        self.site_registry_snapshot(actor, scope, lease_seconds)
            .await
    }
}

async fn authorize_tenant(tx: &Transaction<'_>, actor: &str, tenant: &str) -> RegistryResult<i64> {
    // This is the serialization point for every registry transaction in a tenant.
    let binding = tx.query_opt(
        "SELECT generation,team_id::text FROM lookout.registry_tenant WHERE tenant=$1 AND active FOR UPDATE",
        &[&tenant],
    ).await?.ok_or(RegistryError::Denied)?;
    let team: &str = binding.try_get(1)?;
    tx.query_opt(
        "SELECT 1 FROM lookout.registry_manager g
         JOIN lookout.membership m ON m.team_id=g.team_id AND m.actor_id=g.actor_id
         JOIN lookout.actor a ON a.id=g.actor_id
         WHERE g.tenant=$1 AND g.team_id=$2::text::uuid AND a.id::text=$3
             AND g.active AND m.active AND a.active
         FOR SHARE OF g,m,a",
        &[&tenant, &team, &actor],
    )
    .await?
    .ok_or(RegistryError::Denied)?;
    Ok(binding.try_get(0)?)
}

async fn authorize_scope(
    tx: &Transaction<'_>,
    tenant: &str,
    environment: Option<&str>,
    pipeline: Option<&str>,
) -> RegistryResult<()> {
    tx.query_opt(
        "SELECT 1 FROM lookout.registry_scope
         WHERE tenant=$1 AND ($2::text IS NULL OR environment=$2) AND ($3::text IS NULL OR pipeline=$3)
             AND active
         ORDER BY environment,pipeline LIMIT 1 FOR SHARE",
        &[&tenant, &environment, &pipeline],
    ).await?.ok_or(RegistryError::Denied)?;
    Ok(())
}

async fn authorize_deployment(
    tx: &Transaction<'_>,
    actor: &str,
    scope: &Scope,
) -> RegistryResult<i64> {
    let generation = authorize_tenant(tx, actor, &scope.tenant).await?;
    authorize_scope(
        tx,
        &scope.tenant,
        Some(&scope.environment),
        Some(&scope.pipeline),
    )
    .await?;
    Ok(generation)
}

async fn candidate_bodies(
    tx: &Transaction<'_>,
    scope: &Scope,
    issued_at: i64,
) -> RegistryResult<Vec<serde_json::Value>> {
    let count_limit =
        i64::try_from(MAX_ITEMS).map_err(|_| RegistryError::Invalid("snapshot item limit"))?;
    let yaml_limit =
        i64::try_from(MAX_YAML_BYTES).map_err(|_| RegistryError::Invalid("snapshot YAML limit"))?;
    let rows = tx.query(
        "WITH candidates AS MATERIALIZED (
             SELECT h.exception_id, r.body
             FROM lookout.registry_exception h
             JOIN lookout.registry_exception_revision r USING (tenant,exception_id)
             WHERE h.tenant=$1 AND r.revision=h.approved_revision
                 AND (r.body->>'valid_until')::bigint>$2
             LIMIT ($3::bigint+1)
         ), budget AS (
             SELECT count(*)<=$3 AND coalesce(sum(octet_length(body->>'filter_yaml')),0)<=$4::bigint AS ok
             FROM candidates
         )
         SELECT budget.ok, candidates.body
         FROM budget LEFT JOIN candidates ON budget.ok
         ORDER BY candidates.exception_id COLLATE \"C\"",
        &[&scope.tenant, &issued_at, &count_limit, &yaml_limit],
    ).await?;
    let mut exceptions = Vec::new();
    for row in rows {
        if !row.try_get::<_, bool>(0)? {
            return Err(RegistryError::Invalid("snapshot exception budget"));
        }
        if let Some(body) = row.try_get::<_, Option<serde_json::Value>>(1)? {
            exceptions.push(body);
        }
    }
    Ok(exceptions)
}

async fn database_now(tx: &Transaction<'_>) -> RegistryResult<i64> {
    Ok(tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await?
        .try_get(0)?)
}

fn check_generation(current: i64, expected: i64) -> RegistryResult<()> {
    if current != expected {
        return Err(RegistryError::StaleRegistry);
    }
    Ok(())
}

async fn advance(
    tx: &Transaction<'_>,
    tenant: &str,
    generation: i64,
) -> RegistryResult<RegistryMutation> {
    let generation = generation.checked_add(1).ok_or(RegistryError::Conflict)?;
    tx.execute(
        "UPDATE lookout.registry_tenant SET generation=$2 WHERE tenant=$1",
        &[&tenant, &generation],
    )
    .await?;
    Ok(RegistryMutation { generation })
}

fn request_digest(value: &impl Serialize) -> RegistryResult<String> {
    Ok(digest(&serde_json::to_vec(value)?))
}

async fn replay<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    actor: &str,
    tenant: &str,
    key: &str,
    request: &str,
) -> RegistryResult<Option<T>> {
    let Some(row) = tx.query_opt(
        "SELECT request_digest,result FROM lookout.registry_operation WHERE tenant=$1 AND actor_id=$2::text::uuid AND request_key=$3",
        &[&tenant, &actor, &key],
    ).await? else {
        return Ok(None);
    };
    if row.try_get::<_, &str>(0)? != request {
        return Err(RegistryError::Conflict);
    }
    Ok(Some(serde_json::from_value(row.try_get(1)?)?))
}

async fn remember(
    tx: &Transaction<'_>,
    actor: &str,
    tenant: &str,
    key: &str,
    request: &str,
    receipt: &impl Serialize,
) -> RegistryResult<()> {
    tx.execute(
        "INSERT INTO lookout.registry_operation (tenant,actor_id,request_key,request_digest,result)
         VALUES ($1,$2::text::uuid,$3,$4,$5)",
        &[
            &tenant,
            &actor,
            &key,
            &request,
            &serde_json::to_value(receipt)?,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_body(
    tx: &Transaction<'_>,
    actor: &str,
    tenant: &str,
    id: &str,
    revision: i64,
    body: &serde_json::Value,
) -> RegistryResult<()> {
    let latest: Option<i64> = tx.query_opt(
            "SELECT latest_revision FROM lookout.registry_exception WHERE tenant=$1 AND exception_id=$2",
            &[&tenant, &id],
        ).await?.map(|row| row.try_get(0)).transpose()?;
    if latest.unwrap_or(0).checked_add(1) != Some(revision) {
        return Err(RegistryError::Conflict);
    }
    tx.execute(
            "INSERT INTO lookout.registry_exception (tenant,exception_id,latest_revision) VALUES ($1,$2,$3)
             ON CONFLICT (tenant,exception_id) DO UPDATE SET latest_revision=EXCLUDED.latest_revision",
            &[&tenant, &id, &revision],
        ).await?;
    tx.execute(
            "INSERT INTO lookout.registry_exception_revision (tenant,exception_id,revision,actor_id,body)
             VALUES ($1,$2,$3,$4::text::uuid,$5)",
            &[&tenant, &id, &revision, &actor, &body],
        ).await?;
    Ok(())
}
