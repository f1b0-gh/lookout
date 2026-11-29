//! Canonical site exceptions and compiler qualification.
use super::wire::{MAX_LEASE_SECONDS, MAX_PACKAGE_BYTES};
use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionMode {
    Observe,
    Enforce,
}

/// Site-oriented API names share the single registry wire schema.
pub type SiteExceptionRevision = ExceptionRevision;
pub type SiteSnapshot = Snapshot;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryContext {
    pub compiler: String,
    pub processing: String,
    pub catalogue: String,
}
impl RegistryContext {
    fn validate(&self) -> RegistryResult<()> {
        if [&self.compiler, &self.processing, &self.catalogue]
            .iter()
            .all(|value| wire::hex(value, 64))
        {
            Ok(())
        } else {
            Err(RegistryError::Invalid("qualification context"))
        }
    }
}

/// Trusted adapter attestation for an exact immutable body and compilation context.
/// It is not an observe result. Every approval, including a manager proposal,
/// requires this record plus current human approval authority.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SiteQualification {
    pub report: ProposalTest,
    pub context: RegistryContext,
}

impl Store {
    /// Propose an immutable body. Activation requires qualified human approval.
    pub async fn propose_site_exception(
        &mut self,
        actor: &str,
        key: &str,
        expected: i64,
        revision: &SiteExceptionRevision,
    ) -> RegistryResult<RegistryMutation> {
        identifier(key)?;
        revision.validate()?;
        let request = request_digest(&("site-propose", expected, revision))?;
        let tx = self.client.transaction().await?;
        let generation = authorize_tenant(&tx, actor, &revision.tenant).await?;
        authorize_scope(&tx, &revision.tenant, None, None).await?;
        if let Some(receipt) = replay(&tx, actor, &revision.tenant, key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        check_generation(generation, expected)?;
        insert_body(
            &tx,
            actor,
            &revision.tenant,
            &revision.id,
            revision.revision,
            &serde_json::to_value(revision)?,
        )
        .await?;
        let receipt = advance(&tx, &revision.tenant, generation).await?;
        remember(&tx, actor, &revision.tenant, key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    pub async fn record_site_qualification(
        &mut self,
        actor: &str,
        key: &str,
        expected: i64,
        qualification: &SiteQualification,
    ) -> RegistryResult<RegistryMutation> {
        identifier(key)?;
        qualification.context.validate()?;
        let report = &qualification.report;
        identifier(&report.tenant)?;
        identifier(&report.id)?;
        if report.revision <= 0
            || !wire::hex(&report.exception_sha256, 64)
            || !wire::hex(&report.candidate_package_sha256, 64)
            || report.compiler_sha256 != qualification.context.compiler
            || report.config_sha256 != qualification.context.processing
        {
            return Err(RegistryError::Invalid("site qualification"));
        }
        let request = request_digest(&("site-qualification", expected, qualification))?;
        let tx = self.client.transaction().await?;
        let generation = authorize_tenant(&tx, actor, &report.tenant).await?;
        if let Some(receipt) = replay(&tx, actor, &report.tenant, key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        check_generation(generation, expected)?;
        let row=tx.query_opt("SELECT r.body FROM lookout.registry_exception_revision r JOIN lookout.registry_exception h USING(tenant,exception_id) WHERE r.tenant=$1 AND r.exception_id=$2 AND r.revision=$3 AND h.latest_revision=r.revision",&[&report.tenant,&report.id,&report.revision]).await?.ok_or(RegistryError::Conflict)?;
        let body: serde_json::Value = row.try_get(0)?;
        let revision: SiteExceptionRevision = serde_json::from_value(body.clone())?;
        revision.validate()?;
        if digest(&serde_json::to_vec(&body)?) != report.exception_sha256 {
            return Err(RegistryError::Conflict);
        }
        let inserted=tx.execute("INSERT INTO lookout.registry_site_qualification(tenant,exception_id,revision,actor_id,qualification) VALUES($1,$2,$3,$4::text::uuid,$5) ON CONFLICT DO NOTHING",&[&report.tenant,&report.id,&report.revision,&actor,&serde_json::to_value(qualification)?]).await?;
        if inserted != 1 {
            return Err(RegistryError::Conflict);
        }
        let receipt = advance(&tx, &report.tenant, generation).await?;
        remember(&tx, actor, &report.tenant, key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// Export approved revisions using the database clock and an explicit lease.
    pub async fn site_registry_snapshot(
        &mut self,
        actor: &str,
        scope: &Scope,
        lease_seconds: i64,
    ) -> RegistryResult<SiteSnapshot> {
        scope.validate()?;
        if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
            return Err(RegistryError::Invalid("snapshot lease"));
        }
        let tx = self.client.transaction().await?;
        let generation = authorize_deployment(&tx, actor, scope).await?;
        let issued_at = database_now(&tx).await?;
        let snapshot = SiteSnapshot {
            version: 1,
            tenant: scope.tenant.clone(),
            generation,
            issued_at,
            valid_until: issued_at
                .checked_add(lease_seconds)
                .ok_or(RegistryError::Invalid("snapshot lease"))?,
            exceptions: site_candidates(&tx, scope, issued_at).await?,
        };
        if serde_json::to_vec(&snapshot)?.len() > MAX_PACKAGE_BYTES {
            return Err(RegistryError::Invalid("snapshot size"));
        }
        tx.commit().await?;
        Ok(snapshot)
    }
}

pub(super) async fn site_candidates(
    tx: &Transaction<'_>,
    scope: &Scope,
    issued_at: i64,
) -> RegistryResult<Vec<SiteExceptionRevision>> {
    let bodies = candidate_bodies(tx, scope, issued_at).await?;
    bodies
        .into_iter()
        .map(|body| {
            let revision: SiteExceptionRevision = serde_json::from_value(body)?;
            revision.validate()?;
            Ok(revision)
        })
        .collect()
}

pub(super) async fn check_site_approval(
    tx: &Transaction<'_>,
    actor: &str,
    command: &ExceptionDecision,
) -> RegistryResult<()> {
    let row=tx.query_one("SELECT EXISTS(SELECT 1 FROM lookout.registry_site_qualification WHERE tenant=$1 AND exception_id=$2 AND revision=$3), EXISTS(SELECT 1 FROM lookout.registry_human_approver WHERE tenant=$1 AND actor_id=$4::text::uuid AND active)",&[&command.tenant,&command.id,&command.revision,&actor]).await?;
    if !row.try_get::<_, bool>(0)? {
        return Err(RegistryError::Conflict);
    }
    if !row.try_get::<_, bool>(1)? {
        return Err(RegistryError::Denied);
    }
    Ok(())
}

pub(super) struct PackageWire(wire::RawPackage);

impl PackageWire {
    pub(super) fn decode(bytes: &[u8]) -> RegistryResult<(Self, PackageMetadata)> {
        wire::RawPackage::decode(bytes).map(|(raw, metadata)| (Self(raw), metadata))
    }

    pub(super) fn scope(&self) -> &Scope {
        &self.0.scope
    }

    pub(super) async fn check_snapshot(&self, tx: &Transaction<'_>) -> RegistryResult<()> {
        if site_candidates(tx, &self.0.scope, self.0.snapshot.issued_at).await?
            != self.0.snapshot.exceptions
        {
            return Err(RegistryError::Conflict);
        }
        for revision in &self.0.snapshot.exceptions {
            if revision.valid_from > self.0.snapshot.issued_at
                || revision.valid_until <= self.0.snapshot.issued_at
            {
                continue;
            }
            let row=tx.query_opt("SELECT qualification FROM lookout.registry_site_qualification WHERE tenant=$1 AND exception_id=$2 AND revision=$3",&[&revision.tenant,&revision.id,&revision.revision]).await?.ok_or(RegistryError::Conflict)?;
            let qualification: SiteQualification = serde_json::from_value(row.try_get(0)?)?;
            if qualification.context != self.0.context {
                return Err(RegistryError::Conflict);
            }
        }
        Ok(())
    }
}
