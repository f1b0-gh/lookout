use super::{
    PackageMetadata, RegistryError, RegistryResult, Scope, authorize_deployment, check_generation,
    database_now, remember, replay, request_digest,
    site::PackageWire,
    wire::{hex, identifier},
};
use crate::Store;
use serde::{Deserialize, Serialize};
use tokio_postgres::{Row, Transaction};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Deployment {
    pub generation: i64,
    pub package: PackageMetadata,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryStatus {
    pub registry_generation: i64,
    pub desired: Option<Deployment>,
    pub acknowledged: Option<Deployment>,
}

impl Store {
    /// Record the exact bytes from the trusted package builder with a desired
    /// generation. Compiler validation and actual activation belong to the runner.
    pub async fn desire_package(
        &mut self,
        actor: &str,
        request_key: &str,
        expected_desired: i64,
        bytes: &[u8],
    ) -> RegistryResult<Deployment> {
        identifier(request_key)?;
        let (raw, package) = PackageWire::decode(bytes)?;
        let scope = raw.scope();
        let request = request_digest(&("desire", expected_desired, &package.package_id))?;
        let tx = self.client.transaction().await?;
        let registry_generation = authorize_deployment(&tx, actor, scope).await?;
        if let Some(receipt) = replay(&tx, actor, &scope.tenant, request_key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        check_current_package(&tx, registry_generation, &package).await?;
        raw.check_snapshot(&tx).await?;

        let inserted = tx
            .execute(
                "INSERT INTO lookout.registry_package
                (tenant,environment,pipeline,package_id,rule_commit,registry_generation,valid_from,
                 valid_until,raw_bytes,retained_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::text::uuid)
             ON CONFLICT (package_id) DO NOTHING",
                &[
                    &scope.tenant,
                    &scope.environment,
                    &scope.pipeline,
                    &package.package_id,
                    &package.rule_commit,
                    &package.registry_generation,
                    &package.valid_from,
                    &package.valid_until,
                    &bytes,
                    &actor,
                ],
            )
            .await?;
        if inserted == 0 && retained_bytes(&tx, scope, &package.package_id).await? != bytes {
            return Err(RegistryError::Conflict);
        }
        let receipt = set_desired(&tx, actor, scope, expected_desired, package).await?;
        remember(&tx, actor, &scope.tenant, request_key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// Create another desired generation from retained bytes in this scope.
    /// A changed exception generation or elapsed lease requires a new build.
    pub async fn restore_package(
        &mut self,
        actor: &str,
        request_key: &str,
        expected_desired: i64,
        scope: &Scope,
        package_id: &str,
    ) -> RegistryResult<Deployment> {
        validate_package_key(scope, package_id)?;
        identifier(request_key)?;
        let request = request_digest(&("restore", scope, expected_desired, package_id))?;
        let tx = self.client.transaction().await?;
        let registry_generation = authorize_deployment(&tx, actor, scope).await?;
        if let Some(receipt) = replay(&tx, actor, &scope.tenant, request_key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        let row = tx.query_opt(
            "SELECT package_id,rule_commit,registry_generation,valid_from,valid_until
             FROM lookout.registry_package WHERE tenant=$1 AND environment=$2 AND pipeline=$3 AND package_id=$4",
            &[&scope.tenant, &scope.environment, &scope.pipeline, &package_id],
        ).await?.ok_or(RegistryError::Denied)?;
        let package = metadata(&row)?;
        check_current_package(&tx, registry_generation, &package).await?;
        let receipt = set_desired(&tx, actor, scope, expected_desired, package).await?;
        remember(&tx, actor, &scope.tenant, request_key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }

    /// The trusted adapter attests that the runner activated these exact bytes.
    /// Acknowledgement retries still require current desired and registry generations.
    pub async fn acknowledge_package(
        &mut self,
        actor: &str,
        request_key: &str,
        desired_generation: i64,
        scope: &Scope,
        package_id: &str,
    ) -> RegistryResult<Deployment> {
        validate_package_key(scope, package_id)?;
        identifier(request_key)?;
        let request = request_digest(&("acknowledge", scope, desired_generation, package_id))?;
        let tx = self.client.transaction().await?;
        let registry_generation = authorize_deployment(&tx, actor, scope).await?;
        let desired = latest_deployment(&tx, scope, false)
            .await?
            .ok_or(RegistryError::Conflict)?;
        if desired.generation != desired_generation || desired.package.package_id != package_id {
            return Err(RegistryError::Conflict);
        }
        check_current_package(&tx, registry_generation, &desired.package).await?;
        let prior: Option<Deployment> =
            replay(&tx, actor, &scope.tenant, request_key, &request).await?;
        let recorded: bool = tx.query_one(
            "WITH checked AS MATERIALIZED (
                 SELECT clock.now >= $6::bigint AND clock.now < $7::bigint AS valid
                 FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS now) AS clock
             ), acknowledged AS (
                 INSERT INTO lookout.registry_acknowledgement (tenant,environment,pipeline,generation,actor_id)
                 SELECT $1,$2,$3,$4,$5::text::uuid FROM checked WHERE valid
                 ON CONFLICT (tenant,environment,pipeline,generation) DO NOTHING
             )
             SELECT valid FROM checked",
            &[&scope.tenant, &scope.environment, &scope.pipeline, &desired_generation, &actor,
              &desired.package.valid_from, &desired.package.valid_until],
        ).await?.try_get(0)?;
        if !recorded {
            return Err(RegistryError::Expired);
        }
        if prior.is_none() {
            remember(&tx, actor, &scope.tenant, request_key, &request, &desired).await?;
        }
        tx.commit().await?;
        Ok(desired)
    }

    /// Report the last desired and last acknowledged generations independently.
    /// The acknowledgement remains a historical receipt after the package expires.
    pub async fn registry_status(
        &mut self,
        actor: &str,
        scope: &Scope,
    ) -> RegistryResult<RegistryStatus> {
        scope.validate()?;
        let tx = self.client.transaction().await?;
        let registry_generation = authorize_deployment(&tx, actor, scope).await?;
        let result = RegistryStatus {
            registry_generation,
            desired: latest_deployment(&tx, scope, false).await?,
            acknowledged: latest_deployment(&tx, scope, true).await?,
        };
        tx.commit().await?;
        Ok(result)
    }

    /// Export original bytes for delivery or audit. Activation has independent
    /// current-generation, validity and runner admission checks.
    pub async fn retained_package(
        &mut self,
        actor: &str,
        scope: &Scope,
        package_id: &str,
    ) -> RegistryResult<Vec<u8>> {
        validate_package_key(scope, package_id)?;
        let tx = self.client.transaction().await?;
        authorize_deployment(&tx, actor, scope).await?;
        let bytes = retained_bytes(&tx, scope, package_id).await?;
        tx.commit().await?;
        Ok(bytes)
    }
}

fn validate_package_key(scope: &Scope, package_id: &str) -> RegistryResult<()> {
    scope.validate()?;
    if !hex(package_id, 64) {
        return Err(RegistryError::Invalid("package digest"));
    }
    Ok(())
}

async fn retained_bytes(
    tx: &Transaction<'_>,
    scope: &Scope,
    package_id: &str,
) -> RegistryResult<Vec<u8>> {
    Ok(tx
        .query_opt(
            "SELECT raw_bytes FROM lookout.registry_package
         WHERE tenant=$1 AND environment=$2 AND pipeline=$3 AND package_id=$4",
            &[
                &scope.tenant,
                &scope.environment,
                &scope.pipeline,
                &package_id,
            ],
        )
        .await?
        .ok_or(RegistryError::Denied)?
        .try_get(0)?)
}

async fn check_current_package(
    tx: &Transaction<'_>,
    registry_generation: i64,
    package: &PackageMetadata,
) -> RegistryResult<()> {
    check_generation(registry_generation, package.registry_generation)?;
    let now = database_now(tx).await?;
    if now < package.valid_from || now >= package.valid_until {
        return Err(RegistryError::Expired);
    }
    Ok(())
}

async fn set_desired(
    tx: &Transaction<'_>,
    actor: &str,
    scope: &Scope,
    expected_desired: i64,
    package: PackageMetadata,
) -> RegistryResult<Deployment> {
    let latest: i64 = tx
        .query_one(
            "SELECT COALESCE(max(generation),0)
         FROM lookout.registry_deployment WHERE tenant=$1 AND environment=$2 AND pipeline=$3",
            &[&scope.tenant, &scope.environment, &scope.pipeline],
        )
        .await?
        .try_get(0)?;
    if latest != expected_desired {
        return Err(RegistryError::Conflict);
    }
    let generation = latest.checked_add(1).ok_or(RegistryError::Conflict)?;
    let inserted = tx.execute(
        "INSERT INTO lookout.registry_deployment (tenant,environment,pipeline,generation,package_id,desired_by)
         SELECT $1,$2,$3,$4,$5,$6::text::uuid
         FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS now) AS clock
         WHERE clock.now >= $7::bigint AND clock.now < $8::bigint",
        &[&scope.tenant, &scope.environment, &scope.pipeline, &generation, &package.package_id,
          &actor,&package.valid_from,&package.valid_until],
    ).await?;
    if inserted != 1 {
        return Err(RegistryError::Expired);
    }
    Ok(Deployment {
        generation,
        package,
    })
}

async fn latest_deployment(
    tx: &Transaction<'_>,
    scope: &Scope,
    acknowledged: bool,
) -> RegistryResult<Option<Deployment>> {
    let row = tx.query_opt(
        "SELECT d.generation,p.package_id,p.rule_commit,p.registry_generation,p.valid_from,p.valid_until
         FROM lookout.registry_deployment d
         JOIN lookout.registry_package p USING (tenant,environment,pipeline,package_id)
         WHERE d.tenant=$1 AND d.environment=$2 AND d.pipeline=$3
             AND (NOT $4 OR EXISTS (
                 SELECT 1 FROM lookout.registry_acknowledgement a
                 WHERE (a.tenant,a.environment,a.pipeline,a.generation) =
                       (d.tenant,d.environment,d.pipeline,d.generation)
             ))
         ORDER BY d.generation DESC LIMIT 1",
        &[&scope.tenant, &scope.environment, &scope.pipeline, &acknowledged],
    ).await?;
    row.map(|row| {
        Ok(Deployment {
            generation: row.try_get("generation")?,
            package: metadata(&row)?,
        })
    })
    .transpose()
}

fn metadata(row: &Row) -> RegistryResult<PackageMetadata> {
    Ok(PackageMetadata {
        package_id: row.try_get("package_id")?,
        rule_commit: row.try_get("rule_commit")?,
        registry_generation: row.try_get("registry_generation")?,
        valid_from: row.try_get("valid_from")?,
        valid_until: row.try_get("valid_until")?,
    })
}
