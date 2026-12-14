//! Analyst provenance and trusted test attestations, independent of approval.
use super::{
    ExceptionRevision, RegistryError, RegistryMutation, RegistryResult, advance, authorize_scope,
    authorize_tenant, check_generation, insert_body, remember, replay, request_digest,
    wire::identifier,
};
use crate::{Store, canonical_id};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnalystProposal<R = ExceptionRevision> {
    pub investigation_id: String,
    pub expected_case_revision: i64,
    pub evidence_id: String,
    pub disposition: String,
    pub reason: String,
    pub exception: R,
}

/// Supplied only by a trusted testing adapter after compiling the exact candidate.
/// This attests compiler validation; it does not assert historical detection quality.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalTest {
    pub tenant: String,
    pub id: String,
    pub revision: i64,
    pub exception_sha256: String,
    pub config_sha256: String,
    pub candidate_package_sha256: String,
    pub compiler_sha256: String,
}

pub type SiteAnalystProposal = AnalystProposal<super::SiteExceptionRevision>;

struct DispositionRecord {
    request: String,
    body: serde_json::Value,
    activity: serde_json::Value,
}

impl Store {
    /// Atomically retain an attributed disposition, evidence link and proposal.
    pub async fn propose_from_disposition(
        &mut self,
        actor: &str,
        key: &str,
        expected: i64,
        command: &AnalystProposal,
    ) -> RegistryResult<RegistryMutation> {
        let record = DispositionRecord {
            request: request_digest(&("analyst-propose", expected, command))?,
            body: serde_json::to_value(&command.exception)?,
            activity: serde_json::to_value(command)?,
        };
        self.propose_disposition(actor, key, expected, command, record)
            .await
    }

    /// Site-oriented entry point using the same attributed proposal transaction.
    pub async fn propose_site_from_disposition(
        &mut self,
        actor: &str,
        key: &str,
        expected: i64,
        command: &SiteAnalystProposal,
    ) -> RegistryResult<RegistryMutation> {
        self.propose_from_disposition(actor, key, expected, command)
            .await
    }

    async fn propose_disposition(
        &mut self,
        actor: &str,
        key: &str,
        expected: i64,
        command: &AnalystProposal,
        record: DispositionRecord,
    ) -> RegistryResult<RegistryMutation> {
        identifier(key)?;
        command.exception.validate()?;
        if !canonical_id(&command.investigation_id)
            || !canonical_id(&command.evidence_id)
            || command.expected_case_revision <= 0
            || command.expected_case_revision == i64::MAX
            || !["false_positive", "benign_positive"].contains(&command.disposition.as_str())
            || command.reason.trim().is_empty()
            || command.reason.len() > 8192
        {
            return Err(RegistryError::Invalid("analyst disposition"));
        }
        let revision = &command.exception;
        let request = record.request;
        let tx = self.client.transaction().await?;
        let generation = authorize_tenant(&tx, actor, &revision.tenant).await?;
        authorize_scope(&tx, &revision.tenant, None, None).await?;
        if let Some(receipt) = replay(&tx, actor, &revision.tenant, key, &request).await? {
            tx.commit().await?;
            return Ok(receipt);
        }
        check_generation(generation, expected)?;
        // Tenant membership and investigation membership must identify the same team.
        let current: i64 = tx
            .query_opt(
                "SELECT i.revision FROM lookout.investigation i
            JOIN lookout.registry_tenant t ON t.team_id=i.team_id
            JOIN lookout.evidence e ON e.investigation_id=i.id
            WHERE i.id=$1::text::uuid AND t.tenant=$2 AND e.id=$3::text::uuid FOR UPDATE OF i",
                &[
                    &command.investigation_id,
                    &revision.tenant,
                    &command.evidence_id,
                ],
            )
            .await?
            .ok_or(RegistryError::Denied)?
            .try_get(0)?;
        if current != command.expected_case_revision {
            return Err(RegistryError::Conflict);
        }
        insert_body(
            &tx,
            actor,
            &revision.tenant,
            &revision.id,
            revision.revision,
            &record.body,
        )
        .await?;
        tx.execute("INSERT INTO lookout.registry_analyst_proposal
            (tenant,exception_id,revision,investigation_id,case_revision,evidence_id,actor_id,disposition,reason)
            VALUES($1,$2,$3,$4::text::uuid,$5,$6::text::uuid,$7::text::uuid,$8,$9)",
            &[&revision.tenant,&revision.id,&revision.revision,&command.investigation_id,&current,
              &command.evidence_id,&actor,&command.disposition,&command.reason]).await?;
        tx.execute("UPDATE lookout.investigation SET revision=revision+1,conclusion=$2 WHERE id=$1::text::uuid",
            &[&command.investigation_id,&command.disposition]).await?;
        tx.execute(
            "INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail)
            VALUES($1::text::uuid,$2::text::uuid,'registry_exception_proposed',$3)",
            &[&command.investigation_id, &actor, &record.activity],
        )
        .await?;
        let receipt = advance(&tx, &revision.tenant, generation).await?;
        remember(&tx, actor, &revision.tenant, key, &request, &receipt).await?;
        tx.commit().await?;
        Ok(receipt)
    }
}
