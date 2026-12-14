//! Demo-owned capability provenance and release plans. This contract profile
//! does not upgrade the separately retained native-engine qualification reports.
use lo_control::{Operation, capabilities::*, cas::Error, planning::*};
use lo_pdp_sdk::{ExecutionTarget, TargetGeneration};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
pub mod qualification;

fn executable() -> Result<[u8; 32], Error> {
    static DIGEST: OnceLock<Result<[u8; 32], String>> = OnceLock::new();
    DIGEST
        .get_or_init(|| {
            std::env::current_exe()
                .and_then(std::fs::read)
                .map(|bytes| Sha256::digest(bytes).into())
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(Into::into)
}
struct ReleaseAdapter(Snapshot);
impl Adapter for ReleaseAdapter {
    fn snapshot(&self) -> Result<Snapshot, Error> {
        Ok(self.0.clone())
    }
}
/// Verify all enrolled participant declarations before closing/changing any
/// admission. This adapter performs a local release, never a SQL mutation.
pub fn release(operation: Operation) -> Result<VerifiedPlan, Error> {
    let unsupported = || TargetGeneration::Unsupported {
        reason: "The release controller is not a native SQL target".into(),
    };
    let target = ExecutionTarget {
        endpoint: operation.target().into(),
        controller_generation: operation.generation(),
        native_incarnation: unsupported(),
        account_mapping: unsupported(),
        semantic_profile: unsupported(),
    };
    let profile=Profile {
        adapter:"sqlcoord-participant-release-v1".into(),
        identity:Identity { source:Sha256::digest(include_bytes!("control_plan.rs")).into(),
            configuration:Sha256::digest(operation.id().as_bytes()).into(),executable:executable()? },
        qualification:Qualification::Contract,
        declarations:Capability::ALL.into_iter().map(|capability| Declaration { capability,
            support:Support::Unsupported { reason:"The release controller delegates native observations to each enrolled participant".into() }
        }).collect(),
    };
    VerifiedPlan::new(operation,Arc::new(ReleaseAdapter(Snapshot { target,profile })),Requirements {
        capabilities:vec![], recovery:Recovery::Manual { reason:"Read original journal evidence; after crash establish new authority for a separately approved release".into() },
        reopening:Reopening::VerifiedParticipants,qualification:Qualification::Contract,
    })
}

/// Enroll an already adopted native cohort under current configuration authority.
/// The host owns the original operation, enrolled sources and private journal;
/// this entry point never accepts those identities from an analyst request.
///
/// This records only local enrollment. Each native participant must separately
/// prove its original effect, current state and settled work. No SQL is executed
/// here and the local receipt cannot settle a native attempt. The returned
/// observation rechecks authority and the exact cohort at every publication;
/// query admission additionally needs independent resource authorization.
///
/// The original plan and binding are retained in the existing journal before
/// initiation. After restart, use RecoveredAttempt::from_journal for history;
/// recovery does not recreate this live observation or authorize a retry.
pub async fn enroll<'a>(
    operation: Operation,
    journal: &mut lo_control::journal::ManagedJournal,
    authority: lo_control::journal::Authority<'a>,
) -> Result<lo_control::journal::EnrolledObservation<'a>, Error> {
    let plan = release(operation)?;
    let attempt = plan
        .execute_retained(
            plan.adapter(),
            journal,
            authority,
            |_, _| Ok(()), // The plan's original cohort owns all native checks.
            |checked| {
                // The synchronous guarded effect prepares this local enrollment
                // marker. Only its original journal can retain the receipt.
                let mut receipt = Sha256::new();
                receipt.update(b"sqlcoord-local-enrollment-v1\0");
                receipt.update(plan.id());
                receipt.update(checked.id().as_bytes());
                <[u8; 32]>::from(receipt.finalize())
            },
        )
        .await?;
    journal.complete(
        &attempt.effect().ticket,
        lo_control::cas::Terminal::Applied,
        attempt.effect().value,
    )?;
    attempt.into_observation(journal)
}
