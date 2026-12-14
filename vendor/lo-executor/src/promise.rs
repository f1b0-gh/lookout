//! Trusted host bridge between managed Promise attempts and native containment.
//!
//! Persist and commit the returned acquisition before launching; persist each
//! observation before acknowledging the executor callback. Publish the result
//! before retirement if it is still authoritative. These functions neither
//! authenticate workers nor turn serialized scope bytes into termination proof.
//! The host must validate the pinned context and enforce its resource limits.
//! Read Operation through the host service's checked Get command. Snapshots are
//! advisory: returned mutations recheck the retained binding when committed.
use crate::{
    launch::{NotStarted, Request, Retired, ScopeEvent},
    supervisor::{Recovery, Terminated},
};
use lo_promise::{
    execution::{Attempt, Command, Operation},
    protocol::Id,
};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
struct Definition<'a> {
    format: &'static str,
    deployment: &'a str,
    invocation: &'a str,
    package: &'a str,
    action: &'a str,
    input: &'a str,
    context: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_profile: Option<&'a crate::resources::Profile>,
}

fn identity(request: &Request) -> Result<Id, String> {
    let id = Id::new(&request.binding.task).map_err(|e| e.to_string())?;
    let label = |s: &str| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control);
    if id.as_str() != request.binding.task
        || !request.binding.valid()
        || !label(&request.worker)
        || !label(&request.deployment)
        || request.sequence == 0
        || request.incarnation.len() != 64
        || !request
            .incarnation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || request.binding.generation != request.binding.attempt
    {
        return Err("promise_executor_invalid_request".into());
    }
    Ok(id)
}

fn definition(request: &Request) -> Result<String, String> {
    serde_json::to_string(&Definition {
        format: "lo-promise-native/1",
        deployment: &request.deployment,
        invocation: &request.binding.invocation,
        package: &request.binding.package,
        action: &request.binding.action,
        input: &request.binding.input_digest,
        context: &request.binding.context_digest,
        resource_profile: request.binding.resource_profile.as_deref(),
    })
    .map_err(|e| e.to_string())
}

/// Pin the execution definition before the first reservation. The context digest
/// must cover immutable operation semantics and limits, independently of the
/// per-attempt authority fields retained in the full launch request.
pub fn bind(request: &Request) -> Result<Command, String> {
    Ok(Command::BindExecutor {
        id: identity(request)?,
        definition: definition(request)?,
    })
}

/// Reserve the exact launch, with Promise milliseconds and executor seconds
/// explicitly converted. Both native attempt and generation equal claim version.
/// The returned command rechecks admission atomically when applied to the machine.
pub fn acquire(op: &Operation, request: &Request, ttl: u64) -> Result<Command, String> {
    let id = identity(request)?;
    let definition = definition(request)?;
    if op.id != id
        || op.executor.as_ref() != Some(&definition)
        || op.input != request.binding.input_digest
        || request
            .binding
            .resource_profile
            .as_ref()
            .is_some_and(|profile| {
                profile.reserved() != op.policy.resources || profile.limits().is_err()
            })
        || op.fence.version.checked_add(1) != Some(request.binding.attempt)
        || request
            .binding
            .not_after
            .checked_mul(1000)
            .is_none_or(|at| at > op.timeout_at)
    {
        return Err("promise_executor_assignment_mismatch".into());
    }
    Ok(Command::Acquire {
        id,
        expected_version: op.fence.version,
        pid: request.worker.clone(),
        ttl,
        scope: serde_json::to_string(request).map_err(|e| e.to_string())?,
        input: request.binding.input_digest.clone(),
        executor: Some(definition),
    })
}

fn retained<'a>(op: &'a Operation, id: &Id, version: u64) -> Result<&'a Attempt, String> {
    let attempt = op
        .attempts
        .get(&version)
        .ok_or("promise_executor_attempt_missing")?;
    let request: Request =
        serde_json::from_str(&attempt.scope).map_err(|_| "promise_executor_invalid_scope")?;
    if op.id != *id
        || identity(&request)? != *id
        || request.binding.attempt != version
        || request.worker != attempt.pid
        || request.binding.input_digest != op.input
        || op.executor.as_ref() != Some(&definition(&request)?)
        || attempt.executor != op.executor
    {
        return Err("promise_executor_retained_binding_mismatch".into());
    }
    Ok(attempt)
}

/// Consume a private live event or an event from the host's inherited scope
/// channel. The root comes from trusted deployment configuration. A worker's
/// arbitrary JSON snapshot cannot construct a ScopeEvent.
pub fn observe(op: &Operation, event: &ScopeEvent, root: &Path) -> Result<Command, String> {
    let request = event.request();
    let id = identity(request)?;
    let version = request.binding.attempt;
    let attempt = retained(op, &id, version)?;
    if attempt.scope != serde_json::to_string(request).map_err(|e| e.to_string())?
        || attempt
            .containment
            .as_ref()
            .is_some_and(|c| c.snapshot != event.snapshot())
        || (event.closed() && attempt.containment.is_none())
    {
        return Err("promise_executor_observation_mismatch".into());
    }
    if event.closed() {
        Recovery::validate_closed_snapshot(root, event.snapshot())?;
    } else {
        Recovery::validate_snapshot(root, event.snapshot())?;
    }
    Ok(Command::ObserveScope {
        id,
        version,
        scope: attempt.scope.clone(),
        snapshot: event.snapshot().into(),
        closed: event.closed(),
    })
}

/// Retire only durably retained exact-scope closure or launcher retirement. Read this state from an
/// authenticated journal on recovery. Absence, timeout and cancellation never
/// synthesize closure; staging has a separate release command and lifetime.
pub fn retire(op: &Operation, id: &Id, version: u64) -> Result<Command, String> {
    let attempt = retained(op, id, version)?;
    let evidence = attempt
        .retirement
        .as_ref()
        .or_else(|| {
            attempt
                .containment
                .as_ref()
                .filter(|c| c.closed)
                .map(|c| &c.snapshot)
        })
        .ok_or("promise_executor_termination_unconfirmed")?;
    Ok(Command::Stop {
        id: id.clone(),
        version,
        scope: attempt.scope.clone(),
        evidence: evidence.clone(),
    })
}

/// Consume private evidence that the retained launcher incarnation is permanently
/// retired and locally quiescent. This handles reservations discarded before
/// scope registration. A missing scope or a cancellation request alone never
/// produces this evidence. Persist the observation before explicit retirement.
pub fn retired(
    op: &Operation,
    id: &Id,
    version: u64,
    evidence: &Retired,
) -> Result<Command, String> {
    let attempt = retained(op, id, version)?;
    let request: Request =
        serde_json::from_str(&attempt.scope).map_err(|_| "promise_executor_invalid_scope")?;
    if attempt.containment.is_some() || !evidence.covers(&request) {
        return Err("promise_executor_retirement_mismatch".into());
    }
    Ok(Command::ObserveRetirement {
        id: id.clone(),
        version,
        scope: attempt.scope.clone(),
        evidence: format!("lo-promise-native-retired/1:{}", attempt.scope),
    })
}

/// Record private proof that exactly this request can never execute. Other
/// requests in the same launcher retain authority. Staging remains independent.
pub fn discarded(
    op: &Operation,
    id: &Id,
    version: u64,
    evidence: &NotStarted,
) -> Result<Command, String> {
    let attempt = retained(op, id, version)?;
    let request: Request =
        serde_json::from_str(&attempt.scope).map_err(|_| "promise_executor_invalid_scope")?;
    if attempt.containment.is_some() || !evidence.covers(&request) {
        return Err("promise_executor_discard_mismatch".into());
    }
    Ok(Command::ObserveRetirement {
        id: id.clone(),
        version,
        scope: attempt.scope.clone(),
        evidence: format!("lo-promise-native-discarded/1:{}", attempt.scope),
    })
}

/// Record closure after termination-only recovery of the original retained
/// scope. Terminated is a private executor receipt, not deserializable worker
/// input. Persist this observation before cleanup/unlink, then retire explicitly.
pub fn terminated(
    op: &Operation,
    id: &Id,
    version: u64,
    evidence: &Terminated,
) -> Result<Command, String> {
    let attempt = retained(op, id, version)?;
    let containment = attempt
        .containment
        .as_ref()
        .ok_or("promise_executor_scope_unregistered")?;
    if evidence.snapshot() != Some(containment.snapshot.as_str()) {
        return Err("promise_executor_termination_mismatch".into());
    }
    Ok(Command::ObserveScope {
        id: id.clone(),
        version,
        scope: attempt.scope.clone(),
        snapshot: containment.snapshot.clone(),
        closed: true,
    })
}

/// Checked observations from a separately authenticated native execution agent.
pub mod remote;
