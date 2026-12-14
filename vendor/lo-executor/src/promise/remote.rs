//! Remote containment observations. Never use the local cgroup validator for a
//! remote host. The caller owns authenticated transport and live agent admission.
use crate::{launch::Request, native_journal::Receipt};
use lo_promise::{
    execution::{Command, Operation},
    protocol::Id,
};

/// A host-admitted receipt. Construction rechecks exact identity and request and
/// calls host authorization at this boundary. This is not cryptographic evidence;
/// hosts must not provide a permissive callback for unauthenticated worker bytes.
/// No serialized value can directly construct this private wrapper.
pub struct Observation<'a> {
    receipt: &'a Receipt,
}
impl<'a> Observation<'a> {
    pub fn admit(
        receipt: &'a Receipt,
        request: &Request,
        previous: Option<&Receipt>,
        authorize: impl FnOnce(&Request) -> Result<(), String>,
    ) -> Result<Self, String> {
        receipt.validate(request, previous)?;
        authorize(request)?;
        Ok(Self { receipt })
    }
    /// Apply in order, committing each command before accepting a result. Remote
    /// closure is exposed to Promise only after the agent confirms cleanup too.
    pub fn commands(&self, op: &Operation) -> Result<Vec<Command>, String> {
        let request = &self.receipt.request;
        let id = Id::new(&request.binding.task).map_err(|e| e.to_string())?;
        let attempt = super::retained(op, &id, request.binding.attempt)?;
        let scope = serde_json::to_string(request).map_err(|e| e.to_string())?;
        if attempt.scope != scope {
            return Err("promise_remote_request_mismatch".into());
        }
        let mut commands = Vec::new();
        if let Some(snapshot) = &self.receipt.snapshot {
            if attempt.retirement.is_some()
                || attempt
                    .containment
                    .as_ref()
                    .is_some_and(|c| &c.snapshot != snapshot)
            {
                return Err("promise_remote_scope_mismatch".into());
            }
            if attempt.containment.is_none() {
                commands.push(Command::ObserveScope {
                    id: id.clone(),
                    version: request.binding.attempt,
                    scope: scope.clone(),
                    snapshot: snapshot.clone(),
                    closed: false,
                });
            }
            if self.receipt.closed
                && self.receipt.cleaned
                && attempt.containment.as_ref().is_none_or(|c| !c.closed)
            {
                commands.push(Command::ObserveScope {
                    id,
                    version: request.binding.attempt,
                    scope,
                    snapshot: snapshot.clone(),
                    closed: true,
                });
            }
        } else if self.receipt.never_started && self.receipt.cleaned {
            if attempt.containment.is_some() {
                return Err("promise_remote_retirement_mismatch".into());
            }
            let evidence = format!("lo-native-remote-retired/1:{scope}");
            match &attempt.retirement {
                Some(retained) if retained != &evidence => {
                    return Err("promise_remote_retirement_mismatch".into())
                }
                Some(_) => {}
                None => commands.push(Command::ObserveRetirement {
                    id,
                    version: request.binding.attempt,
                    scope,
                    evidence,
                }),
            }
        }
        Ok(commands)
    }
    /// Cleanup must be durably retained by the caller before applying this command.
    pub fn retire(&self, op: &Operation) -> Result<Command, String> {
        if !self.receipt.cleaned {
            return Err("promise_remote_cleanup_unconfirmed".into());
        }
        if !self.commands(op)?.is_empty() {
            return Err("promise_remote_observations_uncommitted".into());
        }
        let request = &self.receipt.request;
        let id = Id::new(&request.binding.task).map_err(|e| e.to_string())?;
        let attempt = super::retained(op, &id, request.binding.attempt)?;
        if attempt.scope != serde_json::to_string(request).map_err(|e| e.to_string())? {
            return Err("promise_remote_request_mismatch".into());
        }
        super::retire(op, &id, request.binding.attempt)
    }
}
