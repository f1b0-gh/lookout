//! Bind the original business selection to the authenticated request owner.
//! Compilation grants no native source access and does not qualify its schema.
use crate::{Action, Error, Lease, Result};
use lo_pdp::compiler::FixedRequest;
use lo_pdp_sdk::{
    ActivePolicyFence, CompilerMapping, CompilerRequest, ManagedCompiler, PreparedCompilation,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

pub(super) enum Binding {
    Unbound,
    // Set before awaiting selection. Failure or cancellation cannot fall back
    // to an unbound request; the host must admit a new request explicitly.
    Preparing,
    Bound {
        selection: Arc<PreparedCompilation>,
        deadline: Instant,
    },
}
impl Binding {
    pub(super) fn check(&self, now: u64) -> Result<()> {
        match self {
            Self::Unbound => Ok(()),
            Self::Preparing => Err(Error::Denied),
            Self::Bound {
                selection,
                deadline,
            } if now < selection.valid_until() && Instant::now() < *deadline => Ok(()),
            Self::Bound { .. } => Err(Error::Denied),
        }
    }
}
impl Lease {
    /// Original monotonic deadline of this request's bound data selection.
    /// Historical receipts cannot supply or renew it.
    pub fn data_deadline(&self) -> Result<Instant> {
        self.check()?;
        match &self.data_policy {
            Binding::Bound { deadline, .. } => Ok(*deadline),
            _ => Err(Error::Denied),
        }
    }

    /// One complete configured business selection for this original request.
    /// Both compiler and mapping are host provisioning, never browser inputs.
    /// The first source profile uses User{issuer,subject} and Action::"read".
    /// OIDC issuer/subject form the entity ID together, avoiding cross-issuer
    /// subject collisions. No caller-supplied claims or principal are accepted.
    ///
    /// Once bound, every guarded socket publication checks this same selection.
    /// Its immutable Arc may be shared with SQL lowering; copied SQL/history
    /// cannot replace it or renew the request's validity.
    pub async fn bind_data_policy(
        &mut self,
        compiler: &ManagedCompiler,
        mapping: &CompilerMapping,
    ) -> Result<Arc<PreparedCompilation>> {
        self.check()?;
        if !matches!(self.data_policy, Binding::Unbound) || self.action == Action::OpenCase {
            return Err(Error::Invalid);
        }
        self.data_policy = Binding::Preparing;
        let now = self.host.now()?;
        let deadline = Instant::now() + Duration::from_secs(self.deadline.saturating_sub(now));
        let principal = self.session.identity().principal();
        let id = serde_json::to_string(&(&principal.issuer, &principal.subject))
            .map_err(|_| Error::Invalid)?;
        let fixed = FixedRequest {
            principal: format!("User::{}", json!(id)),
            principal_attributes: json!({"issuer":principal.issuer,"subject":principal.subject}),
            action: "Action::\"read\"".into(),
            resource_type: mapping.resource_type().into(),
        };
        let request = CompilerRequest::from_authenticated_host(fixed, now, self.deadline)
            .map_err(|_| Error::Invalid)?;
        let selected = compiler
            .prepare(&request, deadline)
            .await
            .map_err(|error| {
                if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
                    // The SDK code is a fixed category, never policy or actor text.
                    eprintln!("native policy: phase=prepare_refused code={}", error.code());
                }
                Error::Unavailable
            })?;
        if selected.mapping_digest() != mapping.digest() || selected.valid_until() > self.deadline {
            return Err(Error::Invalid);
        }
        // The source call may have awaited while session/GNAP authority expired.
        self.host.current_session(&self.session)?;
        self.host.snapshot(Some(&self.policy_version))?;
        let now = self.host.now()?;
        if now >= self.deadline || now >= selected.valid_until() || Instant::now() >= deadline {
            return Err(Error::Denied);
        }
        self.authorization
            .check_at(now)
            .map_err(|_| Error::Denied)?;
        let selection = Arc::new(selected);
        self.data_policy = Binding::Bound {
            selection: selection.clone(),
            deadline,
        };
        Ok(selection)
    }

    pub(super) async fn data_fence(&self) -> Result<Option<ActivePolicyFence>> {
        self.check()?;
        match &self.data_policy {
            Binding::Unbound => Ok(None),
            Binding::Preparing => Err(Error::Denied),
            Binding::Bound {
                selection,
                deadline,
            } => selection
                .fence(*deadline)
                .await
                .map(Some)
                .map_err(|_| Error::Unavailable),
        }
    }

    pub(super) fn check_data_fence(&self, fence: Option<&ActivePolicyFence>) -> Result<()> {
        match (&self.data_policy, fence) {
            (Binding::Unbound, None) => Ok(()),
            (Binding::Bound { .. }, Some(fence)) => fence.check().map_err(|_| Error::Unavailable),
            _ => Err(Error::Denied),
        }
    }
}
