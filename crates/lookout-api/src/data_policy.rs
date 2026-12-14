//! Host-configured current policy, independent of native source execution.
use crate::{Reply, access_error, query::failed};
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler, PreparedCompilation};
use lookout_access::{Lease, SharedLease};
use lookout_policy_fields::FieldDefinition;
use lookout_policy_sql::managed::ManagedSqlPolicy;
use lookout_query::managed_policy::{Error, ManagedQueryPolicy};
use std::sync::Arc;
use tokio::time::Instant;

/// Current host policy configuration. This supplies no native source authority;
/// each request must bind its own authenticated lease and original selection.
pub struct DataPolicy {
    compiler: Arc<ManagedCompiler>,
    mapping: CompilerMapping,
    fields: FieldDefinition,
    pub(crate) observation_seconds: u64,
}
impl DataPolicy {
    pub fn new(
        compiler: Arc<ManagedCompiler>,
        mapping: CompilerMapping,
        fields: FieldDefinition,
    ) -> Result<Self, Error> {
        let digest = fields.binding_digest().map_err(Error::Fields)?;
        if mapping.host_binding()["field_policy_digest"].as_str() != Some(digest.as_str()) {
            return Err(Error::Fields(
                "Field configuration does not match host mapping".into(),
            ));
        }
        Ok(Self {
            compiler,
            mapping,
            fields,
            observation_seconds: 30,
        })
    }

    /// This is the operation limit configured on the original compiler store.
    /// The signer issues a hunt proof only within that store's observation window.
    pub fn with_observation_seconds(mut self, seconds: u64) -> Result<Self, Error> {
        if !(1..=120).contains(&seconds) {
            return Err(Error::Fields(
                "Invalid business observation duration".into(),
            ));
        }
        self.observation_seconds = seconds;
        Ok(self)
    }

    pub(crate) async fn bind(&self, lease: &mut Lease) -> Result<Arc<PreparedCompilation>, Reply> {
        lease
            .bind_data_policy(&self.compiler, &self.mapping)
            .await
            .map_err(access_error)
    }

    pub(crate) async fn prepare(
        &self,
        lease: &SharedLease,
    ) -> Result<(ManagedQueryPolicy, Instant), Reply> {
        let mut lease = lease.lock().await;
        let selected = self.bind(&mut lease).await?;
        let deadline = lease.data_deadline().map_err(access_error)?;
        let policy = ManagedSqlPolicy::from_shared(selected, &self.mapping)
            .map_err(|cause| failed(cause.into(), false))?;
        let policy = ManagedQueryPolicy::new_for(policy, &self.fields)
            .map_err(|cause| failed(cause.into(), false))?;
        Ok((policy, deadline))
    }
}
