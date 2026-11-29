//! Gateway preparation from an actual complete LO selection. Generated SQL is
//! diagnostic until the original selection, caller, native and output guards
//! are held. This module does not authenticate a caller or choose GNAP transport.
use lo_pdp::compiler::CompileError;
use lo_pdp_sdk::ActivePolicyFence;
use lookout_policy_fields::{FieldDefinition, FieldInput, PolicyColumns};
use lookout_policy_sql::{
    Dialect, FieldMapping, SqlPlan,
    managed::{ManagedAlertPolicy, ManagedSqlPolicy},
};
use lookout_sql::{ColumnAccess, Engine, Scope, policy::PolicyQuery};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fmt, sync::Arc};
use tokio::time::Instant;

mod retained;
pub use retained::Error as RetainedError;

#[derive(Debug)]
pub enum Error {
    Totality(CompileError),
    Fields(String),
    Query(String),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totality(error) => write!(f, "Policy error domain is not qualified: {error}"),
            Self::Fields(error) | Self::Query(error) => f.write_str(error),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Totality(error) => Some(error),
            Self::Fields(_) | Self::Query(_) => None,
        }
    }
}

/// Owns the original selection, never a caller-chosen subset or replacement
/// mapping. The complete field configuration must match the digest pinned in
/// the original selection's host mapping. Trust in the configured mandatory
/// contracts and caller authentication remain independent host duties.
pub struct ManagedQueryPolicy {
    primary: Arc<Primary>,
    alert: Option<Arc<ManagedQueryPolicy>>,
}
struct Primary {
    policy: Selected,
    fields: PolicyColumns,
    explanation: Value,
    retained_inputs: Value,
}
enum Selected {
    Logs(ManagedSqlPolicy),
    Alerts(ManagedAlertPolicy),
}
enum Fields<'a> {
    Legacy(&'a FieldInput),
    Definition(&'a FieldDefinition),
}
impl Fields<'_> {
    fn binding_digest(&self) -> Result<String, Error> {
        match self {
            Self::Legacy(fields) => fields.binding_digest(),
            Self::Definition(fields) => fields.binding_digest(),
        }
        .map_err(Error::Fields)
    }
    fn document(&self) -> Result<Value, Error> {
        match self {
            Self::Legacy(fields) => serde_json::to_value(fields),
            Self::Definition(fields) => serde_json::to_value(fields),
        }
        .map_err(|_| Error::Fields("Invalid field configuration encoding".into()))
    }
    fn authorize(&self, request: &lo_pdp::compiler::FixedRequest) -> Result<PolicyColumns, Error> {
        match self {
            Self::Legacy(fields) => lookout_policy_fields::authorize(fields, request),
            Self::Definition(fields) => fields.authorize(request),
        }
        .map_err(Error::Fields)
    }
}
impl Selected {
    fn selection(&self) -> &lo_pdp_sdk::PreparedCompilation {
        match self {
            Self::Logs(policy) => policy.selection(),
            Self::Alerts(policy) => policy.selection(),
        }
    }
    fn mapping_document(&self) -> &[u8] {
        match self {
            Self::Logs(policy) => policy.mapping_document(),
            Self::Alerts(policy) => policy.mapping_document(),
        }
    }
    fn field_policy_digest(&self) -> Option<&str> {
        match self {
            Self::Logs(policy) => policy.field_policy_digest(),
            Self::Alerts(policy) => Some(policy.field_policy_digest()),
        }
    }
    fn postgres(&self) -> &SqlPlan {
        match self {
            Self::Logs(policy) => policy.plan(Dialect::Postgres),
            Self::Alerts(policy) => policy.plan(),
        }
    }
}
impl ManagedQueryPolicy {
    pub fn new_for(policy: ManagedSqlPolicy, fields: &FieldDefinition) -> Result<Self, Error> {
        Self::prepare(Selected::Logs(policy), Fields::Definition(fields))
    }
    /// Alert-specific preparation shares the complete field and totality checks.
    /// Native target/schema proof and independent live authority are still needed.
    pub fn new_alerts(policy: ManagedAlertPolicy, fields: &FieldInput) -> Result<Self, Error> {
        Self::prepare(Selected::Alerts(policy), Fields::Legacy(fields))
    }

    /// Diagnostic fixed alert predicate; this does not authorize a native read.
    pub fn alert_plan(&self) -> Result<&SqlPlan, Error> {
        match &self.primary.policy {
            Selected::Alerts(policy) => Ok(policy.plan()),
            Selected::Logs(_) => Err(Error::Query(
                "Log policy cannot authorize alert reads".into(),
            )),
        }
    }

    pub fn new(policy: ManagedSqlPolicy, fields: &FieldInput) -> Result<Self, Error> {
        Self::prepare(Selected::Logs(policy), Fields::Legacy(fields))
    }

    fn prepare(policy: Selected, fields: Fields<'_>) -> Result<Self, Error> {
        let field_digest = fields.binding_digest()?;
        if policy.field_policy_digest() != Some(field_digest.as_str()) {
            return Err(Error::Fields(
                "Field configuration is not bound to the original managed selection".into(),
            ));
        }
        let mut retained_inputs = json!({
            "version":match fields {Fields::Legacy(_) => 1, Fields::Definition(_) => 2},
            "mapping":serde_json::from_slice::<Value>(policy.mapping_document())
                .map_err(|_| Error::Fields("Invalid retained native mapping".into()))?,
            "mapping_document":std::str::from_utf8(policy.mapping_document())
                .map_err(|_| Error::Fields("Invalid retained native mapping encoding".into()))?,
            "mapping_digest":policy.selection().mapping_digest(),
            "field_policy":fields.document()?,
            "field_policy_format":match fields {Fields::Legacy(_) => "input-v1", Fields::Definition(_) => "definition-v2"},
            "field_policy_digest":field_digest
        });
        let fields = fields.authorize(policy.selection().request())?;
        let mut layers = Vec::new();
        for layer in policy.selection().layers() {
            // Every layer's error domain matters, even if another layer denies.
            // Certificates remain conditional on native schema qualification.
            let proof = layer
                .program()
                .prove_total_under_schema()
                .map_err(Error::Totality)?;
            layers.push(json!({
                "policy_id":layer.policy_id(),
                "contract_digest":layer.contract_digest(),
                "activation_revision":{
                    "revision":layer.activation_revision().revision,
                    "digest":layer.activation_revision().digest
                },
                "policy_revision":{
                    "revision":layer.policy_revision().revision,
                    "digest":layer.policy_revision().digest
                },
                "schema_totality":proof
            }));
        }
        // Protected historical facts for interpreting the saved result and
        // comparing its domain with a later reader's current policy. Preserve
        // every mandatory source, including forbids, not only determining IDs.
        // These documents/programs cannot construct a live selection or owner.
        retained_inputs["row_scope"] = json!({
            "version":1,
            "request":policy.selection().request(),
            "layers":policy.selection().layers().iter().map(|layer| json!({
                "policy_id":layer.policy_id(),
                "contract_digest":layer.contract_digest(),
                "activation_revision":layer.activation_revision(),
                "policy_revision":layer.policy_revision(),
                "program":layer.program()
            })).collect::<Vec<_>>()
        });
        let explanation = json!({
            "source":"LO protected complete configured business selection",
            "mapping_digest":policy.selection().mapping_digest(),
            "valid_until":policy.selection().valid_until(),
            "layers":layers,
            "field_policy":fields.explanation(),
            "field_binding_digest":field_digest,
            "error_strategy":"per-layer schema totality, conditional on qualified native schema",
            "boundary":"Selection and generated SQL do not establish current caller, native or delivery authorization"
        });
        Ok(Self {
            primary: Arc::new(Primary {
                policy,
                fields,
                explanation,
                retained_inputs,
            }),
            alert: None,
        })
    }

    /// Primary selection's complete bound inputs for protected reconstruction.
    /// An alert dependency retains its own inputs and evidence binding.
    /// These may contain sensitive policies and classifications. They are not a
    /// public explanation, authenticated request proof or current authorization.
    pub fn retained_inputs(&self) -> &Value {
        &self.primary.retained_inputs
    }

    /// Check these mappings and requiredness against the actual native schema
    /// before applying totality or validating pushed-down predicates.
    pub fn required_fields(&self) -> &[FieldMapping] {
        &self.primary.policy.postgres().required_fields
    }

    pub fn request(&self) -> &lo_pdp::compiler::FixedRequest {
        self.primary.policy.selection().request()
    }

    pub(crate) fn selection(&self) -> &lo_pdp_sdk::PreparedCompilation {
        self.primary.policy.selection()
    }

    /// Whole-source hunt admission is confined to selections whose applicable
    /// rules are constant after specialization to the authenticated identity.
    /// A resource-dependent permit or forbid requires per-row evaluation.
    pub fn permits_whole_hunt_scope(&self) -> bool {
        use lo_pdp::compiler::{Effect, Expr, Term};
        fn constant(expr: &Expr) -> Option<bool> {
            match expr {
                Expr::Bool { value } => Some(*value),
                Expr::Eq {
                    left: Term::Literal { value: left },
                    right: Term::Literal { value: right },
                } => Some(left == right),
                Expr::Not { arg } => constant(arg).map(|b| !b),
                Expr::And { left, right } => Some(constant(left)? && constant(right)?),
                Expr::Or { left, right } => Some(constant(left)? || constant(right)?),
                _ => None,
            }
        }
        let layers = self.selection().layers();
        !layers.is_empty()
            && layers.iter().all(|layer| {
                let mut permit = false;
                for rule in layer
                    .program()
                    .policies()
                    .iter()
                    .filter(|r| r.scope_matches)
                {
                    match (&rule.effect, constant(&rule.condition)) {
                        (Effect::Permit, Some(true)) => permit = true,
                        (_, Some(false)) => (),
                        _ => return false,
                    }
                }
                permit
            })
    }

    pub fn valid_until(&self) -> u64 {
        let primary = self.selection().valid_until();
        self.alert
            .as_ref()
            .map_or(primary, |alert| primary.min(alert.valid_until()))
    }

    pub fn requirements(&self) -> lookout_sql::Requirements {
        lookout_sql::Requirements {
            forbidden_columns: self.primary.fields.forbidden_columns(),
            ..lookout_sql::Requirements::none()
        }
    }

    pub fn check_field_inventory(&self, available: &[String]) -> Result<(), Error> {
        self.primary
            .fields
            .check_inventory(available)
            .map_err(Error::Fields)
    }

    pub fn compile(
        &self,
        sql: &str,
        scopes: &[Scope],
        engine: Engine,
        native: &ColumnAccess,
    ) -> Result<PolicyQuery, Error> {
        let policy = self.log_policy()?;
        self.primary
            .fields
            .check_inventory(&native.available)
            .map_err(Error::Fields)?;
        lookout_sql::policy::compile_managed(
            sql,
            scopes,
            engine,
            native,
            &self.primary.fields.forbidden_columns(),
            policy,
        )
        .map_err(Error::Query)
    }

    /// The caller must hold the verified pg_wildcard native schema through execution.
    pub fn compile_for_wildcard(
        &self,
        sql: &str,
        scopes: &[Scope],
        engine: Engine,
        native: &ColumnAccess,
        non_null: &BTreeSet<String>,
    ) -> Result<PolicyQuery, Error> {
        self.check_field_inventory(&native.available)?;
        lookout_sql::policy::compile_managed_wildcard(
            sql,
            scopes,
            engine,
            native,
            &self.primary.fields.forbidden_columns(),
            self.log_policy()?,
            non_null,
        )
        .map_err(Error::Query)
    }

    /// The caller must hold the verified throw-on-overflow native scan envelope.
    pub fn validate_wildcard_execution_plan(
        &self,
        plan: &Value,
        scopes: &[Scope],
        from: &str,
        to: &str,
        non_null: &BTreeSet<String>,
        scan_row_cap: u64,
    ) -> Result<Vec<String>, Error> {
        let managed = self.log_policy()?;
        crate::search_plan::validate_wildcard_shape(plan, scan_row_cap, |remote| {
            lookout_sql::policy::validate_wildcard_remote(
                remote,
                scopes,
                from,
                to,
                managed,
                non_null,
                scan_row_cap,
            )
        })
        .map_err(Error::Query)
    }

    /// `non_null` must come from qualified native evidence, never analyst SQL.
    /// Every mandatory policy is checked against the actual remote predicate.
    pub fn validate_remote(
        &self,
        sql: &str,
        scopes: &[Scope],
        from: &str,
        to: &str,
        non_null: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let policy = self.log_policy()?;
        lookout_sql::validate_remote_with_managed_policy_under_schema(
            sql, scopes, from, to, policy, non_null,
        )
        .map_err(Error::Query)
    }

    /// Admit the exact result statement's EXPLAIN plan, including its JSON
    /// wrapper. Reuse the gateway's shape restrictions before checking every
    /// mandatory layer in its remote SQL. A plan is evidence of intended work,
    /// not a replacement for native schema guards or execution observation.
    pub fn validate_execution_plan(
        &self,
        plan: &Value,
        foreign_source: bool,
        scopes: &[Scope],
        from: &str,
        to: &str,
        non_null: &BTreeSet<String>,
    ) -> Result<Vec<String>, Error> {
        self.log_policy()?;
        crate::search_plan::validate_shape(plan, foreign_source, |remote| {
            self.validate_remote(remote, scopes, from, to, non_null)
                .map_err(|error| error.to_string())
        })
        .map_err(Error::Query)
    }

    /// Acquire the original source fence, preserving its error and immutable
    /// validity. Hold it through the final synchronous check and use; do not
    /// await or reenter that source while held. Independent caller and native
    /// authority still require their own guards.
    pub async fn fence(&self, deadline: Instant) -> Result<ActivePolicyFence, lo_pdp_sdk::Error> {
        match &self.alert {
            Some(alert) => {
                self.selection()
                    .fence_with(alert.selection(), deadline)
                    .await
            }
            None => self.selection().fence(deadline).await,
        }
    }

    fn log_policy(&self) -> Result<&ManagedSqlPolicy, Error> {
        match &self.primary.policy {
            Selected::Logs(policy) => Ok(policy),
            Selected::Alerts(_) => Err(Error::Query(
                "Alert policy cannot authorize log queries".into(),
            )),
        }
    }

    /// Retain an independently prepared alert selection for a log pivot. Both
    /// must belong to the same authenticated fixed request. Neither the primary
    /// explanation nor its evidence binding is rewritten. The alert must be
    /// recorded through its own bound source; this method creates no evidence.
    /// The original shared store owner is checked when acquiring each fence.
    pub fn with_alert(&self, alert: Arc<Self>) -> Result<Self, Error> {
        if !matches!(&self.primary.policy, Selected::Logs(_))
            || !matches!(&alert.primary.policy, Selected::Alerts(_))
            || self.alert.is_some()
            || alert.alert.is_some()
        {
            return Err(Error::Query(
                "Pivot requires one log selection and one unchanged alert selection".into(),
            ));
        }
        if !crate::request_authority::same_identity(self.request(), alert.request()) {
            return Err(Error::Query(
                "Pivot selections have different authenticated identities".into(),
            ));
        }
        Ok(Self {
            primary: self.primary.clone(),
            alert: Some(alert),
        })
    }

    /// Original pivot dependency, for its separate protected evidence capture
    /// and native alert proof. No selection can replace it after composition.
    pub fn alert_dependency(&self) -> Option<&Arc<Self>> {
        self.alert.as_ref()
    }

    /// Primary selection's historical explanation, preserving its pinned binding.
    /// An alert dependency has its own explanation and protected evidence owner.
    pub fn explanation(&self) -> Value {
        self.primary.explanation.clone()
    }
}
