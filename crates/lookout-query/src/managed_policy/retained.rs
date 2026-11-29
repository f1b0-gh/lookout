//! Historical inputs remain facts. Only the original current selection owns a
//! policy fence; no document parsed here can manufacture or extend that owner.
use super::ManagedQueryPolicy;
use lo_pdp::compiler::{self, FixedRequest, Input};
use lo_pdp_sdk::CompilerMapping;
use lo_policy_journal::{PolicyRevision, document_digest};
use lookout_policy_fields::{FieldDefinition, FieldInput};
use lookout_policy_sql::coverage::{self, Coverage};
use lookout_sql::{ColumnAccess, Engine, Scope};
use serde_json::Value;
use std::{collections::BTreeSet, fmt};
use tokio::time::Instant;

#[derive(Debug)]
pub enum Error {
    History(&'static str),
    Json(serde_json::Error),
    Current(lo_pdp_sdk::Error),
    Compilation(compiler::CompileError),
    Coverage(coverage::Error),
    Query(super::Error),
    Schema(Box<dyn std::error::Error + Send + Sync>),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::History(message) => message,
            Self::Json(_) | Self::Schema(_) => "Invalid retained policy encoding",
            Self::Current(_) => "Current policy unavailable",
            Self::Compilation(_) => "Unsupported historical policy",
            Self::Coverage(_) => "Retained row-domain comparison failed",
            Self::Query(_) => "Retained query dependencies are not accessible",
        })
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::History(_) => None,
            Self::Json(error) => Some(error),
            Self::Current(error) => Some(error),
            Self::Compilation(error) => Some(error),
            Self::Coverage(error) => Some(error),
            Self::Query(error) => Some(error),
            Self::Schema(error) => Some(error.as_ref()),
        }
    }
}

impl ManagedQueryPolicy {
    /// Compare a protected historical execution domain with the complete current
    /// selection and re-admit every original SQL column dependency. This does not
    /// release data: callers must independently guard session, case membership,
    /// GNAP request, persistence and delivery with the same current authority.
    /// Unknown is a refusal, never an invitation to fall back to membership.
    pub async fn retained_access(
        &self,
        historical: &Value,
        sql: &str,
        scopes: &[Scope],
        deadline: Instant,
    ) -> Result<Coverage, Error> {
        let fence = self.fence(deadline).await.map_err(Error::Current)?;
        let current = self.log_policy().map_err(Error::Query)?;
        let old_mapping = historical_mapping(historical, current.mapping_document())?;
        let row_scope = &historical["row_scope"];
        if row_scope["version"] != 1 {
            return Err(Error::History("Unsupported retained row scope"));
        }
        let request: FixedRequest =
            serde_json::from_value(row_scope["request"].clone()).map_err(Error::Json)?;
        if request.resource_type != old_mapping.resource_type() {
            return Err(Error::History(
                "Historical resource type disagrees with mapping",
            ));
        }
        let historical_access = historical_columns(historical, &request)?;
        // Expanding '*' under today's rights could silently remove a column
        // which is already present in the stored rows. Resolve its original
        // dependencies first; do not treat a new projection as the old result.
        let dependencies =
            lookout_sql::column_dependencies(sql, Engine::PostgresWildcard, &historical_access)
                .map_err(|e| Error::Query(super::Error::Query(e)))?;
        let available = historical_access.available;
        let known = self.primary.retained_inputs["field_policy"]["columns"]
            .as_object()
            .ok_or(Error::History("Current field catalogue unavailable"))?;
        if available.iter().any(|name| !known.contains_key(name)) {
            return Err(Error::History(
                "Historical field is absent from current catalogue",
            ));
        }
        let forbidden = self
            .primary
            .fields
            .forbidden_columns()
            .into_iter()
            .filter(|name| available.contains(name))
            .collect::<Vec<_>>();
        if dependencies.iter().any(|name| forbidden.contains(name)) {
            return Err(Error::Query(super::Error::Fields(
                "Retained query uses a currently forbidden column".into(),
            )));
        }
        lookout_sql::policy::compile_managed(
            sql,
            scopes,
            Engine::PostgresWildcard,
            &ColumnAccess {
                allowed: available.clone(),
                available,
            },
            &forbidden,
            current,
        )
        .map_err(|e| Error::Query(super::Error::Query(e)))?;

        let layers = row_scope["layers"]
            .as_array()
            .filter(|layers| !layers.is_empty() && layers.len() <= 32)
            .ok_or(Error::History("Invalid historical layer inventory"))?;
        let mut ids = BTreeSet::new();
        let mut original = Vec::with_capacity(layers.len());
        let mapping_value: Value =
            serde_json::from_slice(old_mapping.host_document()).map_err(Error::Json)?;
        for layer in layers {
            if Instant::now() >= deadline {
                return Ok(Coverage::Unknown);
            }
            let id = layer["policy_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or(Error::History("Missing historical layer identity"))?;
            if !ids.insert(id) {
                return Err(Error::History("Duplicate historical layer identity"));
            }
            let revision = revision_checked(&layer["policy_revision"])?;
            let _activation = revision_checked(&layer["activation_revision"])?;
            let input = input(&revision, &request, &mapping_value)?;
            let program = compiler::compile(&input).map_err(Error::Compilation)?;
            if serde_json::to_value(program).map_err(Error::Json)? != layer["program"] {
                return Err(Error::History("Historical source and program disagree"));
            }
            original.push(input);
        }
        let current_mapping: Value =
            serde_json::from_slice(current.mapping_document()).map_err(Error::Json)?;
        let current_inputs = self
            .selection()
            .layers()
            .iter()
            .map(|layer| {
                input(
                    layer.policy_revision(),
                    self.selection().request(),
                    &current_mapping,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let result = coverage::compare(&original, &current_inputs, deadline.into_std())
            .map_err(Error::Coverage)?;
        fence.check().map_err(Error::Current)?;
        if Instant::now() >= deadline {
            return Ok(Coverage::Unknown);
        }
        Ok(result)
    }
}

fn historical_mapping(history: &Value, current: &[u8]) -> Result<CompilerMapping, Error> {
    let document = history["mapping_document"]
        .as_str()
        .ok_or(Error::History("Missing historical native mapping"))?;
    let mapping =
        CompilerMapping::from_host_document(document.as_bytes()).map_err(Error::Current)?;
    let value: Value = serde_json::from_str(document).map_err(Error::Json)?;
    let current: Value = serde_json::from_slice(current).map_err(Error::Json)?;
    if value != history["mapping"]
        || history["mapping_digest"] != mapping.digest()
        || value["resource_type"] != current["resource_type"]
        || value["host_binding"]["version"] != 2
        || value["host_binding"]["field_policy_digest"] != history["field_policy_digest"]
        || ["relation", "semantics", "attributes"]
            .iter()
            .any(|key| value["host_binding"][key] != current["host_binding"][key])
    {
        return Err(Error::History(
            "Historical native mapping is inconsistent or has changed meaning",
        ));
    }
    Ok(mapping)
}

fn historical_columns(history: &Value, request: &FixedRequest) -> Result<ColumnAccess, Error> {
    let (digest, columns, decisions) = match (
        history["version"].as_u64(),
        history["field_policy_format"].as_str(),
    ) {
        (Some(2), Some("definition-v2")) => {
            let fields: FieldDefinition =
                serde_json::from_value(history["field_policy"].clone()).map_err(Error::Json)?;
            let decisions = fields
                .authorize(request)
                .map_err(|e| Error::Query(super::Error::Fields(e)))?;
            let digest = fields
                .binding_digest()
                .map_err(|e| Error::Query(super::Error::Fields(e)))?;
            (
                digest,
                fields.columns.into_keys().collect::<Vec<_>>(),
                decisions,
            )
        }
        (Some(1), Some("input-v1")) => {
            let fields: FieldInput =
                serde_json::from_value(history["field_policy"].clone()).map_err(Error::Json)?;
            let decisions = lookout_policy_fields::authorize(&fields, request)
                .map_err(|e| Error::Query(super::Error::Fields(e)))?;
            let digest = fields
                .binding_digest()
                .map_err(|e| Error::Query(super::Error::Fields(e)))?;
            (
                digest,
                fields.columns.into_keys().collect::<Vec<_>>(),
                decisions,
            )
        }
        _ => return Err(Error::History("Unsupported historical field policy")),
    };
    if history["field_policy_digest"] != digest {
        return Err(Error::History("Historical field digest mismatch"));
    }
    let forbidden = decisions.forbidden_columns();
    // Native column privileges may have narrowed this further at execution.
    // Using this upper bound can refuse sharing, but cannot omit a dependency.
    Ok(ColumnAccess {
        allowed: columns
            .iter()
            .filter(|name| !forbidden.contains(name))
            .cloned()
            .collect(),
        available: columns,
    })
}

fn revision_checked(value: &Value) -> Result<PolicyRevision, Error> {
    let revision: PolicyRevision = serde_json::from_value(value.clone()).map_err(Error::Json)?;
    if document_digest(&revision.document) != revision.digest {
        return Err(Error::History("Historical policy document digest mismatch"));
    }
    Ok(revision)
}
fn input(
    revision: &PolicyRevision,
    request: &FixedRequest,
    mapping: &Value,
) -> Result<Input, Error> {
    let document: Value = serde_json::from_slice(&revision.document).map_err(Error::Json)?;
    if document["version"] != 1
        || document["policy"]["kind"] != "cedar"
        || document["policy"]["schema"] != mapping["schema"]
    {
        return Err(Error::History(
            "Policy schema disagrees with its native mapping",
        ));
    }
    let schema = document["policy"]["schema"]
        .as_str()
        .ok_or(Error::History("Missing policy schema"))?;
    let (schema, _) = lo_pdp::cedar::SchemaFragment::from_cedarschema_str(schema)
        .map_err(|e| Error::Schema(Box::new(e)))?;
    Ok(Input {
        source: document["policy"]["source"]
            .as_str()
            .ok_or(Error::History("Missing policy source"))?
            .into(),
        schema: schema
            .to_json_value()
            .map_err(|e| Error::Schema(Box::new(e)))?,
        request: request.clone(),
        external_requirements: vec![],
    })
}
