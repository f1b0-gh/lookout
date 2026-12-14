//! SOC finite-field adapter. Concrete authorization belongs to existing lo-pdp.
//! Supplied policy/catalogue completeness and current authority are host duties.
use lo_pdp::compiler::{FixedRequest, Input, compile};
use lo_pdp::{
    Decision, Policy,
    cedar::{Context, Entities, EntityUid, Request, Schema},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

mod dogwood;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldLanguage {
    #[default]
    Cedar,
    Dogwood,
}
impl FieldLanguage {
    fn is_cedar(&self) -> bool {
        *self == Self::Cedar
    }
}

/// Protected policy/catalogue shared by analysts. Identity is deliberately
/// absent: evaluate with the original authenticated row selection's fixed facts.
/// Its v2 digest is distinct from the legacy caller-bound FieldInput digest.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDefinition {
    #[serde(default, skip_serializing_if = "FieldLanguage::is_cedar")]
    pub language: FieldLanguage,
    pub source: String,
    pub schema: Value,
    pub columns: BTreeMap<String, String>,
}
impl FieldDefinition {
    pub fn binding_digest(&self) -> Result<String, String> {
        let mut value = serde_json::to_value(self).map_err(|_| "Field definition serialization")?;
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value).map_err(|_| "Field definition serialization")?;
        if bytes.len() > 131072 {
            return Err("Field policy definition/catalogue budget".into());
        }
        let mut hash = Sha256::new();
        hash.update(b"lookout-field-definition-json-v2\0");
        hash.update(bytes);
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }
    /// `row` must come from the original authenticated managed selection; this
    /// evaluator neither authenticates identity nor chooses a deployment policy.
    pub fn authorize(&self, row: &FixedRequest) -> Result<PolicyColumns, String> {
        if self.language == FieldLanguage::Dogwood {
            return dogwood::authorize(self, row);
        }
        authorize(
            &FieldInput {
                policy: Input {
                    source: self.source.clone(),
                    schema: self.schema.clone(),
                    request: FixedRequest {
                        principal: row.principal.clone(),
                        principal_attributes: row.principal_attributes.clone(),
                        action: "SOC::Action::\"ReadField\"".into(),
                        resource_type: "SOC::Field".into(),
                    },
                    external_requirements: vec![],
                },
                columns: self.columns.clone(),
            },
            row,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FieldInput {
    pub policy: Input,
    /// Trusted immutable classification for every native logical-source column.
    pub columns: BTreeMap<String, String>,
}

impl FieldInput {
    /// Bind the complete field policy and catalogue in a protected host mapping.
    /// SHA-256 over `soc-field-input-json-v1\0` followed by sorted-object JSON;
    /// arrays and scalar values retain their original meaning. The digest alone
    /// authenticates neither the source nor the caller.
    pub fn binding_digest(&self) -> Result<String, String> {
        let mut value = serde_json::to_value(self).map_err(|_| "Field input serialization")?;
        value.sort_all_objects();
        let bytes = serde_json::to_vec(&value).map_err(|_| "Field input serialization")?;
        if bytes.len() > 131072 {
            return Err("Field policy input/catalogue budget".into());
        }
        let mut hash = Sha256::new();
        hash.update(b"soc-field-input-json-v1\0");
        hash.update(bytes);
        Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
    }
}

#[derive(Debug)]
pub struct PolicyColumns {
    decisions: BTreeMap<String, bool>,
    evidence: Value,
}
impl PolicyColumns {
    pub fn forbidden_columns(&self) -> Vec<String> {
        self.decisions
            .iter()
            .filter(|(_, allowed)| !**allowed)
            .map(|(name, _)| name.clone())
            .collect()
    }
    pub fn check_inventory(&self, available: &[String]) -> Result<(), String> {
        let names: BTreeSet<_> = available.iter().collect();
        if names.len() != available.len() || names != self.decisions.keys().collect() {
            return Err(
                "Field policy catalogue does not match the complete native inventory".into(),
            );
        }
        Ok(())
    }
    pub fn evidence(&self) -> &Value {
        &self.evidence
    }
    pub fn explanation(&self) -> Value {
        json!({"source":"actual lo-pdp concrete Field decisions","language":self.evidence["language"],"input_sha256":self.evidence["input_sha256"],"decisions":self.evidence["decisions"],"authority":"supplied policy/catalogue; current caller, source and delivery authority require independent host checks"})
    }
}

pub fn authorize(input: &FieldInput, row: &FixedRequest) -> Result<PolicyColumns, String> {
    let bytes = serde_json::to_vec(input).map_err(|_| "Field input serialization")?;
    validate_catalogue(&input.columns, bytes.len())?;
    let fixed = &input.policy.request;
    if fixed.principal != row.principal
        || fixed.principal_attributes != row.principal_attributes
        || fixed.action != "SOC::Action::\"ReadField\""
        || fixed.resource_type != "SOC::Field"
    {
        return Err("Field policy binding does not match row authority".into());
    }
    // Reuse the complete supplied-source coverage/refusal frontend. Concrete
    // field decisions below still come from the independent existing LO PDP.
    let program = compile(&input.policy).map_err(|e| e.to_string())?;
    if program.fields().len() != 2
        || !["name", "classification"].iter().all(|name| {
            program
                .fields()
                .get(*name)
                .is_some_and(|field| field.required)
        })
    {
        return Err(
            "Field policy supports required name/classification String metadata only".into(),
        );
    }
    let schema =
        Schema::from_json_value(input.policy.schema.clone()).map_err(|_| "Invalid field schema")?;
    let policy = Policy::compile_detailed(&input.policy.source, schema)
        .map_err(|_| "Invalid field policy")?;
    let principal: EntityUid = fixed
        .principal
        .parse()
        .map_err(|_| "Invalid field principal")?;
    let action: EntityUid = fixed.action.parse().map_err(|_| "Invalid field action")?;
    let mut decisions = BTreeMap::new();
    let mut evidence = Vec::new();
    for (name, classification) in &input.columns {
        let resource = EntityUid::from_type_name_and_id(
            "SOC::Field".parse().map_err(|_| "Field type")?,
            name.parse().map_err(|_| "Field identity")?,
        );
        let request = Request::new(
            principal.clone(),
            action.clone(),
            resource.clone(),
            Context::empty(),
            Some(policy.schema()),
        )
        .map_err(|_| "Invalid field request")?;
        let entities=Entities::from_json_value(json!([
            {"uid":{"type":principal.type_name().to_string(),"id":principal.id().unescaped()},"attrs":fixed.principal_attributes,"parents":[]},
            {"uid":{"type":"SOC::Field","id":name},"attrs":{"name":name,"classification":classification},"parents":[]}
        ]),None).map_err(|_| "Invalid field entities")?;
        // A malformed entity or evaluation error refuses the whole profile; it
        // must never be flattened into an ordinary denied column.
        let decision = policy
            .evaluate_detailed(&request, &entities)
            .map_err(|_| "Field evaluation error")?;
        let allowed = decision.decision == Decision::Allow;
        decisions.insert(name.clone(), allowed);
        evidence.push(json!({"column":name,"decision":if allowed {"Allow"} else {"Deny"},"determining_policy_ids":decision.policy_ids,"determining_ids_truncated":decision.truncated}));
    }
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(PolicyColumns {
        decisions,
        evidence: json!({"version":1,"language":"cedar","input_sha256":digest,"program":program,"decisions":evidence,"decision_method":"actual lo-pdp; determining IDs are explanation, not complete coverage"}),
    })
}

fn validate_catalogue(
    columns: &BTreeMap<String, String>,
    input_bytes: usize,
) -> Result<(), String> {
    if input_bytes > 131072 || columns.is_empty() || columns.len() > 32 {
        return Err("Field policy input/catalogue budget".into());
    }
    for (name, classification) in columns {
        if name.is_empty()
            || name.len() > 63
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || name.as_bytes()[0].is_ascii_digit()
            || classification.is_empty()
            || classification.len() > 128
        {
            return Err("Unsupported field catalogue name/classification".into());
        }
    }
    Ok(())
}
