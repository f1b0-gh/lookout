//! Concrete Dogwood field decisions under the original fixed request.
//! Temporal history and external providers have no authority owner here.
use super::{FieldDefinition, PolicyColumns, validate_catalogue};
use lo_pdp::{
    Decision,
    cedar::EntityUid,
    compiler::FixedRequest,
    dogwood::{Event, Policy, PolicySchema, ReplayLimits, ServiceSchema, Value as Datum},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) fn authorize(
    definition: &FieldDefinition,
    row: &FixedRequest,
) -> Result<PolicyColumns, String> {
    let bytes = serde_json::to_vec(&json!({"definition":definition,"request":row}))
        .map_err(|_| "Field input serialization")?;
    validate_catalogue(&definition.columns, bytes.len())?;
    let schema = PolicySchema::from_cedarschema_str(
        definition
            .schema
            .as_str()
            .ok_or("Dogwood field schema must be text")?,
    )
    .map_err(|_| "Invalid Dogwood field schema")?;
    let service = ServiceSchema::builder()
        .event_schema_str("decision event <A>::check { ...inputs(A), callerPrincipal: principalType(A), callerResource: resourceType(A), }")
        .build().map_err(|_| "Invalid Dogwood field event schema")?;
    let policy = Policy::compile(&definition.source, &service, &schema)
        .map_err(|_| "Invalid or unsupported Dogwood field policy")?;
    // No caller can supply temporal bindings, history, coverage or provider
    // facts. Refuse these dependencies before invoking the actual evaluator.
    if policy.lowered().temporal_fields().next().is_some()
        || policy.lowered().provider_fields().next().is_some()
    {
        return Err(
            "Dogwood field policy requires unavailable history or provider authority".into(),
        );
    }
    let principal: EntityUid = row
        .principal
        .parse()
        .map_err(|_| "Invalid field principal")?;
    let principal_type = principal.type_name().to_string();
    if principal_type == "SOC::Field" {
        return Err("Field principal and resource types must be distinct".into());
    }
    let attrs = row
        .principal_attributes
        .as_object()
        .ok_or("Invalid field principal attributes")?
        .iter()
        .map(|(key, value)| Ok((key.as_str(), datum(value, 0)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let mut decisions = BTreeMap::new();
    let mut evidence = Vec::new();
    for (name, classification) in &definition.columns {
        // Temporal dependencies were refused above. This is a timeless field
        // decision, so zero carries no asserted current-time/history meaning.
        let event = Event::builder_for(&["SOC", "Action"], "ReadField", "check")
            .timestamp(0)
            .principal_for(&principal_type, principal.id().unescaped())
            .resource_for("SOC::Field", name)
            .entity_for(&principal_type, principal.id().unescaped(), attrs.clone())
            .entity_for(
                "SOC::Field",
                name,
                [
                    ("name", Datum::String(name.clone())),
                    ("classification", Datum::String(classification.clone())),
                ],
            )
            .build();
        // Required context, malformed entities and runtime errors refuse the
        // complete profile, rather than silently becoming a denied column.
        let decision = policy
            .evaluate(
                &[],
                &event,
                0,
                ReplayLimits {
                    max_events: 0,
                    max_evaluation_steps: 1_000_000,
                },
            )
            .map_err(|_| "Dogwood field evaluation error")?;
        let allowed = decision == Decision::Allow;
        decisions.insert(name.clone(), allowed);
        evidence.push(json!({"column":name,"decision":if allowed {"Allow"} else {"Deny"}}));
    }
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(PolicyColumns {
        decisions,
        evidence: json!({"version":1,"language":"dogwood","input_sha256":digest,"decisions":evidence,
            "decision_method":"actual lo-pdp Dogwood concrete field evaluation; temporal and provider dependencies refused"}),
    })
}

fn datum(value: &Value, depth: usize) -> Result<Datum, String> {
    if depth > 16 {
        return Err("Field principal attribute depth budget".into());
    }
    match value {
        Value::Bool(value) => Ok(Datum::Bool(*value)),
        Value::Number(value) => value
            .as_i64()
            .map(Datum::Int)
            .ok_or_else(|| "Unsupported field principal number".into()),
        Value::String(value) => Ok(Datum::String(value.clone())),
        Value::Array(values) => values
            .iter()
            .map(|value| datum(value, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Datum::Array),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| Ok((key.clone(), datum(value, depth + 1)?)))
            .collect::<Result<_, String>>()
            .map(Datum::Object),
        Value::Null => Err("Unsupported field principal null".into()),
    }
}
