//! Bounded generation contract. These values never authorize SQL execution.
use serde::{Deserialize, Serialize};
pub const TEMPLATE: &str = "soc-logs-v1";
pub const SYSTEM_PROMPT: &str = include_str!("prompt.txt");
pub const MAX_QUESTION_BYTES: usize = 2048;
pub const TYPED_LIMIT: usize = 8192;
pub const FINAL_LIMIT: usize = 4096;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Column {
    pub name: String,
    pub data_type: String,
    pub description: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialect {
    #[default]
    Postgresql,
    PostgresqlWildcard,
    Clickhouse,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SemanticRule {
    pub concept: String,
    pub fields: Vec<String>,
    pub predicate: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QueryContext {
    pub dialect: SqlDialect,
    pub semantics: Vec<SemanticRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sql: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GenerationInput {
    pub question: String,
    pub from: String,
    pub to: String,
    pub reference_time: String,
    pub columns: Vec<Column>,
    #[serde(default)]
    pub context: QueryContext,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proposal {
    Candidate {
        sql: String,
        assumptions: Vec<String>,
    },
    NeedsClarification {
        message: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub payload: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    pub template: String,
    pub input: GenerationInput,
}
pub fn prepare(input: GenerationInput) -> Result<Prepared, String> {
    if input.question.trim().is_empty()
        || input.question.len() > MAX_QUESTION_BYTES
        || input.columns.is_empty()
        || input.columns.len() > 32
        || [&input.from, &input.to, &input.reference_time]
            .iter()
            .any(|s| s.is_empty() || s.len() > 40)
        || input.columns.iter().any(|c| {
            c.name.is_empty()
                || c.name.len() > 64
                || c.data_type.len() > 64
                || c.description.len() > 200
        })
        || input
            .context
            .previous_sql
            .as_ref()
            .is_some_and(|sql| sql.trim().is_empty() || sql.len() > 2400)
        || input.context.semantics.len() > 6
        || input.context.semantics.iter().any(|rule| {
            rule.concept.trim().is_empty()
                || rule.concept.len() > 200
                || rule.predicate.trim().is_empty()
                || rule.predicate.len() > 600
                || rule.fields.is_empty()
                || rule.fields.len() > 8
                || rule
                    .fields
                    .iter()
                    .any(|field| !input.columns.iter().any(|column| &column.name == field))
        })
    {
        return Err("generation_input_contract".into());
    }
    let prepared = Prepared {
        template: TEMPLATE.into(),
        input,
    };
    let encoded = serde_json::to_string(&prepared).map_err(|_| "generation_input_contract")?;
    if serde_json::to_vec(&Payload { payload: encoded })
        .map_err(|_| "generation_input_contract")?
        .len()
        > TYPED_LIMIT
    {
        return Err("generation_input_budget".into());
    }
    Ok(prepared)
}
pub fn parse_proposal(bytes: &[u8]) -> Result<Proposal, String> {
    if bytes.len() > 3500 {
        return Err("generation_output_budget".into());
    }
    let proposal: Proposal =
        serde_json::from_slice(bytes).map_err(|_| "generation_output_contract")?;
    match &proposal {
        Proposal::Candidate { sql, assumptions }
            if sql.trim().is_empty()
                || sql.len() > 2400
                || assumptions.len() > 8
                || assumptions.iter().any(|s| s.len() > 200) =>
        {
            return Err("generation_output_contract".into());
        }
        Proposal::NeedsClarification { message }
            if message.trim().is_empty() || message.len() > 1000 =>
        {
            return Err("generation_output_contract".into());
        }
        _ => (),
    }
    // The final worker frame embeds the proposal JSON in a typed string. Count
    // escaped UTF-8 bytes, reserving space for the CallOutcome wrapper.
    let encoded = serde_json::to_string(&proposal).map_err(|_| "generation_output_contract")?;
    if serde_json::to_vec(&encoded)
        .map_err(|_| "generation_output_contract")?
        .len()
        + 100
        > FINAL_LIMIT
    {
        return Err("generation_output_budget".into());
    }
    Ok(proposal)
}
#[cfg(target_arch = "wasm32")]
mod component {
    include!("../bindings.rs");
    struct Generator;
    impl api::Guest for Generator {
        async fn invoke(input: api::VInput) -> Result<api::Response, api::BridgeError> {
            let fail = |_| api::BridgeError::Trap("generation_contract".into());
            let input: super::GenerationInput =
                serde_json::from_str(&input.v_payload).map_err(fail)?;
            let prepared = super::prepare(input)
                .map_err(|_| api::BridgeError::Trap("generation_input_contract".into()))?;
            let wire = serde_json::to_string(&prepared).map_err(fail)?;
            let reply = upstream::invoke(upstream::VInput { v_payload: wire })
                .await
                .map_err(|_| api::BridgeError::Trap("generation_provider_failed".into()))?;
            if !reply.content.is_empty() {
                return Err(api::BridgeError::Trap("generation_output_contract".into()));
            }
            let proposal = super::parse_proposal(reply.structured.as_bytes())
                .map_err(|_| api::BridgeError::Trap("generation_output_contract".into()))?;
            Ok(api::Response {
                content: vec![],
                structured: serde_json::to_string(&proposal).map_err(fail)?,
            })
        }
    }
    export!(Generator);
}
