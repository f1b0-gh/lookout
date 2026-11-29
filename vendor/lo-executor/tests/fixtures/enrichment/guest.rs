//! Test-only alert enrichment. Every export is pure; the host owns case updates.
#![deny(unsafe_code)]

use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Projection {
    incident: bool,
    repeated: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scores {
    risk: u8,
    confidence: u8,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Joined {
    escalate: bool,
}
fn decode<T: serde::de::DeserializeOwned>(input: &str) -> Result<T, String> {
    if input.len() > 1024 {
        return Err("input_bound".into());
    }
    // Derived records reject duplicate and unknown fields. Errors deliberately
    // omit rejected content so a raw input cannot escape through diagnostics.
    serde_json::from_str(input).map_err(|_| "input_contract".into())
}
fn risk(input: &str) -> Result<String, String> {
    let projection: Projection = decode(input)?;
    let risk = match (projection.incident, projection.repeated) {
        (false, _) => 0,
        (true, false) => 60,
        (true, true) => 90,
    };
    Ok(json!({"risk":risk}).to_string())
}
fn confidence(input: &str) -> Result<String, String> {
    let projection: Projection = decode(input)?;
    let confidence = match (projection.incident, projection.repeated) {
        (false, _) => 10,
        (true, false) => 70,
        (true, true) => 95,
    };
    Ok(json!({"confidence":confidence}).to_string())
}
fn join(input: &str) -> Result<String, String> {
    let scores: Scores = decode(input)?;
    if scores.risk > 100 || scores.confidence > 100 {
        return Err("score_range".into());
    }
    Ok(json!({"escalate":scores.risk >= 60 && scores.confidence >= 70}).to_string())
}
fn decision(input: &str) -> Result<String, String> {
    let joined: Joined = decode(input)?;
    Ok(json!({"decision":if joined.escalate {"escalate"} else {"observe"}}).to_string())
}

// Generated canonical ABI glue requires unsafe code; domain logic above does not.
#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod component {
    wit_bindgen::generate!({ inline: "
        package lo:executor-enrichment;
        world enrichment {
            export risk: async func(input: string) -> result<string, string>;
            export confidence: async func(input: string) -> result<string, string>;
            export join: async func(input: string) -> result<string, string>;
            export decision: async func(input: string) -> result<string, string>;
        }
    " });
    struct Enrichment;
    impl Guest for Enrichment {
        async fn risk(input: String) -> Result<String, String> {
            super::risk(&input)
        }
        async fn confidence(input: String) -> Result<String, String> {
            super::confidence(&input)
        }
        async fn join(input: String) -> Result<String, String> {
            super::join(&input)
        }
        async fn decision(input: String) -> Result<String, String> {
            super::decision(&input)
        }
    }
    export!(Enrichment);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn value(output: Result<String, String>) -> Value {
        serde_json::from_str(&output.unwrap()).unwrap()
    }

    #[test]
    fn minimized_projections_produce_independent_scores_and_explicit_join_decisions() {
        // Independent finite oracle, including the inconsistent repeated-only
        // projection: neither transformation may invent an incident from it.
        for (incident, repeated, expected_risk, expected_confidence, escalate) in [
            (false, false, 0, 10, false),
            (false, true, 0, 10, false),
            (true, false, 60, 70, true),
            (true, true, 90, 95, true),
        ] {
            let input = json!({"incident":incident,"repeated":repeated}).to_string();
            let risk = value(risk(&input));
            let confidence = value(confidence(&input));
            assert_eq!(risk, json!({"risk":expected_risk}));
            assert_eq!(confidence, json!({"confidence":expected_confidence}));
            let joined = value(join(
                &json!({"risk":risk["risk"],"confidence":confidence["confidence"]}).to_string(),
            ));
            assert_eq!(joined, json!({"escalate":escalate}));
            assert_eq!(
                value(decision(&joined.to_string())),
                json!({"decision":if escalate {"escalate"} else {"observe"}})
            );
        }
        for (risk, confidence, escalate) in [
            (59, 100, false),
            (100, 69, false),
            (60, 70, true),
            (100, 100, true),
        ] {
            assert_eq!(
                value(join(
                    &json!({"risk":risk,"confidence":confidence}).to_string()
                )),
                json!({"escalate":escalate})
            );
        }
    }

    #[test]
    fn raw_fields_duplicates_wrong_types_and_out_of_range_inputs_are_refused() {
        for input in [
            r#"{"incident":true,"repeated":true,"raw_alert":"private"}"#,
            r#"{"incident":true,"incident":false,"repeated":true}"#,
            r#"{"incident":1,"repeated":true}"#,
            r#"{"incident":true}"#,
            "null",
            "[]",
        ] {
            assert!(risk(input).is_err());
            assert!(confidence(input).is_err());
        }
        for input in [
            r#"{"risk":101,"confidence":70}"#,
            r#"{"risk":60,"confidence":101}"#,
            r#"{"risk":-1,"confidence":70}"#,
            r#"{"risk":60.5,"confidence":70}"#,
            r#"{"risk":60}"#,
        ] {
            assert!(join(input).is_err());
        }
        for input in [
            r#"{"escalate":"true"}"#,
            r#"{"escalate":true,"credential":"private"}"#,
            r#"{"escalate":true,"escalate":false}"#,
        ] {
            assert!(decision(input).is_err());
        }
        let oversized = format!(
            "{}{{\"incident\":true,\"repeated\":true}}",
            " ".repeat(1024)
        );
        assert!(risk(&oversized).is_err());
        assert!(confidence(&oversized).is_err());
    }
}
