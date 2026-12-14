use lookout_generation_component::parse_proposal;
fn contextual_input() -> serde_json::Value {
    serde_json::json!({
        "question":"Only web-03", "from":"2026-11-10T00:00:00Z", "to":"2026-11-11T00:00:00Z",
        "reference_time":"2026-11-15T00:00:00Z",
        "columns":[{"name":"action","data_type":"text","description":"Action"},{"name":"outcome","data_type":"text","description":"Outcome"}],
        "context":{"dialect":"postgresql","semantics":[{"concept":"failed logins","fields":["action","outcome"],"predicate":"action = 'login' AND outcome = 'failure'"}],"previous_sql":"SELECT action FROM logs"}
    })
}

#[test]
fn qualified_postgresql_wildcard_context_survives_the_worker_contract() {
    let mut value = contextual_input();
    value["context"]["dialect"] = serde_json::json!("postgresql_wildcard");
    let parsed = serde_json::from_value::<lookout_generation_component::GenerationInput>(value);
    assert!(
        parsed.is_ok(),
        "qualified wildcard source is not represented"
    );
    let prepared = lookout_generation_component::prepare(parsed.unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(prepared).unwrap()["input"]["context"]["dialect"],
        "postgresql_wildcard"
    );
}

#[test]
fn bounded_context_retains_semantics_and_explicit_previous_query() {
    let input: lookout_generation_component::GenerationInput =
        serde_json::from_value(contextual_input()).unwrap();
    let prepared = lookout_generation_component::prepare(input).unwrap();
    let wire = serde_json::to_value(prepared).unwrap();
    assert_eq!(
        wire["input"]["context"]["previous_sql"],
        "SELECT action FROM logs"
    );
    assert_eq!(
        wire["input"]["context"]["semantics"][0]["fields"],
        serde_json::json!(["action", "outcome"])
    );
}

#[test]
fn context_rejects_hidden_field_bindings_and_oversize_previous_sql() {
    for (pointer, value) in [
        (
            "/context/semantics/0/fields/0",
            serde_json::json!("hidden_owner"),
        ),
        ("/context/previous_sql", serde_json::json!("é".repeat(1201))),
        ("/context/previous_sql", serde_json::json!("")),
    ] {
        let mut value_input = contextual_input();
        *value_input.pointer_mut(pointer).unwrap() = value;
        let input: lookout_generation_component::GenerationInput =
            serde_json::from_value(value_input).unwrap();
        assert!(lookout_generation_component::prepare(input).is_err());
    }
}

#[test]
fn context_counts_nested_json_escaping_in_the_shared_input_budget() {
    let mut value = contextual_input();
    // Both strings fit their individual limits, but their twice-escaped wire
    // representation cannot fit the existing typed payload budget.
    value["question"] = serde_json::json!("\\".repeat(2048));
    value["context"]["previous_sql"] = serde_json::json!("\\".repeat(2400));
    let input = serde_json::from_value(value).unwrap();
    assert_eq!(
        lookout_generation_component::prepare(input).unwrap_err(),
        "generation_input_budget"
    );
}
#[test]
fn rejects_unknown_duplicate_and_oversize_fields() {
    for input in [
        r#"{"kind":"candidate","sql":"SELECT 1","assumptions":[],"authority":true}"#.to_owned(),
        r#"{"kind":"candidate","sql":"SELECT 1","sql":"DELETE FROM logs","assumptions":[]}"#
            .to_owned(),
        format!(
            r#"{{"kind":"needs_clarification","message":"{}"}}"#,
            "x".repeat(9000)
        ),
    ] {
        assert!(
            parse_proposal(input.as_bytes()).is_err(),
            "accepted forbidden envelope"
        );
    }
}

#[test]
fn final_budget_counts_json_escaping_and_valid_envelopes_round_trip() {
    let good = r#"{"kind":"needs_clarification","message":"Which severity?"}"#;
    assert!(parse_proposal(good.as_bytes()).is_ok());
    let escaped = serde_json::json!({"kind":"candidate","sql":"\\".repeat(1600),"assumptions":[]});
    assert!(parse_proposal(&serde_json::to_vec(&escaped).unwrap()).is_err());
    for bad in [
        r#"{"kind":"candidate","kind":"needs_clarification","sql":"SELECT 1","assumptions":[]}"#,
        r#"{"kind":"needs_clarification","message":""}"#,
        r#"{"kind":"candidate","sql":"SELECT 1","assumptions":[],"message":"extra"}"#,
    ] {
        assert!(parse_proposal(bad.as_bytes()).is_err());
    }
}
