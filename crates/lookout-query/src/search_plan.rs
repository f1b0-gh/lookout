//! Admission of the exact JSON result statement's supported execution shape.
use lookout_sql::{Requirements, Scope, validate_remote_with_requirements};
use serde_json::Value;

#[expect(
    clippy::too_many_arguments,
    reason = "Keep engine shape, policy and schema inputs explicit at the plan-validation boundary"
)]
pub fn validate_compiled(
    plan: &Value,
    foreign_source: bool,
    scopes: &[Scope],
    from: &str,
    to: &str,
    program: &lo_pdp::compiler::Program,
    mapping: &std::collections::BTreeMap<String, String>,
    non_null: &std::collections::BTreeSet<String>,
) -> Result<Vec<String>, String> {
    validate_shape(plan, foreign_source, |remote| {
        lookout_sql::validate_remote_with_policy_under_schema(
            remote, scopes, from, to, program, mapping, non_null,
        )
    })
}

pub fn validate(
    plan: &Value,
    foreign_source: bool,
    scopes: &[Scope],
    from: &str,
    to: &str,
    requirements: &Requirements,
) -> Result<Vec<String>, String> {
    validate_shape(plan, foreign_source, |remote| {
        validate_remote_with_requirements(remote, scopes, from, to, requirements)
    })
}

pub(crate) fn validate_shape(
    plan: &Value,
    foreign_source: bool,
    validate_predicate: impl FnOnce(&str) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    fn has_foreign(node: &Value) -> bool {
        node["Node Type"] == "Foreign Scan"
            || node["Remote SQL"].is_string()
            || node["Plans"]
                .as_array()
                .is_some_and(|children| children.iter().any(has_foreign))
    }
    fn empty(node: &Value) -> bool {
        if node["Node Type"] == "Result"
            && node["One-Time Filter"] == "false"
            && node.get("Plans").is_none()
        {
            return true;
        }
        if !matches!(
            node["Node Type"].as_str(),
            Some("Aggregate" | "Result" | "Subquery Scan" | "Sort" | "Limit")
        ) {
            return false;
        }
        node["Plans"]
            .as_array()
            .is_some_and(|children| children.len() == 1 && empty(&children[0]))
    }
    let root = plan
        .get(0)
        .and_then(|p| p.get("Plan"))
        .ok_or("Missing execution plan")?;
    if !has_foreign(root) {
        if !foreign_source || empty(root) {
            return Ok(vec![]);
        }
        return Err(
            "Foreign-source query has no qualified remote scan or proven empty plan".into(),
        );
    }
    let mut node = root;
    // The JSON wrapper may remain a local projection, never a local join,
    // aggregate, limit or filter over an unbounded remote row stream.
    while matches!(node["Node Type"].as_str(), Some("Subquery Scan" | "Result")) {
        if node.get("Filter").is_some() || node.get("One-Time Filter").is_some() {
            return Err("Local filtering is outside the admitted remote execution shape".into());
        }
        let children = node["Plans"].as_array().ok_or("Missing wrapper child")?;
        if children.len() != 1 {
            return Err("Result wrapper must have exactly one child".into());
        }
        node = &children[0];
    }
    if node["Node Type"] != "Foreign Scan"
        || node["Operation"] != "Select"
        || node.get("Plans").is_some()
        || node.get("Filter").is_some()
        || node.get("One-Time Filter").is_some()
    {
        return Err(
            "Query is not fully pushed down; simplify joins, CTEs or set operations".into(),
        );
    }
    let remote = node["Remote SQL"]
        .as_str()
        .ok_or("Foreign scan lacks remote SQL evidence")?;
    validate_predicate(remote)?;
    Ok(vec![remote.into()])
}

/// pg_wildcard performs local rechecks and aggregates over one enveloped scan.
pub(crate) fn validate_wildcard_shape(
    plan: &Value,
    scan_row_cap: u64,
    validate_predicate: impl FnOnce(&str) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    if !(1..=10000).contains(&scan_row_cap) {
        return Err("Unqualified wildcard scan envelope".into());
    }
    let [statement] = plan.as_array().map(Vec::as_slice).unwrap_or_default() else {
        return Err("Expected one wildcard execution plan".into());
    };
    let mut node = statement
        .get("Plan")
        .ok_or("Missing wildcard execution plan")?;
    loop {
        if node.get("ClickHouse candidate SQL").is_some()
            || node.get("Remote SQL").is_some()
            || node.get("Subplan Name").is_some()
        {
            return Err("Unqualified wildcard plan evidence".into());
        }
        match node["Node Type"].as_str() {
            Some("Foreign Scan")
                if node["Operation"] == "Select"
                    && node["Schema"] == "logs"
                    && node["Relation Name"] == "events_ice_v"
                    && node.get("Plans").is_none() =>
            {
                break;
            }
            Some("Limit" | "Sort" | "Aggregate" | "Result" | "Subquery Scan")
                if node.get("ClickHouse SQL").is_none() =>
            {
                let [child] = node["Plans"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                else {
                    return Err("Wildcard wrapper needs one child".into());
                };
                if child
                    .get("Parent Relationship")
                    .is_some_and(|p| p != "Outer" && p != "Subquery")
                {
                    return Err("Unexpected wildcard plan child".into());
                }
                node = child;
            }
            _ => return Err("Unsupported wildcard execution shape".into()),
        }
    }
    let remote = node["ClickHouse SQL"]
        .as_str()
        .ok_or("Missing final wildcard remote SQL")?;
    validate_predicate(remote)?;
    Ok(vec![remote.into()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn scopes() -> Vec<Scope> {
        vec![Scope {
            host_group: "dmz".into(),
            tier: "hot".into(),
        }]
    }
    fn remote() -> String {
        "SELECT event_id FROM logs.events_ice_v WHERE host_group='dmz' AND tier='hot' AND ts >= cast('2026-11-01 00:00:00' as DateTime64(6, 'UTC')) AND ts < cast('2026-11-11 00:00:00' as DateTime64(6, 'UTC')) LIMIT 201".into()
    }
    fn admit(node: Value) -> Result<Vec<String>, String> {
        validate(
            &json!([{"Plan":node}]),
            true,
            &scopes(),
            "2026-11-01 00:00:00",
            "2026-11-11 00:00:00",
            &Requirements::none(),
        )
    }
    fn scan() -> Value {
        json!({"Node Type":"Foreign Scan","Operation":"Select","Remote SQL":remote()})
    }
    #[test]
    fn compiled_policy_is_required_inside_the_existing_full_plan_shape() {
        let input=lo_pdp::compiler::Input{
            source:"permit(principal,action,resource) when {resource has owner && resource.owner==\"alice\"};".into(),
            schema:json!({"N":{"entityTypes":{"P":{},"R":{"shape":{"type":"Record","attributes":{"owner":{"type":"String","required":false}}}}},"actions":{"Read":{"appliesTo":{"principalTypes":["P"],"resourceTypes":["R"],"context":{"type":"Record","attributes":{}}}}}}}),
            request:lo_pdp::compiler::FixedRequest{principal:"N::P::\"p\"".into(),principal_attributes:json!({}),action:"N::Action::\"Read\"".into(),resource_type:"N::R".into()},external_requirements:vec![]};
        let program = lo_pdp::compiler::compile(&input).unwrap();
        let mapping = std::collections::BTreeMap::from([("owner".into(), "owner".into())]);
        let guarded = remote().replace(" LIMIT 201", " AND owner='alice' LIMIT 201");
        let valid = json!({"Node Type":"Foreign Scan","Operation":"Select","Remote SQL":guarded});
        let check = |node| {
            validate_compiled(
                &json!([{"Plan":node}]),
                true,
                &scopes(),
                "2026-11-01 00:00:00",
                "2026-11-11 00:00:00",
                &program,
                &mapping,
                &std::collections::BTreeSet::new(),
            )
        };
        assert!(check(valid.clone()).is_ok());
        assert!(check(scan()).is_err());
        assert!(check(json!({"Node Type":"Aggregate","Plans":[valid]})).is_err());
    }
    #[test]
    fn actual_wrapper_is_validated_and_local_work_rejected() {
        assert!(admit(json!({"Node Type":"Subquery Scan","Plans":[scan()]})).is_ok());
        for kind in ["Nested Loop", "Aggregate", "Limit", "Sort"] {
            assert!(admit(json!({"Node Type":kind,"Plans":[scan()]})).is_err());
        }
        assert!(admit(json!({"Node Type":"Subquery Scan","Plans":[scan(),scan()]})).is_err());
        assert!(
            admit(json!({"Node Type":"Subquery Scan","Filter":"event_id>0","Plans":[scan()]}))
                .is_err()
        );
    }
    #[test]
    fn substring_false_positive_and_missing_remote_evidence_reject() {
        let unscoped = remote()
            .replace("host_group='dmz' AND tier='hot' AND ", "")
            .replace("SELECT event_id", "SELECT host_group,tier,event_id");
        assert!(
            admit(json!({"Node Type":"Foreign Scan","Operation":"Select","Remote SQL":unscoped}))
                .is_err()
        );
        assert!(admit(json!({"Node Type":"Foreign Scan","Operation":"Select"})).is_err());
        assert!(admit(json!({"Node Type":"Seq Scan","Relation Name":"events_ice_v"})).is_err());
        assert!(admit(json!({"Node Type":"Aggregate","Plans":[{"Node Type":"Result","One-Time Filter":"false"}]})).is_ok());
    }
}

#[cfg(test)]
mod wildcard_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn wildcard_requires_one_final_bounded_data_scan() {
        let scan = json!({"Node Type":"Foreign Scan","Operation":"Select","Schema":"logs","Relation Name":"events_ice_v","ClickHouse SQL":"guarded","Filter":"local recheck"});
        let admit = |node, cap| {
            validate_wildcard_shape(&json!([{"Plan":node}]), cap, |s| {
                if s == "guarded" {
                    Ok(())
                } else {
                    Err("missing proof".into())
                }
            })
        };
        assert!(admit(scan.clone(), 0).is_err());
        assert!(admit(scan.clone(), 10001).is_err());
        for node in [
            json!({"Node Type":"Limit","Plans":[scan.clone(),scan.clone()]}),
            json!({"Node Type":"Nested Loop","Plans":[scan.clone()]}),
            json!({"Node Type":"Foreign Scan","Operation":"Select","ClickHouse candidate SQL":"guarded"}),
            json!({"Node Type":"Sort","Plans":[{"Parent Relationship":"InitPlan", "Node Type":"Foreign Scan","Operation":"Select","Schema":"logs","Relation Name":"events_ice_v","ClickHouse SQL":"guarded"}]}),
        ] {
            assert!(admit(node, 1000).is_err());
        }
        let mut local_only = scan.clone();
        local_only["ClickHouse SQL"] = json!("unguarded");
        local_only["Filter"] = json!("guarded");
        assert!(admit(local_only, 1000).is_err());
        assert!(
            admit(
                json!({"Node Type":"Aggregate","Plans":[scan.clone()]}),
                1000
            )
            .is_ok()
        );
        let mut candidate = scan.clone();
        candidate["ClickHouse candidate SQL"] = json!("other");
        assert!(admit(candidate, 1000).is_err());
        assert!(
            admit(
                json!({"Node Type":"Limit","Plans":[{"Node Type":"Sort","Plans":[scan]}]}),
                1000
            )
            .is_ok()
        );
    }
}
