use lo_pdp::compiler::{FixedRequest, Input};
use lookout_policy_fields::{FieldInput, authorize};
use serde_json::json;
use std::collections::BTreeMap;

fn row() -> FixedRequest {
    FixedRequest {
        principal: "SOC::Analyst::\"team_dmz\"".into(),
        principal_attributes: json!({}),
        action: "SOC::Action::\"ReadLogs\"".into(),
        resource_type: "SOC::Event".into(),
    }
}
fn input(source: &str) -> FieldInput {
    FieldInput {
        policy: Input {
            source: source.into(),
            schema: json!({"SOC":{"entityTypes":{"Analyst":{},"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},"actions":{"ReadField":{"appliesTo":{"principalTypes":["Analyst"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}}),
            request: FixedRequest {
                action: "SOC::Action::\"ReadField\"".into(),
                resource_type: "SOC::Field".into(),
                ..row()
            },
            external_requirements: vec![],
        },
        columns: BTreeMap::from([
            ("event_id".into(), "public".into()),
            ("message".into(), "sensitive".into()),
            ("owner".into(), "public".into()),
        ]),
    }
}
const SOURCE: &str = "permit(principal,action,resource) when {resource.classification==\"public\"}; permit(principal,action,resource) when {resource.name==\"message\"}; forbid(principal,action,resource) when {resource.classification==\"sensitive\" || resource.name==\"owner\"};";

#[test]
fn actual_field_policy_composition_derives_exclusions() {
    let plan = authorize(&input(SOURCE), &row()).unwrap();
    assert_eq!(plan.forbidden_columns(), vec!["message", "owner"]);
    assert_eq!(plan.evidence()["decisions"][0]["decision"], "Allow");
    assert_eq!(plan.evidence()["decisions"][1]["decision"], "Deny");
    assert_eq!(
        plan.evidence()["program"]["policies"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        authorize(&input(""), &row()).unwrap().forbidden_columns(),
        vec!["event_id", "message", "owner"]
    );
}

#[test]
fn inventory_changes_refuse_even_for_unselected_fields() {
    let plan = authorize(&input(SOURCE), &row()).unwrap();
    let names = vec!["owner".into(), "event_id".into(), "message".into()];
    assert!(plan.check_inventory(&names).is_ok());
    assert!(plan.check_inventory(&names[..2]).is_err());
    let mut extra = names.clone();
    extra.push("new_secret".into());
    assert!(plan.check_inventory(&extra).is_err());
    assert!(
        plan.check_inventory(&["owner".into(), "owner".into(), "message".into()])
            .is_err()
    );
}

#[test]
fn bindings_obligations_and_nonmetadata_resource_contracts_refuse() {
    for change in 0..7 {
        let mut i = input(SOURCE);
        match change {
            0 => i.policy.request.principal = "SOC::Analyst::\"another\"".into(),
            1 => i.policy.request.principal_attributes = json!({"clearance":"secret"}),
            2 => i.policy.request.action = "SOC::Action::\"ReadLogs\"".into(),
            3 => i.policy.external_requirements.push("mask".into()),
            4 => {
                i.policy.schema["SOC"]["entityTypes"]["Field"]["shape"]["attributes"]["owner"] =
                    json!({"type":"String"});
            }
            5 => {
                i.policy.schema["SOC"]["entityTypes"]["Field"]["shape"]["attributes"]["classification"]
                    ["required"] = json!(false);
            }
            _ => i.policy.source.push_str(
                " forbid(principal,action,resource) when {resource.name like \"mess*\"};",
            ),
        }
        assert!(authorize(&i, &row()).is_err(), "case {change}");
    }
}

#[test]
fn complete_catalogue_and_work_are_bounded() {
    for change in 0..5 {
        let mut i = input(SOURCE);
        match change {
            0 => i.columns.clear(),
            1 => {
                i.columns = (0..33)
                    .map(|n| (format!("field{n}"), "public".into()))
                    .collect()
            }
            2 => {
                i.columns.insert("x;SELECT 1".into(), "public".into());
            }
            3 => {
                i.columns.insert("long".into(), "a".repeat(129));
            }
            _ => {
                i.columns.insert("x".repeat(64), "public".into());
            }
        }
        assert!(authorize(&i, &row()).is_err(), "case {change}");
    }
}

#[test]
fn invalid_fixed_entities_are_errors_not_field_denials() {
    let mut i = input("permit(principal,action,resource);");
    i.policy.schema["SOC"]["entityTypes"]["Analyst"] =
        json!({"shape":{"type":"Record","attributes":{"group":{"type":"String"}}}});
    assert!(authorize(&i, &row()).is_err());
}
