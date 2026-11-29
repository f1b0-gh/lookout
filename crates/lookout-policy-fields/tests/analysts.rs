use lo_pdp::compiler::FixedRequest;
use lookout_policy_fields::FieldDefinition;
use serde_json::json;
use std::collections::BTreeMap;

fn analyst(subject: &str, issuer: &str) -> FixedRequest {
    FixedRequest {
        principal: format!(
            "User::{}",
            json!(serde_json::to_string(&(issuer, subject)).unwrap())
        ),
        principal_attributes: json!({"issuer":issuer,"subject":subject}),
        action: "Action::\"read\"".into(),
        resource_type: "Item".into(),
    }
}
fn definition() -> FieldDefinition {
    serde_json::from_value(json!({
        "source":"permit(principal,action,resource) when {resource.classification == \"public\"}; permit(principal,action,resource) when {principal.issuer == \"https://issuer.example\" && principal.subject == \"alice\"};",
        "schema":{
            "":{"actions":{},"entityTypes":{"User":{"shape":{"type":"Record","attributes":{"issuer":{"type":"String"},"subject":{"type":"String"}}}}}},
            "SOC":{"entityTypes":{"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},
                "actions":{"ReadField":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}
        },
        "columns": BTreeMap::from([("event_id","public"),("message","sensitive")])
    })).unwrap()
}

#[test]
fn one_protected_definition_evaluates_each_authenticated_analyst() {
    let definition = definition();
    lo_pdp::cedar::Schema::from_json_value(definition.schema.clone()).unwrap();
    let original = definition.binding_digest().unwrap();
    let alice = definition
        .authorize(&analyst("alice", "https://issuer.example"))
        .unwrap();
    let bob = definition
        .authorize(&analyst("reviewer", "https://issuer.example"))
        .unwrap();
    let other_issuer = definition
        .authorize(&analyst("alice", "https://other.example"))
        .unwrap();
    assert!(alice.forbidden_columns().is_empty());
    assert_eq!(bob.forbidden_columns(), vec!["message"]);
    assert_eq!(other_issuer.forbidden_columns(), vec!["message"]);
    assert_ne!(
        alice.evidence()["input_sha256"],
        bob.evidence()["input_sha256"]
    );
    assert_eq!(definition.binding_digest().unwrap(), original);
    let mut changed = definition.clone();
    changed.columns.insert("message".into(), "public".into());
    assert_ne!(changed.binding_digest().unwrap(), original);
    let mut value = serde_json::to_value(&definition).unwrap();
    value["principal"] = "User::\"alice\"".into();
    assert!(serde_json::from_value::<FieldDefinition>(value).is_err());
}

#[test]
fn implicit_and_explicit_cedar_preserve_the_existing_definition_binding() {
    let implicit = definition();
    let mut document = serde_json::to_value(&implicit).unwrap();
    assert!(document.get("language").is_none());
    document["language"] = json!("cedar");
    let explicit: FieldDefinition = serde_json::from_value(document).unwrap();
    assert_eq!(
        implicit.binding_digest().unwrap(),
        explicit.binding_digest().unwrap()
    );
    assert_eq!(
        implicit
            .authorize(&analyst("alice", "https://issuer.example"))
            .unwrap()
            .explanation()["language"],
        "cedar"
    );
}
