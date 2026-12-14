use lo_pdp::compiler::FixedRequest;
use lookout_policy_fields::FieldDefinition;
use serde_json::{Value, json};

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
fn definition() -> Value {
    json!({
        "language":"dogwood",
        "source":"permit(principal, action, resource) when {resource.classification == \"public\"}; permit(principal, action, resource) when {principal.issuer == \"https://issuer.example\" && principal.subject == \"alice\"}; forbid(principal, action, resource) when {resource.name like \"secret_*\"};",
        "schema":"entity User { issuer: String, subject: String }; namespace SOC { entity Field { name: String, classification: String }; action ReadField appliesTo { principal: User, resource: Field, context: {} }; }",
        "columns":{"event_id":"public","message":"sensitive","secret_token":"public"}
    })
}

#[test]
fn native_dogwood_changes_field_visibility_for_authenticated_analysts() {
    let definition: FieldDefinition = serde_json::from_value(definition()).unwrap();
    let alice = definition
        .authorize(&analyst("alice", "https://issuer.example"))
        .unwrap();
    let bob = definition
        .authorize(&analyst("bob", "https://issuer.example"))
        .unwrap();
    let other = definition
        .authorize(&analyst("alice", "https://other.example"))
        .unwrap();
    assert_eq!(alice.forbidden_columns(), ["secret_token"]);
    assert_eq!(bob.forbidden_columns(), ["message", "secret_token"]);
    assert_eq!(other.forbidden_columns(), ["message", "secret_token"]);
    assert_eq!(alice.explanation()["language"], "dogwood");
    assert_ne!(
        alice.evidence()["input_sha256"],
        bob.evidence()["input_sha256"]
    );
}

#[test]
fn unknown_language_and_temporal_or_malformed_policies_fail_closed() {
    let mut unknown = definition();
    unknown["language"] = json!("unknown");
    assert!(serde_json::from_value::<FieldDefinition>(unknown).is_err());
    for source in [
        "permit(",
        "permit(principal, action, resource) when {context.untrusted};",
        "permit(principal, action, resource) when temporal { formerly within 1m SOC::Action::\"ReadField\"::check{callerPrincipal: principal} };",
    ] {
        let mut value = definition();
        value["source"] = json!(source);
        let definition: FieldDefinition = serde_json::from_value(value).unwrap();
        assert!(
            definition
                .authorize(&analyst("alice", "https://issuer.example"))
                .is_err(),
            "{source}"
        );
    }
}

#[test]
fn malformed_principal_and_catalogue_refuse_whole_profile() {
    let definition: FieldDefinition = serde_json::from_value(definition()).unwrap();
    let mut principal = analyst("alice", "https://issuer.example");
    principal.principal_attributes["subject"] = json!(false);
    assert!(definition.authorize(&principal).is_err());
    let mut altered = definition.clone();
    altered
        .columns
        .insert("x; SELECT 1".into(), "public".into());
    assert!(
        altered
            .authorize(&analyst("alice", "https://issuer.example"))
            .is_err()
    );
    altered = definition.clone();
    altered.columns.clear();
    assert!(
        altered
            .authorize(&analyst("alice", "https://issuer.example"))
            .is_err()
    );
    assert_ne!(
        definition.binding_digest().unwrap(),
        altered.binding_digest().unwrap()
    );
}

#[test]
fn dogwood_definition_binding_covers_language_source_schema_and_catalogue() {
    let document = definition();
    let original: FieldDefinition = serde_json::from_value(document.clone()).unwrap();
    let digest = original.binding_digest().unwrap();
    for pointer in ["/language", "/source", "/schema", "/columns/message"] {
        let mut altered = document.clone();
        *altered.pointer_mut(pointer).unwrap() = if pointer == "/language" {
            json!("cedar")
        } else {
            json!("changed")
        };
        let altered: FieldDefinition = serde_json::from_value(altered).unwrap();
        assert_ne!(altered.binding_digest().unwrap(), digest, "{pointer}");
    }
}

#[test]
fn valid_temporal_dogwood_is_refused_without_a_history_owner() {
    use lo_pdp::dogwood::{Policy, PolicySchema, ServiceSchema};
    let mut value = definition();
    value["source"] = json!(
        "permit(principal, action, resource); forbid(principal, action, resource) when temporal { formerly within 1m SOC::Action::\"ReadField\"::check{callerPrincipal: principal} };"
    );
    let definition: FieldDefinition = serde_json::from_value(value).unwrap();
    let schema = PolicySchema::from_cedarschema_str(definition.schema.as_str().unwrap()).unwrap();
    let service = ServiceSchema::builder()
        .event_schema_str("decision event <A>::check { ...inputs(A), callerPrincipal: principalType(A), callerResource: resourceType(A), }")
        .build().unwrap();
    let native = Policy::compile(&definition.source, &service, &schema).unwrap();
    assert!(native.lowered().temporal_fields().next().is_some());
    let error = definition
        .authorize(&analyst("alice", "https://issuer.example"))
        .unwrap_err();
    assert_eq!(
        error,
        "Dogwood field policy requires unavailable history or provider authority"
    );
}
