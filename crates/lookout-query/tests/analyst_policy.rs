#[path = "../../lookout-policy-sql/tests/support/mod.rs"]
#[allow(dead_code)]
mod support;
use lo_pdp_sdk::{
    CompilerMapping, CompilerRequest, DeploymentContract, ManagedCompiler, ManagedDeployment,
};
use lookout_policy_fields::FieldDefinition;
use lookout_policy_sql::coverage::Coverage;
use lookout_policy_sql::managed::ManagedSqlPolicy;
use lookout_query::managed_policy::ManagedQueryPolicy;
use serde_json::json;
use support::*;

#[tokio::test]
async fn complete_historical_row_scope_survives_withdrawal_without_restoring_authority() {
    let fields: FieldDefinition = serde_json::from_value(json!({
        "source":"permit(principal,action,resource) when {resource.classification == \"public\"};",
        "schema":{
            "":{"actions":{},"entityTypes":{"User":{"shape":{"type":"Record","attributes":{}}}}},
            "SOC":{"entityTypes":{"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},
                "actions":{"ReadField":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}
        },
        "columns":{"owner":"public","src_ip":"public","message":"public","host_group":"public","tier":"public","ts":"public"}
    })).unwrap();
    let mut mapping_document = mapping_value();
    mapping_document["host_binding"]["version"] = 2.into();
    mapping_document["host_binding"]["field_policy_digest"] =
        fields.binding_digest().unwrap().into();
    let mapping =
        CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_document).unwrap())
            .unwrap();
    let (store, clock) = fixture().await;
    let mut owner = install_contract(
        &store,
        &clock,
        contract_with_mapping("owner", &mapping),
        OWNER,
    )
    .await;
    let _source = install_contract(
        &store,
        &clock,
        contract_with_mapping("source", &mapping),
        SOURCE,
    )
    .await;
    let compiler = ManagedCompiler::new(
        store.clone(),
        vec![
            contract_with_mapping("owner", &mapping),
            contract_with_mapping("source", &mapping),
        ],
        CompilerMapping::from_host_document(mapping.host_document()).unwrap(),
        "soc-api",
    )
    .unwrap();
    let selected = std::sync::Arc::new(compiler.prepare(&request(), deadline()).await.unwrap());
    let expected = selected.layers().iter().map(|layer| json!({
        "policy_id":layer.policy_id(), "contract_digest":layer.contract_digest(),
        "activation_revision":layer.activation_revision(), "policy_revision":layer.policy_revision(),
        "program":layer.program()
    })).collect::<Vec<_>>();
    assert_eq!(expected.len(), 2);
    let policy = ManagedQueryPolicy::new_for(
        ManagedSqlPolicy::from_shared(selected.clone(), &mapping).unwrap(),
        &fields,
    )
    .unwrap();
    let historical = policy.retained_inputs().clone();
    assert_eq!(historical["row_scope"]["version"], 1);
    assert!(
        historical["row_scope"]["request"] == json!(selected.request()),
        "historical fixed request changed"
    );
    assert!(
        historical["row_scope"]["layers"] == json!(expected),
        "historical scope omitted or changed a mandatory layer"
    );
    // The captured program must contain the forbid as well as both permits.
    assert!(
        expected[0]["program"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["effect"] == "forbid")
    );
    drop(policy.fence(deadline()).await.unwrap());
    let scopes = [lookout_sql::Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    assert!(matches!(
        policy
            .retained_access(
                &historical,
                "SELECT count(*) FROM logs",
                &scopes,
                deadline()
            )
            .await
            .unwrap(),
        Coverage::Covered { .. }
    ));
    for pointer in [
        "/row_scope/version",
        "/row_scope/layers/0/program",
        "/row_scope/layers/0/policy_revision/digest",
        "/mapping_digest",
        "/mapping/host_binding/semantics",
        "/field_policy_digest",
    ] {
        let mut corrupt = historical.clone();
        *corrupt.pointer_mut(pointer).unwrap() = json!("invalid");
        assert!(
            policy
                .retained_access(
                    &corrupt,
                    "SELECT owner FROM logs LIMIT 5",
                    &scopes,
                    deadline()
                )
                .await
                .is_err(),
            "accepted corrupt history at {pointer}"
        );
    }
    owner
        .activate(&caller("activator"), 1, "withdraw", None, 150, deadline())
        .await
        .unwrap();
    assert!(
        policy.fence(deadline()).await.is_err(),
        "historical capture revived withdrawn authority"
    );
    assert!(
        policy
            .retained_access(
                &historical,
                "SELECT owner FROM logs LIMIT 5",
                &scopes,
                deadline()
            )
            .await
            .is_err(),
        "comparison revived withdrawn authority"
    );
    assert!(
        policy.retained_inputs() == &historical,
        "withdrawal mutated history"
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn configured_field_definition_follows_the_original_selection_identity() {
    check_field_definition("cedar").await;
}

#[tokio::test]
async fn dogwood_fields_compose_with_cedar_rows_and_retained_access() {
    check_field_definition("dogwood").await;
}

async fn check_field_definition(language: &str) {
    let mut fields: FieldDefinition = serde_json::from_value(json!({
        "source":"permit(principal,action,resource) when {resource.classification == \"public\" || principal.subject == \"alice\"};",
        "schema":{
            "":{"actions":{},"entityTypes":{"User":{"shape":{"type":"Record","attributes":{"subject":{"type":"String"}}}}}},
            "SOC":{"entityTypes":{"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},
                "actions":{"ReadField":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}
        },
        "columns":{"owner":"public","src_ip":"public","message":"sensitive","host_group":"public","tier":"public","ts":"public"}
    })).unwrap();
    let mut mapping_document = mapping_value();
    if language == "dogwood" {
        fields = serde_json::from_value(json!({
            "language":"dogwood",
            "source":fields.source,
            "schema":"entity User { subject: String }; namespace SOC { entity Field { name: String, classification: String }; action ReadField appliesTo {principal: User, resource: Field, context: {}}; }",
            "columns":fields.columns
        })).unwrap();
    }
    let schema = SCHEMA.replace("entity User;", "entity User { subject: String };");
    mapping_document["schema"] = schema.clone().into();
    mapping_document["host_binding"]["version"] = 2.into();
    mapping_document["host_binding"]["field_policy_digest"] =
        fields.binding_digest().unwrap().into();
    let mapping =
        CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_document).unwrap())
            .unwrap();
    let (store, clock) = fixture().await;
    let mut contract_document = definition("owner", &mapping);
    contract_document["template"]["policy"]["schema"] = schema.clone().into();
    let contract_document = serde_json::to_vec(&contract_document).unwrap();
    let mut manager = ManagedDeployment::new(
        store.clone(),
        DeploymentContract::from_document(&contract_document).unwrap(),
        clock,
    )
    .unwrap();
    manager.provision("init", 150, deadline()).await.unwrap();
    let document = serde_json::to_vec(&json!({"version":1,"expires_at":200,"policy":{
        "kind":"cedar","schema":schema,"source":"permit(principal,action,resource) when { resource.owner == principal.subject || principal.subject == \"reviewer\" };"
    }})).unwrap();
    let published = manager
        .publish(
            &caller("editor"),
            None,
            "initial",
            &document,
            150,
            deadline(),
        )
        .await
        .unwrap();
    manager
        .activate(
            &caller("activator"),
            0,
            "activate",
            Some(reference(&published)),
            150,
            deadline(),
        )
        .await
        .unwrap();
    let compiler = ManagedCompiler::new(
        store.clone(),
        vec![DeploymentContract::from_document(&contract_document).unwrap()],
        CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_document).unwrap())
            .unwrap(),
        "soc-api",
    )
    .unwrap();
    let mut alice_history = None;
    for (subject, forbidden) in [
        ("alice", vec![]),
        ("reviewer", vec!["message".to_owned()]),
        ("eve", vec!["message".to_owned()]),
    ] {
        let mut actor = fixed();
        let principal = format!("User::{}", json!(subject));
        actor.principal = principal.clone();
        actor.principal_attributes = json!({"subject":subject});
        let request = CompilerRequest::from_authenticated_host(actor, 100, 180).unwrap();
        let selected = std::sync::Arc::new(compiler.prepare(&request, deadline()).await.unwrap());
        let policy = ManagedQueryPolicy::new_for(
            ManagedSqlPolicy::from_shared(selected.clone(), &mapping).unwrap(),
            &fields,
        )
        .unwrap();
        assert_eq!(policy.explanation()["field_policy"]["language"], language);
        assert_eq!(policy.request().principal, principal);
        assert_eq!(policy.requirements().forbidden_columns, forbidden);
        let available = fields.columns.keys().cloned().collect::<Vec<_>>();
        let native = lookout_sql::ColumnAccess {
            allowed: available.clone(),
            available: available.clone(),
        };
        let scopes = [lookout_sql::Scope {
            host_group: "dmz".into(),
            tier: "hot".into(),
        }];
        if subject == "alice" {
            alice_history = Some(policy.retained_inputs().clone());
        }
        let historical = alice_history.as_ref().unwrap();
        let coverage = policy
            .retained_access(historical, "SELECT count(*) FROM logs", &scopes, deadline())
            .await
            .unwrap();
        assert_eq!(
            matches!(coverage, Coverage::Covered { .. }),
            subject != "eve"
        );
        let wildcard_coverage = policy
            .retained_access(
                historical,
                "SELECT owner FROM logs WHERE wc_match(src_ip, '10.*')",
                &scopes,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(
            matches!(wildcard_coverage, Coverage::Covered { .. }),
            subject != "eve"
        );
        if subject != "alice" {
            for sql in [
                "SELECT * FROM logs LIMIT 5",
                "SELECT l.* FROM logs l LIMIT 5",
                "SELECT message AS content FROM logs LIMIT 5",
                "SELECT count(*) FROM logs WHERE message = 'secret'",
                "SELECT owner FROM logs WHERE wc_match(message, '*secret*')",
            ] {
                assert!(
                    policy
                        .retained_access(historical, sql, &scopes, deadline())
                        .await
                        .is_err(),
                    "historical fields bypassed current dependency checks"
                );
            }
        }
        let result = policy.compile(
            "SELECT message FROM logs LIMIT 5",
            &scopes,
            lookout_sql::Engine::Postgres,
            &native,
        );
        assert_eq!(result.is_ok(), subject == "alice", "{result:?}");
        if subject == "reviewer" {
            assert!(
                policy
                    .compile(
                        "SELECT owner FROM logs WHERE message = 'secret' LIMIT 5",
                        &scopes,
                        lookout_sql::Engine::Postgres,
                        &native
                    )
                    .is_err()
            );
        }
        assert_eq!(
            policy.retained_inputs()["field_policy_format"],
            "definition-v2"
        );
        assert_eq!(
            policy.retained_inputs()["field_policy_digest"],
            fields.binding_digest().unwrap()
        );
        policy.check_field_inventory(&available).unwrap();
        assert!(
            policy
                .check_field_inventory(&["owner".into(), "src_ip".into()])
                .is_err()
        );
        let mut changed = fields.clone();
        changed.columns.insert("message".into(), "public".into());
        assert!(
            ManagedQueryPolicy::new_for(
                ManagedSqlPolicy::from_shared(selected, &mapping).unwrap(),
                &changed
            )
            .is_err()
        );
    }
    store.close().await.unwrap();
}

#[tokio::test]
async fn new_dogwood_deployment_reads_old_cedar_public_results_under_current_authority() {
    let mut historical: Option<serde_json::Value> = None;
    let scopes = [lookout_sql::Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    for language in ["cedar", "dogwood"] {
        let mut value = json!({
            "source":"permit(principal,action,resource) when {resource.classification == \"public\"};",
            "schema":{
                "":{"actions":{},"entityTypes":{"User":{}}},
                "SOC":{"entityTypes":{"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},
                    "actions":{"ReadField":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}
            },
            "columns":{"owner":"public","src_ip":"public","message":"sensitive","host_group":"public","tier":"public","ts":"public"}
        });
        if language == "dogwood" {
            value["language"] = json!("dogwood");
            value["schema"] = json!(
                "entity User; namespace SOC { entity Field { name: String, classification: String }; action ReadField appliesTo {principal: User, resource: Field, context: {}}; }"
            );
            value["source"] = json!(
                "permit(principal,action,resource) when {resource.classification == \"public\" || principal == User::\"alice\"};"
            );
        }
        let fields: FieldDefinition = serde_json::from_value(value).unwrap();
        let mut mapping_document = mapping_value();
        mapping_document["host_binding"]["version"] = json!(2);
        mapping_document["host_binding"]["field_policy_digest"] =
            json!(fields.binding_digest().unwrap());
        let mapping =
            CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_document).unwrap())
                .unwrap();
        // A separate protected store is provisioned for each deployment. The
        // predecessor is closed before the next store/selection exists.
        let (store, clock) = fixture().await;
        let mut owner = install_contract(
            &store,
            &clock,
            contract_with_mapping("owner", &mapping),
            OWNER,
        )
        .await;
        let compiler = ManagedCompiler::new(
            store.clone(),
            vec![contract_with_mapping("owner", &mapping)],
            CompilerMapping::from_host_document(mapping.host_document()).unwrap(),
            "soc-api",
        )
        .unwrap();
        let selected = std::sync::Arc::new(compiler.prepare(&request(), deadline()).await.unwrap());
        let policy = ManagedQueryPolicy::new_for(
            ManagedSqlPolicy::from_shared(selected, &mapping).unwrap(),
            &fields,
        )
        .unwrap();
        if let Some(previous) = &historical {
            assert_ne!(
                policy.retained_inputs()["mapping_digest"],
                previous["mapping_digest"]
            );
            assert!(policy.requirements().forbidden_columns.is_empty());
            for sql in [
                "SELECT owner FROM logs LIMIT 5",
                "SELECT * FROM logs LIMIT 5",
            ] {
                assert!(matches!(
                    policy
                        .retained_access(previous, sql, &scopes, deadline())
                        .await
                        .unwrap(),
                    Coverage::Covered { .. }
                ));
            }
            // New rights cannot turn a query forbidden in the original field
            // profile into historical evidence of that query's execution.
            assert!(
                policy
                    .retained_access(
                        previous,
                        "SELECT message FROM logs LIMIT 5",
                        &scopes,
                        deadline()
                    )
                    .await
                    .is_err()
            );
            owner
                .activate(
                    &caller("activator"),
                    1,
                    "withdraw-new-deployment",
                    None,
                    150,
                    deadline(),
                )
                .await
                .unwrap();
            assert!(
                policy
                    .retained_access(
                        previous,
                        "SELECT owner FROM logs LIMIT 5",
                        &scopes,
                        deadline()
                    )
                    .await
                    .is_err()
            );
        } else {
            assert_eq!(policy.requirements().forbidden_columns, ["message"]);
            historical = Some(policy.retained_inputs().clone());
        }
        store.close().await.unwrap();
    }
}
