//! Native component qualification; fixture identities are not OIDC/GNAP proof.
#[allow(dead_code)]
#[path = "../../lookout-policy-sql/tests/support/mod.rs"]
mod support;
use lookout_native::{native_clickhouse, native_policy_schema, native_postgres};
use lookout_policy_sql::managed::ManagedSqlPolicy;
use lookout_sql::{ColumnAccess, Engine, Scope};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime},
};
use support::*;
use tokio_postgres::{
    NoTls,
    types::{ToSql, Type},
};

#[tokio::test]
#[ignore = "requires the isolated PostgreSQL/Antalya extension fixture"]
async fn native_extension_read_preserves_policy_and_refuses_source_drift() {
    let url = std::env::var("LOOKOUT_NATIVE_TEST_DATABASE_URL").expect("owned native fixture URL");
    let config: tokio_postgres::Config = url.parse().unwrap();
    assert_eq!(config.get_dbname(), Some("lookout_native_test"));
    assert_eq!(config.get_user(), Some("soc_api"));
    let (mut client, connection) = config.connect(NoTls).await.unwrap();
    let driver = tokio::spawn(async move {
        connection.await.unwrap();
    });
    let tx = client.transaction().await.unwrap();
    // Omitting the restricted read setup must not produce accepted metadata.
    assert!(
        native_postgres::observe(&tx, "soc_api", "team_dmz")
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    let tx = client.transaction().await.unwrap();
    tx.batch_execute("SET TRANSACTION READ ONLY; SET LOCAL ROLE team_dmz; SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL plan_cache_mode=force_custom_plan; SET LOCAL TIME ZONE 'UTC'").await.unwrap();
    let pg = native_postgres::observe(&tx, "soc_api", "team_dmz")
        .await
        .unwrap();
    assert!(
        native_postgres::observe(&tx, "soc_api", "team_core")
            .await
            .is_err()
    );
    let remote = native_clickhouse::observe(&tx, &pg, "team_dmz")
        .await
        .unwrap();
    let table = native_clickhouse::observe_table(&tx, &pg, &remote)
        .await
        .unwrap();

    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    install(&store, &clock, "source", SOURCE).await;
    let selected = compiler(&store)
        .prepare(&request(), deadline())
        .await
        .unwrap();
    let policy = ManagedSqlPolicy::new(selected, &mapping()).unwrap();
    for layer in policy.selection().layers() {
        layer.program().prove_total_under_schema().unwrap();
    }
    let scopes = [Scope {
        host_group: "dmz".into(),
        tier: "hot".into(),
    }];
    let available = [
        "id",
        "ts",
        "host_group",
        "tier",
        "owner",
        "src_ip",
        "message",
    ]
    .map(String::from)
    .to_vec();
    let native = ColumnAccess {
        allowed: available.clone(),
        available,
    };
    let compiled = lookout_sql::policy::compile_managed(
        "SELECT id,owner,message FROM logs ORDER BY id LIMIT 5",
        &scopes,
        Engine::Postgres,
        &native,
        &[],
        &policy,
    )
    .unwrap();
    let columns = policy
        .plan(lookout_policy_sql::Dialect::Postgres)
        .required_fields
        .iter()
        .map(|field| (field.column.clone(), field.required))
        .collect::<BTreeMap<_, _>>();
    let schema = native_policy_schema::qualify_compiled(&tx, "team_dmz", &columns, true)
        .await
        .unwrap();
    assert!(
        schema["setting_verified_before_admission"]
            .as_bool()
            .unwrap()
    );
    // Match the fixed fixture's event window, independently of the policy clock.
    let from = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_773_600);
    let to = from + Duration::from_secs(60);
    let parameters = [
        (&from as &(dyn ToSql + Sync), Type::TIMESTAMPTZ),
        (&to as &(dyn ToSql + Sync), Type::TIMESTAMPTZ),
    ];
    let statement = format!(
        "SELECT row_to_json(result) FROM ({}) AS result",
        compiled.query.sql
    );
    let plan: Value = tx
        .query_typed_one(
            &format!("EXPLAIN (VERBOSE,FORMAT JSON) {statement}"),
            &parameters,
        )
        .await
        .unwrap()
        .get(0);
    let remote_sql = lookout_query::search_plan::validate_compiled(
        &plan,
        true,
        &scopes,
        "2026-11-27 10:00:00",
        "2026-11-27 10:01:00",
        policy.selection().layers()[0].program(),
        policy.mapping(),
        &columns.keys().cloned().collect::<BTreeSet<_>>(),
    )
    .unwrap();
    // Independently prove every required layer against the actual remote SQL.
    for sql in &remote_sql {
        lookout_sql::validate_remote_with_managed_policy_under_schema(
            sql,
            &scopes,
            "2026-11-27 10:00:00",
            "2026-11-27 10:01:00",
            &policy,
            &columns.keys().cloned().collect(),
        )
        .unwrap();
    }
    let result = tx.query_typed(&statement, &parameters).await.unwrap();
    let rows: Vec<Value> = result.iter().map(|r| r.get(0)).collect();
    assert_eq!(
        rows,
        vec![serde_json::json!({"id":1,"owner":"alice","message":"powershell.exe"})]
    );
    let mut receipt = serde_json::json!({"postgres":pg,"remote":remote,"table":table,"schema":schema,"plan":plan,"rows":rows,
        "qualification":"component fixture; enrollment/process/snapshot and end-to-end caller authority are separate requirements"});
    let output = std::env::var("LOOKOUT_NATIVE_TEST_RECEIPT").unwrap();
    assert!(output.starts_with("/tmp/lookout/"));
    let container = std::env::var("ANTALYA_TEST_CONTAINER").unwrap();
    assert!(container.starts_with("antalya-rs-"));
    let changed = tokio::process::Command::new("/usr/bin/docker")
        .args([
            "--host",
            "unix:///run/docker.sock",
            "exec",
            &container,
            "clickhouse-client",
            "--query",
            "ALTER TABLE logs.events_ice_v MODIFY COLUMN owner Nullable(String)",
        ])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(changed.status.success(), "fixture schema change failed");
    let drift = tx.query_typed(&statement, &parameters).await.unwrap_err();
    let detail = drift
        .as_db_error()
        .expect("native execution error through FDW");
    assert!(
        detail.message().contains("SOC_NATIVE_POLICY_TYPE"),
        "unexpected native refusal: {detail}"
    );
    receipt["native_type_change_after_planning_refused"] = true.into();
    std::fs::write(output, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    tx.rollback().await.unwrap();
    // Native privilege changes must be observed on a new read, not interpreted
    // as a successfully completed empty query.
    let admin_url = std::env::var("LOOKOUT_NATIVE_TEST_ADMIN_URL").unwrap();
    let (admin, admin_connection) = tokio_postgres::connect(&admin_url, NoTls).await.unwrap();
    let admin_driver = tokio::spawn(async move {
        admin_connection.await.unwrap();
    });
    admin
        .batch_execute("REVOKE SELECT ON logs.events_ice_v FROM team_dmz")
        .await
        .unwrap();
    let tx = client.transaction().await.unwrap();
    tx.batch_execute("SET TRANSACTION READ ONLY; SET LOCAL ROLE team_dmz")
        .await
        .unwrap();
    let denied = tx.query_typed(&statement, &parameters).await.unwrap_err();
    assert_eq!(
        denied.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    tx.rollback().await.unwrap();
    drop(admin);
    admin_driver.await.unwrap();
    drop(client);
    driver.await.unwrap();
    store.close().await.unwrap();
}
