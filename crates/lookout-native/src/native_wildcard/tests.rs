use super::*;
use serde_json::json;

fn columns() -> serde_json::Value {
    json!([
        ["host_group", "String"],
        ["id", "Int64"],
        ["message", "String"],
        ["owner", "String"],
        ["src_ip", "String"],
        ["tier", "String"],
        ["ts", "DateTime64(6, 'UTC')"]
    ])
}
fn limits() -> serde_json::Value {
    json!([
        10000, 4194304, 1000000, 67108864, 67108864, 5, "throw", "throw", 2
    ])
}
#[test]
fn native_profile_requires_exact_types_and_bounded_read_limits() {
    assert!(Profile::decode(&columns().to_string(), &limits().to_string()).is_ok());
    for bad in [json!(0), json!(10001), json!("10000")] {
        let mut value = limits();
        value[0] = bad;
        assert!(Profile::decode(&columns().to_string(), &value.to_string()).is_err());
    }
    let mut value = limits();
    value[6] = json!("break");
    assert!(Profile::decode(&columns().to_string(), &value.to_string()).is_err());
    let mut value = columns();
    value[3][1] = json!("Nullable(String)");
    assert!(Profile::decode(&value.to_string(), &limits().to_string()).is_err());
    let mut value = columns();
    value[6][1] = json!("DateTime64(3, 'UTC')");
    assert!(Profile::decode(&value.to_string(), &limits().to_string()).is_err());
}
#[test]
fn guards_cover_the_actual_data_query_types_without_fdw_session_mutation() {
    let profile = Profile::decode(&columns().to_string(), &limits().to_string()).unwrap();
    let guard = profile.filters();
    let expression = guard["logs.events_ice_v"].as_str().unwrap();
    assert!(expression.contains("toTypeName(`owner`)"));
    assert!(expression.contains("toTypeName(`ts`)"));
    assert!(expression.contains("throwIf"));
    assert_eq!(guard.as_object().unwrap().len(), 1);
}
#[test]
fn exact_metadata_source_is_bound_to_original_operation() {
    let expected = crate::native_clickhouse::ExpectedAdoption {
        query_id: "operation-one",
        query: "ALTER ROW POLICY dmz ON logs.events_ice_v USING host_group='dmz'",
        command_user: "controller",
        target: crate::native_clickhouse::PolicyTarget::LogicalLogs,
        policy: "dmz",
        policy_id: "11111111-1111-1111-1111-111111111111",
        role: "team_dmz",
        select_filter: "host_group = 'dmz'",
    };
    let sql = metadata_source_sql(&expected).unwrap();
    assert!(sql.starts_with('(') && sql.ends_with(')'));
    assert!(sql.contains("query_id='operation-one'"));
    assert!(sql.contains("currentUser()"));
    assert!(sql.contains("max_rows_to_read"));
    assert!(sql.contains("system.columns"));
    assert!(!sql.contains("clickhouse_query"));
}
