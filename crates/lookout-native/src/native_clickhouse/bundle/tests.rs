use super::*;
use serde_json::json;

fn cold_inventory() -> Vec<(i32, String)> {
    [
        "service", "view", "policy", "terminal", "physical", "catalog", "reader",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, value)| (i as i32, value.to_owned()))
    .collect()
}

#[test]
fn cold_inventory_requires_each_native_section_once_in_any_order() {
    let mut rows = cold_inventory();
    rows.rotate_left(4);
    assert_eq!(
        cold_documents(rows).unwrap(),
        [
            "service", "view", "policy", "terminal", "physical", "catalog", "reader"
        ]
    );
    for tag in 0..7 {
        let mut missing = cold_inventory();
        missing.remove(tag);
        assert!(cold_documents(missing).is_err());
        let mut duplicate = cold_inventory();
        duplicate.push(duplicate[tag].clone());
        assert!(cold_documents(duplicate).is_err());
        let mut substituted = cold_inventory();
        substituted[tag] = substituted[(tag + 1) % 7].clone();
        assert!(cold_documents(substituted).is_err());
    }
    for tag in [-1, 7, i32::MAX] {
        let mut rows = cold_inventory();
        rows[0].0 = tag;
        assert!(cold_documents(rows).is_err());
    }
}

#[test]
fn cold_inventory_shares_one_total_budget_for_metadata_and_graph() {
    let mut rows = cold_inventory();
    rows[4].1 = "x".repeat(65536);
    assert!(cold_documents(rows).is_err());
    let rows = cold_inventory()
        .into_iter()
        .map(|(tag, _)| (tag, "x".repeat(10000)))
        .collect();
    assert!(cold_documents(rows).is_err());
}

fn documents() -> Vec<(i32, String)> {
    vec![
        (
            0,
            json!(["service", "host", "version", "team_dmz", "logs", 1, "{}"]).to_string(),
        ),
        (
            1,
            json!(["table", "MergeTree", "CREATE TABLE logs.events_ice_v"]).to_string(),
        ),
        (
            2,
            json!([
                "cap",
                "policy",
                "logs",
                "events_ice_v",
                "true",
                0,
                0,
                ["team_dmz"],
                []
            ])
            .to_string(),
        ),
        (
            3,
            json!([
                "attempt",
                "ALTER ROW POLICY cap",
                "default",
                "QueryFinish",
                0
            ])
            .to_string(),
        ),
    ]
}

#[test]
fn tagged_snapshot_retains_every_value_independently_of_row_order() {
    let mut rows = documents();
    let values: Vec<serde_json::Value> = rows
        .iter()
        .map(|(_, value)| serde_json::from_str(value).unwrap())
        .collect();
    let original: Snapshot =
        serde_json::from_value(json!([values[0], [values[1]], [values[2]], [values[3]]])).unwrap();
    rows.rotate_left(2);
    let actual = Snapshot::from_documents(rows).unwrap();
    assert!(actual == original);
}

#[test]
fn tagged_snapshot_refuses_missing_duplicate_or_unknown_inventory() {
    for tag in 0..4 {
        let mut missing = documents();
        missing.remove(tag);
        assert!(Snapshot::from_documents(missing).is_err());
        let mut duplicate = documents();
        duplicate.push(duplicate[tag].clone());
        assert!(Snapshot::from_documents(duplicate).is_err());
        // Duplicate plus omission must not pass a four-row length check.
        let mut substituted = documents();
        substituted[tag] = substituted[(tag + 1) % 4].clone();
        assert!(Snapshot::from_documents(substituted).is_err());
    }
    for tag in [-1, 4, i32::MAX] {
        let mut unknown = documents();
        unknown[0].0 = tag;
        assert!(Snapshot::from_documents(unknown).is_err());
    }
}

#[test]
fn tagged_snapshot_refuses_malformed_and_over_budget_documents() {
    for invalid in ["null", "{}", "[]", "[1]", "not-json"] {
        for tag in 0..4 {
            let mut rows = documents();
            rows[tag].1 = invalid.to_owned();
            assert!(Snapshot::from_documents(rows).is_err());
        }
    }
    let mut rows = documents();
    rows[3].1 = json!(["attempt", "x".repeat(65536), "default", "QueryFinish", 0]).to_string();
    assert!(Snapshot::from_documents(rows).is_err());
    let mut rows = documents();
    // Each row is individually below the budget; the total must also be bounded.
    rows[1].1 = json!(["table", "MergeTree", "x".repeat(33000)]).to_string();
    rows[3].1 = json!(["attempt", "x".repeat(33000), "default", "QueryFinish", 0]).to_string();
    assert!(Snapshot::from_documents(rows).is_err());
}
