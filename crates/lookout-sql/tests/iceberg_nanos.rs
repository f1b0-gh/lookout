// SPDX-License-Identifier: Apache-2.0
use lookout_sql::{Engine, Scope, compile};
use std::process::Command;

#[test]
#[ignore = "requires LOOKOUT_TEST_CLICKHOUSE and the partition_timestamptz_ns Iceberg fixture"]
fn pinned_v3_scope_selects_adjacent_nanoseconds_on_both_sides_of_the_epoch() {
    // Fixture from duckdb/duckdb-iceberg at d44753fc9291a666046e0122411af02d77dda072.
    let engine = std::env::var_os("LOOKOUT_TEST_CLICKHOUSE").unwrap();
    let fixture = std::env::var_os("LOOKOUT_TEST_ICEBERG_NS_ROOT").unwrap();
    let scope = Scope {
        host_group: "dmz".into(),
        tier: "cold".into(),
    };
    let query = compile(
        "SELECT event_id, ts FROM logs",
        &[scope],
        Engine::ClickHouseNanos,
    )
    .unwrap();
    let setup = "CREATE DATABASE logs;
        CREATE VIEW logs.events_ice_v SQL SECURITY INVOKER AS
        SELECT toString(id) AS event_id, CAST('dmz', 'Nullable(String)') AS host_group,
        CAST('cold', 'Nullable(String)') AS tier, toDateTime64(ts, 9, 'UTC') AS ts
        FROM icebergLocal('data/persistent/partition_timestamptz_ns');";
    let query = format!(
        "{setup} {} SETTINGS iceberg_snapshot_id=5711263758080417461 FORMAT TSV",
        query.sql
    );
    for (from, expected) in [
        (
            1791540000123456789_i64,
            "1\t2026-10-09 10:00:00.123456789\n",
        ),
        (1791540000123456790, "2\t2026-10-09 10:00:00.123456790\n"),
        (-1, "3\t1969-12-31 23:59:59.999999999\n"),
        (0, "4\t1970-01-01 00:00:00.000000000\n"),
    ] {
        let output = Command::new(&engine)
            .current_dir(&fixture)
            .args(["local", "--max_threads=1", "--multiquery"])
            .arg(format!("--param_scope_from_ns={from}"))
            .arg(format!("--param_scope_to_ns={}", from + 1))
            .args(["--query", &query])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }
}
