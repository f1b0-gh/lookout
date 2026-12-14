"""Qualify a fixed customer-authorized 15-minute alert count on disposable databases."""
from datetime import datetime, timedelta, timezone
import json
import secrets
import time
import uuid

from source import END, FEDERATED_TENANTS, SCAN_BUDGET, START, TRANSPORT_SETTINGS, check

# This scope is fixed in the fixture's export contract. Each deployment has its own
# source, released objects, reader, and database credentials.
NATIVE_FILTER = (f"host_group='dmz' AND tier='hot' AND rule='rule-42' "
                 f"AND ts >= toDateTime64('{START}',6,'UTC') "
                 f"AND ts < toDateTime64('{END}',6,'UTC')")
STATE = "released.rule_counts_state"
INSERT_VIEW = "released.accumulate_rule_counts"
READ_VIEW = "released.rule_counts_15m"
NATIVE_READ = (f"SELECT rule, count, formatDateTime(bucket,'%FT%TZ','UTC') AS window_start, "
               f"formatDateTime(bucket + INTERVAL 15 MINUTE,'%FT%TZ','UTC') AS window_end "
               f"FROM {READ_VIEW} ORDER BY bucket, rule FORMAT JSONEachRow")


def install_native_summary(customer):
    # Install the insert trigger before the first source insert. A migration over
    # existing data would require a coordinated backfill and cutover.
    customer.credentials["summary_reader"] = secrets.token_hex(32)
    customer.native(f"""CREATE DATABASE released;
        CREATE TABLE {STATE} (rule String, bucket DateTime('UTC'), occurrences AggregateFunction(uniqExact,Int64))
            ENGINE=AggregatingMergeTree ORDER BY (rule,bucket);
        CREATE MATERIALIZED VIEW {INSERT_VIEW} TO {STATE} AS
            SELECT rule, toStartOfInterval(ts, INTERVAL 15 MINUTE, 'UTC') AS bucket,
                   uniqExactState(alert_id) AS occurrences
            FROM logs.alerts WHERE {NATIVE_FILTER} GROUP BY rule,bucket;
        CREATE USER summary_definer HOST NONE;
        GRANT SELECT ON {STATE} TO summary_definer;
        CREATE VIEW {READ_VIEW} DEFINER = summary_definer SQL SECURITY DEFINER AS
            SELECT rule,bucket,uniqExactMerge(occurrences) AS count FROM {STATE} GROUP BY rule,bucket;
        CREATE USER summary_reader IDENTIFIED WITH sha256_password BY '{customer.credentials["summary_reader"]}'
            SETTINGS {SCAN_BUDGET}, {TRANSPORT_SETTINGS};
        GRANT SELECT ON {READ_VIEW} TO summary_reader;""")


def provision_summary_reader(customer):
    secret = customer.credentials["summary_reader"]
    customer.postgres("postgres", f"""CREATE SCHEMA antalya_release;
        CREATE FOREIGN TABLE antalya_release.rule_counts_15m (rule text, bucket timestamptz, count bigint)
            SERVER customer OPTIONS (database 'released', table_name 'rule_counts_15m');
        CREATE ROLE summary_reader LOGIN PASSWORD '{secret}';
        CREATE USER MAPPING FOR summary_reader SERVER customer OPTIONS (user 'summary_reader',password '{secret}');
        GRANT USAGE ON SCHEMA antalya_release TO summary_reader;
        GRANT USAGE ON FOREIGN SERVER customer TO summary_reader;
        GRANT SELECT ON antalya_release.rule_counts_15m TO summary_reader;""")


def _native_read(customer):
    query_id = str(uuid.uuid4())
    result = customer.native_as("summary_reader", NATIVE_READ, query_id=query_id)
    rows = [json.loads(line) for line in result.splitlines()]
    for row in rows:
        row["count"] = int(row["count"])
    customer.native("SYSTEM FLUSH LOGS")
    receipt = json.loads(customer.native(f"""SELECT query_id,query,user,read_rows,read_bytes,
        result_rows,result_bytes,query_duration_ms FROM system.query_log
        WHERE type='QueryFinish' AND query_id='{query_id}' AND user='summary_reader' FORMAT JSON"""))["data"]
    check(len(receipt) == 1 and receipt[0]["query"].strip() == NATIVE_READ,
          "Native summary read lacked a matching restricted reader completion")
    return rows, receipt[0]


def read_native_summary(sources, tenant):
    customer = sources.customers[tenant]
    sql = "SELECT rule, bucket, count FROM antalya_release.rule_counts_15m"
    plan = json.loads(customer.postgres("summary_reader", "EXPLAIN (VERBOSE, FORMAT JSON) " + sql))
    node = plan[0]["Plan"]
    remote = node["Remote SQL"]
    check(node["Node Type"] == "Foreign Scan" and node.get("Operation") == "Select"
          and not any(k in node for k in ("Plans", "Filter", "One-Time Filter"))
          and remote == f"SELECT rule, bucket, count FROM {READ_VIEW}",
          "Unexpected route for the approved native projection: " + remote)
    started = time.monotonic()
    result = customer.postgres("summary_reader", sql)
    customer.record("native-materialization-read", "summary_reader", READ_VIEW, plan, remote,
                    time.monotonic() - started)
    rows = []
    for line in result.splitlines():
        rule, bucket, count = line.split("|")
        start = datetime.fromisoformat(bucket).astimezone(timezone.utc)
        end = start + timedelta(minutes=15)
        rows.append(dict(rule=rule, count=int(count), window_start=start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                         window_end=end.strftime("%Y-%m-%dT%H:%M:%SZ")))
    return rows


def qualify_materializations(sources, tenant):
    """Exercise once per new tenant fixture. The source is seeded before entry."""
    check(tenant in FEDERATED_TENANTS, "Only the three-tenant fixture provisions the native summary")
    customer = sources.customers[tenant]
    ddl = {name: customer.native(f"SHOW CREATE TABLE {name} FORMAT TSVRaw")
           for name in (STATE, INSERT_VIEW, READ_VIEW)}
    denied = []
    for relation in ("logs.alerts", "logs.events_ice_v", STATE):
        result = customer.native_as("summary_reader", f"SELECT * FROM {relation} LIMIT 1", required=False)
        check(result.returncode != 0 and "ACCESS_DENIED" in result.stderr,
              "Native summary reader could read undelegated data or returned an unrelated failure")
        denied.append(relation)
    for relation in ("logs.alerts", "logs.events_ice_v", "released.rule_counts"):
        result = customer.postgres("summary_reader", f"SELECT * FROM {relation}", required=False)
        check(result.returncode != 0 and "permission denied" in result.stderr,
              "PostgreSQL native summary reader could read outside the projection")
    stages = []
    cached = None
    for stage, alert, expected, total in (
        ("initial", None, 1, 7),
        ("replay", "(1,2,'2026-11-28 09:01:00','dmz','hot','rule-42')", 1, 8),
        ("late arrival", "(2,1,'2026-11-28 09:03:00','dmz','hot','rule-42')", 2, 9),
        ("late arrival replay", "(2,1,'2026-11-28 09:03:00','dmz','hot','rule-42')", 2, 10),
    ):
        if alert:
            customer.native(f"INSERT INTO logs.alerts VALUES {alert}")
        input_rows = int(customer.native("SELECT count() FROM logs.alerts"))
        check(input_rows == total, "The fixture did not append the intended input")
        direct, receipt = _native_read(customer)
        native = read_native_summary(sources, tenant)
        native_pg_receipt = customer.records[-1]
        before_refresh = None
        if cached is not None:
            before_refresh = int(customer.postgres("exporter", "SELECT count FROM released.rule_counts"))
            check(before_refresh == cached, "PostgreSQL's stored view changed before refresh")
        postgres = sources.summary(tenant)
        expected_rows = [dict(rule="rule-42", count=expected, window_start="2026-11-28T09:00:00Z",
                              window_end="2026-11-28T09:15:00Z")]
        check(postgres == native == direct == expected_rows, "Summaries disagree with the scoped distinct alert IDs")
        stages.append(dict(stage=stage, input_rows=input_rows, pg_count_before_refresh=before_refresh,
                           postgres=postgres, native=native, pg_refresh=customer.records[-1],
                           native_direct_read=receipt, native_via_postgres=native_pg_receipt))
        cached = expected
    report = dict(tenant=tenant, logical_projection="customer-issued rule-42 distinct alerts per 15-minute UTC window",
                  postgres_relation="released.rule_counts", native_input="logs.alerts", native_objects=ddl,
                  pg_view_definition=customer.postgres("exporter", "SELECT pg_get_viewdef('released.rule_counts',true)"),
                  native_reader_denials=denied, pg_native_foreign_table="antalya_release.rule_counts_15m", source_grain="immutable rule, scope and bucket per alert ID",
                  policy={"rule": "rule-42", "host_group": "dmz", "tier": "hot",
                          "from_inclusive": START + "Z", "to_exclusive": END + "Z"},
                  coverage="synthetic MergeTree publication; no completeness checkpoint", stages=stages)
    (customer.work / "materialization.json").write_text(json.dumps(report, indent=2) + "\n")
    return report
