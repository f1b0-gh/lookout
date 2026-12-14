"""Tenant-isolated disposable PostgreSQL/Antalya pairs for the MSSP campaigns."""
from contextlib import ExitStack
from datetime import datetime, timezone
from ipaddress import IPv4Address
from pathlib import Path
import json
import os
import re
import secrets
import subprocess
import tempfile
import time

PG = "ghcr.io/clickhouse/pg_clickhouse@sha256:cf501efa85484798da26b9d330d6e2f38e2462165cd338ddf89a64fb9adff743"
CH = "altinityinfra/clickhouse-server@sha256:0989fbcd21552463cff9ef8d7a44bd2213a2c8e1879816f856a744a14b28e77a"
START = "2026-11-28 09:00:00"
END = "2026-11-28 09:15:00"
WHERE = (f"host_group='dmz' AND tier='hot' AND ts >= TIMESTAMPTZ '{START}+00' "
         f"AND ts < TIMESTAMPTZ '{END}+00'")
SUMMARY = ("SELECT rule, count(DISTINCT alert_id) AS count FROM logs.alerts "
           f"WHERE {WHERE} AND rule='rule-42' GROUP BY rule")
CAP = 200
ALERT_REFS = ("SELECT alert_id,max(revision) AS revision,rule FROM logs.alerts "
              f"WHERE {WHERE} AND rule='rule-42' GROUP BY alert_id,rule ORDER BY alert_id LIMIT {CAP+1}")
SCAN_BUDGET = ("readonly=1, max_execution_time=5, max_memory_usage=67108864, max_threads=1, "
               "max_rows_to_read=10000, max_bytes_to_read=4194304, read_overflow_mode='throw', "
               "max_result_rows=201, max_result_bytes=2097152, result_overflow_mode='throw'")
# Fixed pg_clickhouse 0.11 binary protocol overrides from the Lookout
# product-preparation native-readonly fixture. Numeric exceptions allow one value.
TRANSPORT_SETTINGS = ", ".join(
    f"{key}={value} MIN {value} MAX {value} CHANGEABLE_IN_READONLY"
    for key, value in (("join_use_nulls", 1), ("group_by_use_nulls", 1), ("final", 1),
                       ("transform_null_in", 0), ("output_format_native_encode_types_in_binary_format", 0),
                       ("output_format_native_write_json_as_string", 1),
                       ("output_format_tsv_crlf_end_of_line", 0)))
TRANSPORT_SETTINGS += (", session_timezone='UTC' MIN 'UTC' MAX 'UTC' CHANGEABLE_IN_READONLY"
                       ", date_time_output_format CHANGEABLE_IN_READONLY"
                       ", format_tsv_null_representation CHANGEABLE_IN_READONLY")
TENANT_EVENT_BASE = {"A": 100, "B": 200, "X1": 100, "X2": 200, "Y": 300}
FEDERATED_TENANTS = ("X1", "X2", "Y")
SITE_GROUP = {"Paris": "dmz", "Lyon": "data"}
SOURCE_ROWS = (
    ("09:00:00", "Paris", "hot", "203.0.113.7"),
    ("09:14:59", "Paris", "hot", "203.0.113.7"),
    ("09:05:00", "Lyon", "hot", "203.0.113.7"),
    ("09:15:00", "Paris", "hot", "203.0.113.7"),
    ("08:59:59", "Paris", "hot", "203.0.113.7"),
    ("09:05:00", "Paris", "hot", "203.0.113.8"),
    ("09:05:00", "Paris", "cold", "203.0.113.7"),
)


class SourceUnavailable(RuntimeError):
    """The source could not confirm completion within the fixed budget."""


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def docker(*args, data=None, env=None, timeout=35, required=True):
    # Caller-selected client contexts must never redirect fixture management.
    result = subprocess.run(["/usr/bin/docker", "--host", "unix:///run/docker.sock", *args],
                            input=data, text=True, capture_output=True, timeout=timeout, env=env)
    if required and result.returncode:
        raise RuntimeError(result.stderr.strip() or "Docker command failed")
    return result.stdout.strip() if required else result


def bind(path, target, readonly=False):
    return f"type=bind,source={path},target={target}" + (",readonly" if readonly else "")


class Customer:
    def __init__(self, tenant, work, stack, validator):
        self.tenant, self.work, self.validator = tenant, work, validator
        self.records = []
        self.seen_queries = set()

        self.credentials = {name: secrets.token_hex(32) for name in ("postgres", "exporter", "reference_exporter", "investigator")}
        self.label = "lookout.mssp.source=" + work.parent.name + "-" + tenant
        network = docker("network", "create", "--internal", "--label", self.label,
                         "mssp-" + secrets.token_hex(12))
        self.network = network
        stack.callback(docker, "network", "rm", network)
        children = {}
        for name in ("pgdata", "chdata", "chlog"):
            children[name] = work / name
            children[name].mkdir(mode=0o700)
        config = work / "server.xml"
        config.write_text("""<clickhouse><max_server_memory_usage>800000000</max_server_memory_usage>
        <access_control_improvements><settings_constraints_replace_previous>true</settings_constraints_replace_previous></access_control_improvements>
        <background_schedule_pool_size>8</background_schedule_pool_size>
        <background_message_broker_schedule_pool_size>2</background_message_broker_schedule_pool_size>
        <background_distributed_schedule_pool_size>2</background_distributed_schedule_pool_size>
        <mark_cache_size>16777216</mark_cache_size><uncompressed_cache_size>16777216</uncompressed_cache_size>
        <metric_log><schema_type>transposed</schema_type><table>metric_log_compact</table></metric_log>
        </clickhouse>""")
        common = ["create", "--pull", "never", "--label", self.label, "--network", network,
                  "--user", f"{os.getuid()}:{os.getgid()}", "--cpus", "1"]
        self.ch = docker(*common, "--network-alias", "antalya", "--memory", "1g",
                         "--mount", bind(children["chdata"], "/var/lib/clickhouse"),
                         "--mount", bind(children["chlog"], "/var/log/clickhouse-server"),
                         "--mount", bind(config, "/etc/clickhouse-server/config.d/mssp.xml", True), CH)
        stack.callback(docker, "rm", "-fv", self.ch)
        self.pg = docker(*common, "--memory", "256m",
                         "--mount", bind(children["pgdata"], "/var/lib/postgresql"),
                         "-e", "POSTGRES_PASSWORD", "-e", "PGDATA=/var/lib/postgresql/data",
                         "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
                         PG, "-c", "listen_addresses=", "-c", "unix_socket_directories=/var/run/postgresql",
                         "-c", "shared_buffers=16MB", "-c", "max_connections=16",
                         env=dict(os.environ, POSTGRES_PASSWORD=self.credentials["postgres"]))
        stack.callback(docker, "rm", "-fv", self.pg)
        docker("start", self.ch, self.pg)
        for _ in range(90):
            pid = docker("exec", self.pg, "cat", "/proc/1/comm", required=False)
            ready = docker("exec", self.ch, "clickhouse-client", "-q", "SELECT 1", required=False)
            if ready.returncode == 0 and pid.stdout.strip() == "postgres":
                break
            for cid in (self.ch, self.pg):
                if docker("inspect", "--format", "{{.State.Running}}", cid) != "true":
                    log = docker("logs", "--tail", "20", cid, required=False)
                    raise RuntimeError("Source fixture failed startup: " + log.stdout + log.stderr)
            time.sleep(.3)
        else:
            raise RuntimeError("Source fixture timed out during startup")
        self.seed()
        self.provision()

    def native(self, sql):
        return docker("exec", "-i", self.ch, "clickhouse-client", "--multiquery", data=sql)

    def postgres(self, role, sql, required=True):
        return docker("exec", "-i", "-e", "PGPASSWORD", self.pg, "psql", "-XAtq", "-w",
                      "-h", "/var/run/postgresql", "-U", role, "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                      data="SET TIME ZONE 'UTC'; SET statement_timeout='8s';\n" + sql,
                      env=dict(os.environ, PGPASSWORD=self.credentials[role]), required=required)

    def seed(self):
        base = TENANT_EVENT_BASE[self.tenant]
        events = ", ".join(f"({base + i}, '2026-11-28 {ts}','{SITE_GROUP[site]}','{tier}','{ip}')"
                           for i, (ts, site, tier, ip) in enumerate(SOURCE_ROWS, 1))
        # This synthetic publication permits duplicate/revised records per stable ID.
        # Scope, time and rule are immutable for each ID in this fixture contract.
        alerts = [
            "(1,1,'2026-11-28 09:01:00','dmz','hot','rule-42')",
            "(1,2,'2026-11-28 09:01:00','dmz','hot','rule-42')",
            "(3,1,'2026-11-28 09:02:00','data','hot','rule-42')",
            "(4,1,'2026-11-28 09:15:00','dmz','hot','rule-42')",
            "(5,1,'2026-11-28 09:02:00','dmz','cold','rule-42')",
            "(6,1,'2026-11-28 09:02:00','dmz','hot','unreleased-rule')",
            "(7,1,'2026-11-28 08:59:59','dmz','hot','rule-42')"]
        if self.tenant == "A":
            alerts.append("(2,1,'2026-11-28 09:03:00','dmz','hot','rule-42')")
        self.native(f"""CREATE DATABASE logs;
        CREATE TABLE logs.events_ice_v (id Int64, ts DateTime64(6,'UTC'), host_group String,
          tier String, src_ip String) ENGINE=MergeTree ORDER BY (host_group,tier,ts,id);
        CREATE TABLE logs.alerts (alert_id Int64, revision Int64, ts DateTime64(6,'UTC'),
          host_group String, tier String, rule String) ENGINE=MergeTree ORDER BY (host_group,tier,ts,alert_id);
        INSERT INTO logs.events_ice_v VALUES {events};""")

        if self.tenant in FEDERATED_TENANTS:
            from database_summary import install_native_summary
            install_native_summary(self)
        self.native(f"INSERT INTO logs.alerts VALUES {','.join(alerts)}")

    def native_as(self, role, sql, required=True, query_id=None):
        args = ["--query_id", query_id] if query_id else []
        return docker("exec", "-i", "-e", "CLICKHOUSE_PASSWORD", self.ch, "clickhouse-client",
                      "--user", role, *args, "--multiquery", data=sql, required=required,
                      env=dict(os.environ, CLICKHOUSE_PASSWORD=self.credentials[role]))

    def provision(self):
        self.postgres("postgres", """CREATE EXTENSION pg_clickhouse; CREATE SCHEMA logs;
          REVOKE CREATE ON SCHEMA public FROM PUBLIC;
          CREATE SERVER customer FOREIGN DATA WRAPPER clickhouse_fdw
            OPTIONS(driver 'binary', host 'antalya', dbname 'logs');
          CREATE FOREIGN TABLE logs.events_ice_v (id bigint, ts timestamptz,
            host_group text, tier text, src_ip text) SERVER customer OPTIONS (database 'logs');
          CREATE FOREIGN TABLE logs.alerts (alert_id bigint, revision bigint, ts timestamptz,
            host_group text, tier text, rule text) SERVER customer OPTIONS (database 'logs');""")
        roles = {"exporter": ("alerts", "AND rule='rule-42'")}
        if self.tenant != "A":
            roles["investigator"] = ("events_ice_v", "")
        if self.tenant == "B":
            roles["reference_exporter"] = ("alerts", "AND rule='rule-42'")
        for role, (relation, policy) in roles.items():
            secret = self.credentials[role]
            self.native(f"""CREATE USER {role} IDENTIFIED WITH sha256_password BY '{secret}'
              SETTINGS {SCAN_BUDGET}, {TRANSPORT_SETTINGS};
              GRANT SELECT ON logs.{relation} TO {role};
              CREATE ROW POLICY {role}_scope ON logs.{relation} FOR SELECT USING
                host_group='dmz' AND tier='hot' AND ts>=toDateTime64('{START}',6,'UTC')
                AND ts<toDateTime64('{END}',6,'UTC') {policy} TO {role};""")
            self.postgres("postgres", f"""CREATE ROLE {role} LOGIN PASSWORD '{secret}';
              CREATE USER MAPPING FOR {role} SERVER customer OPTIONS (user '{role}', password '{secret}');
              GRANT USAGE ON FOREIGN SERVER customer TO {role}; GRANT USAGE ON SCHEMA logs TO {role};
              GRANT SELECT ON logs.{relation} TO {role};""")
        self.postgres("postgres", "CREATE SCHEMA released AUTHORIZATION exporter;")
        self.postgres("exporter", f"CREATE MATERIALIZED VIEW released.rule_counts AS {SUMMARY} WITH NO DATA;")
        expected_roles = set(roles)
        if self.tenant in FEDERATED_TENANTS:
            expected_roles.add("summary_reader")
            from database_summary import provision_summary_reader
            provision_summary_reader(self)
        roles_pg = self.postgres("postgres", """SELECT json_agg(row_to_json(r)) FROM (SELECT
            rolname,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,
            has_table_privilege(rolname, 'logs.events_ice_v','SELECT') AS events,
            has_table_privilege(rolname, 'logs.alerts','SELECT') AS alerts
            FROM pg_roles WHERE rolname IN ('exporter','reference_exporter','investigator','summary_reader') ORDER BY rolname) r""")
        observed = json.loads(roles_pg)
        check({r["rolname"] for r in observed} == expected_roles, "Missing or unexpected source role")
        for r in observed:
            check(not any(r[k] for k in ("rolsuper","rolcreaterole","rolcreatedb","rolbypassrls"))
                  and r["events"] == (r["rolname"] == "investigator")
                  and r["alerts"] == (r["rolname"] in ("exporter", "reference_exporter")), "Source privilege drift")
        attestation = dict(postgres=self.postgres("postgres", "SHOW server_version;"),
                           pg_clickhouse=self.postgres("postgres", "SELECT extversion FROM pg_extension WHERE extname='pg_clickhouse';"),
                           antalya=self.native("SELECT version()"), pg_image=PG, ch_image=CH,
                           postgres_roles=observed, policy_site_to_native_group=SITE_GROUP, bounded_native_settings=SCAN_BUDGET,
                           native_settings={name: self.observe_limits(name) for name in sorted(expected_roles)},
                           native_policies=json.loads(self.native("""SELECT database,table,name,select_filter,apply_to_list
                            FROM system.row_policies ORDER BY name FORMAT JSON"""))["data"])
        (self.work / "roles.json").write_text(json.dumps(attestation, indent=2))

    def observe_limits(self, role):
        settings = ("readonly", "max_execution_time", "max_memory_usage", "max_rows_to_read",
                    "max_bytes_to_read", "max_result_rows", "max_result_bytes", "read_overflow_mode",
                    "result_overflow_mode", "max_threads", "count_distinct_implementation")
        sql = "SELECT currentUser() AS principal, " + ", ".join(
            f"toString(getSetting('{key}')) AS {key}" for key in settings) + " FORMAT JSONEachRow"
        result = json.loads(docker("exec", "-i", "-e", "CLICKHOUSE_PASSWORD", self.ch,
                                   "clickhouse-client", "--user", role, "--multiquery", data=sql,
                                   env=dict(os.environ, CLICKHOUSE_PASSWORD=self.credentials[role])))
        expected = dict(zip(settings, ("1", "5", "67108864", "10000", "4194304", "201",
                                       "2097152", "throw", "throw", "1", "uniqExact")))
        check(result == dict(expected, principal=role), "Unexpected effective native reader settings")
        return result

    def plan(self, role, sql, ip=None):
        plan = json.loads(self.postgres(role, "EXPLAIN (VERBOSE, FORMAT JSON) " + sql))
        node = plan[0]["Plan"]
        # The summary is a new source relation. Admit only its fixed aggregate
        # or one locally aggregated, scoped scan under the observed native caps.
        if ip is None:
            while node["Node Type"] in ("Aggregate", "Sort", "Group"):
                check(len(node["Plans"]) == 1, "Unexpected projection plan")
                node = node["Plans"][0]
        check(node["Node Type"] == "Foreign Scan" and node.get("Operation") == "Select"
              and not any(k in node for k in ("Plans", "Filter", "One-Time Filter")),
              "Read must use a single bounded foreign scan")
        remote = node["Remote SQL"]
        if ip is None:
            # Check the entire filter of a fixed statement. Reordering conjuncts is safe.
            where = remote.partition(" WHERE ")[2]
            where = re.split(r" GROUP BY | ORDER BY | LIMIT ", where, maxsplit=1)[0]
            expected = {"host_group = 'dmz'", "tier = 'hot'", "rule = 'rule-42'",
                        f"ts >= cast('{START}' as DateTime64(6, 'UTC'))",
                        f"ts < cast('{END}' as DateTime64(6, 'UTC'))"}
            # FDW wraps each predicate twice. Allow only its exact five conjuncts.
            actual = {p.removeprefix("((").removesuffix("))") for p in where.split(" AND ")}
            check(" FROM logs.alerts WHERE " in remote and actual == expected,
                  "Unqualified remote projection: " + remote)
        else:
            payload = dict(sql=remote, scopes=[dict(host_group="dmz", tier="hot")],
                           **{"from": START, "to": END},
                           requirements=dict(version=1, rows=[dict(field="source_ip", op="equal", value=ip)],
                                             forbidden_columns=[], unsupported_requirements=[]))
            validation = subprocess.run([self.validator, "--validate-remote"], input=json.dumps(payload),
                                        capture_output=True, text=True, timeout=10)
            check(validation.returncode == 0 and json.loads(validation.stdout) == {"valid": True},
                  "Maintained scope validator refused pivot: " + validation.stdout + " " + remote)
            check(f"((src_ip = '{ip}'))" in remote and remote.endswith(f" LIMIT {CAP+1}"),
                  "Missing indicator or sentinel cap in remote plan")
        if sql == ALERT_REFS:
            check(remote.endswith(f" LIMIT {CAP+1}") and "max(revision)" in remote
                  and " GROUP BY " in remote, "Alert-reference reduction must reach Antalya: " + remote)
        return plan, remote

    def record(self, operation, role, relation, plan, remote, elapsed):
        self.native("SYSTEM FLUSH LOGS")
        target = relation if "." in relation else "logs." + relation
        result = json.loads(self.native(f"""SELECT query_id,query,read_rows,read_bytes,result_rows,
          result_bytes,query_duration_ms,user FROM system.query_log WHERE type='QueryFinish'
          AND user='{role}' AND position(query,'FROM {target}')>0 AND query=unhex('{remote.encode().hex()}')
          ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT JSON"""))["data"]
        check(len(result) == 1, "Missing native query-log confirmation")
        row = result[0]
        check(row["query"].strip() == remote.strip() and row["query_id"] not in self.seen_queries,
              "Native execution differs from approved remote plan: " + row["query"])
        self.seen_queries.add(row["query_id"])
        receipt = dict(operation=operation, postgres_plan=plan, remote_sql=remote,
                       native_finish=row, fdw_and_postgres_ms=round(1000*elapsed, 3))
        self.records.append(receipt)
        (self.work / f"read-{len(self.records)}.json").write_text(json.dumps(receipt, indent=2))

    def summary(self):
        plan, remote = self.plan("exporter", SUMMARY)
        started = time.monotonic()
        rows = self.postgres("exporter", """REFRESH MATERIALIZED VIEW released.rule_counts;
          SELECT rule,count FROM released.rule_counts ORDER BY rule;""")
        self.record("materialized-view-refresh", "exporter", "alerts", plan, remote, time.monotonic()-started)
        return [dict(rule=rule, count=int(count), window_start="2026-11-28T09:00:00Z",
                     window_end="2026-11-28T09:15:00Z") for rule, count in
                (line.split("|") for line in rows.splitlines())]

    def alert_refs(self):
        if self.tenant != "B":
            raise PermissionError("Customer A has no alert-reference export mandate")
        role = "reference_exporter"
        plan, remote = self.plan(role, ALERT_REFS)
        started = time.monotonic()
        result = self.postgres(role, ALERT_REFS)
        self.record("alert-reference-export", role, "alerts", plan, remote, time.monotonic()-started)
        rows = []
        for line in result.splitlines():
            alert_id, revision, rule = line.split("|")
            rows.append(dict(alert_id=alert_id, revision=int(revision), rule=rule,
                             window_start="2026-11-28T09:00:00Z", window_end="2026-11-28T09:15:00Z"))
        if len(rows) > CAP:
            raise SourceUnavailable("Alert references exceeded the authorized row budget")
        return rows

    def pivot(self, ip):
        if self.tenant == "A":
            raise PermissionError("Customer A has no enrolled live read role")
        ip = str(IPv4Address(ip))
        sql = (f"SELECT id, ts, src_ip FROM logs.events_ice_v WHERE {WHERE} AND src_ip='{ip}' "
               f"ORDER BY id LIMIT {CAP+1}")
        plan, remote = self.plan("investigator", sql, ip)
        started = time.monotonic()
        executed = self.postgres("investigator", sql, required=False)
        if executed.returncode:
            state = docker("inspect", "--format", "{{.State.Running}}", self.ch)
            if state == "false":
                reason = executed.stderr.strip()
                for secret in self.credentials.values():
                    reason = reason.replace(secret, "[redacted]")
                (self.work / "outage.json").write_text(json.dumps(dict(
                    source_running=False, postgres_error=reason, status="unavailable", coverage="unknown")))
                raise SourceUnavailable("Customer Antalya stopped")
            raise RuntimeError(executed.stderr)
        elapsed = time.monotonic() - started
        self.record("live-pivot", "investigator", "events_ice_v", plan, remote, elapsed)
        raw = executed.stdout.splitlines()
        if len(raw) > CAP:
            raise SourceUnavailable("Result exceeded the authorized row budget")
        rows = []
        for line in raw:
            event_id, ts, address = line.split("|")
            timestamp = datetime.fromisoformat(ts).astimezone(timezone.utc)
            check(address == ip and START <= timestamp.strftime("%Y-%m-%d %H:%M:%S") < END,
                  "Pivot returned an out-of-scope event")
            rows.append(dict(id=int(event_id), ts=timestamp.isoformat().replace("+00:00", "Z"), src_ip=ip))
        return rows


class Sources:
    def __init__(self, run, tenants=("A", "B")):
        self.tenants = tuple(tenants)
        check(self.tenants and set(self.tenants) <= TENANT_EVENT_BASE.keys()
              and len(set(self.tenants)) == len(self.tenants), "Unknown or duplicate source tenant")
        self.run = Path(run)
        self.customers = {}
        self.metrics = {}
        root = Path("/tmp/lookout")
        check(self.run.parent == root and self.run.resolve(strict=True) == self.run
              and self.run.is_dir() and self.run.stat().st_mode & 0o077 == 0
              and all(p.stat().st_uid == os.getuid() for p in (root, self.run)), "Unsafe source fixture root")
        self.validator = Path(os.environ["MSSP_SQL_SCOPE"]).resolve(strict=True)
        self.stack = ExitStack()

    def __enter__(self):
        try:
            for tenant in self.tenants:
                work = self.run / f"source-{tenant}"
                work.mkdir(mode=0o700)
                customer = Customer(tenant, work, self.stack, self.validator)
                self.customers[tenant] = customer
                self.metrics[tenant] = customer.records
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        return self.stack.__exit__(*exc)

    def isolation(self):
        pairs = {}
        for tenant, customer in self.customers.items():
            network = json.loads(docker("network", "inspect", customer.network))[0]
            check(network["Internal"] and set(network["Containers"]) == {customer.pg, customer.ch},
                  "Network must contain exactly this tenant's two databases")
            containers = {}
            for backend, cid in (("postgres", customer.pg), ("antalya", customer.ch)):
                connections = json.loads(docker("inspect", "--format", "{{json .NetworkSettings}}", cid))
                check({n["NetworkID"] for n in connections["Networks"].values()} == {network["Id"]}
                      and not any((connections["Ports"] or {}).values()),
                      "Database has a second network or a published host port")
                containers[backend] = {"id": cid, "name": network["Containers"][cid]["Name"],
                                       "published_ports": [], "network_id": network["Id"]}
            servers = json.loads(customer.postgres("postgres", """SELECT json_agg(row_to_json(s))
                FROM (SELECT srvname, fdwname, srvoptions FROM pg_foreign_server
                      JOIN pg_foreign_data_wrapper ON srvfdw = pg_foreign_data_wrapper.oid) AS s"""))
            check(len(servers) == 1 and servers[0]["srvname"] == "customer"
                  and servers[0]["fdwname"] == "clickhouse_fdw" and set(servers[0]["srvoptions"])
                  == {"driver=binary", "host=antalya", "dbname=logs"}, "Unexpected PG foreign server")
            aliases = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", customer.ch))
            check("antalya" in aliases[network["Name"]]["Aliases"], "FDW hostname does not resolve locally")
            pairs[tenant] = dict(network_id=network["Id"], network_name=network["Name"],
                                 internal=True, containers=containers, foreign_servers=servers)
        check(len({p["network_id"] for p in pairs.values()}) == len(pairs), "Tenants share a network")
        return pairs

    def summary(self, tenant):
        return self.customers[tenant].summary()

    def pivot(self, tenant, ip="203.0.113.7"):
        return self.customers[tenant].pivot(ip)

    def alert_refs(self, tenant):
        return self.customers[tenant].alert_refs()

    def correct(self, tenant):
        check(tenant == "B", "Fixed fixture correction targets B")
        self.customers[tenant].native("INSERT INTO logs.alerts VALUES (2,1,'2026-11-28 09:03:00','dmz','hot','rule-42')")

    def disconnect(self, tenant):
        customer = self.customers[tenant]
        docker("stop", "-t", "5", customer.ch)


if __name__ == "__main__":
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix="mssp-source.", dir="/tmp/lookout"))
    print(run, flush=True)
    with Sources(run) as sources:
        check(sources.summary("A")[0]["count"] == 2 and sources.summary("B")[0]["count"] == 1, "Initial counts")
        check([r["id"] for r in sources.pivot("B")] == [201, 202], "Pivot IDs")
        check(sources.pivot("B", "203.0.113.99") == [], "Zero control")
        check([(r["alert_id"], r["revision"]) for r in sources.alert_refs("B")] == [("1", 2)],
              "Initial alert reference")
        try:
            sources.alert_refs("A")
        except PermissionError:
            pass
        else:
            raise RuntimeError("Customer A exported alert references")
        sources.correct("B")
        check([(r["alert_id"], r["revision"]) for r in sources.alert_refs("B")] == [("1", 2), ("2", 1)],
              "Corrected alert reference projection")
        check(sources.summary("B")[0]["count"] == 2, "Correction")
        customer = sources.customers["B"]
        # An intentionally missing PG predicate must still encounter native row policy.
        check(customer.postgres("investigator", "SELECT id FROM logs.events_ice_v ORDER BY id;")
              .splitlines() == ["201", "202", "206"], "Native policy failed to remove ineligible rows")
        check(customer.postgres("exporter", "SELECT id FROM logs.events_ice_v;", required=False)
              .returncode != 0, "Exporter received raw-event access")
        customer.native("""INSERT INTO logs.events_ice_v SELECT 1000 + number,
          toDateTime64('2026-11-28 09:04:00',6,'UTC'), 'dmz','hot','203.0.113.100' FROM numbers(201)""")
        try:
            sources.pivot("B", "203.0.113.100")
        except SourceUnavailable as error:
            check("row budget" in str(error), "Unexpected result-cap failure")
        else:
            raise RuntimeError("A capped pivot claimed complete coverage")
        sources.disconnect("B")
        try:
            sources.pivot("B")
        except SourceUnavailable:
            pass
        else:
            raise RuntimeError("Outage produced an answer")
    print(f"PASS {run}")
