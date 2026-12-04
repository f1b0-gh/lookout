#!/usr/bin/env python3
"""Run signed native tests inside a real Iceberg REST/S3 fixture and HTTP FDW."""

import contextlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUSTFS = "rustfs/rustfs@sha256:ed9210d6411d77ffceb70d94b964a3cb7d225983368bc25bebe01e995293dcc2"
CATALOG = "altinity/ice-rest-catalog@sha256:84c3a93979b4a9da952fb45f4fb82ce0d8b7e2d9cd337c2eb373f64baaf61293"
PROXY = "python@sha256:087a9f3b880e8b2c7688debb9df2a5106e060225ebd18c264d5f1d7a73399db0"
PROXY_CODE = """import http.client
import http.server
import os
import shutil

class Proxy(http.server.BaseHTTPRequestHandler):
    def forward(self):
        upstream = http.client.HTTPConnection(os.environ['FIXTURE_PROXY_UPSTREAM'], 9000, timeout=5)
        try:
            upstream.request(self.command, self.path, headers=dict(self.headers))
            response = upstream.getresponse()
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() not in ('server', 'date', 'connection', 'transfer-encoding'):
                    self.send_header(name, value)
            self.end_headers()
            if self.command == 'GET':
                shutil.copyfileobj(response, self.wfile)
        finally:
            upstream.close()

    do_HEAD = do_GET = forward

    def log_message(self, *_):
        pass

http.server.ThreadingHTTPServer(('0.0.0.0', 8080), Proxy).serve_forever()
"""


def docker(*args, sql=None):
    return subprocess.check_output(
        ["/usr/bin/docker", "--host", "unix:///run/docker.sock", *args],
        input=sql,
        text=True,
        timeout=60,
    ).strip()


def wait_for(args):
    for _ in range(90):
        if (
            subprocess.run(
                args,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).returncode
            == 0
        ):
            return
        time.sleep(0.5)
    raise RuntimeError("Owned Iceberg service failed to start")


def main():
    run = Path(os.environ["LOOKOUT_RUN"])
    assert (
        run.resolve() == run
        and run.stat().st_uid == os.getuid()
        and run.is_relative_to("/tmp/lookout")
    )
    ch = os.environ["ANTALYA_TEST_CONTAINER"]
    pg = os.environ["LOOKOUT_NATIVE_TEST_PG_CONTAINER"]
    assert ch.startswith("antalya-rs-") and pg.startswith("lookout-native-")
    (network,) = json.loads(docker("inspect", ch))[0]["NetworkSettings"]["Networks"]
    assert network.startswith(ch)
    prefix = "lookout-services-" + secrets.token_hex(6)
    with (
        tempfile.TemporaryDirectory(prefix="cold-", dir=run) as tmp,
        contextlib.ExitStack() as stack,
    ):
        work = Path(tmp)

        def start(kind, *args):
            name = prefix + "-" + kind
            docker(
                "run",
                "-d",
                "--pull",
                "never",
                "--name",
                name,
                "--network",
                network,
                "--memory",
                "512m",
                "--memory-swap",
                "512m",
                "--cpus",
                "1",
                *args,
            )
            stack.callback(docker, "rm", "-fv", name)
            (info,) = json.loads(docker("inspect", name))
            return {
                "kind": kind,
                "container": name,
                "address": info["NetworkSettings"]["Networks"][network]["IPAddress"],
            }

        fs = start(
            "rustfs",
            "-e",
            "RUSTFS_ACCESS_KEY=socprobe",
            "-e",
            "RUSTFS_SECRET_KEY=socprobe-secret",
            "-e",
            "RUSTFS_CONSOLE_ENABLE=false",
            RUSTFS,
        )
        storage = "http://" + fs["address"] + ":9000"
        wait_for(
            [
                "curl",
                "-fsS",
                "--noproxy",
                "*",
                "--max-time",
                "3",
                "--aws-sigv4",
                "aws:amz:us-east-1:s3",
                "--user",
                "socprobe:socprobe-secret",
                "-X",
                "PUT",
                storage + "/warehouse",
            ]
        )
        (work / "catalog.yaml").write_text(
            "uri: jdbc:sqlite:file:/tmp/catalog.sqlite?journal_mode=WAL&synchronous=OFF\nwarehouse: s3://warehouse\ns3:\n  endpoint: "
            + storage
            + "\n  pathStyleAccess: true\n  accessKeyID: socprobe\n  secretAccessKey: socprobe-secret\n  region: us-east-1\nbearerTokens:\n  - value: probe-token\n"
        )
        rest = start(
            "ice-catalog",
            "-e",
            "JAVA_TOOL_OPTIONS=-Xmx160m -XX:ActiveProcessorCount=2",
            "-v",
            f"{work}/catalog.yaml:/etc/ice/ice-rest-catalog.yaml:ro",
            CATALOG,
        )
        catalog = "http://" + rest["address"] + ":5000"
        wait_for(
            [
                "curl",
                "-fsS",
                "--noproxy",
                "*",
                "--max-time",
                "3",
                "-H",
                "Authorization: Bearer probe-token",
                catalog + "/v1/config",
            ]
        )
        (work / "proxy.py").write_text(PROXY_CODE)
        proxy = start(
            "storage-proxy",
            "-e",
            "FIXTURE_PROXY_UPSTREAM=" + fs["address"],
            "-v",
            f"{work}/proxy.py:/proxy.py:ro",
            PROXY,
            "python",
            "/proxy.py",
        )
        subprocess.run(
            [
                "java",
                f"-Djava.io.tmpdir={work}",
                "-Xmx384m",
                "-XX:ActiveProcessorCount=2",
                "-cp",
                os.environ["LOOKOUT_ICEBERG_CLASSPATH"],
                str(HERE / "ColdTable.java"),
                catalog,
                storage,
            ],
            check=True,
            timeout=180,
            env=dict(os.environ, AWS_EC2_METADATA_DISABLED="true"),
        )
        table_uri = catalog + "/v1/namespaces/logs/tables/events_cold"
        req = urllib.request.Request(
            table_uri, headers={"Authorization": "Bearer probe-token"}
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        metadata = json.load(opener.open(req, timeout=4))["metadata"]
        assert metadata["format-version"] == 3 and len(metadata["snapshots"]) == 2
        head = metadata["current-snapshot-id"]
        (parent,) = [
            s["snapshot-id"] for s in metadata["snapshots"] if s["snapshot-id"] != head
        ]
        ch_sql = f"""DROP ROW POLICY dmz ON logs.events_ice_v;
        DROP ROW POLICY core ON logs.events_ice_v;
        DROP TABLE logs.events_ice_v;
        SET allow_experimental_database_iceberg=1;
        CREATE DATABASE ice ENGINE=DataLakeCatalog('{catalog}') SETTINGS catalog_type='rest',auth_header='Authorization: Bearer probe-token',storage_endpoint='http://{proxy["address"]}:8080',warehouse='s3://warehouse',aws_access_key_id='socprobe',aws_secret_access_key='socprobe-secret';
        CREATE VIEW logs.events_ice_v SQL SECURITY INVOKER AS SELECT toString(event_id) AS event_id, CAST(host_group,'Nullable(String)') AS host_group, CAST('cold','Nullable(String)') AS tier, CAST(owner,'Nullable(String)') AS owner, CAST(src_ip,'Nullable(String)') AS src_ip, toString(message) AS message, toDateTime64(ts,9,'UTC') AS ts FROM ice.`logs.events_cold`;
        GRANT SELECT ON ice.`logs.events_cold` TO team_dmz;
        GRANT SELECT ON logs.events_ice_v TO team_dmz;
        GRANT SHOW ROW POLICIES ON *.* TO team_dmz;
        GRANT SELECT(query_id,query,user,type,exception_code) ON system.query_log TO team_dmz;
        ALTER USER team_dmz SETTINGS PROFILE fdw_readonly_one, query_plan_optimize_prewhere=0, show_data_lake_catalogs_in_system_tables=1 CONST;
        CREATE ROW POLICY cap ON ice.`logs.events_cold` USING true TO team_dmz;
        """
        docker("exec", "-i", ch, "clickhouse-client", "--multiquery", sql=ch_sql)
        first = "1\t1791540000123456789"
        second = "2\t1791540000123456790"
        for snapshot, expected in [(parent, [first]), (head, [first, second])]:
            rows = docker(
                "exec",
                "-i",
                ch,
                "clickhouse-client",
                "--user",
                "team_dmz",
                "--password",
                "fixture-only",
                sql=f"SELECT event_id,toUnixTimestamp64Nano(ts) FROM logs.events_ice_v WHERE host_group='dmz' AND owner='alice' ORDER BY event_id SETTINGS iceberg_snapshot_id={snapshot} FORMAT TSV",
            )
            assert rows.splitlines() == expected, (
                "Iceberg snapshots must distinguish the two exact instants"
            )
        pg_sql = """DROP FOREIGN TABLE logs.events_ice_v;
            CREATE FOREIGN TABLE logs.events_ice_v(event_id text COLLATE "C", host_group text COLLATE "C",tier text COLLATE "C",owner text COLLATE "C",src_ip text COLLATE "C",message text COLLATE "C",ts timestamptz) SERVER antalya OPTIONS(database 'logs',table_name 'events_ice_v',engine 'View');
            GRANT SELECT ON logs.events_ice_v TO team_dmz;
            CREATE OR REPLACE FUNCTION policy.allowed(reader text, action text, host_group text, tier text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$SELECT reader='team_dmz' AND action='ReadLogs' AND host_group='dmz' AND tier='cold'$$;
            CREATE DATABASE lookout_slice_test;"""
        docker(
            "exec",
            "-i",
            pg,
            "psql",
            "-X",
            "-qAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "lookout_native_test",
            sql=pg_sql,
        )
        env = dict(
            os.environ,
            LOOKOUT_NATIVE_PROFILE="pg_clickhouse_iceberg",
            LOOKOUT_NATIVE_QUERY_CASE="both",
            LOOKOUT_COLD_SERVICE_ROOT=tmp,
            LOOKOUT_COLD_SERVICES=json.dumps([fs, rest, proxy]),
            LOOKOUT_COLD_SNAPSHOT=str(head),
            LOOKOUT_COLD_PARENT=str(parent),
            LOOKOUT_COLD_TABLE_URI=table_uri,
            LOOKOUT_TEST_DATABASE_URL=os.environ[
                "LOOKOUT_NATIVE_TEST_ADMIN_URL"
            ].replace("/lookout_native_test?", "/lookout_slice_test?"),
        )
        result = subprocess.run(sys.argv[1:], check=False, env=env, timeout=900)
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
