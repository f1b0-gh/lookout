"""Disposable PostgreSQL receiver used by the lab controller after authority checks."""

import base64
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import time


DOCKER = ("/usr/bin/docker", "--host", "unix:///run/docker.sock")
IMAGE = "postgres:18.6"


def _json_argument(value):
    # Only base64 characters enter the SQL text. Decode a data value inside PostgreSQL.
    encoded = base64.b64encode(json.dumps(value, allow_nan=False).encode()).decode()
    return f"convert_from(decode('{encoded}', 'base64'), 'UTF8')::jsonb"


def _docker(*args, data=None, env=None, timeout=30):
    return subprocess.run(
        [*DOCKER, *args], input=data, text=True, capture_output=True,
        env=env, timeout=timeout, check=False,
    )


def _checked(result):
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Docker command failed")
    return result.stdout.strip()


class Store:
    """One private database per context. Tenant names are pinned by the campaign."""

    def __init__(self, run, tenants=("A", "B")):
        run = Path(run)
        root = Path("/tmp/lookout")
        if run.parent != root or run.resolve(strict=True) != run or not run.is_dir():
            raise ValueError("Store needs a direct, non-symlink run directory below /tmp/lookout")
        if any(path.stat().st_uid != os.getuid() for path in (root, run)):
            raise ValueError("The fixture root and run must belong to the caller")
        tenants = tuple(tenants)
        if len(set(tenants)) != len(tenants) or not tenants or not all(
            isinstance(tenant, str) and tenant.strip() for tenant in tenants
        ):
            raise ValueError("Each customer must have a distinct name")
        self.run = run
        self.tenants = tenants
        self.roles = {}
        self.container = None
        self.admin = ("postgres", secrets.token_hex(32))

    def __enter__(self):
        work = Path(tempfile.mkdtemp(prefix="mssp-store-", dir=self.run))
        pgdata = work / "database"
        pgdata.mkdir(mode=0o700)
        self.work = work
        self.container = _checked(_docker(
            "create", "--pull", "never", "--network", "none",
            "--user", f"{os.getuid()}:{os.getgid()}", "--memory", "256m", "--cpus", "1",
            "--label", f"lookout.mssp.store={work.name}",
            "--mount", f"type=bind,source={pgdata},target=/var/lib/postgresql",
            "-e", "POSTGRES_PASSWORD", "-e", "PGDATA=/var/lib/postgresql/data",
            "-e", "POSTGRES_INITDB_ARGS=--auth-local=scram-sha-256 --auth-host=scram-sha-256",
            IMAGE, "-c", "listen_addresses=",
            # A rejected publication can contain fields outside the projection.
            # Keep its SQL argument out of the diagnostic log preserved by this lab.
            "-c", "log_min_error_statement=panic",
            "-c", "shared_buffers=16MB", "-c", "max_connections=16",
            env=dict(os.environ, POSTGRES_PASSWORD=self.admin[1]),
        ))
        try:
            self.image_id = _checked(_docker("inspect", "--format", "{{.Image}}", self.container))
            _checked(_docker("start", self.container))
            # Wait for the final postmaster. The image first starts another one
            # while it initializes the database directory.
            for _ in range(150):
                proc = _docker("exec", self.container, "cat", "/proc/1/comm")
                if proc.stdout.strip() == "postgres":
                    ready = self._psql(self.admin, "SELECT 1;")
                    if ready.returncode == 0:
                        break
                if proc.returncode:
                    raise RuntimeError("PostgreSQL container exited before initialization")
                time.sleep(0.2)
            else:
                raise RuntimeError("PostgreSQL initialization timed out")
            self._initialize_database()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.container:
            container = self.container
            try:
                log = _docker("logs", container)
                (self.work / "postgres.log").write_text(log.stdout + log.stderr)
                _docker("stop", "--time", "8", container)
            finally:
                _checked(_docker("rm", "--force", "--volumes", container))
                self.container = None

    def _psql(self, credential, sql):
        if self.container is None:
            raise RuntimeError("The store is closed")
        user, password = credential
        return _docker(
            "exec", "-i", "-e", "PGPASSWORD", self.container, "psql",
            "-X", "-qAt", "-w", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
            "-h", "/var/run/postgresql", "-U", user, "-d", "postgres", data=sql,
            env=dict(os.environ, PGPASSWORD=password),
        )

    @classmethod
    def in_tenant_database(cls, run, customer, tenants):
        """Provision the receiver inside the coordinator's already running PostgreSQL."""
        store = cls(run, tenants)
        store.container = customer.pg
        store.admin = ("postgres", customer.credentials["postgres"])
        store._initialize_database()
        return store

    def _initialize_database(self):
        schema = Path(__file__).with_name("store.sql").read_text()
        _checked(self._psql(self.admin, schema))
        self._enroll()

    def _enroll(self):
        statements = ["BEGIN;"]
        for index, tenant in enumerate(self.tenants):
            for group in ("inlet", "reader"):
                role = f"{group}_{index}"
                secret = secrets.token_hex(32)
                statements.append(f"CREATE ROLE {role} LOGIN PASSWORD '{secret}' IN ROLE mssp_{group};")
                self.roles[tenant, group] = (role, secret)
            statements.append(
                f"INSERT INTO mssp.customer(tenant,inlet_role,reader_role) "
                f"VALUES ({_json_argument(tenant)} #>> '{{}}', 'inlet_{index}', 'reader_{index}');"
            )
        statements.append("COMMIT;")
        if self._psql(self.admin, "\n".join(statements)).returncode:
            raise RuntimeError("Could not enroll database roles for the selected customers")

    def _query(self, tenant, group, sql):
        try:
            credential = self.roles[tenant, group]
        except KeyError:
            raise ValueError("Unknown customer") from None
        result = self._psql(credential, sql)
        if result.returncode:
            diagnostic = re.search(r"ERROR:\s+(\w{5}):\s*([^\n]*)", result.stderr)
            if diagnostic and (diagnostic[1].startswith("22") or diagnostic[1] == "42501"):
                raise ValueError(diagnostic[2])
        return _checked(result)

    def apply(self, sender, batch):
        """Sender selects the authenticated inlet independently of batch['tenant']."""
        return self._query(sender, "inlet", f"SELECT mssp.apply_batch({_json_argument(batch)});")

    def summary(self, tenant):
        return json.loads(self._query(tenant, "reader", "SELECT mssp.summaries();"))

    def publish_alert(self, sender, alert):
        return self._query(sender, "inlet", f"SELECT mssp.publish_alert({_json_argument(alert)});")

    def alerts(self, tenant):
        return json.loads(self._query(tenant, "reader", "SELECT mssp.alerts();"))

    def attach(self, tenant, case_id, actor, execution_ref, policy, window_start,
               window_end, coverage, source, *, event_ref):
        fields = dict(tenant=tenant, case_id=case_id, actor=actor, execution_ref=execution_ref,
                      policy=policy, window_start=window_start, window_end=window_end,
                      coverage=coverage, source=source, event_ref=event_ref)
        return int(self._query(tenant, "reader", f"SELECT mssp.attach_reference({_json_argument(fields)});"))

    def reference(self, tenant, case_id, evidence_id):
        if type(evidence_id) is not int or not 1 <= evidence_id < 2**63:
            return None
        case = _json_argument(case_id)
        row = self._query(tenant, "reader", f"SELECT mssp.case_evidence({case} #>> '{{}}', {evidence_id});")
        return json.loads(row) if row else None
