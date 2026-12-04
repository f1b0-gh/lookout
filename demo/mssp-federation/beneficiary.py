"""Customer database fixture and private operator controls for the Rust HTTP receiver."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
import selectors
import signal
import socket
import traceback
from ipaddress import IPv4Address
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from cross_search import encode
from source import Sources, SourceUnavailable


def save(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


class ReadCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Search(ReadCommand):
    op: Literal["search"]
    ip: IPv4Address


class Summary(ReadCommand):
    op: Literal["summary"]


READ = TypeAdapter(Annotated[Search | Summary, Field(discriminator="op")])


class Beneficiary:
    def __init__(self, tenant, run, sources, issuer):
        self.tenant, self.run, self.sources, self.issuer = tenant, run, sources, issuer
        self.customer = sources.customers[tenant]

    def read(self, command):
        if isinstance(command, Search):
            rows = self.sources.pivot(self.tenant, str(command.ip))
            return {"rows": rows,
                    "native_query_id": self.customer.records[-1]["native_finish"]["query_id"]}
        if self.tenant == "X1":
            summary, = self.sources.summary(self.tenant)
        else:
            from database_summary import read_native_summary
            summary, = read_native_summary(self.sources, self.tenant)
        return summary

    def serve_source(self, conn):
        with conn, conn.makefile("rb") as stream:
            conn.settimeout(30)
            try:
                line = stream.readline(513)
            except (TimeoutError, ConnectionResetError):
                return
            try:
                if len(line) > 512 or not line.endswith(b"\n"):
                    raise ValueError("Invalid private source frame")
                command = READ.validate_json(line)
            except ValueError:
                reply = {"status": "invalid_command"}
            else:
                try:
                    reply = self.read(command)
                except SourceUnavailable:
                    reply = {"status": "unavailable"}
            try:
                conn.sendall(encode(reply) + b"\n")
            except (BrokenPipeError, ConnectionResetError):
                return

    def admin(self, command):
        from relay.beneficiary import investigator_log
        if command == "isolation":
            return self.sources.isolation()
        if command == "snapshot":
            log = investigator_log(self.customer)
            save(self.run / "investigator-log.json", log)
            receipts = {}
            for path in sorted(self.run.glob("execution-*.json")):
                record = json.loads(path.read_bytes())
                receipts[record["response"]["execution"]] = record["native_query_id"]
            return {"log_sha256": sha256(encode(log)).hexdigest(),
                    "finished": [row["query_id"] for row in log if row["type"] == "QueryFinish"],
                    "receipts": receipts, "audit": self.issuer.ask("audit")["audit"]}
        if command == "qualify":
            from database_summary import qualify_materializations
            qualify_materializations(self.sources, self.tenant)
            report = self.customer.work / "materialization.json"
            return {"report": str(report), "sha256": sha256(report.read_bytes()).hexdigest()}
        if command == "incident":
            # The operator opens the case on an actual, locally observed alert-count read.
            self.sources.summary(self.tenant)
            receipt = self.customer.records[-1]
            return self.issuer.incident(True, "antalya-query:" + receipt["native_finish"]["query_id"])
        if command == "revoke":
            return self.issuer.revoke()
        raise ValueError("Unknown private operator command")


def serve(control, tenant, run, verifier, public, validator):
    from authority.peers import Issuer
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    os.umask(0o077)
    os.environ.update(TMPDIR=str(run), MSSP_SQL_SCOPE=str(validator))
    try:
        with ExitStack() as stack:
            sources = stack.enter_context(Sources(run, tenants=(tenant,)))
            endpoint = run / "api.sock"
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            source_path = run / "source.sock"
            listener.bind(str(source_path))
            stack.callback(source_path.unlink, missing_ok=True)
            stack.callback(endpoint.unlink, missing_ok=True)
            stack.callback((run / "offline.sock").unlink, missing_ok=True)
            listener.listen(1)
            issuer = stack.enter_context(Issuer(verifier, tenant, public, run=run))
            app = Beneficiary(tenant, run, sources, issuer)
            events = stack.enter_context(selectors.DefaultSelector())
            events.register(listener, selectors.EVENT_READ)
            events.register(control.fileno(), selectors.EVENT_READ)
            control.send(("ready", str(endpoint)))
            while True:
                for key, _ in events.select():
                    if key.fileobj is listener:
                        conn, _ = listener.accept()
                        app.serve_source(conn)
                    else:
                        command = control.recv()
                        if command == "stop":
                            save(run / "policy-decisions.json", issuer.ask("audit")["audit"])
                            return
                        if command in ("disconnect_http", "restore_http"):
                            active = endpoint
                            parked = run / "offline.sock"
                            source, target = (active, parked) if command == "disconnect_http" else (parked, active)
                            if not source.is_socket() or target.exists():
                                raise RuntimeError("Unexpected beneficiary socket state")
                            source.rename(target)
                            control.send(("ok", command))
                        else:
                            control.send(("ok", app.admin(command)))
    except EOFError:
        return
    except BaseException:
        details = traceback.format_exc()
        (run / "beneficiary-error.log").write_text(details)
        try:
            control.send(("error", f"{tenant} beneficiary failed. See {run}/beneficiary-error.log"))
        except (BrokenPipeError, EOFError):
            pass
        raise
    finally:
        control.close()
