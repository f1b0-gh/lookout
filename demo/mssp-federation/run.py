#!/usr/bin/env python3
"""Run the isolated two-customer MSSP campaign. All accounts and data are disposable."""

import argparse
from contextlib import ExitStack
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time
from uuid import UUID, uuid4

from source import CAP, Sources, SourceUnavailable
from store import Store


TENANTS = ("A", "B")
START = "2026-11-28T09:00:00Z"
END = "2026-11-28T09:15:00Z"
PROJECTION = "alerts-per-rule-15m-v1"
SCOPE = {"recipient": "mssp", "projection": PROJECTION}
ALERT_REFS = {"recipient": "mssp", "projection": "customer-alert-ref-v1"}
CASE = "mssp-investigation-1"
SOURCE = "customer-antalya"
COVERAGE = "provisional"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def serialize(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return sha256(serialize(value).encode()).hexdigest()


def file_sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


class Denied(Exception):
    """A current policy or grant refused the requested operation."""


class Authority:
    def __init__(self, stack, run, binary):
        self.log = stack.enter_context((run / "authority-decisions.jsonl").open("x"))
        errors = stack.enter_context((run / "authority.stderr").open("x"))
        self.process = subprocess.Popen(
            [binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True,
            env=dict(os.environ, TMPDIR=str(run)),
        )
        stack.callback(self.close)
        self.responses = stack.enter_context(selectors.DefaultSelector())
        self.responses.register(self.process.stdout, selectors.EVENT_READ)

    def close(self):
        try:
            self.process.stdin.close()
            check(self.process.wait(timeout=20) == 0, "Authority exited with an error")
        finally:
            if self.process.poll() is None:
                self.process.kill()
                self.process.wait()
            self.process.stdout.close()

    def ask(self, tenant, op, body):
        request = {"tenant": tenant, "op": op, "body": body}
        self.process.stdin.write(serialize(request) + "\n")
        self.process.stdin.flush()
        check(self.responses.select(120), "Authority response timed out")
        decision = json.loads(self.process.stdout.readline())
        self.log.write(serialize(decision) + "\n")
        self.log.flush()
        check((decision["tenant"], decision["op"]) == (tenant, op), "Mismatched authority response")
        if op == "revoke":
            check(decision["allow"] is True, "Revocation failed")
            return decision
        check(decision.get("body_sha256") == digest(body), "Signed body differs from request")
        if decision.get("allow") is not True:
            if decision.get("grant") == "unavailable" or "reason" in decision:
                raise RuntimeError("Authority unavailable")
            raise Denied((tenant, op))
        check(decision["grant"] == "authorized" and decision["pdp"] == "allow"
              and decision["valid_until"] > time.time(), "Missing current authority")
        return decision


class Campaign:
    def __init__(self, run, authority, sources, store):
        self.authority = authority
        self.sources = sources
        self.store = store
        self.run = run
        self.case_member = authority.ask("A", "summary", SCOPE)["principal"]
        self.scans = {tenant: 0 for tenant in TENANTS}
        for tenant in TENANTS:
            (run / f"executions-{tenant}").mkdir(mode=0o700)

    def publish(self, tenant, revision):
        before = self.authority.ask(tenant, "export", SCOPE)
        rows = self.sources.summary(tenant)
        check(len(rows) == 1, "Expected one window and rule in this fixture")
        row = rows[0]
        check((row["rule"], row["window_start"], row["window_end"]) == ("rule-42", START, END),
              "Source summary outside approved projection")
        batch = dict(tenant=tenant, source=SOURCE, projection=PROJECTION, rule=row["rule"],
                     policy=before["policy_version"], coverage=COVERAGE, window_start=START,
                     window_end=END, revision=revision, count=row["count"])
        after = self.authority.ask(tenant, "export", dict(SCOPE, batch=batch))
        check((after["policy_version"], after["principal"]) ==
              (before["policy_version"], before["principal"]), "Export authority changed")
        return self.store.apply(tenant, batch), batch

    def queue(self, tenant, after_read=None):
        self.authority.ask(tenant, "summary", SCOPE)
        rows = self.store.summary(tenant)
        for row in rows:
            check((row["tenant"], row["source"], row["projection"]) == (tenant, SOURCE, PROJECTION),
                  "Unexpected summary resource")
        if after_read is not None:
            after_read()
        self.authority.ask(tenant, "summary", dict(SCOPE, result_digest=digest(rows)))
        return rows

    def publish_alerts(self, tenant):
        before = self.authority.ask(tenant, "alert_export", ALERT_REFS)
        published = []
        for ref in self.sources.alert_refs(tenant):
            check(set(ref) == {"alert_id", "revision", "rule", "window_start", "window_end"}
                  and (ref["rule"], ref["window_start"], ref["window_end"]) == ("rule-42", START, END),
                  "Unexpected alert projection")
            alert = dict(ref, tenant=tenant, source=SOURCE, policy=before["policy_version"],
                         projection=ALERT_REFS["projection"], coverage=COVERAGE)
            release = self.authority.ask(tenant, "alert_export", dict(ALERT_REFS, alert=alert))
            check((release["policy_version"], release["principal"]) ==
                  (before["policy_version"], before["principal"]), "Alert export authority changed")
            published.append(self.store.publish_alert(tenant, alert))
        return published

    def alert_queue(self, tenant):
        self.authority.ask(tenant, "alert_queue", ALERT_REFS)
        rows = self.store.alerts(tenant)
        check(all((r["tenant"], r["projection"], r["source"]) ==
                  (tenant, ALERT_REFS["projection"], SOURCE) for r in rows), "Unexpected alert resource")
        self.authority.ask(tenant, "alert_queue", dict(ALERT_REFS, result_digest=digest(rows)))
        return rows

    def pivot(self, tenant, ip):
        spec = dict(ip=ip, site="Paris", host_group="dmz", tier="hot", window_start=START, window_end=END,
                    source=SOURCE, fields=["id", "ts", "src_ip"], order_by="id", max_rows=CAP)
        try:
            before = self.authority.ask(tenant, "pivot", spec)
        except Denied:
            return {"status": "denied"}
        self.scans[tenant] += 1
        try:
            rows = self.sources.pivot(tenant, ip)
        except SourceUnavailable:
            return {"status": "unavailable", "coverage": "unknown"}
        execution = str(uuid4())
        released = self.authority.ask(tenant, "pivot", dict(spec, execution=execution, rows=rows))
        check((released["policy_version"], released["principal"]) ==
              (before["policy_version"], before["principal"]), "Pivot authority changed")
        receipt = dict(execution=execution, tenant=tenant, query=spec, actor=released["principal"],
                       policy=released["policy_version"], issuer=released["issuer_key_sha256"],
                       release_body_sha256=released["body_sha256"], coverage=COVERAGE, rows=rows)
        with (self.run / f"executions-{tenant}" / execution).open("x") as f:
            f.write(serialize(receipt))
        return {"status": "complete", "coverage": COVERAGE, "matches": len(rows),
                "execution": execution}

    def case_right(self, tenant, case_id, resource):
        decision = self.authority.ask(tenant, "evidence", dict(resource, case_id=case_id))
        if case_id != CASE or decision["principal"] != self.case_member:
            raise Denied("Outside the fixed campaign case")
        return decision

    def load_execution(self, tenant, execution):
        if tenant not in TENANTS or str(UUID(execution)) != execution:
            raise ValueError("Invalid source reference")
        receipt = json.loads((self.run / f"executions-{tenant}" / execution).read_text())
        check((receipt["tenant"], receipt["execution"]) == (tenant, execution), "Misbound execution")
        body = dict(receipt["query"], execution=execution, rows=receipt["rows"])
        check(digest(body) == receipt["release_body_sha256"], "Execution body changed")
        return receipt

    def attach(self, tenant, execution):
        decision = self.case_right(tenant, CASE, {"execution": execution})
        receipt = self.load_execution(tenant, execution)
        check(receipt["actor"] == decision["principal"] and
              receipt["policy"] == decision["policy_version"], "Execution outside evidence scope")
        event = receipt["rows"][0]
        ref = str(event["id"])
        self.case_right(tenant, CASE, {"execution": execution, "event_ref": ref, "row_sha256": digest(event)})
        return self.store.attach(tenant, CASE, receipt["actor"], execution, receipt["policy"],
                                 START, END, receipt["coverage"], SOURCE, event_ref=ref)

    def reopen(self, tenant, case_id, evidence_id):
        self.case_right(tenant, case_id, {"evidence_id": evidence_id})
        ref = self.store.reference(tenant, case_id, evidence_id)
        if ref is None:
            return None
        receipt = self.load_execution(tenant, ref["execution_ref"])
        rows = [r for r in receipt["rows"] if str(r["id"]) == ref["event_ref"]]
        check(len(rows) == 1, "Evidence must identify one confirmed source row")
        decision = self.case_right(tenant, case_id, {"evidence_id": evidence_id, "ref": ref,
                                                   "row_sha256": digest(rows[0])})
        check(decision["policy_version"] == receipt["policy"] == ref["policy"] and
              receipt["issuer"] == decision["issuer_key_sha256"], "Stored evidence policy no longer covered")
        return dict(reference=ref, row=rows[0])


def expect_rejection(error, operation):
    try:
        operation()
    except error:
        return
    raise RuntimeError(f"Expected {error.__name__}")


def exercise(lab):
    report = {}
    original = {}
    for tenant, count in zip(TENANTS, (2, 1)):
        state, original[tenant] = lab.publish(tenant, 1)
        queue = lab.queue(tenant)
        check(state == "applied" and len(queue) == 1 and queue[0]["count"] == count, "Initial queue")
        check(lab.store.apply(tenant, original[tenant]) == "duplicate" and lab.queue(tenant) == queue,
              "Replay changed the stored publication")
    report["initial_counts"] = {tenant: batch["count"] for tenant, batch in original.items()}
    report["identical_replays"] = "unchanged"
    expect_rejection(ValueError, lambda: lab.store.apply("A", original["B"]))
    expect_rejection(ValueError, lambda: lab.store.apply("B", dict(original["B"], count=412)))
    report["forged_origin_and_conflicting_revision"] = "refused"
    expect_rejection(Denied, lambda: lab.publish_alerts("A"))
    expect_rejection(Denied, lambda: lab.alert_queue("A"))
    check(lab.publish_alerts("B") == ["applied"], "Customer alert reference missing")
    first, = lab.alert_queue("B")
    check((first["alert_id"], first["revision"]) == ("1", 2), "Incorrect customer alert revision")
    check(lab.publish_alerts("B") == ["duplicate"] and lab.alert_queue("B") == [first],
          "Republished alert duplicated or changed")
    report["customer_alerts"] = {"A": "reference export and read denied", "B_initial": [first["alert_id"]]}

    hits = {tenant: lab.pivot(tenant, "203.0.113.7") for tenant in TENANTS}
    check(hits["A"] == {"status": "denied"} and lab.scans["A"] == 0, "Unauthorized A scan")
    check(hits["B"].get("matches") == 2 and hits["B"]["status"] == "complete", "B hit result")
    ids = [row["id"] for row in lab.load_execution("B", hits["B"]["execution"])["rows"]]
    check(ids == [201, 202], "Unexpected event identities")
    empty = lab.pivot("B", "203.0.113.99")
    check(empty.get("matches") == 0 and empty["status"] == "complete", "Zero-match control")
    report["ip_pivot"] = hits
    report["matched_ids_B"] = ids
    report["zero_control"] = empty
    evidence = lab.attach("B", hits["B"]["execution"])
    check(lab.attach("B", hits["B"]["execution"]) == evidence, "Duplicate case reference")
    opened = lab.reopen("B", CASE, evidence)
    check(opened["row"]["src_ip"] == "203.0.113.7" and opened["reference"]["tenant"] == "B",
          "Wrong evidence contents")
    expect_rejection(Denied, lambda: lab.reopen("A", CASE, evidence))
    expect_rejection(Denied, lambda: lab.reopen("B", "other-case", evidence))
    report["case_evidence"] = opened

    lab.sources.correct("B")
    state, corrected = lab.publish("B", 2)
    check(state == "applied" and corrected["count"] == 2, "Source correction did not reach MSSP")
    check(lab.store.apply("B", original["B"]) == "stale" and lab.store.apply("B", corrected) == "duplicate",
          "Stale or duplicate revision handling")
    check(lab.queue("B")[0]["cursor"] == 2 and lab.queue("B")[0]["count"] == 2
          and lab.queue("A")[0]["cursor"] == 1, "Cursor or customer drift")
    report["late_correction"] = {"B": [1, 2], "old_replay": "stale", "new_replay": "duplicate"}
    check(lab.publish_alerts("B") == ["duplicate", "applied"], "Late published alert missing")
    ids = sorted((r["alert_id"], r["revision"]) for r in lab.alert_queue("B"))
    check(ids == [("1", 2), ("2", 1)], "Incorrect corrected alert queue")
    report["customer_alerts"]["B_after_correction"] = ids

    lab.sources.disconnect("B")
    offline = {tenant: lab.pivot(tenant, "203.0.113.7") for tenant in TENANTS}
    check(offline["B"] == {"status": "unavailable", "coverage": "unknown"}, "False zero during outage")
    check(lab.queue("B")[0]["count"] == 2 and lab.reopen("B", CASE, evidence) == opened,
          "Stored data unavailable with valid online authority")
    report["source_outage"] = offline
    # Trigger a real withdrawal after the database read and before the release check.
    expect_rejection(Denied, lambda: lab.queue("B", after_read=lambda: lab.authority.ask("B", "revoke", {})))
    expect_rejection(Denied, lambda: lab.queue("B"))
    expect_rejection(Denied, lambda: lab.alert_queue("B"))
    expect_rejection(Denied, lambda: lab.reopen("B", CASE, evidence))
    before = lab.scans["B"]
    check(lab.pivot("B", "203.0.113.7") == {"status": "denied"} and lab.scans["B"] == before,
          "Revoked analyst reached source")
    lab.authority.ask("B", "export", SCOPE)
    check(lab.queue("A")[0]["count"] == 2, "B revocation affected A")
    report["after_revocation"] = {"B_queue_in_flight": "withheld", "B_queue": "denied",
                                  "B_alert_queue": "denied", "B_evidence": "denied",
                                  "B_pivot": "denied before scan", "B_worker": "allowed", "A_queue": "allowed"}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authority", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    root = Path("/tmp/lookout")
    check(root.resolve(strict=True) == root and root.stat().st_uid == os.getuid(), "Unsafe run root")
    run = Path(tempfile.mkdtemp(prefix="mssp-campaign.", dir=root))
    print(f"Run directory: {run}", flush=True)
    binary = args.authority.resolve(strict=True)
    with ExitStack() as stack:
        authority = Authority(stack, run, binary)
        sources = stack.enter_context(Sources(run))
        store = stack.enter_context(Store(run))
        report = exercise(Campaign(run, authority, sources, store))
        report["store_image"] = store.image_id
        report["binary_sha256"] = {"authority": file_sha256(binary),
                                   "sql-scope": file_sha256(sources.validator)}
    (run / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS {run / 'results.json'}", flush=True)


if __name__ == "__main__":
    main()
