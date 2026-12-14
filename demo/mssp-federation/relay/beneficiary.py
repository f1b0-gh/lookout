#!/usr/bin/env python3
"""Run customer B's fixed pivot and independent withdrawal over one private socket."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import socket
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run import Authority, Campaign, check, file_sha256, serialize
from source import Customer, Sources


REQUEST = {"op": "pivot", "tenant": "B", "ip": "203.0.113.7"}
MAX_LINE = 512


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Repeated field in pivot request")
    return result


def read_pivot(stream):
    line = stream.readline(MAX_LINE + 1)
    check(0 < len(line) <= MAX_LINE and line.endswith(b"\n"), "Incomplete or oversized request")
    data = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
    check(data == REQUEST, "Only the enrolled customer B pivot is accepted")
    return line


def investigator_log(customer):
    # Include all investigator queries, even failed queries and queries without table metadata.
    customer.native("SYSTEM FLUSH LOGS")
    return json.loads(customer.native("""
        SELECT query_id, type, user, event_time_microseconds, query, tables,
               read_rows, read_bytes, result_rows, exception_code
        FROM system.query_log
        WHERE user = 'investigator'
        ORDER BY event_time_microseconds, query_id, type FORMAT JSON
    """))["data"]


def exchange(conn, campaign, customer):
    conn.settimeout(90)
    requests = []
    with conn.makefile("rb") as reader:
        first = read_pivot(reader)
        baseline = investigator_log(customer)
        before = campaign.scans["B"]
        reply = campaign.pivot("B", REQUEST["ip"])
        check(reply["status"] == "complete", "First pivot did not complete")
        receipt = campaign.load_execution("B", reply["execution"])
        reply["rows"] = receipt["rows"]
        check([row["id"] for row in reply["rows"]] == [201, 202], "Unexpected scoped event IDs")
        conn.sendall((serialize(reply) + "\n").encode())
        requests.append(dict(request_sha256=sha256(first).hexdigest(), response=reply,
                             source_calls_before=before, source_calls_after=campaign.scans["B"]))

        # This local administrative operation is inaccessible through the request protocol.
        revoked = campaign.authority.ask("B", "revoke", {})
        after_first = investigator_log(customer)
        second = read_pivot(reader)
        check(first == second, "Repeated request must be byte-identical")
        before = campaign.scans["B"]
        denied = campaign.pivot("B", REQUEST["ip"])
        check(denied == {"status": "denied"} and campaign.scans["B"] == before == 1,
              "Withdrawn request did not stop before source dispatch")
        after_second = investigator_log(customer)
        check(after_first == after_second, "Antalya saw another investigator operation after withdrawal")
        conn.sendall((serialize(denied) + "\n").encode())
        requests.append(dict(request_sha256=sha256(second).hexdigest(), response=denied,
                             source_calls_before=before, source_calls_after=campaign.scans["B"]))

    record, = customer.records
    query_id = record["native_finish"]["query_id"]
    check(all(row["query_id"] != query_id for row in baseline), "Source query predated the request")
    check(any(row["query_id"] == query_id and row["type"] == "QueryFinish"
              and row["query"] == record["remote_sql"] for row in after_first),
          "Missing native completion for the validated plan")
    native = dict(before=baseline, after_first=after_first, after_second=after_second,
                  confirmed_query_id=query_id)
    return dict(requests=requests, revocation=revoked, native=native)


def run_service(run, endpoint, binary):
    root = Path("/tmp/lookout")
    check(run.parent == root and run.resolve(strict=True) == run and run.is_dir()
          and run.stat().st_mode & 0o077 == 0
          and all(p.stat().st_uid == os.getuid() for p in (run, root)), "Unsafe run directory")
    check(endpoint.parent == run and not endpoint.is_symlink() and not endpoint.exists(),
          "Socket must be new and directly inside the private run directory")
    # Sources validates the run root and selects the same maintained SQLCoord binary as the campaign.
    sources = Sources(run)
    with ExitStack() as stack:
        authority = Authority(stack, run, binary)
        work = run / "source-B"
        work.mkdir(mode=0o700)
        customer = Customer("B", work, stack, sources.validator)
        sources.customers["B"] = customer
        campaign = Campaign(run, authority, sources, store=None)
        listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        listener.settimeout(240)
        listener.bind(str(endpoint))
        stack.callback(endpoint.unlink, missing_ok=True)
        listener.listen(1)
        print(f"Ready {endpoint}", flush=True)
        conn, _ = listener.accept()
        with conn:
            report = exchange(conn, campaign, customer)
    decisions = [json.loads(line) for line in (run / "authority-decisions.jsonl").read_text().splitlines()]
    report["decisions"] = [entry for entry in decisions if entry["tenant"] == "B"]
    admit, release, revoke, deny = report["decisions"]
    check([entry["op"] for entry in report["decisions"]] == ["pivot", "pivot", "revoke", "pivot"]
          and admit["principal"] == release["principal"] == deny["principal"]
          and admit["issuer_key_sha256"] == deny["issuer_key_sha256"]
          and admit["body_sha256"] == deny["body_sha256"]
          and revoke == report["revocation"] and deny["pdp"] == "deny"
          and deny["grant"] == "denied" and deny["gnap_status"] == 401
          and deny["policy_version"] == revoke["policy_version"] != release["policy_version"],
          "Expected the withdrawn grant and new local policy to refuse the original signed request")
    report["binary_sha256"] = {"authority": file_sha256(binary), "sql-scope": file_sha256(sources.validator)}
    with (run / "beneficiary.json").open("x") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    print(f"PASS {run / 'beneficiary.json'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--authority", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    signal.signal(signal.SIGALRM, signal.default_int_handler)
    signal.alarm(480)
    try:
        run_service(args.run, args.socket, args.authority.resolve(strict=True))
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    main()
