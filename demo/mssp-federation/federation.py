"""Run one headless Y -> X1 and X2 cross-search campaign over a shared lo-hop relay."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Address
import multiprocessing
import os
from pathlib import Path
import tempfile

from beneficiary import save, serve
from cross_search import CASES, SUMMARY, SUMMARY_PATH, combined, encode, path_for, search_body
from federation_http import decode_reply, request_bytes
from source import Sources
from store import Store

ROOT = Path("/tmp/lookout")
TENANTS = tuple(CASES)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def private_run(prefix):
    require(ROOT.resolve(strict=True) == ROOT and ROOT.stat().st_uid == os.getuid(), "Unsafe fixture root")
    return Path(tempfile.mkdtemp(prefix=prefix + ".", dir=ROOT))


class Site:
    def __init__(self, tenant, authority, public, validator):
        self.run = private_run("fx-" + tenant)
        context = multiprocessing.get_context("spawn")
        self.pipe, child = context.Pipe()
        self.process = context.Process(target=serve, args=(child, tenant, self.run, authority, public, validator))
        self.process.start()
        child.close()

    def receive(self, expected):
        if not self.pipe.poll(180):
            raise TimeoutError(f"Beneficiary timeout: {self.run}")
        state, value = self.pipe.recv()
        if state != expected:
            raise RuntimeError(value)
        return value

    def call(self, name):
        self.pipe.send(name)
        return self.receive("ok")

    def close(self):
        try:
            if self.process.is_alive():
                self.pipe.send("stop")
        except (BrokenPipeError, OSError):
            pass
        finally:
            self.pipe.close()
            self.process.join(90)
            if self.process.is_alive():
                self.process.terminate()
                self.process.join(90)
            require(self.process.exitcode == 0, f"Beneficiary failed: {self.run}")


def exchange(network, tenant, request):
    return decode_reply(network.request(tenant, request_bytes(request)))


def fanout(network, signer, body):
    # Both requests carry the same SQL and event window, signed for different recipients.
    requests = {t: signer.sign(t, path_for(t), body) for t in TENANTS}
    with ThreadPoolExecutor(max_workers=len(requests)) as workers:
        exchanges = {t: workers.submit(exchange, network, t, request) for t, request in requests.items()}
        replies = {}
        for tenant, future in exchanges.items():
            try:
                status, reply = future.result()
            except (OSError, EOFError, TimeoutError):
                replies[tenant] = {"status": "unavailable"}
                continue
            require((status, reply["status"]) in {(200, "complete"), (403, "denied"), (503, "unavailable")},
                    "Unexpected beneficiary HTTP result")
            replies[tenant] = reply
    return combined(replies)


def policy_checks(network, signer, sites, body):
    before = sites["X2"].call("snapshot")["log_sha256"]
    target = path_for("X2")
    requests = {
        "cedar_wrong_case": signer.sign("X2", path_for("X1"), body),
        "gnap_wrong_issuer": signer.sign("X2", target, body, token_tenant="X1"),
        "dogwood_incident_closed": signer.sign("X2", target, body),
    }
    for name, req in requests.items():
        status, answer = exchange(network, "X2", req)
        require(status == 403 and answer == {"status": "denied"}, name)
    after = sites["X2"].call("snapshot")
    require(before == after["log_sha256"], "Denied request reached X2 Antalya")
    checks = after["audit"][-len(requests):]
    for name, check in zip(requests, checks, strict=True):
        require(check["allow"] is False, f"{name} unexpectedly admitted")
    require(checks[0].get("grant") == "authorized" and checks[0].get("pdp") == "deny", "Expected Cedar refusal")
    require(checks[1].get("grant") == "denied", "Expected issuer refusal")
    require(checks[-1].get("dogwood", {}).get("decision") == "deny" and checks[-1].get("pdp") == "allow",
            "Expected independent Dogwood refusal")
    return dict(zip(requests, checks, strict=True))


def campaign(run, authority, transport, validator, selected_ip):
    from authority.peers import Signer
    from database_summary import qualify_materializations
    from relay.beneficiary import investigator_log
    from transport.network import Network
    os.environ.update(TMPDIR=str(run), MSSP_SQL_SCOPE=str(validator))
    with ExitStack() as stack:
        signer = stack.enter_context(Signer(authority))
        sites = {}
        for tenant in TENANTS:
            site = Site(tenant, authority, signer.public, validator)
            stack.callback(site.close)
            sites[tenant] = site
        y = stack.enter_context(Sources(run, tenants=("Y",)))
        endpoints = {t: Path(s.receive("ready")) for t, s in sites.items()}
        pairs = y.isolation()
        for site in sites.values():
            pairs.update(site.call("isolation"))
        require(len({v["network_id"] for v in pairs.values()}) == 3 and set(pairs) == {*TENANTS, "Y"},
                "Expected three private two-database networks")
        print("Verified isolated PostgreSQL and Antalya pairs for Y, X1 and X2", flush=True)
        store = Store.in_tenant_database(run, y.customers["Y"], TENANTS)
        local_ids = [r["id"] for r in y.pivot("Y")]
        require(local_ids == [301, 302], "Wrong Y-only source control")

        # Local operator qualification performs no customer-to-Y data delivery.
        with ThreadPoolExecutor(max_workers=len(sites)) as workers:
            pending = {t: workers.submit(site.call, "qualify") for t, site in sites.items()}
            qualify_materializations(y, "Y")
            local_report = y.customers["Y"].work / "materialization.json"
            materialization = {"Y": {"report": str(local_report), "sha256": sha256(local_report.read_bytes()).hexdigest()}}
            materialization.update((t, result.result()) for t, result in pending.items())
        save(run / "materializations.json", materialization)
        print("Verified PostgreSQL refreshes and Antalya insert-time counts for all three tenants", flush=True)
        body = encode(search_body("203.0.113.7"))
        local_before = investigator_log(y.customers["Y"])
        setup_ids = {t: set(site.call("snapshot")["finished"]) for t, site in sites.items()}
        with Network(run, transport, endpoints) as network:
            print("Y opened authenticated WIC streams to both beneficiaries", flush=True)
            for t in TENANTS:
                status, reply = exchange(network, t, signer.grant(t))
                require(status == 200, f"{t} refused the analyst grant request")
                signer.accept(t, reply)
            refusals = policy_checks(network, signer, sites, body)
            for site in sites.values():
                site.call("incident")
            original = signer.sign("X2", path_for("X2"), body)
            before_tamper = sites["X2"].call("snapshot")["log_sha256"]
            status, refusal = exchange(network, "X2", replace(original, body=body + b" "))
            tamper = sites["X2"].call("snapshot")
            proof = tamper["audit"][-1]
            require((status, refusal) == (403, {"status": "denied"})
                    and proof.get("reason") == "authority_refused" and "pdp" not in proof
                    and tamper["log_sha256"] == before_tamper,
                    "Changed signed bytes must fail before policy evaluation or source dispatch")
            refusals["tampered_body"] = proof
            fields = search_body("203.0.113.7")
            fields["sql"] = fields["sql"].replace("id, ts", "id, host_group, ts")
            before_fields = sites["X1"].call("snapshot")["log_sha256"]
            status, refusal = exchange(network, "X1", signer.sign("X1", path_for("X1"), encode(fields)))
            require((status, refusal) == (403, {"status": "denied"}), "Unreleased column admitted")
            field_check = sites["X1"].call("snapshot")
            require(field_check["log_sha256"] == before_fields and field_check["audit"][-1]["pdp"] == "deny",
                    "Disallowed fields reached the source or bypassed Cedar")
            refusals["cedar_extra_column"] = field_check["audit"][-1]
            first = fanout(network, signer, body)
            expected = [("X1", 101), ("X1", 102), ("X2", 201), ("X2", 202)]
            require([(r["tenant"], r["id"]) for r in first["rows"]] == expected, "Wrong attributed cross-search rows")
            zero = fanout(network, signer, encode(search_body("203.0.113.99")))
            require(zero["answered"] == list(TENANTS) and not zero["rows"], "Unknown tenant reported as zero")

            observed = [first, zero]
            if selected_ip == "203.0.113.7":
                selected = first
            elif selected_ip == "203.0.113.99":
                selected = zero
            else:
                selected = fanout(network, signer, encode(search_body(selected_ip)))
                require(selected["answered"] == list(TENANTS), "User-selected search did not complete")
                observed.append(selected)

            summaries = {}
            for t in TENANTS:
                status, batch = exchange(network, t, signer.sign(t, SUMMARY_PATH, encode(SUMMARY)))
                require(status == 200 and batch["tenant"] == t and batch["count"] == 2, "Wrong released summary")
                require(store.apply(t, batch) == "applied" and store.apply(t, batch) == "duplicate",
                        "Summary retry changed Y's PostgreSQL state")
                summaries[t], = store.summary(t)
            before = sites["X2"].call("snapshot")["log_sha256"]
            sites["X2"].call("disconnect_http")
            try:
                outage = fanout(network, signer, body)
                observed.append(outage)
                require(outage["answered"] == ["X1"] and outage["outcomes"]["X2"] == {"status": "unavailable"}
                        and [(r["tenant"], r["id"]) for r in outage["rows"]] == expected[:2],
                        "X2 HTTP outage lost X1 results or appeared as a zero")
            finally:
                sites["X2"].call("restore_http")
            require(sites["X2"].call("snapshot")["log_sha256"] == before,
                    "Unreachable beneficiary still dispatched a native query")
            recovered = fanout(network, signer, body)
            observed.append(recovered)
            require([(r["tenant"], r["id"]) for r in recovered["rows"]] == expected,
                    "Recovery did not restore both beneficiary reads on the admitted streams")
            before = sites["X2"].call("snapshot")["log_sha256"]
            sites["X2"].call("revoke")
            after = fanout(network, signer, body)
            observed.append(after)
            require(after["answered"] == ["X1"] and after["outcomes"]["X2"] == {"status": "denied"}
                    and [(r["tenant"], r["id"]) for r in after["rows"]] == expected[:2], "Incorrect partial result")
            x2 = sites["X2"].call("snapshot")
            require(before == x2["log_sha256"] and x2["finished"], "Withdrawn read changed X2's investigator query log")
            receipt = x2["audit"][-1]
            require(not receipt["allow"] and receipt["grant"] == "denied", "X2 lacked a current grant refusal")
            status, reply = exchange(network, "X2", signer.sign("X2", SUMMARY_PATH, encode(SUMMARY)))
            require((status, reply) == (403, {"status": "denied"}), "X2 summary still readable after withdrawal")
        require(local_before == investigator_log(y.customers["Y"]), "Remote search read Y Antalya")
        native_receipts = {}
        for t, site in sites.items():
            snapshot = site.call("snapshot")
            finishes = set(snapshot["finished"]) - setup_ids[t]
            receipts = snapshot["receipts"]
            successful = [r["outcomes"][t]["execution"] for r in observed if t in r["answered"]]
            require(set(successful) == set(receipts) and
                    finishes == set(receipts.values()),
                    f"{t} beneficiary execution journals and native Antalya completions differ")
            native_receipts[t] = receipts
        return {"status": "pass", "database_pairs": pairs, "Y_local_ids": local_ids,
                "Y_remote_search_native_reads": 0, "beneficiary_native_queries": native_receipts,
                "selected_search": {"ip": selected_ip, **selected}, "first": first, "absent_ip": zero, "after_X2_revocation": after,
                "during_X2_HTTP_outage": outage, "after_recovery": recovered,
                "X2_query_log_unchanged": True, "X2_native_query_ids": sorted(set(x2["finished"]) - setup_ids["X2"]),
                "Y_received_summaries": summaries, "refusal_controls": refusals, "network": network.evidence,
                "materializations": str(run / "materializations.json"),
                "beneficiary_runs": {t: str(s.run) for t, s in sites.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("authority", "transport", "sql-scope"):
        parser.add_argument("--" + flag, type=lambda p: Path(p).resolve(strict=True), required=True)
    parser.add_argument("--ip", type=IPv4Address, default=IPv4Address("203.0.113.7"),
                        help="IPv4 address to search for in both beneficiaries")
    args = parser.parse_args()
    os.umask(0o077)
    run = private_run("fx")
    print(f"Run directory: {run}", flush=True)
    results = campaign(run, args.authority, args.transport, args.sql_scope, str(args.ip))
    save(run / "results.json", results)
    selected = results["selected_search"]
    for tenant, result in selected["outcomes"].items():
        count = result["matches"]
        noun = "match" if count == 1 else "matches"
        print(f"{tenant} {selected['ip']}: {count} {noun} ({result['coverage']})")
    print(f"PASS {run / 'results.json'}", flush=True)


if __name__ == "__main__":
    main()
