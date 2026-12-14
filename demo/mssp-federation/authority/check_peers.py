"""Exercise two independent beneficiaries and sender-owned message signatures."""
import hashlib
import json
import sys
import time
from contextlib import ExitStack
from dataclasses import replace

from peers import Issuer, Signer

CASES = {"X1": "00000000-0000-4000-8000-000000000001", "X2": "00000000-0000-4000-8000-000000000002"}
QUERY = json.dumps({"sql": "SELECT id, ts, src_ip FROM logs WHERE src_ip = '203.0.113.7' ORDER BY id", "from": "2026-11-28T09:00:00Z", "to": "2026-11-28T09:15:00Z"}).encode()
SUMMARY = b'{"projection":"alerts-per-rule-15m-v1","recipient":"Y"}'
ROWS = b'[{"id":101,"ts":"2026-11-28T09:01:00Z","src_ip":"203.0.113.7"}]'


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def main(binary):
    with ExitStack() as stack:
        y = stack.enter_context(Signer(binary))
        peers = {t: stack.enter_context(Issuer(binary, t, y.public)) for t in CASES}
        identities = [x.identity for x in peers.values()]
        require(len({i["issuer_key_sha256"] for i in identities}) == 2, "independent issuer keys")
        require(len({i["audience"] for i in identities}) == 2, "independent audiences")
        require(len({i["analyst"] for i in identities}) == 1, "same analyst at both tenants")
        require(len({i["worker"] for i in identities} | {identities[0]["analyst"]}) == 3,
                "worker and analyst credentials are disjoint")
        paths = {t: f"/api/cases/{case}/queries" for t, case in CASES.items()}
        for t, x in peers.items():
            grant = x.handle(y.grant(t))
            y.accept(t, grant)
            result = x.handle(y.sign(t, paths[t], QUERY))
            require(result["grant"] == "authorized" and result["pdp"] == "allow" and result["dogwood"]["decision"] == "deny" and not result["allow"], "Dogwood missing incident")
            x.incident(True, f"{t}/fixture-alert/42")
            require(x.handle(y.sign(t, paths[t], QUERY.replace(b"203.0.113.7", b"198.51.100.123")))["allow"], "canonical independent indicator")
            require(not x.handle(y.sign(t, paths[t], QUERY.replace(b"id, ts", b"id, site")))["allow"], "projection refusal")
            require(not x.export(b'{"recipient":"Y","projection":"alerts-per-rule-15m-v1","raw":true}')["allow"], "summary shape refusal")
            proof = y.sign(t, paths[t], QUERY)
            result = x.handle(proof)
            require(result["allow"] and result["dogwood"]["source"] == f"{t}/fixture-alert/42", "Dogwood open incident")
            require(result["body_sha256"] == hashlib.sha256(QUERY).hexdigest(),
                    "authenticated original request bytes")
            require(not x.handle(proof)["allow"], "anti-replay")
            released = x.release(result["context"], ROWS)
            require(released["allow"] and released["result_sha256"] == hashlib.sha256(ROWS).hexdigest(), "release exact bytes")
            require(not x.release(result["context"], ROWS)["allow"], "one-use release")
            x.discard(result["context"])
            abandoned = x.handle(y.sign(t, paths[t], QUERY))["context"]
            x.discard(abandoned)
            x.discard(abandoned)
            require(not x.release(abandoned, ROWS)["allow"], "discarded read cannot release")
            if t == "X1":
                started = time.monotonic()
                deadlines = []
                for _ in range(33):
                    admission = x.export(SUMMARY)
                    deadlines.append(admission["valid_until"])
                    x.discard(admission["context"])
                after_discard = x.handle(y.sign(t, paths[t], QUERY))
                require(x.release(after_discard["context"], ROWS)["allow"],
                        "discarded contexts preserve capacity for later release")
                print(json.dumps({"control": "discarded admissions", "tenant": t,
                                  "discarded": len(deadlines), "fresh_release": True,
                                  "elapsed_seconds": round(time.monotonic() - started, 3),
                                  "before_earliest_expiry": time.time() < min(deadlines)}))
            grant_scope = x.handle(y.sign(t, "/api/exports/summary", SUMMARY))
            require(not grant_scope["allow"] and grant_scope["grant"] == "denied", "worker grant isolation")
            proof = y.sign(t, paths[t], QUERY)
            require(not x.handle(replace(proof, body=QUERY+b" "))["allow"], "modified body")
            proof = y.sign(t, paths[t], QUERY)
            require(not x.handle(replace(proof, path="/api/summaries/alerts-per-rule-15m-v1"))["allow"],
                    "changed signed request target")
            unrelated_headers = [(key, "unknown.invalid" if key.lower() == "host" else value)
                                 for key, value in proof.headers]
            require(not x.handle(replace(proof, headers=unrelated_headers))["allow"], "wrong virtual host")
            wrong = x.handle(y.sign(t, paths["X1" if t == "X2" else "X2"], QUERY))
            require(wrong["grant"] == "authorized" and wrong["pdp"] == "deny" and not wrong["allow"], "Cedar case scope")
            require(x.handle(y.sign(t, "/api/summaries/alerts-per-rule-15m-v1", SUMMARY))["allow"], "reader summary")
            require(x.export(SUMMARY)["allow"], "worker export")
            require(not x.export(SUMMARY.replace(b'"Y"', b'"Z"'))["allow"], "wrong export recipient")
            print(json.dumps(released))
        foreign = peers["X2"].handle(y.sign("X2", paths["X2"], QUERY, token_tenant="X1"))
        require(foreign["grant"] == "denied" and not foreign["allow"], "foreign token signed at proper origin")
        x = peers["X1"]
        pending = x.handle(y.sign("X1", paths["X1"], QUERY))["context"]
        x.incident(False, "X1/local-closure/1")
        require(not x.release(pending, ROWS)["allow"], "incident closed during source read")
        x.incident(True, "X1/local-reopen/2")
        pending = x.handle(y.sign("X1", paths["X1"], QUERY))["context"]
        x.revoke()
        require(not x.release(pending, ROWS)["allow"], "grant withdrawn during source read")
        after = x.handle(y.sign("X1", paths["X1"], QUERY))
        require(after["grant"] == "denied" and not after["allow"], "withdrawn token")
        require(x.export(SUMMARY)["allow"], "worker survives analyst withdrawal")
        require(peers["X2"].handle(y.sign("X2", paths["X2"], QUERY))["allow"], "other tenant still live")


if __name__ == "__main__":
    main(sys.argv[1])
