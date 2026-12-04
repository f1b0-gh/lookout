"""Offline campaign assertions on the private, local authority driver."""
import json
import subprocess
import sys

def require(value, context):
    if not value:
        raise RuntimeError(context)

def main(binary):
    with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as p:
        def ask(tenant, op, allow, **params):
            if op in {"export", "summary"}:
                params.setdefault("body", {"recipient": "mssp", "projection": "alerts-per-rule-15m-v1"})
            p.stdin.write(json.dumps({"tenant": tenant, "op": op, **params}) + "\n")
            p.stdin.flush()
            result = json.loads(p.stdout.readline())
            require(result["allow"] is allow, result)
            print(json.dumps(result), flush=True)
            return result
        a = ask("A", "summary", True)
        b = ask("B", "summary", True)
        require(a["principal"] == b["principal"], "analyst changed")
        require(a["issuer_key_sha256"] != b["issuer_key_sha256"], "issuer keys reused")
        require(a["issuer"] != b["issuer"], "issuer names reused")
        ask("A", "export", False, body={"recipient": "outsider", "projection": "alerts-per-rule-15m-v1"})
        outside = ask("A", "summary", False, body={"recipient": "mssp", "projection": "new"})
        require(outside["grant"] == "authorized" and outside["pdp"] == "deny", outside)
        ask("A", "pivot", False)
        ask("A", "evidence", False)
        ask("B", "pivot", True)
        ask("B", "evidence", True)
        alert_ref = {"recipient": "mssp", "projection": "customer-alert-ref-v1"}
        for op in ("alert_export", "alert_queue"):
            ask("A", op, False, body=alert_ref)
            ask("B", op, True, body=alert_ref)
            ask("B", op, False, body={"recipient": "mssp", "projection": "alerts-per-rule-15m-v1"})
        workers = [ask(t, "export", True) for t in ["A", "B"]]
        require(len({a["principal"], *(w["principal"] for w in workers)}) == 3, "credential overlap")
        ask("A", "summary", False, principal=workers[0]["principal"])
        ask("B", "revoke", True)
        for op in ["summary", "pivot", "evidence"]:
            result = ask("B", op, False)
            require(result["grant"] == "denied" and result["pdp"] == "deny", result)
        ask("B", "export", True)
        ask("B", "alert_queue", False, body=alert_ref)
        ask("B", "alert_export", True, body=alert_ref)
        ask("A", "summary", True)
        p.stdin.close()
        require(p.wait(timeout=30) == 0, "authority exit")

if __name__ == "__main__":
    main(sys.argv[1])
