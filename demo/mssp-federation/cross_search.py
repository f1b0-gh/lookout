"""Bounded IP-search contract and tenant-attributed results for the headless campaign."""

from ipaddress import IPv4Address
import json
import re

CASES = {"X1": "00000000-0000-4000-8000-000000000001",
         "X2": "00000000-0000-4000-8000-000000000002"}
START = "2026-11-28T09:00:00Z"
END = "2026-11-28T09:15:00Z"
SELECT = "SELECT id, ts, src_ip FROM logs WHERE src_ip = '{}' ORDER BY id"
PROJECTION = "alerts-per-rule-15m-v1"
SUMMARY_PATH = "/api/summaries/" + PROJECTION
SUMMARY = {"recipient": "Y", "projection": PROJECTION}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def path_for(tenant):
    return f"/api/cases/{CASES[tenant]}/queries"


def search_body(ip):
    return {"sql": SELECT.format(IPv4Address(ip)), "from": START, "to": END}


def admitted_ip(body):
    if not isinstance(body, dict) or not isinstance(body.get("sql"), str):
        raise ValueError("Expected an IP search")
    match = re.search(r"'([0-9.]{7,15})'", body["sql"])
    if not match:
        raise ValueError("Expected one IPv4 literal")
    ip = str(IPv4Address(match[1]))
    if body != search_body(ip):
        raise ValueError("Only the enrolled projection and event window are supported")
    return ip


def combined(replies):
    rows, outcomes, answered = [], {}, []
    for tenant, reply in replies.items():
        status = reply["status"]
        if status in ("denied", "unavailable"):
            outcomes[tenant] = {"status": status}
            continue
        if status != "complete" or reply.get("tenant") != tenant:
            raise ValueError("Beneficiary response does not match the requested route")
        execution = reply["execution"]
        for row in reply["rows"]:
            rows.append({**row, "tenant": tenant, "execution": execution})
        answered.append(tenant)
        outcomes[tenant] = {"status": status, "execution": execution, "coverage": reply["coverage"],
                            "matches": len(reply["rows"])}
    return {"answered": answered, "outcomes": outcomes, "rows": rows}
