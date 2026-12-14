"""Qualify the independent X1, X2 and Y data services with digest-pinned images."""
import json
import os
from pathlib import Path
import tempfile

from source import Sources, check


def main():
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix="mssp-three-sources.", dir="/tmp/lookout"))
    print(run, flush=True)
    expected = {"X1": [101, 102], "X2": [201, 202], "Y": [301, 302]}
    with Sources(run, tenants=tuple(expected)) as sources:
        from database_summary import qualify_materializations

        isolation = sources.isolation()
        check(len({pair["network_id"] for pair in isolation.values()}) == 3,
              "Different tenants share a network")
        cases = {}
        for tenant, ids in expected.items():
            hits = sources.pivot(tenant)
            check([row["id"] for row in hits] == ids, "Independently seeded IDs did not match")
            check(sources.pivot(tenant, "203.0.113.99") == [], "Unexpected negative control hit")
            summary = qualify_materializations(sources, tenant)
            check([s["postgres"][0]["count"] for s in summary["stages"]] == [1, 1, 2, 2],
                  "Wrong results after replay or late arrival")
            for stage in summary["stages"]:
                receipt = stage["native_via_postgres"]
                check(receipt["native_finish"]["user"] == "summary_reader"
                      and receipt["remote_sql"] == receipt["native_finish"]["query"]
                      and "released.rule_counts_15m" in receipt["remote_sql"],
                      "Restricted native summary was not read over its PG foreign mapping")
            cases[tenant] = {"hits": hits, "materialization": summary}
    (run / "results.json").write_text(json.dumps({"pairs": isolation, "tests": cases}, indent=2) + "\n")
    print(f"PASS {run / 'results.json'}", flush=True)


if __name__ == "__main__":
    main()
