# Lookout

Lookout is the governed read and investigation application. Pipelinr owns
telemetry ingestion and publication into Antalya. Response/remediation is deferred.

Use Rust application services, PostgreSQL investigation storage and read access
through the selected extensions, and Astrok with SolidJS 2 for user interfaces.
Reuse maintained LO/GNAP and SQL coordination contracts rather than substituting
fixture authentication or permissive query execution.

Human and AI consumers work on the same attributed, versioned investigation
objects under their own authority. Keep observations, evidence, uncertainty,
proposals and recorded decisions distinct. Preserve the source and policy context
of query results. Separate event time from case activity.

Keep exploratory code in independent repositories under ignored `local/`.
Maintained product builds must not depend on that ignored code. Put build outputs,
test databases and temporary files in owned non-symlink `/tmp/lookout/<run>/`
directories. Keep the existing sibling projects unchanged unless explicitly needed
and authorized. Do not claim that a fixture proves deployed behavior.

## Shared skills

Use [skills-dev](https://github.com/f1b0-gh/skills-dev) for relevant work:
`skills/rust-discipline/SKILL.md` for Rust policy, `skills/rust-skills/` for
selected Rust references, and `skills/clickhouse-sql/SKILL.md` for ClickHouse.
Read these in the shared repository or an installed copy; project contracts,
dependency constraints and validation commands take precedence over examples.
Keep maintained instructions and documentation in English.

## Antislop

Before completing code changes, run the pinned Antislop tool and policy from
`~/codex/lo` (`scripts/check-antislop.py` and `config/antislop.json`).
Scan the changed source and tests; adapt file selection to this repository.
Review findings in context, fix relevant issues, and explain false positives.
Report an unavailable tool or an unfinished scan instead of claiming a pass.

## Review the user guides

When the demo, sign-in flow, investigation workflow or deployment requirements changes, update the affected guide and examples in the same change. Check commands, local links and the scope of any measurements. Identify the released artifact and tag, or link the reviewed main commit for a source-only product. Keep work plans and unfinished tasks in contributor workspaces outside the published user guides.
