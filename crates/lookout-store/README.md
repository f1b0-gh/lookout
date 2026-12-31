# Rule and exception registry

Lookout stores immutable operational Sigma exception revisions, attributed
decisions and deployment receipts in PostgreSQL. Shared rules and tests remain
in Git. A trusted builder combines an exact Git commit with a snapshot into a
V1 package; exported JSON and retained bytes are immutable evidence.

The Store manages governance. RSigma validates Sigma predicates and prepares
effective and observation collections; runner and Detectr adapters enforce
bounded execution admission. Pipelinr owns orchestration and alert delivery.

## Authority and provisioning

Every transaction rechecks the authenticated actor, active tenant binding,
owner-team membership and registry-manager grant. Deployment operations also
require an active tenant/environment/pipeline scope. A trusted host supplies the
actor identity and PostgreSQL connection; the console does not authenticate users.

After creating the actor, team and membership, provision their UUIDs through psql
variables `owner_team`, `manager_actor` and `human_approver`:

```sql
BEGIN;
INSERT INTO lookout.registry_tenant (tenant, team_id)
VALUES ('acme', :'owner_team');
INSERT INTO lookout.registry_scope (tenant, environment, pipeline)
VALUES ('acme', 'production', 'endpoint');
INSERT INTO lookout.registry_manager (tenant, team_id, actor_id)
VALUES ('acme', :'owner_team', :'manager_actor');
INSERT INTO lookout.registry_human_approver (tenant, actor_id)
VALUES ('acme', :'human_approver');
COMMIT;
```

Use `active` flags to withdraw grants. Every approval requires qualification of
the exact revision body and a current human-approver grant, including manager
proposals. `record_site_qualification` binds the compiler, processing and catalogue
identities; packages with different context are refused. The trusted adapter
supplies compiler/test evidence. Observation counts do not replace qualification.

## Exception lifecycle

`propose_exception` (also exposed as `propose_site_exception`) appends a revision
starting at 1. `propose_from_disposition` additionally retains the investigation,
evidence, disposition and expected case revision in the same transaction.
A proposal leaves the current approval effective until an explicit decision.
`decide_exception` approves the latest qualified revision or revokes the current
approval. Bodies and decisions remain immutable and attributed.

Every mutation requires the expected tenant generation and an idempotency key.
An identical retry returns its recorded receipt after current authority checks;
changed inputs under the same key are refused.

The single exception body contains:

```text
id, revision, tenant, rule_commit, rule_ids, filter_yaml,
valid_from, valid_until, reason, owner, ticket, mode
```

`mode` is `observe` or `enforce`. IDs target exact detections. Owner and ticket are
required, validity is finite, and the body has no environment/pipeline selectors.
The Sigma Filter negates a positive site-and-behavior candidate. RSigma requires
an exact `site.id|cased` guard in each OR branch, mapped to Normalizr's trusted
`ecspect.target.ingestion_site.id`. Observe measures targeted matches after shared
Git filters and before all operational exclusions; enforce removes those matches
before correlation. The Store does not evaluate events or infer a site.

## Snapshots and deployment

`registry_snapshot` and `site_registry_snapshot` export the same V1 shape using
the PostgreSQL clock and a lease of at most 300 seconds. A package's admission
interval ends at the first lease, future-start or active-end boundary.
Package and snapshot must both use `version: 1`; old selector-based exception
bodies and other wire versions are refused.

`desire_package` retains exact bytes after checking the current approved snapshot,
qualification context and authority. Desired and acknowledged generations remain
separate. `acknowledge_package` binds the receipt to the exact package; it does
not prove that every worker is running it. `restore_package` reuses retained bytes
only while generation, authority and validity still permit activation. Expired
bytes remain audit evidence. Revocation reaches disconnected workers through
replacement or lease expiry; the host owns refresh and replay policy.

## Local console

Set `LOOKOUT_DATABASE_URL` and `LOOKOUT_REGISTRY_ACTOR` in the trusted host, then
run `cargo run --locked -p lookout-store --example registry-admin -- COMMAND`.
These commands illustrate successive registry and deployment generations:

```text
migrate
propose propose-1 0 exception.json
qualify-proposal qualify-1 1 qualification.json
approve acme approve-1 2 authorized-tool 1
snapshot acme production endpoint 300
desire desire-1 0 package.json
status acme production endpoint
ack acme production endpoint ack-1 1 <package-id>
retained acme production endpoint <package-id>
restore acme production endpoint restore-1 1 <package-id>
revoke acme revoke-1 3 authorized-tool 1
```

`qualification.json` contains `SiteQualification { report, context }`; `report`
binds the exact exception body digest, candidate package, compiler and processing
identities. It is an attestation from the trusted testing adapter, not a user
assertion. Save snapshot output for the package builder. `retained` writes the
original bytes to stdout; other receipts are JSON.

The site-oriented type and method names are aliases or delegating entry points
for this one contract. They do not select another protocol or approval policy.

## Detectr finding and advice publications

Migration 8 installs the Detectr projection in the Lookout investigation
database. Provision an active `lookout.registry_tenant` row for each tenant and
its destination team. Configure Pipelinr's PostgreSQL publisher against that
database and grant its dedicated role the projection entry point. With psql role
name variables `publisher_role` and `reader_role`, run the following as the
object owner.

```sql
GRANT USAGE ON SCHEMA lookout TO :"publisher_role";
GRANT EXECUTE ON FUNCTION lookout.project_detectr(text,text,text) TO :"publisher_role";
GRANT SELECT ON lookout.detectr_alert_overview TO :"reader_role";
```

The publisher also needs its normal insert/select privileges on
`public.pipelinr_alerts`. Keep Lookout's projection tables and tenant bindings
writable only by the administrator. The projection checks the trusted route,
envelope identity and payload bytes. The first finding creates an alert
reference with the candidate ID as its external ID and the receipt digest as
its revision. A child arriving before its base fails the transaction with
SQLSTATE 23503. An exact replay succeeds. Changed bytes at the same publication
ID fail with 23505.

The alert inbox and case overview include a nullable `detectr` object carrying
source occurrence time at its original precision, finding provenance and the
four most recently accepted advice publications. `advice_has_more` identifies
a truncated history. The API retains the numeric class scores. The workspace displays them as
uncalibrated percentages alongside the model revision and profile/result digests. Refresh an open investigation to see later
publications. Only investigation actions change its recorded conclusion.

### Source observations for Sysmon ProcessAccess

Migration 9 lets an enrolled source publisher attach a verified Sysmon Event 10
observation to an existing finding. Before publication, the publisher verifies
the native file digest, record, occurrence time and finding receipt, and selects
the source fields authorized for this tenant's alert readers. ECSpect Next
catalogue V20261111 declares the source activity as `process/handle_open` in
`detection.sysmon-process-access`. Detectr publishes the derived rule match as
`detection/alert` in `detectr.matches`. The caller, target and granted rights on
the card come from the verified Sysmon record.

As the schema owner, run these commands to enroll a separate delivery login.
Set the psql variables to the tenant and delivery login name.

```sql
BEGIN;
GRANT USAGE ON SCHEMA lookout TO :"source_role";
GRANT EXECUTE ON FUNCTION lookout.project_detectr_observation(text,text,text) TO :"source_role";
INSERT INTO lookout.detectr_observation_publisher(tenant,publisher) VALUES (:'tenant', :'source_role');
COMMIT;
```

Connect as the enrolled login and call
`lookout.project_detectr_observation(tenant, publication_id, payload_text)`.
The projector checks the login's `session_user` and the active tenant/team
binding. The publisher needs only the grants above. Existing investigation
readers use their current grant on `lookout.detectr_alert_overview`.

Send up to 4,096 UTF-8 bytes of JSON with unique keys. Supply each of the
following required strings.

| Field | Value |
| --- | --- |
| `format` | `lookout.source-observation/1` |
| `kind` | `windows.sysmon.10` |
| `tenant`, `publication_id`, `receipt_sha256`, `source_event_id`, `observed_at` | Exact values from the finding, including the original timestamp precision |
| `source_sha256` | Lowercase SHA-256 hex digest of the verified native source file |

Omit unavailable optional fields. `caller_image` and `target_image` accept
at most 512 UTF-8 bytes each. `granted_access` accepts a `0x` prefix and one
to eight hex digits. `event_record_id` is the native XML `System/EventRecordID`
as an unsigned 64-bit decimal string in canonical form (`"0"` or a nonzero
first digit). An explicit source assessment may supply `analytic_confidence`
as an object containing `value` and `scale` strings of up to 128 bytes each.

On the first release PostgreSQL records `available_at` using its own clock.
Byte-identical retries retain that timestamp. Changed bytes for the same finding
fail with SQLSTATE 23505. The inbox and case overview expose the released fields
under `detectr.observation` while the tenant/team binding is active. They omit
this field when no observation is available. The finding retains its original
event time, provenance and separately published advice.

## Reviewed site alert routing

Migration 10 installs `lookout.retain_active_site_route(text)`, owned by the trusted registry table owner that runs the migrations. The function locks an active tenant row through the reader's transaction and returns its team UUID. Its search path is fixed and its body performs only the registry lookup with a row lock. After the reviewed reader is approved, grant its existing database role `EXECUTE ON FUNCTION lookout.retain_active_site_route(text)`. It also requires `USAGE` on the schema and `SELECT` on the registry and alert overview. These privileges belong to the service identity. Browser authorization and the site publication pins are checked for each request.

[Architecture](ARCHITECTURE.md)
