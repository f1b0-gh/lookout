# How Lookout delivers an investigation result

An analyst can save a search, share a case and run the search again. Each run needs current authority to read the source and to deliver the answer. A saved search stores the question and its time window. A retained result records what the source returned on a particular run.

## Follow a handoff

The [README walkthrough](README.md#hand-an-investigation-to-bob) starts with
Alice saving SQL and assigning Bob a question. Bob’s browser can load the
SQL without running it. His current membership and saved-search visibility
determine whether he can open it. His own authority applies when he runs it.
The [browser test](web/tests/local-backend.mjs) checks that loading the search
preserves his UTC window and sends no query.

The [HTTPS listener](crates/lookout-server/src/tls.rs) serves one origin.
It forwards requests to the loopback HTTP service. Keycloak verifies identity,
the host holds the session and GNAP checks each operation. PostgreSQL stores
cases and evidence. Separate [ledger streams](crates/lookout-server/README.md#ledger-placement)
hold authority state. The browser has no database credentials.
The [GNAP capacity test](docs/GNAP-CAPACITY.md) measures grant creation,
first authorization, storage and recovery across independent streams.

## Who controls a read

The API binds the caller’s authority to the source before execution. It retains the result and its protected receipt before sending rows to the caller.

```mermaid
flowchart TD
    UI[Analyst workspace] -->|HTTPS request| API[Lookout API]
    API -->|Check session and access| Access[Identity and data policy]
    Access -->|Authorized lease| API
    API -->|Enrolled query| Exec[Query executor]
    Exec -->|Bounded read| Source[PostgreSQL source extension]
    Source -->|Rows and origin| Exec
    Exec -->|Completed query| API
    API -->|Retain result and receipt| DB[(Investigation database)]
    API -->|Guarded response| UI
```

The [server](crates/lookout-server/src/main.rs) assembles the application. The [web workspace](web/README.md) presents alerts, cases and searches. [Authentication](crates/lookout-auth/src/lib.rs) identifies the caller. [Access policy](crates/lookout-access/src/data_policy.rs) limits what the caller can read. A teammate opening a shared case uses their own authority.

## From request to evidence

1. The [query handler](crates/lookout-api/src/query.rs) binds policy to the request lease, obtains the source enrollment and derives a delivery lease. A refusal at any of these steps stops execution.
2. The [executor](crates/lookout-executor/src/lib.rs) reads the configured source through its PostgreSQL extension. The [source guide](crates/lookout-server/SOURCES.md) describes the connection and permissions. Pipelinr owns ingestion and publication into Antalya.
3. [Retention](crates/lookout-executor/src/retention.rs) attributes the result to its origin and stores it in the case database. A retention error prevents a successful response even if the source read finished.
4. The response exposes rows, the query window and a public projection of the origin. The detailed policy receipt stays in the database. The lease still guards delivery while the server writes the response.

## What survives a query

| Browser action | API operation | Effect |
| --- | --- | --- |
| Run query | `POST /api/cases/{case}/queries` | Claim an operation ID and retain rows and the receipt under the original request authority. |
| Check result | `GET /api/cases/{case}/queries/{operation}` | Check the caller's attempt and any retained result. Recovery never resubmits SQL. |
| Save evidence and note | `POST /api/cases/{case}/evidence` | Select rows by index from the author's retained execution. PostgreSQL records the observation, note, author and case activity together. |
| Open evidence | `GET /api/cases/{case}/evidence/{id}` | Check the reader's current policy against the original scope and return an allowed view of the saved rows. |

The [SQL compiler](crates/lookout-sql/src/lib.rs) bounds the read at 201 rows.
If the executor sees row 201 it sets `truncated` and retains only the first
200. A smaller SQL `LIMIT` still applies. Completion says the execution finished.
It does not establish a total count. Recovery and evidence views preserve the
flag and check the reader’s [current access](crates/lookout-api/src/evidence.rs).

## How the team changes a case

Questions record an assignee, assessment and optional evidence references.
The [store](crates/lookout-store/src/investigation.rs) checks active membership
and the expected revision inside the transaction. A status change requires
`case.status` and `POST /api/cases/{case}/status`. It changes the workflow
between `open`, `waiting` and `closed` and records an attributed activity.
Closing a case leaves its conclusion, assessments and evidence unchanged.
It does not revoke access or trigger remediation.

The browser can retry an uncertain save with the same request key and
payload. The store rechecks membership before returning the original receipt.
A changed payload under that key or a stale revision conflicts. The
[PostgreSQL tests](crates/lookout-store/tests/postgres.rs) cover replay,
revocation and concurrent edits. Activity uses the time the team recorded
the change. The query's UTC window describes when events occurred.

## Operating limits

- The [host configuration](crates/lookout-server/src/config.rs) keeps the
  internal HTTP port and case database on loopback. The private HTTPS profile
  checks the configured DNS name against the current leaf certificate.
- [Sign-in](crates/lookout-auth/src/http.rs) rejects cross-origin browser
  starts identified by request headers. An [encrypted browser cookie](crates/lookout-auth/src/login.rs)
  holds the five-minute transaction. New starts cannot displace other logins.
  The server records used and superseded states separately to prevent replay.
  It rejects exchanges at capacity and logs sampled failure categories.
  A restart invalidates cookies and sessions. The [default capacity](docs/GNAP-HOST.md#set-admission-limits)
  is 128 active sessions and at most eight per principal. Sessions and
  cached grants use direct lookup and ordered expiry indexes.
- [Grant pacing](crates/lookout-access/src/grant_spacing.rs) allows one new
  grant start per signing key every five seconds in this process. A busy key
  returns HTTP 429 with `Retry-After`. The [signer directory](crates/lookout-access/src/browser_hosts.rs)
  selects the analyst’s LO key by verified OIDC issuer and subject. All
  sessions for that identity share its limit. Other analysts can start
  independently. An existing grant still requires a fresh proof and
  current authorization for each request.
- [Browser key management](docs/GNAP-HOST.md) uses the local owner socket.
  New groups bind private GNAP instance references and subjects to their LO
  keys in a signed operational manifest. The host verifies that history at
  load time and checks current key authority and every request signature
  at use time. Legacy groups keep the dynamic registration path.
  Key retirement fences publication through old hosts. Operators can opt
  into dedicated signer stores and combine compatible creations at one
  indexed parent. A request never selects its store or crosses stores.
- [Connection handling](crates/lookout-api/src/connections.rs) bounds concurrent
  tasks, reports failed tasks and backs off after accept errors. Startup
  failures such as an invalid certificate or an occupied port still stop startup.
- [Text-to-SQL](crates/lookout-generation/README.md) proposes drafts.
  Applying one still requires an explicit query action. [Hunts](crates/lookout-server/HUNTS.md)
  have separate grants and a worker. The [federation experiment](demo/mssp-federation/README.md)
  runs separately from the browser demo.

## Checks at the boundaries

The [API workflow tests](crates/lookout-api/tests/workflow.rs) exercise case access under different identities. The [delivery tests](crates/lookout-api/src/delivery_tests.rs) cover refusal during a socket write. The [PostgreSQL tests](crates/lookout-store/tests/saved_search_postgres.rs) cover private searches, cross-team identifiers and rejected updates.

The [local demo](docs/DEMO.md) uses synthetic alerts and separate accounts to demonstrate access decisions. It does not establish access to a production telemetry source.
