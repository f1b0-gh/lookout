# How Lookout delivers an investigation result

An analyst can save a search, share a case and run the search again. Each run needs current authority to read the source and to deliver the answer. A saved search stores the question and its time window. A retained result records what the source returned on a particular run.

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

## Checks at the boundaries

The [API workflow tests](crates/lookout-api/tests/workflow.rs) exercise case access under different identities. The [delivery tests](crates/lookout-api/src/delivery_tests.rs) cover refusal during a socket write. The [PostgreSQL tests](crates/lookout-store/tests/saved_search_postgres.rs) cover private searches, cross-team identifiers and rejected updates.

The [local demo](docs/DEMO.md) uses synthetic alerts and separate accounts to demonstrate access decisions. It does not establish access to a production telemetry source.
