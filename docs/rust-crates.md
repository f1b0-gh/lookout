# Rust crates in lookout

## lo-executor

Runs optional WASI 0.3 components under caller-owned task authority. Configure the worker, isolation and capabilities for the task host. This is the Lookout-specific variant in its vendor tree.

Library target `lo_executor`. Executable `lo-executor-worker`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/vendor/lo-executor/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/vendor/lo-executor/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/vendor/lo-executor/src/main.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/vendor/lo-executor/README.md)

## lookout-access

Checks session-bound GNAP rights for requests routed by Lookout. Use it at the trusted application boundary before exposing a result.

Library target `lookout_access`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-access/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-access/src/lib.rs)

## lookout-api

Serves the authenticated investigation API and prepares alert or site responses. The service receives its governed query source separately.

Library target `lookout_api`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-api/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-api/src/lib.rs)

## lookout-auth

Connects browser sign-in to GNAP's OIDC verifier. Configure the issuer and deployment origin before starting the login flow.

Library target `lookout_auth`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-auth/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-auth/src/lib.rs)

## lookout-decoy

Models synthetic local-account activity for decoy scenarios. Use its event and capture interfaces with synthetic identities.

Library target `lookout_decoy`. Executable `lookout-decoy`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-decoy/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-decoy/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-decoy/src/main.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-decoy/README.md)

## lookout-executor

Executes bounded, authenticated queries through PostgreSQL extensions. Pass an authorized projection to the executor.

Library target `lookout_executor`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-executor/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-executor/src/lib.rs)

## lookout-generation

Generates query proposals through an isolated LO worker. The caller supplies authority and validates a proposal before execution.

Library target `lookout_generation`. Executable `lookout-generation-worker`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation/src/bin/lookout-generation-worker.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation/README.md)

## lookout-generation-component

Defines the column, dialect and semantic-rule contract exchanged with a generation component. The host retains execution authority.

Library target `lookout_generation_component`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation-component/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation-component/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-generation-component/README.md)

## lookout-native

Connects PostgreSQL and HTTP foreign-data sources to Lookout's native observation and enrollment contracts.

Library target `lookout_native`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-native/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-native/src/lib.rs)

## lookout-policy-fields

Maps finite SOC field definitions to policy columns. The host policy decision point evaluates authorization.

Library target `lookout_policy_fields`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-fields/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-fields/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-fields/README.md)

## lookout-policy-sql

Translates supported SOC policy conditions into SQL and records outstanding runtime checks. The caller must enforce every check before returning rows.

Library target `lookout_policy_sql`. Executable `lookout-policy-sql`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-sql/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-sql/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-sql/src/main.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-policy-sql/README.md)

## lookout-query

Prepares governed search plans and their managed policy context for Lookout. The executor consumes the prepared plan.

Library target `lookout_query`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-query/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-query/src/lib.rs)

## lookout-server

Serves the Lookout investigation API and built application. Startup loads the configured identity, policy and storage owners.

Executable `lookout-server`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-server/Cargo.toml) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-server/src/main.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-server/README.md)

## lookout-sql

Compiles bounded read-only SQL with trusted scopes on each base relation. Use the compiled query only with its original scope.

Library target `lookout_sql`. Executable `sql-scope`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-sql/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-sql/src/lib.rs) · [Command source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-sql/src/main.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-sql/README.md)

## lookout-store

Persists investigations, alert context, rule registry entries and saved searches in PostgreSQL. Apply the versioned schema migrations before opening the application store.

Library target `lookout_store`. [Manifest](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-store/Cargo.toml) · [Library source](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-store/src/lib.rs) · [User guide](https://github.com/f1b0-gh/lookout/blob/2c1940021beecfab0cafe1fad7db7231ec4fc1fb/crates/lookout-store/README.md)
