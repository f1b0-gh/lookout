# lookout-executor

An authorized query still needs resource limits. The executor submits a bounded projection through PostgreSQL extensions.

## State and failures

The caller supplies the approved query context and PostgreSQL owns execution. A rejected projection or interrupted query cannot be reported as a complete result.

[Entry point](src/lib.rs)
