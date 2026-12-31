# lookout-policy-sql

Security policy must constrain the query seen by the database. The translator maps policy conditions into SQL restrictions.

## State and failures

The host selects policy inputs and owns execution. Unsupported predicates must be resolved before execution to avoid losing a restriction.

[Entry point](src/lib.rs)
