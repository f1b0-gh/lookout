# lookout-policy-fields

Analyst access can vary by field. This library applies field policy to a proposed security query before it reaches the executor.

## State and failures

The caller supplies the policy and query context. Resolve field access before projecting values. A policy error leaves the projection unauthorized.

[Entry point](src/lib.rs)
