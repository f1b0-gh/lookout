# lookout-query

Governed searches need to carry their policy context through execution. The planner builds a search plan and associates it with the managed policy inputs.

## State and failures

The executor consumes the approved plan. Missing policy context or an invalid request blocks planning. Replan when the governing inputs change.

[Entry point](src/lib.rs)
