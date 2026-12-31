# lookout-sql

Queries need a bounded SQL surface before execution. The guard checks statements against supported forms and limits.

## State and failures

The calling service owns database access. A statement that exceeds a limit or falls outside the grammar must fail validation before reaching the database.

[Entry point](src/lib.rs)
