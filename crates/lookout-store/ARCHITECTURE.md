# lookout-store

Operators need an attributable history of Sigma exceptions. The store records immutable revisions, decisions and deployment records.

## State and failures

A decision refers to a particular revision. After a failed write, reconcile the retained revision and deployment records before retrying or inferring the deployed state.

[Entry point](src/lib.rs)
