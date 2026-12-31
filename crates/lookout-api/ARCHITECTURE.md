# lookout-api

Analysts need authenticated investigation results. This service accepts requests and assembles site and alert responses from Lookout services.

## State and failures

The API owns request handling. Session validation and query execution have separate failure modes. An execution error must remain distinguishable from a successful empty result.

[Entry point](src/lib.rs)
