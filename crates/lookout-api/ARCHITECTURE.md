# lookout-api

Analysts need authenticated investigation results. This service accepts requests and assembles site and alert responses from Lookout services.

## State and failures

The API owns request handling. Session validation and query execution have separate failure modes. An execution error must remain distinguishable from a successful empty result.

For a protected browser request, the [API](src/lib.rs) selects the
[signer](../lookout-access/src/browser_hosts.rs) from the authenticated
session before allocating a cached grant slot. Missing assignments return
HTTP 403. The slot is keyed by the session token digest, so two sessions
of the same analyst keep separate grants. A refused start returns HTTP
429 with a retry delay. Lookout never retries a protected effect for the
browser.
