# lookout-api

Analysts need authenticated investigation results. This service accepts requests and assembles site and alert responses from Lookout services.

## State and failures

The API owns request handling. Session validation and query execution have separate failure modes. An execution error must remain distinguishable from a successful empty result.

For a protected browser request, the [API](src/lib.rs) selects the
[signer](../lookout-access/src/browser_hosts.rs) from the authenticated
session before allocating a cached grant slot. Missing assignments return
HTTP 403. The slot belongs to a verified session and matches both its
token digest and current host. Only due deadlines leave the expiry index.
Logout, reuse of a slot or key rotation cannot transfer authority to its
next occupant. HTTP 429 distinguishes exhausted capacity from per-key
spacing. The latter includes a retry delay. Lookout never retries a
protected effect for the browser.
