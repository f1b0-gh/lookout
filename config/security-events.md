# GNAP security events in Lookout

GNAP is the sole authorization server. Lookout is a resource application and SET
receiver. An event invalidates prepared work; it cannot authorize a request,
renew its proof, populate a permitted-column list or run SQL. Keycloak remains
the OIDC identity provider, not a replacement AS.

## Receiver

`security_events_file` in the deployment Nickel/JSON references a private,
canonical, owned JSON file (see `security-events.example.json`). Its issuer must
match the existing GNAP AS (`origin` in this local deployment), its audience the
Lookout `resource`. Provision GNAP's **public SET-role ML-DSA-44 key**, with its
exact key ID. Do not reuse access-token or TLS signing keys and do not copy a
private signing seed into Lookout receiver configuration.

GNAP pushes to `POST /api/security-events` over the configured HTTPS origin with
`Content-Type: application/secevent+jwt`. The receiver returns an empty 202 only
after verifying native issuer/audience/key/type/signature and applying the
invalidation. Browser cookies do not authenticate this endpoint. Requests are
bounded to 64 KiB and four concurrent signature-verification jobs, independently
of analyst request capacity. GNAP retains its original outbox and delivery ledger.
Lookout must not invent publisher acknowledgements or drain that outbox itself.

The first implementation invalidates all in-flight watched generations for this
trusted receiver when an authorization-affecting or unknown authenticated event
arrives. Session-started, grant-created and token-issued are informational.
Deduplication retains the last 4096 event-ID/payload fingerprints in memory.
Replaying an evicted event may conservatively cancel work again. Restart restores
no positive decisions or dedup state; retried events are safe to apply again.
Conflicting authenticated reuse of an event ID invalidates work and is rejected.
No payload or JWT is logged. An acknowledgment describes local application of an
invalidation, not durable retention of an analyst audit record.

## Generation supervision and limits

A watch is captured before admission and attached to the original enrolled
request through actual response writes. SET acknowledgment and bounded output
polls are serialized. Events during admission, provider work, staging or delivery
therefore invalidate the same request. The original GNAP deadline, browser
session, business-policy selection and native output fences remain mandatory.

With receiver trust configured, periodic generation supervision checks that
request locally instead of rereading membership and the catalogue every 250 ms.
The initial authorized membership/catalogue reads, one full observation immediately
before provider disclosure, and a full final revalidation
remain mandatory. Without configured SET trust the original repeated
revalidation remains in use. There is no cross-request cache of positive grants.

**Receiver configuration alone is not evidence of a connected or caught-up
publisher.** Full provider-disclosure and final checks are deliberately retained: unmanaged PostgreSQL
GRANTs, direct membership edits and source changes can otherwise bypass the
notification producers. An absent or disconnected feed can delay cancellation
until the next disclosure/final revalidation or the original request expiry. This integration does
not assert immediate distributed revocation or bounded event delivery latency.
Do not remove the final checks until producer coverage and a progress/resync
protocol have been qualified. The native source publication checks still run;
this change does not replace SQL guard, Cedar/Dogwood or source qualification.

## Additional GNAP contracts

The sibling GNAP implementation adds native notifications for:

| Event suffix | Affected resource | Actual producer still to connect |
| --- | --- | --- |
| `investigation-team-changed` | Team membership or roles | Committed investigation membership mutation |
| `source-access-changed` | Source/column access | Managed source GRANT/revoke publisher |
| `source-catalogue-changed` | Catalogue or source configuration | Source deployment/catalogue publisher |

Each typed `resource_change` carries a provisioned producer, scope
(tenant/audience), resource, change ID, revision/predecessor, committed time and
effective time. Notifications contain references, not role lists, SQL credentials,
policy documents or private catalogue contents. GNAP authenticates the producer
at the host boundary and retains an idempotent notification plus FIFO event.
External observations are not GNAP permission grants. Future effective changes
may invalidate early; they never prolong existing rights.

Producer mutation and event retention must be atomic, or use the producer's
transactional outbox. A failed/ambiguous delivery retries the same retained event.
Consumers must compare an authoritative revision/head on initial subscription,
restart, detected revision gaps, producer identity/epoch changes and reconnect.
A periodic signed progress message, if added, must bind the producer, resource
scope, stream epoch and committed head; it must be produced from that actual
head, with a documented maximum lag and expiry. Neither a fresh SET issuance time
nor an empty/silent connection establishes that the stream is caught up.

The current Lookout dependency pin can conservatively consume these event URIs
without interpreting them as authorization. Local sibling changes are not a
published dependency upgrade. End-to-end deployment qualification must exercise
the actual GNAP publisher, TLS trust, mutations and revocation during generation;
signed unit-test fixtures do not prove that deployment path.
