# Lookout access

[Access](src/lib.rs) binds a request action and resource to the active
browser session, the host GNAP client and the configured resource policy.
The host supplies trusted time, issuer and resource identities, signing
material and the original grant and replay store. It owns provisioning
and shutdown. This library never chooses a storage backend.

## Admission and evidence

The route catalogue limits the rights a client may request. The client
prepares a signed GNAP request, dispatches it to the application authority
and authenticates the result. Cached grants must still cover the new
action, session and validity window. Site reads also bind the presenter
and resource. [Data policy](src/data_policy.rs) carries the restrictions
that a source reader must respect. A grant alone cannot grant access to
another team's investigation.

[Security event reception](src/security_events.rs) verifies signed
deliveries and invalidates affected observations. A receiver failure
cannot establish that a cached grant remains valid. The application must
manage event delivery and recovery independently of browser sessions.

## Private grant and resource requests

The [browser signer directory](src/browser_hosts.rs) looks up an exact
issuer and subject from an authenticated session. The selected host
checks that principal again when it revalidates the session. A second
browser session for one principal uses the same signer and a separate
session-bound grant. Another principal cannot use that signer or its
cached grant. Assigned hosts share the [opening limit](../../docs/GNAP-HOST.md#set-admission-limits),
which defaults to 16. A retiring key blocks further publication through
its existing leases. An optional [per-store queue](src/batch.rs)
combines compatible creations or later steps already waiting on one
indexed parent. The [binding and consent checks](src/lib.rs) stay in
one private grant scope. The first conditional submission binds the
browser and the second validates the exact child before recording consent.
The [directory](src/browser_hosts.rs) shares one pair of preparation
pools per store across signers and rotations. The operator can bound
[opening and follow-up work](../../docs/GNAP-HOST.md#tune-preparation-independently)
separately from ledger batch size. A protocol wait releases preparation
capacity and the store turn. The global opening and per-key reservation
remain held. A continuation after a wait uses the resource pool and
rechecks the session and policy. Both pools share one ordered store turn.

The [session slot](src/lib.rs) protects grant replacement. Independent
requests use separate nonces and lease checks, and hold the client flow
lock only to prepare the request.
A failed or missing answer never triggers a blind retry.

The [signing evidence](src/lib.rs) selects one verifier per group. New
groups use a verified LO resolver and a private AS directory. A missing
key, mismatched subject assignment or invalid operational head fails
closed. Earlier groups use the direct event history and the dynamic
client registry. In the [store queue](src/batch.rs) the oldest job selects
the group type. The scheduler scans at most four batch widths for
compatible followers regardless of pool capacity. Skipped jobs retain
their order, and a dynamic registration always stops a search for another
operation type.
Only dynamic clients consume the registry size budget.

One elected caller takes the store turn. The other group members wait for
their individual answers. On completion or cancellation the caller hands
the turn to the oldest pending request, even if a follower has yet to
read its answer. Dropping the driver cannot return selected jobs to the
queue. The store still serializes the whole conditional submission.

For provisioned starts, interactions and follow-ups, the driver can run
up to four selected requests on separate Tokio workers. Each task holds
the store turn and its request's admission resources. Cancelling the
driver aborts unfinished tasks at the next suspension point. A later
group must wait until all holders release the turn. An interrupted write
has an unknown outcome. Dynamic registration, singletons and single-worker
runtimes use inline execution.

Only requests signed and consumed inside this host use
[transactional replay](src/private_proof.rs). For grouped work each
caller starts its own LO signature verifier under its preparation permit.
The verifier pauses when it asks to consume the exact nonce. The queued
job owns the unfinished verifier. Each job rechecks the session and
policy before resuming that verifier in the signed step. The nonce,
freshness checks and conditional ledger decision stay in the private
dispatch. No authenticated proof leaves that scope.

[Grant spacing](src/grant_spacing.rs) rejects a duplicate start
within five seconds for the same signing key across sessions in this
process. Each continuation follows its own advertised deadline.

With a complete key directory, resident inputs and no contention, the
[grant flow](src/lib.rs) targets four conditional submissions.
The first registers the client if needed and creates the grant with
its nonce. Claim and consent each commit separately. The continuation
nonce commits with issuance. Independent resource admission uses a
fifth submission to validate the exact parent and consume a fresh proof
nonce. A replay, a competing update or a lost acknowledgement cannot
release a tentative result. A larger namespace may require more reads.

## Work and publication

An admitted lease tracks the original authority and checks it again
before publication. [Enrolled work](src/enrolled.rs) ties observations
to the parent attempt. [I/O adapters](src/io.rs) and [enrolled I/O](src/enrolled_io.rs)
carry those checks through asynchronous execution. Expiry, withdrawal or
failed validation prevents the protected output from being released.
Authorization evidence records what the host checked. It does not attest
to the durability of an external result sink.

For a protected write, the lease takes the business data fence first.
`OutputFence::reauthorize` then refreshes the original GNAP resource
and confirms its revision under the GNAP output guard. A warm, complete
single-store page needs one ordered ledger exchange for this step.
A changed or unknown revision blocks the write. The lease checks the
original session, deadline, site authority, data policy and withdrawal
before one synchronous poll. Pending drops both guards. A new poll
requires fresh authorization. The lease retains the confirmed observation
as evidence, for negative checks and as input to the next refresh.
The original deadline remains fixed and no admission is retained.
Opening a grant, admitting the request
and publishing later writes each have their own storage operations.

The [restart fixture](tests/support/restart.rs) keeps the application
and policy groups alive across independent opens. Set `LO_LEDGER_NODE`
to the matching QUIC broker and voter executable. Keep the same identity,
protection material and endpoint across the restart. The tests use
disposable local groups and cannot demonstrate deployment availability.
