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

## Work and publication

An admitted lease tracks the original authority and checks it again
before publication. [Enrolled work](src/enrolled.rs) ties observations
to the parent attempt. [I/O adapters](src/io.rs) and [enrolled I/O](src/enrolled_io.rs)
carry those checks through asynchronous execution. Expiry, withdrawal or
failed validation prevents the protected output from being released.
Authorization evidence records what the host checked. It does not attest
to the durability of an external result sink.

The [restart fixture](tests/support/restart.rs) keeps the application
and policy groups alive across independent opens. Set `LO_LEDGER_NODE`
to the matching QUIC broker and voter executable. Keep the same identity,
protection material and endpoint across the restart. The tests use
disposable local groups and cannot demonstrate deployment availability.
