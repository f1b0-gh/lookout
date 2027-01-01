# lookout-auth

A browser session needs a verified identity. This adapter connects Lookout sign-in to the GNAP OIDC verifier.

## State and failures

The operator supplies the issuer and deployment origin. Failing to validate the sign-in response must prevent creation of an authenticated session.

[Entry point](src/lib.rs)

## Session lifetime

The [local registry](src/lib.rs) indexes sessions by token, maintains
counts per issuer and subject and removes due deadlines in order.
Expiry and logout return the session's cache position to a free list.
The position confers no authority. A lookup rechecks the exact session
under the registry lock. A clock rollback fails closed.
