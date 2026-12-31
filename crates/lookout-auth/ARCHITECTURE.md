# lookout-auth

A browser session needs a verified identity. This adapter connects Lookout sign-in to the GNAP OIDC verifier.

## State and failures

The operator supplies the issuer and deployment origin. Failing to validate the sign-in response must prevent creation of an authenticated session.

[Entry point](src/lib.rs)
