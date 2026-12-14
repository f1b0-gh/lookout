The simulated OIDC issuer and public test RSA key are adapted from
`demos/lo-enroll/issuer.rs` and `demos/lo-enroll/test-only-rsa.pem` in
[GNAP revision 8391239c](https://github.com/f1b0-gh/gnap/tree/8391239c2f5a58763d593aebb5c0f14df38940a8),
licensed Apache-2.0. They are used only by integration tests. Accounts and
authentication times are scripted fixture inputs, not identity attestation.

Changes: retained only discovery, authorization, token exchange and JWKS support;
added a helper accepting Lookout's original authorization URL. The production
adapter uses the pinned GNAP library, not this fixture code.
