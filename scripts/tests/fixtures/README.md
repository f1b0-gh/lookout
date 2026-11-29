# Joined native test fixtures

These test-only files were imported from the Lookout product-preparation lab.
The Antalya launcher derives from `antalya-rs/scripts/fixture.py` at
`4a09f50a289e32733f87f0f7a05e5f5cdd875de1`. The lab adaptation confines
temporary artifacts to the Lookout campaign and bounds subprocess-group
restoration and shutdown. Its upstream Apache 2.0 license accompanies the
launcher. The SQL and native runners originate in the Lookout lab. The maintained
PostgreSQL runner removes its disposable data volume. The three outer process
timeouts allow the joined campaign to finish its independently signed requests,
native readback and cleanup. The standard fixture timeouts apply to other runs.
The launchers pin the Docker image digests.

| File | Lab import SHA-256 | Maintained SHA-256 |
| --- | --- | --- |
| antalya-fixture.py | `f72e787b7b85f2a8fc664cb2828b87a6609abc57440d46f4357019e213017070` | `d3777e83f11679d2f86e6d49010f33b867264f49616806ff3979d6703f00a3c7` |
| antalya-fixture.LICENSE | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| native-extension-fixture.py | `42b2c0e5ba3409ba2a815bcf4aacaf9fdde5ad02f8f36fad1eb5a8a4d826daaa` | `979b55e3edf12f5674082caa714778d788896a7e96430b97416a6910f8f0c33c` |
| native-query-fixture.py | `5e094464e2061ae49ddeec35b9debcc1db70f9d5b66a778a0875447d721b623a` | `eba886d66ffffaf6bd6dc91e1d1e16d6b807680ef8101064e63aeccbff052885` |
| native-readonly.sql | `cc8d79337ba18748eb25cbaf10f36d20a0ae4f4a5894ec1d6517619cff0a77ec` | `cc8d79337ba18748eb25cbaf10f36d20a0ae4f4a5894ec1d6517619cff0a77ec` |
