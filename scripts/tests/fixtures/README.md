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
| native-extension-fixture.py | `42b2c0e5ba3409ba2a815bcf4aacaf9fdde5ad02f8f36fad1eb5a8a4d826daaa` | `5afdbfa54294e523ff62d95bb6c6959e3eec87ed2594875e780a51d0f70a414d` |
| native-query-fixture.py | `5e094464e2061ae49ddeec35b9debcc1db70f9d5b66a778a0875447d721b623a` | `4a21d7c637708eec8f1f07ace4da8f1160c3e9604b18e9460235f6ec94c99e46` |
| native-readonly.sql | `cc8d79337ba18748eb25cbaf10f36d20a0ae4f4a5894ec1d6517619cff0a77ec` | `cc8d79337ba18748eb25cbaf10f36d20a0ae4f4a5894ec1d6517619cff0a77ec` |

## Signed Iceberg v3 query

`cold-native-fixture.py` runs on the same isolated Docker network as Antalya and
PostgreSQL. It creates two partitioned snapshots on RustFS through an Iceberg
REST catalog. The two Alice events occur one nanosecond apart. The other three events exercise a different analyst, a different group, and a
missing owner. The Cedar mapping declares `owner?: String` and checks
`resource has owner` before matching Alice’s subject. The signed test uses a one-microsecond
window on the PostgreSQL FDW. A signed HTTP POST checks the public rows and the
snapshot recorded in the protected case receipt. A second signed request binds the original head in a
read-only native transaction. The test then moves the catalog head, runs the
analyst query on the retained snapshot, sends the rows over guarded TCP,
expires their snapshot, and checks that the same socket delivers zero
additional bytes before the original proof expires.

For GNAP grant fixtures, follow the [ledger test setup](../../../crates/lookout-server/README.md#deployment-verification)
and export `LO_LEDGER_NODE` before running the fixture suite.

Use JDK 21, the existing native Rust build prerequisites and the digest-pinned
images named by the three launchers. `LOOKOUT_ICEBERG_CLASSPATH` supplies the
Apache Iceberg Java fixture writer. For example, with Coursier available:

```sh
export LOOKOUT_RUN=$(mktemp -d /tmp/lookout/cold-test.XXXXXXXX)
export CARGO_TARGET_DIR="$LOOKOUT_RUN/target" TMPDIR="$LOOKOUT_RUN/tmp"
mkdir -m 700 "$TMPDIR"
export LOOKOUT_ICEBERG_CLASSPATH="$(cs fetch --classpath \
  org.apache.iceberg:iceberg-spark-runtime-4.1_2.13:1.12.0 \
  org.apache.iceberg:iceberg-aws-bundle:1.12.0 \
  org.apache.hadoop:hadoop-client-api:3.4.2 org.apache.hadoop:hadoop-client-runtime:3.4.2 \
  com.github.luben:zstd-jni:1.5.7-6 org.slf4j:slf4j-api:2.0.17 commons-logging:commons-logging:1.2)"
python3 scripts/native.py cargo test --locked --release -p lookout-access --test grants --no-run
python3 scripts/tests/fixtures/antalya-fixture.py \
  python3 scripts/tests/fixtures/native-extension-fixture.py \
  python3 scripts/tests/fixtures/cold-native-fixture.py \
  python3 scripts/tests/fixtures/native-query-fixture.py \
  python3 scripts/native.py cargo test --locked --release -p lookout-access --test grants
```

The host runner pins the original test application’s public KEL and controller
checkpoint for both signed query processes. Before the listener starts, the
controller signs the fixed source release with the server's 300-second
signature window. Its original approval, token and checkpoint also cap the
release. Each analyst request keeps its independent 30-second proof.

The native qualification report and original command are in the `native-query-*`
campaign directory. The private query receipt and byte counts are in
`$TMPDIR/native-query-*/cold-query.json`. The HTTP response and its protected
receipt are in `$TMPDIR/native-api-*/cold-api.json`. The launchers remove their Docker
containers, volumes, and networks after the campaign.
