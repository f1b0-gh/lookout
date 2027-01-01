# Local TLS certificates

`scripts/tls.py` provisions a local TLS root and server certificates for the
Lookout demo. It requires Linux, Python 3.9 or newer and OpenSSL 3 on `PATH`.
The application server remains Rust. This is an offline operator tool; it does
not provide LO identity issuance, a CA service, a revocation service or a state
database. OIDC/GNAP authority is configured independently.

Use absolute paths in an owned private directory. For a temporary demo, use an
existing owned, non-symlink run under `/tmp/lookout/`. For example, after setting
`LOOKOUT_RUN` to that run:

```sh
python3 scripts/tls.py init-ca "$LOOKOUT_RUN/tls-ca"
python3 scripts/tls.py issue "$LOOKOUT_RUN/tls-ca" "$LOOKOUT_RUN/tls-server"
python3 scripts/tls.py export-ca "$LOOKOUT_RUN/tls-ca" "$LOOKOUT_RUN/lookout-root.pem"
```

Each destination must be new. The root directory contains `ca-key.pem` and
`ca.pem`. The server directory contains a separate `server-key.pem` and
`server.pem`. Directories have mode `0700`; their files have mode `0600`, as
required by the server's private file reader. The exported root has mode `0644`
and contains only a public certificate. A private parent directory still limits
access to that export until the operator explicitly copies it elsewhere.

Set the Nickel deployment's `certificate` to the absolute `server.pem` path and
`private_key` to the absolute `server-key.pem` path, then export a new deployment
JSON using `scripts/config.py` and restart the demo with that deployment. Neither
issuing a certificate nor exporting a root changes a running server.

The default server SANs are `localhost`, `127.0.0.1` and `::1`. To use another
name, pass repeatable `--dns` and `--ip` options; any explicit SAN replaces all
defaults. DNS names must be ASCII hostnames without wildcards or a trailing dot.
IP SANs are plain IPv4/IPv6 addresses without a scope or CIDR suffix. At most
32 SANs are accepted.

```sh
python3 scripts/tls.py issue "$LOOKOUT_RUN/tls-ca" "$LOOKOUT_RUN/tls-server-next" \
  --dns localhost --dns demo.example --ip 127.0.0.1 --ip ::1 --days 30
```

`init-ca --days` accepts 1–3650 days (default 3650). `issue --days` accepts
1–397 days (default 30) and requires the root to remain valid for that duration
plus one minute. Issuing another server certificate generates a new leaf key and
random serial without changing the existing root or needing a serial file.
Keep the root key private and separate from anything distributed to browsers.
An EC P-384 root with critical `CA:TRUE,pathlen:0` and certificate-signing usage
uses ECDSA/SHA-384 to sign EC P-384 server certificates with `CA:FALSE`, `serverAuth` and explicit
SANs. Subject and authority key identifiers connect the chain.

The tool refuses existing destinations, symlink path components, public private
inputs, oversized files, certificate bundles, invalid or expired roots, roots
without the expected CA constraints or P-384 public key, and mismatched signing
keys. Validation, signing and export use the same canonical single-certificate
snapshot, whose self-signature must verify without other trust material.
File access uses retained directory
descriptors and no-follow opens. Every OpenSSL operation has a ten-second wall
limit, resource limits and a 256 KiB output limit. OpenSSL diagnostics are
suppressed to avoid disclosing private input; a failed operation prints a generic
refusal. An ordinary failed generation cleans up its new directory. An abrupt
process or machine failure may leave a partial private destination; inspect it
and choose a new path before retrying. Protect the operator account and its
OpenSSL installation: this tool does not isolate malicious code running as that
same account.

Inspect the exported public root and compare its fingerprint with the deployment's
CA before importing it into your browser. Remove the imported root when the demo
is retired.

```sh
openssl x509 -in "$LOOKOUT_RUN/lookout-root.pem" -noout -subject -dates -fingerprint -sha256
openssl verify -x509_strict -purpose sslserver \
  -CAfile "$LOOKOUT_RUN/lookout-root.pem" -verify_hostname localhost \
  "$LOOKOUT_RUN/tls-server/server.pem"
curl --cacert "$LOOKOUT_RUN/lookout-root.pem" https://localhost:4349/
```

The OpenSSL verification checks the files. The `curl` command checks the server
actually listening on the configured endpoint; adjust its port to match the
deployment. Neither alone proves that a browser trusts the root or that an
authenticated application read succeeds.

For Chrome on Linux, start Chrome once to initialize its certificate store. Install
the distribution's NSS tools (`libnss3-tools` on Debian or Ubuntu, `nss-tools` on
Fedora), then import the public root as the desktop user:

```sh
python3 scripts/tls.py import-ca "$LOOKOUT_RUN/lookout-root.pem"
```

The command selects Chrome's existing per-user NSS database and prints the
nickname, SHA-256 fingerprint and database path after verifying the import.
Repeated imports reuse the same certificate, including one previously imported
under another nickname. If NSS already contains a different certificate with the
same CA subject, inspect the two fingerprints before retiring the old root.
Use `--nss-db /absolute/path` to target another user-owned NSS database and
`--certutil /absolute/path/to/certutil` to select the distribution executable.
A different NSS version can list the CA as trusted even when Chrome's installed
library reads its trust flags as empty.
After import, open `https://localhost:4349/` and check the connection in Chrome's
site information. If an existing window still shows **Not secure**, save any work,
relaunch Chrome and check the same URL again.

`web/tests/local-tls.mjs` performs a headless Firefox check with separate temporary
NSS profiles. It first requires rejection without the CA, imports only the public
root into a fresh test profile with NSS `certutil`, then requires successful HTTPS
without `ignoreHTTPSErrors`. Its JSON report includes the reusable trusted profile
path. Install Playwright's Firefox in the owned run and provide an absolute
`certutil` executable path:

```sh
# Run in the staged web directory with dependencies installed.
PLAYWRIGHT_BROWSERS_PATH="$LOOKOUT_RUN/playwright" node node_modules/playwright/cli.js install firefox
PLAYWRIGHT_BROWSERS_PATH="$LOOKOUT_RUN/playwright" node tests/local-tls.mjs \
  "$LOOKOUT_RUN/lookout-root.pem" "$LOOKOUT_RUN/tls-server/server.pem" \
  "$LOOKOUT_RUN/tls-server/server-key.pem" "$LOOKOUT_RUN" \
  /absolute/path/to/certutil "$LOOKOUT_RUN/browser-tls.json"
```

`web/tests/local-demo.mjs` reuses that isolated profile against
`https://localhost:4349/`, with real local Keycloak credentials. It checks Alice,
Bob and the denied outsider, opens existing investigations and loads examples
without creating cases. An optional native-query contract enables explicit
execution checks. Without it, the report explicitly excludes native execution.
Neither script changes the user's browser profile or system trust store.

Run the provisioning tests with an owned temporary run:

```sh
PYTHONDONTWRITEBYTECODE=1 LOOKOUT_RUN="$LOOKOUT_RUN" \
  python3 -m unittest discover -s scripts/tests -p test_tls.py -v
```

Lookout HTTPS uses TLS 1.3, X25519MLKEM768 and ECDSA P-384/SHA-384. Check that the browser offers the hybrid group before switching. The hunt callback uses the same hybrid group and requires mutual authentication. For an existing debug deployment, generate a new CA and server credentials, distribute the new public trust anchor and switch the server and clients together.

## Diagnose a failed sign-in after rotation

Test the browser to Lookout, Lookout to the authorization server, and the
return callback separately. A `NoKxGroupsInCommon` error occurs before HTTP
or a GNAP decision. Check both endpoints and each intermediate TLS proxy.
P-384 is the signing key for the certificate. A gateway restricted to P-384
**key exchange** still blocks the browser flow.

Test a new session with the registered hostname and trusted leaf. Repeat
against a controlled endpoint offering only standalone key exchange. The
first test must complete the original flow and reuse its token on a repeated
return. The second must end before a token or authorization header is sent.
Keep the route closed if either observation is missing. Do not retry with
certificate checks disabled.
