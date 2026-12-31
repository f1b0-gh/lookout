# Local-account decoy sensor

This independent Rust service adapts `../decoy.md` to Lookout. It is a sensor,
not an alternate product login. No Lookout application crate depends on it. It
has no OIDC/GNAP, database, production session, outbound network or account
administration capability. The decoy surface consists only of API routes: no
login page, fake admin UI or dedicated control panel is needed. Analysts use the
ordinary Lookout investigation UI to examine its ingested events.

Run it separately from the real application, with an owned build directory:

```sh
CARGO_TARGET_DIR=/tmp/lookout/<run>/target cargo run --locked -p lookout-decoy -- 127.0.0.1:8789 lookout-local
```

The optional arguments are a loopback socket address and a non-secret deployment
label (1–64 ASCII letters, digits, dots, hyphens or underscores). The service emits
JSONL events to stdout. Connect that stream to the deployment's existing log
collector / Pipelinr input. This change does not configure ingestion, publish
alerts, deploy a proxy, or write to Antalya. Lookout reads resulting alerts and
events using its existing governed investigation path.

Use a separately configured HTTPS origin at the trusted edge if exposing the
sensor. Strip production Authorization and Cookie headers there, disable request
body/header logging and reject unbounded traffic before forwarding. A subdomain
alone does not isolate parent-domain cookies. The executable listens on loopback
only; it is not a TLS terminator. It emits no cookies, CORS, redirects or links to
the real application, and never forwards unknown requests. Supported real login
documentation remains OIDC/GNAP; no discovery hints are added in this version.

## Protocol

| Method | Path | Result |
| --- | --- | --- |
| POST | `/internal/local-auth/session` | Exact JSON username/password `admin`/`admin` creates a synthetic session |
| GET | `/internal/local-auth/session` | Current synthetic session view |
| DELETE | `/internal/local-auth/session` | Revoke only this synthetic session |
| GET | `/internal/local-admin/users` | Fixed fictitious `admin` and `superadmin` records |
| PATCH | `/internal/local-admin/users/{admin,superadmin}/role` | Always refused |
| POST | `/internal/local-admin/users/{admin,superadmin}/reset-password` | Always refused |

Send the returned `session` value in `X-Local-Session`, never in a URL or cookie.
Production Bearer/Authorization values are not accepted by this service. Only the
bounded synthetic header reaches the simulator. The real API does not consume
`X-Local-Session`; these tokens create no production authority. `superadmin` has
no credential or successful authentication branch. All other credentials fail.
Unknown routes and methods return fixed errors. The login body rejects unknown
or duplicate fields; it is never sent to an identity provider.

Externally visible paths, headers and responses use ordinary local-account API
names. Internal decoy/sensor/capture terminology is confined to operator
configuration, source documentation and telemetry; it is not served by this API.
Unavailable infrastructure returns the generic `service_unavailable` error.

## Events and interpretation

Events have schema version, server-generated event ID, Unix millisecond received
time, configured deployment label, sensor version, trusted operation, result and
optional independent synthetic session correlation ID / username category. IDs
are independent of bearer handles. No passwords, password hashes, raw usernames,
URLs, client headers, cookies, IP addresses or request bodies are retained.

Events record handler observations, not delivery acknowledgement or malicious
intent. `admin_login_succeeded` means only the deliberately public synthetic
credential matched. It does not mean a real account was compromised. A refused
superadmin login says nothing about the correctness of a password. Authorized
testers can produce the whole sequence. Session joins require a valid presented
synthetic handle; neither IP guesses nor usernames establish actor identity.

Requests outside the two reserved decoy route namespaces receive 404 without a
`decoy.route_accessed` claim. Malformed transport requests use a separate bounded
transport event because a trusted operation may not be identifiable. No agent,
private OKF corpus, MCP or graph is needed to classify the configured routes.

## Bounds and capture

The process admits at most 64 connections, each with a five-second total deadline
covering request and response. Each connection serves one HTTP/1.1 request and
closes. Headers are limited to 4096 bytes / 32 fields; bodies to 2048 bytes.
Chunked requests, ambiguous lengths and duplicate synthetic-session headers are
refused. Global request admission is limited to 100 requests per second. Sessions
expire after ten minutes using a monotonic clock and are capped at 1024; expiry
reclaims capacity. Restart discards all synthetic sessions.

Events use a bounded queue of 2048 entries and a single stdout writer. Saturation
increments a loss counter; the writer emits `decoy.capture_gap` when output next
progresses. A stalled collector cannot grow memory without bound. Capture gaps,
process termination and disconnected clients prevent completeness guarantees;
missing events are not evidence of no activity. A broken event writer causes
further simulator requests to fail closed. Collectors must monitor process exits
and stream gaps. No production authorization depends on the sensor or collector.

[Architecture](ARCHITECTURE.md)
