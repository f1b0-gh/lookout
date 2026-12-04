# How X2 receives a signed HTTP request

HTTP terminates in the Rust process `authority --receiver X2 <run-directory>`. The WIC bridge forwards one HTTP exchange to its Unix socket `api.sock`. The receiver owns the GNAP issuer, the Cedar and Dogwood decisions, and the bytes it releases. A private Python database fixture listens on `source.sock` and accepts two commands, an admitted IPv4 search or a named summary read. X1 runs its own instance. [Architecture diagram](architecture.png) · [Rust receiver](authority/receiver.rs)

| Process | Responsibility |
| --- | --- |
| Rust at Y, the relay and each customer | Signer, authenticated WIC transport and rendezvous. At each customer, the native receiver parses HTTP, dispatches the request, checks admission and release, records the execution receipt and writes the reply. |
| Python at Y | Encode the signed request as HTTP, fan out over the established streams, decode replies and combine the tenant-attributed outcomes. |
| Python in the local fixture | Provision the database containers, run the prescribed PostgreSQL/Antalya reads, verify plans and query logs, operate the private control pipe and assemble the run reports. Pydantic validates the private source commands. The packaged uv lockfile pins its runtime. |

## From the relay to the socket

X2 dials the shared relay and registers alias `X2`. Y dials the relay and opens that alias. The relay uses `lo-routing` rendezvous to pair the authenticated legs. Y and X2 then establish an inner `lo-hop` WIC stream through the pair. The relay can see the alias and workload identities. Only the endpoints can read the HTTP bytes. [Transport setup](transport/peers.rs)

Y sends a four-byte unsigned big-endian length followed by one HTTP/1.1 request. X2’s bridge checks the frame size and current peer evidence, opens a fresh connection to `api.sock`, writes the request and closes its write side. It reads the HTTP reply to EOF and frames it back to Y on the same WIC stream. The bridge allows up to 1 MiB per frame and 256 sequential exchanges per stream. An empty request frame closes the stream. An empty **reply** frame reports a local backend failure for that exchange. [Bridge implementation](transport/bridge.rs)

The handler requires an HTTP/1.1 `POST`, an origin-form path starting with `/`, one `Host`, and a numeric `Content-Length`. The request line and headers together may occupy 16 KiB, and the body at most 64 KiB. Duplicate headers, transfer encoding and truncated bodies fail parsing. Each HTTP reply has a content length and closes its local connection. [Rust HTTP codec](authority/receiver_http.rs)

## What X2 authorizes

The Rust handler passes the received method, path, headers and original UTF-8 body bytes directly to its in-process authority. The authority chooses the expected host from local configuration, checks the received `Host`, reconstructs the signed HTTPS URI, and verifies the signature, body digest, signing key, timestamp and nonce. The operator uses a separate private pipe to record an incident or withdraw approval. The receiver can process a withdrawal while it awaits a database reply. [Issuer implementation](authority/peers.rs) · [In-flight withdrawal check](check_receiver.py)

| Signed request from Y | Decision and read at X2 |
| --- | --- |
| `POST /gnap/grant` on `as-x2.experiment.invalid` | X2 checks its approval for Y’s analyst and issues a sender-bound GNAP access token. Y signs each subsequent resource request for `lookout-x2.experiment.invalid` with that token. |
| `POST /api/cases/00000000-0000-4000-8000-000000000002/queries` | X2 checks the token’s issuer, holder, audience and search right, Cedar permission for this case, and the exact SQL shape and UTC window. Dogwood requires an active case and an open observation for this analyst and case within the past 30 minutes. After admission, the receiver sends the verified IPv4 address to the fixture. The fixture runs the bounded search through X2’s PostgreSQL investigator role into Antalya. |
| `POST /api/summaries/alerts-per-rule-15m-v1` | The body names the projection and recipient Y. X2 checks the analyst’s summary permission and its worker’s export permission, then reads the Antalya count through the PostgreSQL foreign table `antalya_release.rule_counts_15m`. At X1 the exporter refreshes and reads the PostgreSQL materialized view `released.rule_counts`. |

The walkthrough includes the exact search body. Both customers restrict the search to the Paris hot tier in the 09:00–09:15 UTC window on 28 November 2026, with the upper bound excluded. [Search example](README.md#follow-one-request-through-the-relay) · [Query contract](cross_search.py) · [Materialized views](DATABASES.md#materialization)

## What Y gets back

Before releasing data, the Rust handler calls its authority with the serialized JSON result and the original admission handle. The authority refreshes the grant, checks withdrawal, expiry and policy version, and for searches checks the incident revision again. The handler compares the receipt’s SHA-256 with the digest of the outgoing body. For a summary, both the worker’s and the analyst’s release checks must succeed. [Release checks and HTTP dispatch](authority/receiver.rs) · [Private database operations](beneficiary.py)

| Search outcome | What it establishes |
| --- | --- |
| `200 complete` | X2 released a result with its tenant, an execution UUID, provisional coverage and rows. An empty row list means the scoped query completed with zero matches. The operator can trace the UUID in X2’s private `execution-<uuid>.json` to an Antalya query completion. |
| `403 denied` | X2 withheld the result at admission or release. In the recorded withdrawal test, X2 refused the next freshly signed request on the existing stream before another investigator read. |
| `503 unavailable` | X2’s search handler reported unknown coverage, for example when the result exceeded the 200-row budget. |
| Empty WIC reply | The bridge received no HTTP reply from the local backend. Y records X2 as unavailable and can still use X1’s answer. |

Malformed HTTP receives `400 invalid_request` from the parser. The operator can inspect admission and release decisions in the customer’s `policy-decisions.json` and compare them with the per-customer outcomes in Y’s `results.json`. [Recorded run](FEDERATION.md#recorded-run-on-29-november-2026) · [Y’s response handling](federation.py)
