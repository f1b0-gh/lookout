# Online tenant authority experiment

The original A/B campaign driver owns one analyst application credential and invokes separate tenant export workers. One process hosts two GNAP authorization servers. Each server owns its own native ML-DSA-44 issuer key, origin, resource audience, protected VSR stream, current approval registry and Cedar policy. All private keys are generated from OS randomness at startup and stay in memory. The two customers explicitly approve the same analyst DID. Each export worker has a distinct LO controller, KEL, application key and approval.

The X1/X2/Y campaign uses independent processes and transmits the analyst proof on each HTTP request. Its interface is documented below.

## Build and run

Build the Lookout server with `--release --features demo-ledger`. Set `LO_LEDGER_NODE` to the matching QUIC-enabled `lo-ledger-node` executable. Each demo authority starts its own disposable three-voter and three-broker group. Production binaries omit this feature. Its Cargo fingerprint identifies compatible dependency archives, including their feature selections. A build from scratch follows the Lookout server instructions. Run the following commands from the demo directory containing `federation.py` with the Rust toolchain used for that build. Set `LOOKOUT_SERVER_FINGERPRINT` to the `bin-lookout-server.json` for a real release build with `.rlib` outputs.

```sh
umask 077
run=$(mktemp -d /tmp/lookout/mssp-authority.XXXXXXXX)
python3 -B authority/build.py "$run" "$LOOKOUT_SERVER_FINGERPRINT"
TMPDIR="$run" python3 -B authority/check.py "$run/authority" > "$run/decisions.jsonl"
TMPDIR="$run" "$run/authority" --controls > "$run/controls.jsonl"
```

The linker reads the selected build cache and writes the experiment executable and temporary outputs into the private run. The independent experiment build leaves the maintained workspace unchanged.

## Request contract

Start `authority` with its stdin and stdout connected to the trusted campaign driver. It creates a fresh approval and key history on every launch. The first request waits for provisioning. Send one JSON object per line, up to 65,536 bytes including the newline. The protocol emits exactly one JSON decision per validly framed request. EOF closes the two stores. Malformed or oversized framing closes the process. Invalid commands return a refusal.

```json
{"tenant":"A","op":"summary","body":{"recipient":"mssp","projection":"alerts-per-rule-15m-v1","window":"2026-11-28T09:00Z"}}
```

Only the trusted driver may issue commands. The fixed operation routes select the provisioned worker for `export` and `alert_export`, and the provisioned analyst for `summary`, `alert_queue`, `pivot` and `evidence`. A reader cannot choose a principal, key, approval or token. Each projection has distinct read and export rights. Both customers authorize `alerts-per-rule-15m-v1`. Only B authorizes `customer-alert-ref-v1` for individual alert identifiers and revisions. Projection routes require the correct recipient and projection in the body. The caller selects tenant A or B. Each request's native HTTP signature binds the operation URI, authorization header and serialized body. A normal response records the verified actor DID, exact signed-body SHA-256, issuer and public-key fingerprint, required resource, local policy version and determining policy IDs. Successful resource authorization also records the token identifier and original deadline.

A tenant's GNAP continuity registry authorizes the signed grant request and validates retained approval for the proof-of-possession resource token on use. Separately, the host calls the pinned GNAP policy snapshot's LO PDP with the verified request's DID and key ID. A release requires both checks. The host refreshes the original resource authorization, acquires the participating output fences, checks current policy version, deadline and withdrawal before returning the decision to the single-threaded driver.

`revoke` is an administrative instruction on the private campaign pipe. It withdraws the selected analyst's retained GNAP approval and installs a new tenant policy that retains only its worker's export permit. The existing tokens stay in the test harness so the next read checks precisely those outstanding tokens. The other tenant retains its originals.

## Scope of the evidence

This exercises maintained LO HTTP-signature verification against actual anchored appkey histories, GNAP grant issuance and resource checks, and current LO Cedar decisions. The tenant policy has fixed resources for the projection, IP pivot and evidence reference. The parent driver owns the bounded query shape, projection fields, case membership and release of stored rows. The receipt is historical, unsigned JSON for the local driver. Its output fence covers the immediate authority check inside the harness. The experiment does not establish a distributed atomic release to another process.

The analyst is an application-key principal provisioned into both tenants. Human sign-in, exchanging a browser grant for a delegated customer grant, disaster recovery, independently operated network deployments and signed batch transport for remote receivers are outside this component. Online decisions fail closed when the current policy source is unavailable. Offline grants are outside this campaign.

## Isolated X1, X2 and Y processes

The second mode runs one headless analyst signer at Y and one independent GNAP issuer/resource verifier at each beneficiary. Each issuer provisions its own issuer key, encrypted grant records on a disposable VSR group, approval registry, replay store, Cedar policy, Dogwood incident stream and export-worker credential. The experiment operator supplies Y's public KEL and application keyset to each beneficiary on its private provisioning pipe. The analyst's application private key remains in the signer process. This is explicit customer preauthorization of a service principal. All process state is ephemeral.

The transport adapter in `peers.py` exposes the following sequence.

1. Create `Signer(binary)` at Y. Create `Issuer(binary, "X1", signer.public)` at X1 and a second issuer at X2. Each constructor returns a context manager. Its process closes on exit.
2. Send `signer.grant(tenant)` over the admitted workload channel. Preserve the origin-form request target, method, body bytes and HTTP header pairs including one Host. Grant requests use `as-x1.experiment.invalid` or `as-x2.experiment.invalid`. The tenant passes the actual received request to `issuer.handle(request)` and returns the GNAP JSON response. Y calls `signer.accept(tenant, response)`. The transport protects this token-bearing reply. Private credentials and complete signatures must stay out of receipts.
3. Send `signer.sign(tenant, path, body_bytes)` for each resource request. The signed origin uses `lookout-x1.experiment.invalid` or `lookout-x2.experiment.invalid`. On these virtual HTTPS origins the campaign carries HTTP over WIC. The issuer reconstructs its canonical origin from its own tenant configuration, checks the received Host and authenticates the actual path, method, body digest, GNAP authorization header, timestamp, nonce and signing key. Each tenant independently validates the appkey history and checks the token against its own issuer, audience, holder, rights and current approval.
4. Use `POST /api/cases/{id}/queries` for the fixed IP search shape or `POST /api/summaries/alerts-per-rule-15m-v1` for the projection read. The accepted query has exactly the `sql`, `from` and `to` fields. The maintained Lookout executor parses the body and admits only the logical relation `logs`. The beneficiary binds it to its protected native source. The experiment then restricts it to the beneficiary case, a canonical IPv4 literal in its fixed three-field SELECT and the campaign's 15-minute event window. The summary read requires exactly `{"projection":"alerts-per-rule-15m-v1","recipient":"Y"}`. The customer uses `issuer.export(body_bytes)` for the same projection's separate local worker right.
5. After admission, the trusted beneficiary adapter executes its bounded read. Call `issuer.release(admission["context"], raw_result_bytes)` before sending the result. On source failure or cancellation, the adapter calls the private `issuer.discard(context)` operation to free the pending slot immediately. Cleanup is idempotent and can also run after release. The handle refers to the original GNAP authorization inside that same issuer and is consumed on the first release attempt. The issuer refreshes it, acquires GNAP output fences, checks expiry, current Cedar version and current local incident, and returns the exact result-byte SHA-256. The adapter compares this digest and admission status before transmission. This is a current release decision for one process handoff. The check and subsequent network write do not form a distributed transaction.

The tenant starts with its incident closed. Its owner can call `issuer.incident(True, source_reference)` on the private control pipe after recording the source evidence. Dogwood's native temporal evaluator requires an active case and a local open observation for this exact analyst and case within the last 30 minutes. Only this new beneficiary stream's owner can record observations. Its bounded journal starts empty, retains the complete policy horizon, and refuses new events on capacity exhaustion. The source reference is a tenant-owner assertion. Receipts record its reference, owner, revision, observation time, decision time, policy hash and history count. The authority itself does not independently authenticate the source database. Closing or replacing the incident between admission and release withholds the result. Summary operations have independent authority. `issuer.revoke()` withdraws only that tenant's analyst approval and replaces its Cedar policy. A live worker retains its own export right.

Run `python3 -B authority/check_peers.py "$run/authority"` for the isolated policy controls. The Python controls exercise the framing and authority roles through their private pipes. Network and database evidence comes from the integrated topology run. On caches where a newer maintained Lookout executor replaced the store artifacts, a third argument to `build.py` selects its actual compatible `lib-lookout_executor.json` fingerprint from the same Cargo profile.
