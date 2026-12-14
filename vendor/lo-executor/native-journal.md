# Durable native control

`native_journal::Journal` owns one retained native execution ledger. Authenticate
and authorize requests at the host boundary. `Reader` opens only existing state,
without acquiring the lifetime writer lock or reconstructing launch sessions.
It exposes cumulative `status` and paginated `inventory`, including incomplete
reservations. These reads remain available while the host executes a mutation.

Serialize `authorize(provisioned, presented)` with the **entire** mutation it
permits. `provisioned` must come from trusted operator configuration, never the
wire claim. Both values must match. A durable owner/epoch floor rejects stale
requests, same-epoch owner substitution and source rollback after restart. An
acknowledged handover barrier must wait for any previous execution and cleanup.
The library does not elect a leader, authenticate callers or provide consensus.

Native journal execution captures the first 65,536 stderr bytes. Stdout retains
its typed result contract. `Log::page(after, limit)` uses byte offsets and returns
at most 4,096 bytes encoded as hex, including non-UTF-8 data. Capture continues
draining beyond the cap; `dropped_bytes` counts truncation. `sealed` means the
capture will no longer change; `eof` means EOF was actually observed. Interrupted
recovery seals the committed prefix with `agent_interrupted`. A node or disk that
is unavailable cannot supply its unpublished tail. Receipt validation rejects
prefix, counter and seal regression.

After durably retaining and applying a terminal receipt, the host may call
`archive(request, sha256(serde_json::to_vec(receipt)))`. The receipt must confirm
cleanup plus closure or never-started abandonment, and any diagnostics must be
sealed. Archive publishes the exact immutable receipt before deleting intermediate
records. Readers fall back to it during compaction. Repeated Prepare and Execute
return the original request; archival never reconstructs launch authority.

Archival releases active reservation capacity but never forgets execution
identities. The retained identity bound is 65,536; the existing configured active
bound remains at most 4,096. A full retained ledger requires operator lifecycle
planning, not deletion or automatic rollover that would permit old requests to
run again. Domain input/output objects remain owned by the embedding application.
Same-UID administration, disk quotas and external authenticated transport remain
host responsibilities.
