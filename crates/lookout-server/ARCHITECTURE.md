# Lookout application host

[The executable](src/main.rs) reads private operator inputs and dispatches
initialization, PostgreSQL migration, serving, native source probes and
site alert commissioning. Each command has a distinct authority. A probe
cannot approve a release or provision a missing production store.

## Trusted inputs and storage

[Configuration](src/config.rs) checks the selected origin, resource,
deployment paths and trust inputs. [Initialization](src/state.rs) creates
the local custody directory, application signing material, protection key,
owner identity and a GNAP authority on a dedicated VSR stream. The
[placement contract](contracts/placement/spec/guide.md) covers role
selection and retention of original authority. A storage root names local
custody. The replicated database lives on separate voters.

[Browser enrollment](src/state/users.rs) reads the active PostgreSQL
actor roster for the configured issuer at provisioning time. It assigns
each subject an independent ML-DSA-44 application key and anchors up to
16 bindings per LO controller. A group shares its immutable keyset,
event history and checkpoint across signers. Each group and destination
has its own private redirect allowlist. The [roster](src/state/users/roster.rs)
pins the authority, issuer, layout and immutable files by digest.
The [operator](src/state/users/admin.rs) serializes live changes and
retires the affected host before acknowledging replacement or revocation.

The default layout shares one GNAP store. With [signer homes](../../docs/GNAP-HOST.md#place-signers-on-dedicated-ledgers),
each signed key selects a dedicated indexed store. The control ledger
remains separate. The original authority, policy and process-wide
admission limits apply across homes.

Serving takes the local owner lock and checks retained trust and deadlines.
Each GNAP client reopens only its pinned namespace. A lost quorum or
failed identity check stops the affected operation. Preserve partial
initializations for reconciliation. Never retry by changing streams.
PostgreSQL owns investigation records and has its own migration command.
Browser sessions are process-local. Neither requires an object store.

## Request and release boundaries

[TLS](src/tls.rs) fronts the application and its static assets. Lookout
auth establishes the browser identity. Lookout access and the GNAP
resource policy authorize actions before the API can expose evidence.
[Security events](src/security_events.rs) supply separately trusted
invalidation. [Site alerts](src/site_alerts.rs) restrict the exposed
resource and bind the holder and presenter to the configured site.
Commissioning commands do not make a local browser session sufficient
to read another site's data.

[Native composition](src/native.rs) validates separate roots for
application GNAP, control GNAP and protected business policy. It reopens
existing owners, verifies deployment inputs and composes approved
source access with the executor and the configured generation service.
The [source adapter](src/native_source.rs) enforces the query and
publication boundaries. The [demo release](src/state/demo_control.rs)
is an explicit bootstrap path. It must remain separate from serving.

## Failure and verification

Shutdown stops accepting work and drains the original owners. Dropping
a waiter leaves ordered cleanup running. On restart, retain the original
keys, issuer binding, stream and database identity. An unavailable ledger
does not authorize cached replacement state. See the [operator guide](README.md)
and [native source guide](SOURCES.md) for deployment limits.

The [profile test](tests/storage.rs) inspects resolved dependencies.
Set `LO_LEDGER_NODE` to the matching QUIC-enabled voter and broker
executable for the [recovery tests](src/native/tests.rs). Run placement
traces with `LOOKOUT_PLACEMENT_TRACES` pointing to 40 Quint ITF files
named `trace-0.itf.json` through `trace-39.itf.json`. These local
checks do not qualify deployed isolation, browser flows or region loss.
