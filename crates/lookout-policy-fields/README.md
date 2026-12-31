> Extracted SQLCoord source profile. Run commands from the Lookout root with
> `CARGO_TARGET_DIR` set to an owned `/tmp/lookout/<run>/target`. Source hashes
> are recorded in `crates/sqlcoord-source.json`. Native qualification remains
> a separate requirement; these libraries do not start a query service. Native
> campaigns described below belong to the original SQLCoord experiments, not
> verification of this Lookout extraction.

# Apply field-access policies to security queries

This package reuses the existing LO PDP to authorize a finite catalogue of
columns. It is a SOC adapter, not a new LO evaluator or authorization issuer.

`authorize(&FieldInput, &FixedRequest) -> Result<PolicyColumns, String>` consumes:

- A complete **supplied** compiler Input for `SOC::Field` / `ReadField`, whose
  principal UID and attributes equal the independently trusted row binding.
- A complete column-name → classification catalogue, retained as part of the
  same immutable fixture profile as the row policy.

Field resources have required String `name` and `classification` metadata. The
same bounded frontend accounts for every supplied permit/forbid and rejects
unsupported source or external requirements. Actual field decisions come from
`lo_pdp::Policy::evaluate_detailed`, not from the SQL compiler or an interpretation
of determining policy IDs. Any evaluation error refuses the whole profile.

`PolicyColumns::check_inventory` requires exact equality with the native logical
source's complete column inventory, including unselected and denied columns. Unknown, missing or duplicated inventory entries refuse. Native privileges remain
an additional ceiling. The host must prevent stale/forged inventory evidence and
bind classifications to its trusted source configuration.

Limits:32 columns,63-byte ASCII SQL-style names,128-byte nonempty classification
labels and131072-byte serialized input, plus the compiler's source/schema/request
budgets. No database, model-provider, network or native SQL parsing occurs here. This subset supports global field restrictions. Policies requiring row values,
scope-dependent metadata, masking, history or privacy are not represented by this
resource contract and refuse; do not substitute invented field attributes.

Cedar evaluation evidence contains the complete translated policy accounting,
input digest and actual decisions. Determining IDs remain bounded explanatory
metadata, with their truncation flag retained. Both language paths retain an input
digest and actual decisions; the host separately retains the original protected
definition. Hashes alone do not establish selection completeness, identity or
current authority.

```sh
python3 scripts/native.py cargo test --locked -p lookout-policy-fields -j2
```

## Shared analyst policy

`FieldDefinition` contains source, schema and the complete classified column
catalogue, with no principal or claims. Its SHA-256 binding uses the distinct
`lookout-field-definition-json-v2` domain followed by a NUL and sorted-object JSON.
The legacy `FieldInput` binding is unchanged.

`ManagedQueryPolicy::new_for` requires that definition digest in the original
managed mapping and evaluates it with the selection's verified principal and
attributes. The same protected definition can yield different fields for different
analysts. Changing classifications requires a new protected mapping/selection.
Retained input records use version 2 and `field_policy_format: definition-v2`;
per-analyst evaluation evidence retains its own input digest. These historical
records do not grant current access.

## Dogwood field decisions with Cedar row scope

A protected `FieldDefinition` can select `"language":"dogwood"`. Its `schema`
is then Cedar schema text, and `source` is passed directly to the pinned
`lo_pdp::dogwood::Policy` compiler and evaluator. This uses the maintained Dogwood
engine; it does not translate Dogwood into the restricted SQL compiler input.
The managed row layers still compile Cedar into SQL predicates.

Each concrete `SOC::Field` decision receives the original authenticated principal
and attributes, plus the protected column's name and classification. A permit can
therefore expose `message` to one issuer/subject pair while a reviewer can query
only public columns. Every deny is enforced across projections and query
predicates, including wildcard searches and reads of retained results. Native
privileges remain an independent ceiling.

This finite field profile supports context-free decisions only: temporal fields,
provider dependencies, required request context, malformed input and evaluation
errors refuse the whole profile. It has no authenticated event-history owner and
never assumes an empty history proves a temporal predicate. No current-time or
historical-coverage assertion is made. The evaluator's fixed decision timestamp
is semantically irrelevant after temporal dependencies have been rejected.

The protected definition digest binds the language, schema, source and complete
classification catalogue. Omitting `language` means Cedar and preserves the
existing Cedar serialization and binding. Protected result evidence records
`field_policy.language`; the public API may project that bounded fact separately
from the Cedar row-policy language without exposing policies or denied field names.

`lookout-server/examples/demo_business.rs` provisions a synthetic local example:
Alice's authenticated issuer/subject may read sensitive `message`, while Bob's
reviewer identity may read only public columns. Both remain constrained by their
own Cedar owner-row predicate. This example is a configured local demonstration,
not evidence of production deployment or native source qualification.

```sh
python3 scripts/native.py cargo test --locked -p lookout-policy-fields -j1
python3 scripts/native.py cargo test --locked -p lookout-query --test analyst_policy -j1
```

### Updating an existing local demonstration

The create-only `demo_business` exporter provisions a **new synthetic business
policy deployment and store**. Selecting Dogwood changes the protected field
binding and therefore the mapping and deployment contract. Point the demo host
at the new export explicitly; this is not continuity of the old business journal.
Keep the existing investigation database, cases, GNAP custody and browser identity
configuration intact.

Previously retained Cedar receipts keep their original definitions, mappings,
policy revisions and result bytes. A new current selection can read a retained
result only after the existing checks validate the historical bindings, preserve
the logical source/attribute meanings, recheck every original SQL dependency
against today's fields and prove coverage of the historical Cedar row domain.
The new store supplies the live policy fence. The old journal and receipt cannot
restore or extend current authority.

With the demo's unchanged owner-row rules, Alice's old public-column results
remain eligible under her new Dogwood field policy. Her additional `message`
permission does not add data to previously saved rows. Bob still needs coverage
of the original owner-row domain and current access to every original column.
Changed source meaning, narrower rights, unavailable coverage or withdrawal of
the new selection refuses the read. The cross-deployment integration regression
uses two independent in-memory stores; it proves this application comparison
behavior, not deployed storage continuity.

[Architecture](ARCHITECTURE.md)
