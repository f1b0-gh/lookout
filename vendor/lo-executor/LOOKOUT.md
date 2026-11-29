# Lookout worker inspection timeout patch

This directory contains `crates/lo-executor` from
`https://github.com/f1b0-gh/promise.git` at
`c2a3eb77f3d98c4ba726ead98df1bd14ab3e8395`. `UPSTREAM.json` records the
original file hashes. `LICENSE.md` is copied from that revision. The manifest
expands the upstream workspace dependencies and lints without changing versions.

The local extension adds `WorkerPackage::admit_with_inspection_timeout` with a
1 ms through 30 s budget, preserving four seconds for existing callers. The
nondefault deadline starts before parent-side process startup. The default
retains the upstream exchange timing. The isolated intermediary
applies the same bounded budget to its child through the existing process
transport and cleanup implementation. The parent's deadline bounds the whole
exchange; child startup does not renew it.

The optional `inspection_timeout_ms` protocol field is accepted only for
inspection. Nondefault values require rebuilding both host and worker; old
workers reject the unknown field. Host calls, execution deadlines, resource
profiles, authority, framing limits and cleanup ownership are unchanged.

The root Cargo patch keeps builds independent of sibling repositories and ignored
experiments. Remove it when a reviewed, pinned Promise release exposes the same
contract. `inspection-timeout.patch` records the changes to upstream Rust source.
