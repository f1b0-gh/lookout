# Unapproved resource import fixture

This actual WASIp3 component has the reviewed arithmetic import and export, plus
an unapproved `resource-host` interface. Its guest requires a `ticket` constructor,
a borrowed `read` method and handle destruction before it can call arithmetic. The extra interface is deliberately absent from the approved bridge binding.

`tests/typed_resource.rs` first compiles the component and inspects the actual
resource type and functions, then checks rejection by both in-memory admission
and the confined installation worker. This qualifies refusal before execution;
it does not add resource-handle support or a resource lifetime profile.

Run `python3 crates/lo-executor/tests/fixtures/typed-resource/build.py` from the
workspace to regenerate WIT, bindings and the component with the pinned toolchain. The retained artifact records exact component and reviewed binding digests. Project-authored fixture source is Apache-2.0.
