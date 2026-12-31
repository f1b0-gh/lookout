# lookout-decoy

Operators need to observe interactions with a decoy independently of the investigation API. This service presents the decoy surface and records interactions as sensor input.

## State and failures

The sensor owns its event stream. Treat request content as untrusted. A lost observation is a gap in coverage and provides no evidence of inactivity.

[Entry point](src/lib.rs)
