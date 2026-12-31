# lookout-native

Observation and enrollment need a stable interface across data sources. This adapter connects PostgreSQL and HTTP foreign sources to the native Lookout contracts.

## State and failures

The host configures each source. A connection or decoding failure belongs to the affected source and must be separated from an observation with no matching data.

[Entry point](src/lib.rs)
