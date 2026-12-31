# lookout-generation-component

The isolated worker needs a typed generation interface. This WASI component exposes an asynchronous operation and calls the host through the declared import.

## State and failures

The component owns the operation and the host supplies capabilities. The binding and compiled component must agree before the host can use a response.

[Entry point](src/lib.rs)
