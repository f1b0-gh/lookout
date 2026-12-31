# lookout-generation

A generated SQL proposal needs a controlled execution boundary. The generation host calls an isolated LO worker and returns the proposal for review.

## State and failures

The host supplies the worker and bindings. A worker failure leaves no usable proposal. The query policy layer retains responsibility for admission.

[Entry point](src/lib.rs)
