# Private HTTPS hunt transport

Lookout connects directly to the configured worker. The worker calls the Lookout instance that holds the live case authorization. Give each service a separate leaf certificate with its exact DNS subject alternative name and both server and client authentication usages. Provision the private CA at both endpoints. Keep each private key readable only by the service that owns it.

In the private file referenced by the server's `hunts_file`, replace `worker_socket` and `authority_socket` with the following `https` object. Keep the enrolled team and source configuration from the [team template](../../config/hunts.example.json).

```json
{
  "worker_url": "https://huntr.azpipeline.internal:30443",
  "authority_listen": "10.10.0.4:9444",
  "ca_file": "/run/hunt-tls/ca.pem",
  "certificate_file": "/run/hunt-tls/lookout.pem",
  "private_key_file": "/run/hunt-tls/lookout.key"
}
```

Set `authority_listen` to an address on the Lookout host or container. Route `lookout.azdata.internal:9444` to this listener. Configure Huntr to expect that name and to call `/v1/authority/check` there. Resolve the worker name to its private address. The example uses a Kubernetes NodePort on 30443 forwarding to Huntr on 9443. The worker URL carries an HTTPS origin. Lookout supplies the HTTP paths.

Start the configured server with `lookout-server serve /absolute/private/config.json`. Lookout requires the worker URL's exact DNS SAN when connecting and when accepting callbacks. Each connection verifies the chain, certificate validity and usage before HTTP. For new connections, Lookout checks the configured CA, certificate and private key for changes. Replace all three together using an atomic directory or projected-volume switch. A missing file, a changed generation during loading or a key that does not match the leaf prevents a new handshake. An existing TLS connection continues under its original handshake. A Lookout restart discards live grants. Obtain fresh authorization for outstanding requests. Use the same request ID, actor and case for a retry.

The worker and authority sockets remain available as a pair for a shared-UID deployment. Configuring both transports or only one socket prevents startup. A failed TLS connection ends the operation. Worker connect, handshake, request, and response share the original enrolled deadline. The callback has five seconds to authenticate and present its binding, then uses the stored authorization, case-membership transaction and original deadline. Each protected ciphertext write passes through the native publication fence, including retries after socket backpressure.

## Two-host denial check

The ignored `private_network_denial` test opens the configured authority port, sends a view under a newly generated unknown authority ID and requires the worker's authenticated callback to match the sent binding. It denies that callback and requires HTTP 403 from the worker. Use an unused callback listener and a worker configured to call it during this check. Supply the HTTPS object above as one private JSON file. Supply a second JSON object with the test actor, case ID, tenant, producer, host group, and enrolled native target using the worker's normal wire fields (`actor`, `case_id`, `tenant`, `producer`, `host_group`, `native_target`, and optionally `event_filter_columns`).

```sh
LOOKOUT_HUNT_PROBE_HTTPS=/run/hunt-test/https.json \
LOOKOUT_HUNT_PROBE_VIEW=/run/hunt-test/view.json \
cargo test --locked -p lookout-api --lib hunts::tls::tests::private_network_denial -- --ignored --exact
```
