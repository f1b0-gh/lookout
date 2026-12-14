# Copy to a private, operator-owned deployment file and replace YOUR_RUN.
# The exporter applies deployment-contract.ncl. Rust validates deployment semantics.
# Secrets remain in separate canonical, owned 0600 files, never in the UI.
{
  origin = "https://localhost:4349",
  listen = "127.0.0.1:4349",
  issuer = "http://127.0.0.1:4350/realms/lookout",
  client_id = "lookout",
  state = "/tmp/lookout/YOUR_RUN/backend/state",
  site = "/tmp/lookout/YOUR_RUN/web/dist",
  certificate = "/tmp/lookout/YOUR_RUN/backend/tls-cert.pem",
  private_key = "/tmp/lookout/YOUR_RUN/backend/tls-key.pem",
  database_file = "/tmp/lookout/YOUR_RUN/backend/database.txt",
  resource = "lookout:local",
  policy = "/tmp/lookout/YOUR_RUN/backend/policy.json",
  # Optional private GenerationConfig JSON; omission disables text-to-SQL.
  # A configured provider also requires an admitted native catalogue at runtime.
  # generation_file = "/tmp/lookout/YOUR_RUN/backend/generation.json",
  # Original approved source / policy / control owners; startup never adopts them.
  # site_alerts_file = "/tmp/lookout/YOUR_RUN/backend/site-alerts.json",
  # source_file = "/tmp/lookout/YOUR_RUN/backend/source.json",
  # Public SET-role trust from the same GNAP AS; see security-events.md.
  # security_events_file = "/tmp/lookout/YOUR_RUN/backend/security-events.json",
}
