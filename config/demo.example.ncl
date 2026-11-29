# Copy into a private mode-0600 file before editing. Choose unused loopback ports.
# init generates fresh passwords and stable native identity IDs into the run.
{
  app_port = 4449,
  oidc_port = 4450,
  database_port = 4451,
  accounts = [
    {name = "alice", display_name = "Alice", member = true},
    {name = "bob", display_name = "Bob", member = true},
    {name = "outsider", display_name = "Unassigned analyst", member = false},
  ],
  # Optional existing, independently approved private descriptors:
  # source_file = "/absolute/private/source.json",
  # generation_file = "/absolute/private/generation.json",
  # security_events_file = "/absolute/private/security-events.json",
  # hunts_file = "/absolute/private/hunts.json",
}
