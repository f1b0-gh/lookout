# Use a dedicated machine or VPN address. The browser and provider use HTTPS.
{
  access = "private_network",
  origin = "https://lookout.team.example:4349",
  listen = "10.40.1.5:4349",
  issuer = "https://identity.team.example/realms/lookout",
  # issuer_ca_file = "/srv/lookout/private/issuer-ca.pem",
  client_id = "lookout",
  state = "/srv/lookout/private/state",
  site = "/srv/lookout/site",
  certificate = "/srv/lookout/private/tls/server.pem",
  private_key = "/srv/lookout/private/tls/server-key.pem",
  database_file = "/srv/lookout/private/database.txt",
  resource = "lookout:team",
  policy = "/srv/lookout/private/policy.json",
}
