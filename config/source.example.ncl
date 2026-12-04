# Structural template for an existing, independently approved deployment.
# These zero pins/identities are deliberately invalid. This file grants no authority.
let pin = fun source_path => {
  path = source_path,
  sha256 = "0000000000000000000000000000000000000000000000000000000000000000",
} in
let original_identity = std.array.generate (fun _ => 0) 32 in
{
  version = 1,
  source = {
    # Select pg_wildcard only with its separately provisioned and qualified
    # metadata, native type guards and bounded scan contract (SOURCES.md).
    # For pg_clickhouse_iceberg also set source.iceberg with the service root,
    # three service specs and pinned catalog bearer shown in SOURCES.md.
    profile = "pg_clickhouse",
    database = pin "/absolute/private/read-database.txt",
    role = "team_dmz",
    clickhouse = {
      participant = {
        id = "clickhouse",
        configuration = pin "/absolute/private/clickhouse-original.json",
        qualification = pin "/absolute/private/clickhouse-qualification.json",
        journal = {path = "/absolute/private/clickhouse-journal", domain = "clickhouse"},
      },
      process = {
        docker = "/absolute/path/to/docker",
        socket = "/var/run/docker.sock",
        container = "YOUR_ORIGINAL_CONTAINER",
        engine = "antalya",
        address = "127.0.0.1",
      },
    },
  },
  business = {
    store = {
      root = "/absolute/private/business-store", namespace = "business",
      identity = original_identity, protection_key = pin "/absolute/private/business-key",
    },
    contracts = [pin "/absolute/private/business-contract.json"],
    mapping = pin "/absolute/private/field-mapping.json",
    fields = pin "/absolute/private/field-policy.json",
    consumer = "lookout-analysts",
  },
  control = {
    store = {
      root = "/absolute/private/control-store", namespace = "control",
      identity = original_identity, protection_key = pin "/absolute/private/control-key",
    },
    server = {
      origin = "https://control.example", grant_lifetime = 120,
      token_lifetime = 60, management_lifetime = 120,
    },
    release = {
      journal = {path = "/absolute/private/release-journal", domain = "release"},
      operation = {
        plan = original_identity, generation = 1, tenant = "YOUR_TENANT",
        audience = "https://lookout.example", method = "POST", target = "/release",
        direction = "apply", body = pin "/absolute/private/release-body.json",
        expected_revision = 0,
      },
      client = pin "/absolute/private/control-client.json",
      issuer = pin "/absolute/private/control-issuer.json",
      proof = pin "/absolute/private/signed-release-request.json",
      contract = pin "/absolute/private/control-contract.json",
      consumer = "lookout-source",
      approval = {
        id = "YOUR_EXISTING_APPROVAL", revision = 1,
        session = "YOUR_EXISTING_VERIFIED_SESSION", expires_at = 1,
      },
    },
  },
}
