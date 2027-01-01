let NonEmpty = std.contract.from_predicate (fun value =>
  std.is_string value && std.string.length value > 0) in
let AbsolutePath = std.contract.from_predicate (fun value =>
  std.is_string value && std.string.is_match "^/" value) in
let DatabaseChoice = std.contract.from_predicate (fun config =>
  (std.record.has_field "database" config) != (std.record.has_field "database_file" config)) in
std.contract.Sequence [{
  access | std.contract.from_predicate (fun value => value == "loopback" || value == "private_network") | optional,
  origin | NonEmpty,
  listen | NonEmpty,
  issuer | NonEmpty,
  issuer_ca_file | AbsolutePath | optional,
  client_id | NonEmpty,
  state | AbsolutePath,
  site | AbsolutePath,
  certificate | AbsolutePath,
  private_key | AbsolutePath,
  database | NonEmpty | optional,
  database_file | AbsolutePath | optional,
  resource | NonEmpty,
  policy | AbsolutePath,
  generation_file | AbsolutePath | optional,
  capacity_file | AbsolutePath | optional,
  hunts_file | AbsolutePath | optional,
  source_file | AbsolutePath | optional,
  site_alerts_file | AbsolutePath | optional,
  site_alerts_staging_file | AbsolutePath | optional,
  security_events_file | AbsolutePath | optional,
}, DatabaseChoice]
