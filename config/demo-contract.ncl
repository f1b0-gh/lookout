let Port = std.contract.from_predicate (fun n =>
  std.is_number n && n >= 1024 && n <= 65535 && std.number.floor n == n) in
let NonEmpty = std.contract.from_predicate (fun s =>
  std.is_string s && std.string.length s > 0) in
{
  app_port | Port,
  oidc_port | Port,
  database_port | Port,
  accounts | Array {
    name | NonEmpty,
    display_name | NonEmpty,
    member | Bool,
  },
  source_file | NonEmpty | optional,
  generation_file | NonEmpty | optional,
  security_events_file | NonEmpty | optional,
  hunts_file | NonEmpty | optional,
}
