use super::*;

#[test]
fn topology_requires_one_live_server_and_selects_the_postmaster() {
    let pg = select(
        "PID PPID COMMAND\n10 1 postgres\n11 10 postgres\n",
        ProcessEngine::Postgres,
    )
    .unwrap();
    assert_eq!(pg.pid, 10);
    assert!(
        select(
            "PID PPID COMMAND\n10 1 clickhouse-serv\n11 10 clickhouse-serv\n",
            ProcessEngine::Antalya
        )
        .is_err()
    );
    assert!(select("PID PPID COMMAND\n10 1 unrelated\n", ProcessEngine::Antalya).is_err());
    assert!(
        select(
            "PID PPID COMMAND\n10 1 clickhouse-serv extra\n",
            ProcessEngine::Antalya
        )
        .is_err()
    );
    assert!(
        select(
            "PID PPID COMMAND\n0 1 clickhouse-serv\n",
            ProcessEngine::Antalya
        )
        .is_err()
    );
}

#[test]
fn kernel_identity_requires_matching_parent_namespace_and_start() {
    let top = select(
        "PID PPID COMMAND\n123 1 clickhouse-serv\n",
        ProcessEngine::Antalya,
    )
    .unwrap();
    let mut fields = vec!["S", "1"];
    fields.extend(["0"; 17]);
    fields.push("12345");
    let stat = format!("123 (clickhouse-serv) {}", fields.join(" "));
    let status = "Name:\tclickhouse-serv\nNSpid:\t123\t7\n";
    let actual = parse_process(&stat, status, &top).unwrap();
    assert_eq!(actual.host_pid, 123);
    assert_eq!(actual.namespace_pid, 7);
    assert_eq!(actual.start_ticks, 12345);
    for bad in [
        stat.replace(") S", ") Z"),
        stat.replace(") S 1", ") S 2"),
        stat.replace("12345", "0"),
        stat.replace("(clickhouse-serv)", "(other)"),
    ] {
        assert!(parse_process(&bad, status, &top).is_err());
    }
    for bad in [
        "NSpid: 456 7",
        "NSpid: 123 0",
        "NSpid: 123 seven",
        "Name: clickhouse-serv",
        "NSpid: 123 7\nNSpid: 123 7",
    ] {
        assert!(parse_process(&stat, bad, &top).is_err());
    }
}

#[test]
fn wildcard_process_uses_its_url_address_and_rejects_other_hosts() {
    let options =
        std::collections::BTreeMap::from([("url".into(), "http://172.18.0.2:8123/".into())]);
    assert_eq!(
        route_address(&options, true),
        Some("172.18.0.2".parse().unwrap())
    );
    assert_ne!(
        route_address(&options, true),
        Some("172.18.0.3".parse().unwrap())
    );
    assert_eq!(route_address(&options, false), None);
    let legacy = std::collections::BTreeMap::from([("host".into(), "172.18.0.4".into())]);
    assert_eq!(
        route_address(&legacy, false),
        Some("172.18.0.4".parse().unwrap())
    );
    assert_eq!(route_address(&legacy, true), None);
    let named =
        std::collections::BTreeMap::from([("url".into(), "http://untrusted.example:8123/".into())]);
    assert_eq!(route_address(&named, true), None);
}
