use super::iceberg_graph::NativeGraph;
use serde_json::{Value, json};
use std::net::SocketAddr;

fn storage() -> SocketAddr {
    "172.27.0.7:8080".parse().unwrap()
}

fn fixture(engine: &str) -> (Vec<(i32, String)>, String, SocketAddr) {
    let value: Value = serde_json::from_str(match engine {
        "antalya" => include_str!("fixtures/antalya.json"),
        "clickhouse" => include_str!("fixtures/clickhouse.json"),
        _ => unreachable!(),
    })
    .unwrap();
    (
        // Explicit modeled route transformation of the retained native syntax;
        // the actual numeric route is exercised separately by the native case.
        serde_json::from_value::<Vec<(i32, String)>>(value["rows"].clone())
            .unwrap()
            .into_iter()
            .map(|(tag, row)| (tag, row.replace("storage-proxy:8080", "172.27.0.7:8080")))
            .collect(),
        value["version"].as_str().unwrap().into(),
        value["endpoint"].as_str().unwrap().parse().unwrap(),
    )
}

#[test]
fn graph_decoder_accepts_both_qualified_representations_and_row_order() {
    for engine in ["antalya", "clickhouse"] {
        let (mut rows, version, endpoint) = fixture(engine);
        let expected = NativeGraph::decode(rows.clone(), &version, endpoint, storage()).unwrap();
        rows.rotate_left(2);
        assert!(NativeGraph::decode(rows, &version, endpoint, storage()).unwrap() == expected);
    }
}

#[test]
fn nanosecond_storage_requires_an_exact_utc_projection() {
    let (base, version, endpoint) = fixture("antalya");
    let mut rows = base.clone();
    for (_, sql) in &mut rows[..2] {
        *sql = sql
            .replace("DateTime64(6", "DateTime64(9")
            .replace("toDateTime64(ts, 6", "toDateTime64(ts, 9");
    }
    let nanos = NativeGraph::decode(rows.clone(), &version, endpoint, storage()).unwrap();
    let micros = NativeGraph::decode(base.clone(), &version, endpoint, storage()).unwrap();
    let mut data: Value = serde_json::from_slice(include_bytes!(
        "../../../tests/fixtures/iceberg-catalog-before.json"
    ))
    .unwrap();
    let verify = |data: &Value, graph, version: &str| {
        let catalog = crate::iceberg_catalog::tests::decode(data).unwrap();
        super::iceberg_graph::catalog_profile(&catalog, graph, version)
    };
    assert!(verify(&data, &micros, &version).is_ok());
    assert!(verify(&data, &nanos, &version).is_err());
    data["metadata"]["format-version"] = json!(3);
    data["metadata"]["next-row-id"] = json!(2);
    data["metadata"]["schemas"][0]["fields"][6]["type"] = json!("timestamptz_ns");
    assert!(verify(&data, &nanos, &version).is_ok());
    assert!(verify(&data, &micros, &version).is_err());
    assert!(verify(&data, &nanos, "26.6.8.7").is_err());
    let mut lossy = rows.clone();
    lossy[0].1 = lossy[0]
        .1
        .replace("toDateTime64(ts, 9", "toDateTime64(ts, 6");
    assert!(NativeGraph::decode(lossy, &version, endpoint, storage()).is_err());
    for section in [0, 1] {
        let mut mixed = rows.clone();
        mixed[section] = base[section].clone();
        assert!(NativeGraph::decode(mixed, &version, endpoint, storage()).is_err());
    }
}

#[test]
fn host_pivot_profile_requires_the_exact_stored_column_and_projection() {
    for engine in ["antalya", "clickhouse"] {
        let (base, version, endpoint) = fixture(engine);
        let mut rows = base.clone();
        for section in [0, 1] {
            let mut tuple: Value = serde_json::from_str(&rows[section].1).unwrap();
            let sql = tuple[2].as_str().unwrap().replace(
                "`ts` DateTime64(6, 'UTC'))",
                "`ts` DateTime64(6, 'UTC'), `host` String)",
            );
            tuple[2] = json!(if section == 0 {
                sql.replace(" AS ts FROM", " AS ts, toString(host) AS host FROM")
            } else {
                sql
            });
            rows[section].1 = tuple.to_string();
        }
        assert!(NativeGraph::decode(rows.clone(), &version, endpoint, storage()).is_ok());
        for section in [0, 1] {
            let mut mixed = rows.clone();
            mixed[section] = base[section].clone();
            assert!(NativeGraph::decode(mixed, &version, endpoint, storage()).is_err());
        }
        for replacement in [
            "'host-a' AS host",
            "toString(owner) AS host",
            "toString(host) AS other",
        ] {
            let mut forged = rows.clone();
            forged[0].1 = forged[0].1.replace("toString(host) AS host", replacement);
            assert!(NativeGraph::decode(forged, &version, endpoint, storage()).is_err());
        }
    }
}

#[tokio::test]
async fn request_graph_requires_exact_private_pin_and_keeps_deployment_profile_unpinned() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            header.push(byte[0]);
            assert!(header.len() < 8192);
        }
        let body = include_bytes!("../../../tests/fixtures/iceberg-catalog-after.json");
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    });
    let reader =
        crate::iceberg_catalog::CatalogReader::local_fixture(endpoint, "fixture-token").unwrap();
    let catalog = reader
        .observe(tokio::time::Instant::now() + std::time::Duration::from_secs(2))
        .await
        .unwrap();
    server.join().unwrap();
    let before: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/iceberg-catalog-before.json"
    ))
    .unwrap();
    let original_id = before["metadata"]["current-snapshot-id"].as_i64().unwrap();
    let pin = catalog.select(Some(original_id)).unwrap();
    let newer = catalog.select(None).unwrap();
    assert_ne!(pin.snapshot_id(), newer.snapshot_id());
    assert!(pin.snapshot_id() > 9_007_199_254_740_991);
    for engine in ["antalya", "clickhouse"] {
        let (rows, version, endpoint) = fixture(engine);
        let deployment = NativeGraph::decode(rows.clone(), &version, endpoint, storage()).unwrap();
        for snapshot in [
            0,
            pin.snapshot_id() - 1,
            pin.snapshot_id(),
            newer.snapshot_id(),
        ] {
            let mut request = rows.clone();
            request[3].1 = json!([1, 0, 1, snapshot]).to_string();
            let actual =
                NativeGraph::decode_for_pin(request.clone(), &version, endpoint, storage(), &pin);
            if snapshot == pin.snapshot_id() {
                assert!(actual.unwrap() == deployment);
                assert!(NativeGraph::decode(request, &version, endpoint, storage()).is_err());
            } else {
                assert!(actual.is_err(), "different snapshot silently accepted");
            }
        }
        let mut changed = rows;
        changed[3].1 = json!([1, 1, 1, pin.snapshot_id()]).to_string();
        assert!(NativeGraph::decode_for_pin(changed, &version, endpoint, storage(), &pin).is_err());
    }
}

#[test]
fn numeric_storage_route_is_explicit_and_cannot_be_substituted() {
    let (rows, version, endpoint) = fixture("clickhouse");
    let storage = "172.27.0.7:8080".parse().unwrap();
    let numeric: Vec<_> = rows
        .iter()
        .map(|(tag, row)| (*tag, row.replace("storage-proxy:8080", "172.27.0.7:8080")))
        .collect();
    assert!(NativeGraph::decode(numeric.clone(), &version, endpoint, storage).is_ok());
    assert!(
        NativeGraph::decode(
            numeric,
            &version,
            endpoint,
            "172.27.0.8:8080".parse().unwrap()
        )
        .is_err()
    );
    let hostname = rows
        .into_iter()
        .map(|(tag, row)| (tag, row.replace("172.27.0.7:8080", "storage-proxy:8080")))
        .collect();
    assert!(NativeGraph::decode(hostname, &version, endpoint, storage).is_err());
}

#[test]
fn graph_decoder_refuses_incomplete_ambiguous_and_oversized_inventory() {
    let (rows, version, endpoint) = fixture("clickhouse");
    for section in 0..4 {
        let mut changed = rows.clone();
        changed.remove(section);
        assert!(NativeGraph::decode(changed, &version, endpoint, storage()).is_err());
        let mut changed = rows.clone();
        changed.push(changed[section].clone());
        assert!(NativeGraph::decode(changed, &version, endpoint, storage()).is_err());
    }
    let mut changed = rows.clone();
    changed[0].0 = 10;
    assert!(NativeGraph::decode(changed, &version, endpoint, storage()).is_err());
    let mut changed = rows;
    changed[0].1 = "x".repeat(65537);
    assert!(NativeGraph::decode(changed, &version, endpoint, storage()).is_err());
}

#[test]
fn graph_decoder_refuses_view_schema_route_and_reader_substitution() {
    let (rows, version, endpoint) = fixture("clickhouse");
    let mut cases = Vec::new();
    for (section, field, from, to) in [
        (0, 1, "View", "MergeTree"),
        (0, 2, "SQL SECURITY INVOKER", "SQL SECURITY DEFINER"),
        (0, 2, "FROM ice.`logs.events_cold`", "FROM ice.`other`"),
        (0, 2, "Nullable(String)", "String"),
        (1, 1, "IcebergS3", "MergeTree"),
        (1, 2, "Int32", "Int64"),
        (1, 2, "172.27.0.7:8080", "other:8080"),
        (2, 0, "DataLakeCatalog", "Atomic"),
        (2, 1, "catalog_type = 'rest'", "catalog_type = 'glue'"),
    ] {
        let mut changed = rows.clone();
        let mut tuple: Value = serde_json::from_str(&changed[section].1).unwrap();
        let original = tuple[field].as_str().unwrap();
        assert!(original.contains(from));
        tuple[field] = json!(original.replace(from, to));
        changed[section].1 = tuple.to_string();
        cases.push(changed);
    }
    for settings in [
        json!([0, 0, 1, 0]),
        json!([1, 1, 1, 0]),
        json!([1, 0, 0, 0]),
        json!([1, 0, 1, 42]),
    ] {
        let mut changed = rows.clone();
        changed[3].1 = settings.to_string();
        cases.push(changed);
    }
    for changed in cases {
        assert!(NativeGraph::decode(changed, &version, endpoint, storage()).is_err());
    }
    assert!(NativeGraph::decode(rows.clone(), "unqualified-version", endpoint, storage()).is_err());
    assert!(
        NativeGraph::decode(rows, &version, "127.0.0.1:5000".parse().unwrap(), storage()).is_err()
    );
}
