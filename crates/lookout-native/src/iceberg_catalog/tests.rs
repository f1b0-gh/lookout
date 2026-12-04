use super::*;
use serde_json::json;

#[path = "tests/runtime.rs"]
pub(crate) mod runtime;

#[test]
fn native_profile_requires_exact_location_schema_and_layout() {
    let data = document();
    let observed = Observation::decode(&serde_json::to_vec(&data).unwrap()).unwrap();
    let metadata = &data["metadata"];
    let location = metadata["location"].as_str().unwrap();
    let schema = &metadata["schemas"][0];
    let partition = &metadata["partition-specs"][0];
    let sort = &metadata["sort-orders"][0];
    observed
        .verify_profile(location, schema, partition, sort)
        .unwrap();
    assert!(
        observed
            .verify_profile("s3://other/table", schema, partition, sort)
            .is_err()
    );
    let mut required = schema.clone();
    required["fields"][0]["required"] = json!(true);
    assert!(
        observed
            .verify_profile(location, &required, partition, sort)
            .is_err()
    );
    let mut changed_partition = partition.clone();
    changed_partition["fields"] =
        json!([{"source-id":1,"transform":"identity","field-id":1000,"name":"owner"}]);
    assert!(
        observed
            .verify_profile(location, schema, &changed_partition, sort)
            .is_err()
    );
    let mut changed_sort = sort.clone();
    changed_sort["order-id"] = json!(7);
    assert!(
        observed
            .verify_profile(location, schema, partition, &changed_sort)
            .is_err()
    );
}

fn document() -> Value {
    json!({"metadata-location":"s3://warehouse/logs/events_cold/metadata/00001.json",
        "metadata":{"format-version":2,"table-uuid":"12345678-1234-1234-1234-123456789abc",
        "location":"s3://warehouse/logs/events_cold","current-schema-id":0,
        "schemas":[{"type":"struct","schema-id":0,"fields":[
            {"id":1,"name":"owner","required":false,"type":"string"}]}],
        "default-spec-id":0,"partition-specs":[{"spec-id":0,"fields":[]}],
        "default-sort-order-id":0,"sort-orders":[{"order-id":0,"fields":[]}],
        "current-snapshot-id":71,"snapshots":[{"snapshot-id":71,"schema-id":0,
            "sequence-number":1,"timestamp-ms":1000,
            "manifest-list":"s3://warehouse/logs/events_cold/metadata/snap-71.avro"}]}})
}

pub(crate) fn decode(value: &Value) -> Result<Observation, Error> {
    Observation::decode(&serde_json::to_vec(value).unwrap())
}

#[test]
fn indexed_delete_gate_uses_selected_snapshot_and_rejects_unknown_support()
-> Result<(), Box<dyn std::error::Error>> {
    let mut data = document();
    let unknown = decode(&data)?;
    assert!(
        unknown
            .verify_indexed_deletes(&unknown.select(None)?)
            .is_err()
    );
    data["metadata"]["snapshots"][0]["summary"] = json!({
        "total-delete-files":"0", "total-position-deletes":"0", "total-equality-deletes":"0"
    });
    let safe = decode(&data)?;
    let pin = safe.select(None)?;
    safe.verify_indexed_deletes(&pin)?;
    let mut next = data["metadata"]["snapshots"][0].clone();
    next["snapshot-id"] = json!(72);
    next["sequence-number"] = json!(2);
    next["summary"]["total-position-deletes"] = json!(1.to_string());
    next["summary"]["total-delete-files"] = json!(1.to_string());
    data["metadata"]["snapshots"]
        .as_array_mut()
        .ok_or("snapshots missing")?
        .push(next);
    data["metadata"]["current-snapshot-id"] = json!(72);
    let later = decode(&data)?;
    later.verify_indexed_deletes(&pin)?;
    assert!(later.verify_indexed_deletes(&later.select(None)?).is_err());
    // Evolving a schema is still a source-identity change, not an index refresh.
    data["metadata"]["schemas"][0]["fields"][0]["type"] = json!("long");
    let changed = decode(&data)?;
    assert!(changed.verify_indexed_deletes(&pin).is_err());
    Ok(())
}

#[test]
fn format_upgrade_requires_new_source_and_v3_selection_checks_live_deletes() {
    let mut doc = document();
    let v2 = decode(&doc).unwrap().select(None).unwrap();
    doc["metadata"]["format-version"] = json!(3);
    doc["metadata"]["next-row-id"] = json!(2);
    doc["metadata"]["snapshots"][0]["summary"] = json!({
        "total-delete-files":"0", "total-position-deletes":"0", "total-equality-deletes":"0"
    });
    let observed = decode(&doc).unwrap();
    let pinned = observed.select(None).unwrap();
    assert!(observed.verify(&v2).is_err());
    let mut dv = doc["metadata"]["snapshots"][0].clone();
    dv["snapshot-id"] = json!(72);
    dv["sequence-number"] = json!(2);
    dv["summary"]["total-delete-files"] = json!("1");
    dv["summary"]["added-dvs"] = json!("1");
    doc["metadata"]["snapshots"]
        .as_array_mut()
        .unwrap()
        .push(dv);
    doc["metadata"]["current-snapshot-id"] = json!(72);
    let advanced = decode(&doc).unwrap();
    advanced.verify(&pinned).unwrap();
    assert!(advanced.select(None).is_err());
    doc["metadata"]["snapshots"][1]["summary"] = json!({});
    assert!(decode(&doc).unwrap().select(None).is_err());
    for version in [json!(1), json!(4), json!("3"), json!(null)] {
        doc["metadata"]["format-version"] = version;
        assert!(decode(&doc).is_err());
    }
}

#[test]
fn ordinary_append_preserves_source_and_original_snapshot_pin() {
    let initial = decode(&document()).unwrap();
    let pin = initial.select(None).unwrap();
    assert_eq!(pin.snapshot_id(), 71);
    let mut next = document();
    next["metadata-location"] = json!("s3://warehouse/logs/events_cold/metadata/00002.json");
    next["metadata"]["current-snapshot-id"] = json!(72);
    let mut snapshot = next["metadata"]["snapshots"][0].clone();
    snapshot["snapshot-id"] = json!(72);
    snapshot["sequence-number"] = json!(2);
    snapshot["manifest-list"] = json!("s3://warehouse/logs/events_cold/metadata/snap-72.avro");
    next["metadata"]["snapshots"]
        .as_array_mut()
        .unwrap()
        .push(snapshot);
    let next = decode(&next).unwrap();
    assert_eq!(initial.identity(), next.identity());
    assert_eq!(next.select(None).unwrap().snapshot_id(), 72);
    assert_eq!(next.select(Some(71)).unwrap().snapshot_id(), 71);
    next.verify(&pin).unwrap();
    assert_ne!(initial.document_digest(), next.document_digest());
}

#[test]
fn equivalent_json_key_order_does_not_change_source_or_pin() {
    fn reverse(value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .rev()
                    .map(|(k, v)| (k.clone(), reverse(v)))
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.iter().map(reverse).collect()),
            value => value.clone(),
        }
    }
    let original = decode(&document()).unwrap();
    let reordered = decode(&reverse(&document())).unwrap();
    assert_eq!(original.identity(), reordered.identity());
    reordered.verify(&original.select(None).unwrap()).unwrap();
}

#[test]
fn substitution_and_schema_changes_refuse_original_pin() {
    let pin = decode(&document()).unwrap().select(None).unwrap();
    for (field, value) in [
        ("table-uuid", json!("12345678-1234-1234-1234-123456789abd")),
        ("location", json!("s3://other/logs/events_cold")),
    ] {
        let mut changed = document();
        changed["metadata"][field] = value;
        assert!(decode(&changed).is_err() || decode(&changed).unwrap().verify(&pin).is_err());
    }
    let mut changed = document();
    changed["metadata"]["schemas"][0]["fields"][0]["required"] = json!(true);
    assert!(decode(&changed).unwrap().verify(&pin).is_err());
    let mut changed = document();
    changed["metadata"]["snapshots"][0]["manifest-list"] =
        json!("s3://warehouse/logs/events_cold/metadata/substituted.avro");
    assert!(decode(&changed).unwrap().verify(&pin).is_err());
}

#[test]
fn catalog_read_configuration_changes_refuse_the_original_pin() {
    let pin = decode(&document()).unwrap().select(None).unwrap();
    let mut config = document();
    config["config"] = json!({"s3.endpoint":"http://different-storage"});
    assert!(decode(&config).unwrap().verify(&pin).is_err());
    let mut properties = document();
    properties["metadata"]["properties"] = json!({"read.split.target-size":"1"});
    assert!(decode(&properties).unwrap().verify(&pin).is_err());
    let mut delegated = document();
    delegated["storage-credentials"] = json!([]);
    assert!(decode(&delegated).is_err());
    let mut malformed = document();
    malformed["config"] = json!({"s3.endpoint":7});
    assert!(decode(&malformed).is_err());
}

#[test]
fn absent_expired_duplicate_or_ambiguous_snapshot_never_means_latest() {
    let original = decode(&document()).unwrap();
    assert!(original.select(Some(0)).is_err());
    assert!(original.select(Some(72)).is_err());
    let mut expired = document();
    expired["metadata"]["current-snapshot-id"] = json!(72);
    expired["metadata"]["snapshots"][0]["snapshot-id"] = json!(72);
    assert!(
        decode(&expired)
            .unwrap()
            .verify(&original.select(None).unwrap())
            .is_err()
    );
    let mut duplicate = document();
    let snapshot = duplicate["metadata"]["snapshots"][0].clone();
    duplicate["metadata"]["snapshots"]
        .as_array_mut()
        .unwrap()
        .push(snapshot);
    assert!(decode(&duplicate).is_err());
    for bad in [
        json!(0),
        json!(-1),
        json!("71"),
        json!(9223372036854775808_u64),
        Value::Null,
    ] {
        let mut changed = document();
        changed["metadata"]["current-snapshot-id"] = bad;
        assert!(decode(&changed).is_err());
    }
}

#[test]
fn malformed_duplicate_keys_and_oversized_documents_refuse() {
    assert!(Observation::decode(br#"{"metadata":{},"metadata":{}}"#).is_err());
    assert!(Observation::decode(&vec![b' '; MAX_DOCUMENT + 1]).is_err());
    let mut value = document();
    value["metadata"]["schemas"][0]["fields"][0]["required"] = json!("false");
    assert!(decode(&value).is_err());
    let mut value = document();
    value["metadata"]["snapshots"][0]["schema-id"] = json!(7);
    assert!(decode(&value).is_err());
    let valid = serde_json::to_string(&document()).unwrap();
    let duplicate = valid.replace(
        "\"snapshot-id\":71",
        "\"snapshot-id\":71,\"snapshot-id\":71",
    );
    assert_ne!(valid, duplicate);
    assert!(Observation::decode(duplicate.as_bytes()).is_err());
}

async fn server(
    status: &str,
    body: Vec<u8>,
    chunked: bool,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let status = status.to_owned();
    let task = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 8192);
            request.push(connection.read_u8().await.unwrap());
        }
        let framing = if chunked {
            "Transfer-Encoding: chunked".to_owned()
        } else {
            format!("Content-Length: {}", body.len())
        };
        let header = format!(
            "HTTP/1.1 {status}\r\n{framing}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n"
        );
        connection.write_all(header.as_bytes()).await.unwrap();
        let response = if chunked {
            [
                format!("{:x}\r\n", body.len()).into_bytes(),
                body,
                b"\r\n0\r\n\r\n".to_vec(),
            ]
            .concat()
        } else {
            body
        };
        // An over-budget client may already have closed its connection.
        let _ = connection.write_all(&response).await;
        String::from_utf8(request).unwrap()
    });
    (address, task)
}

#[tokio::test]
async fn reader_fetches_exact_configured_table_with_sensitive_authorization() {
    for version in [2, 3] {
        let mut metadata = document();
        metadata["metadata"]["format-version"] = json!(version);
        if version == 3 {
            metadata["metadata"]["next-row-id"] = json!(2);
            metadata["metadata"]["snapshots"][0]["summary"] = json!({
                "total-delete-files":"0", "total-position-deletes":"0", "total-equality-deletes":"0"
            });
        }
        let (address, task) = server("200 OK", serde_json::to_vec(&metadata).unwrap(), false).await;
        let reader = CatalogReader::local_fixture(address, "fixture-token").unwrap();
        let observed = reader
            .observe(tokio::time::Instant::now() + std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(observed.select(None).unwrap().snapshot_id(), 71);
        let request = task.await.unwrap().to_lowercase();
        assert!(request.starts_with("get /v1/namespaces/logs/tables/events_cold http/1.1\r\n"));
        assert!(request.contains("authorization: bearer fixture-token\r\n"));
    }
}

#[tokio::test]
async fn reader_refuses_errors_redirects_and_both_body_limit_encodings() {
    for status in [
        "401 Unauthorized",
        "302 Found\r\nLocation: http://127.0.0.1:1/should-not-follow",
    ] {
        let (address, task) = server(
            status,
            b"private diagnostic must not escape".to_vec(),
            false,
        )
        .await;
        let reader = CatalogReader::local_fixture(address, "fixture-token").unwrap();
        let error = reader
            .observe(tokio::time::Instant::now() + std::time::Duration::from_secs(1))
            .await
            .err()
            .unwrap();
        assert_eq!(error, Error::Status);
        assert!(!error.to_string().contains("private diagnostic"));
        task.await.unwrap();
    }
    for chunked in [false, true] {
        let (address, task) = server("200 OK", vec![b' '; MAX_DOCUMENT + 1], chunked).await;
        let reader = CatalogReader::local_fixture(address, "fixture-token").unwrap();
        assert_eq!(
            reader
                .observe(tokio::time::Instant::now() + std::time::Duration::from_secs(1))
                .await
                .err(),
            Some(Error::Limit)
        );
        task.await.unwrap();
    }
}

#[tokio::test]
async fn expired_deadline_performs_no_catalog_request() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader =
        CatalogReader::local_fixture(listener.local_addr().unwrap(), "fixture-token").unwrap();
    assert_eq!(
        reader
            .observe(tokio::time::Instant::now() - std::time::Duration::from_secs(1))
            .await
            .err(),
        Some(Error::Deadline)
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}

#[test]
fn fixture_transport_refuses_unqualified_address_and_header_injection() {
    assert!(CatalogReader::local_fixture("8.8.8.8:5000".parse().unwrap(), "token").is_err());
    assert!(CatalogReader::local_fixture("127.0.0.1:0".parse().unwrap(), "token").is_err());
    assert!(
        CatalogReader::local_fixture(
            "127.0.0.1:5000".parse().unwrap(),
            "token\r\nOther: injected"
        )
        .is_err()
    );
}

#[test]
fn actual_catalog_fixture_preserves_pin_across_two_real_commits() {
    let before = Observation::decode(include_bytes!(
        "../../tests/fixtures/iceberg-catalog-before.json"
    ))
    .unwrap();
    let after = Observation::decode(include_bytes!(
        "../../tests/fixtures/iceberg-catalog-after.json"
    ))
    .unwrap();
    let pin = before.select(None).unwrap();
    after.verify(&pin).unwrap();
    assert_eq!(before.identity(), after.identity());
    assert_ne!(pin.snapshot_id(), after.select(None).unwrap().snapshot_id());
}

#[tokio::test]
async fn pending_response_cannot_extend_original_deadline() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader =
        CatalogReader::local_fixture(listener.local_addr().unwrap(), "fixture-token").unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let start = tokio::time::Instant::now();
    assert_eq!(
        reader
            .observe(start + std::time::Duration::from_millis(50))
            .await
            .err(),
        Some(Error::Deadline)
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    task.abort();
}
