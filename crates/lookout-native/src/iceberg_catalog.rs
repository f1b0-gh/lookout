//! Demo-owned Iceberg catalog evidence. These records are historical observations,
//! not authorization, endpoint authentication, or proof of immutable object bytes.
//! Native graph binding and original LO authority must independently enclose use.
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

#[path = "iceberg_catalog/delete_policy.rs"]
mod delete_policy;
#[path = "iceberg_catalog/snapshot_observer.rs"]
mod snapshot_observer;
#[cfg(test)]
#[path = "iceberg_catalog/tests.rs"]
pub(crate) mod tests;
#[path = "iceberg_catalog/unique_json.rs"]
mod unique_json;
pub use snapshot_observer::SnapshotObserver;

pub const MAX_DOCUMENT: usize = 262144;
const MAX_SNAPSHOTS: usize = 1024;

/// Trusted host configuration, without connection tasks or observed authority.
/// Transfer this into a worker and connect there. Credentials are deliberately
/// neither Debug nor Serialize; historical evidence cannot restore this value.
#[derive(Clone, PartialEq, Eq)]
pub struct CatalogConfiguration {
    endpoint: SocketAddr,
    url: reqwest::Url,
    authorization: reqwest::header::HeaderValue,
}
impl CatalogConfiguration {
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    pub fn local_fixture(endpoint: SocketAddr, bearer: &str) -> Result<Self, Error> {
        let local = match endpoint.ip() {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            IpAddr::V6(ip) => ip.is_loopback(),
        };
        if !local
            || endpoint.port() == 0
            || bearer.is_empty()
            || bearer.len() > 4096
            || !bearer.bytes().all(|b| b > 32 && b < 127)
        {
            return Err(Error::Configuration);
        }
        let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {bearer}"))
            .map_err(|_| Error::Configuration)?;
        authorization.set_sensitive(true);
        let url = reqwest::Url::parse(&format!(
            "http://{endpoint}/v1/namespaces/logs/tables/events_cold"
        ))
        .map_err(|_| Error::Configuration)?;
        Ok(Self {
            endpoint,
            url,
            authorization,
        })
    }

    /// Open a pool for the calling runtime. Never clone an already used HTTP
    /// pool into a worker whose creator may be parked during a source fence.
    pub fn connect(&self) -> Result<CatalogReader, Error> {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(
                lo_https::public_roots(&[]).map_err(|_| Error::Configuration)?,
            )
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| Error::Configuration)?;
        Ok(CatalogReader {
            client,
            configuration: self.clone(),
        })
    }
}

/// Explicit local fixture transport. Production catalog authentication and TLS
/// deployment are separate host decisions; this constructor cannot target an
/// arbitrary hostname, follow a redirect, or inherit a system proxy.
/// A reader is runtime-owned; transfer its configuration instead of its pool.
pub struct CatalogReader {
    client: reqwest::Client,
    configuration: CatalogConfiguration,
}
impl CatalogReader {
    pub fn local_fixture(endpoint: SocketAddr, bearer: &str) -> Result<Self, Error> {
        CatalogConfiguration::local_fixture(endpoint, bearer)?.connect()
    }

    pub fn configuration(&self) -> CatalogConfiguration {
        self.configuration.clone()
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.configuration.endpoint
    }

    pub async fn observe(&self, deadline: Instant) -> Result<Observation, Error> {
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Deadline);
        }
        let bound = deadline.min(now + Duration::from_secs(3));
        let read = async {
            let transport = |error: reqwest::Error| {
                if error.is_timeout() {
                    Error::Deadline
                } else {
                    Error::Transport
                }
            };
            let mut response = self
                .client
                .get(self.configuration.url.clone())
                .header(
                    reqwest::header::AUTHORIZATION,
                    self.configuration.authorization.clone(),
                )
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .map_err(transport)?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(Error::Status);
            }
            if response
                .content_length()
                .is_some_and(|n| n > MAX_DOCUMENT as u64)
            {
                return Err(Error::Limit);
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(transport)? {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|n| n > MAX_DOCUMENT)
                {
                    return Err(Error::Limit);
                }
                bytes.extend_from_slice(&chunk);
            }
            Observation::decode(&bytes)
        };
        let value = tokio::time::timeout_at(bound, read)
            .await
            .map_err(|_| Error::Deadline)??;
        if Instant::now() >= bound {
            return Err(Error::Deadline);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Transport,
    Deadline,
    Status,
    Limit,
    Metadata,
    Changed,
    SnapshotMissing,
    UnsupportedDeletes,
    Closed,
}
impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "Iceberg catalog observation refused: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Stable source semantics, excluding the head snapshot and metadata file path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Identity {
    // Preserve the serialized identity and graph digest of enrolled v2 sources.
    #[serde(skip_serializing_if = "iceberg_v2")]
    format_version: u64,
    table_uuid: String,
    location: String,
    schema_id: i64,
    schema_sha256: [u8; 32],
    layout_sha256: [u8; 32],
    read_configuration_sha256: [u8; 32],
}

fn iceberg_v2(version: &u64) -> bool {
    *version == 2
}

/// A selected snapshot, including its original metadata observation for receipts.
/// Private fields prevent construction from a caller-supplied snapshot number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotPin {
    source: Identity,
    snapshot_id: i64,
    snapshot_sha256: [u8; 32],
    manifest_list: String,
    observed_metadata_location: String,
    observed_catalog_sha256: [u8; 32],
}
impl SnapshotPin {
    pub fn snapshot_id(&self) -> i64 {
        self.snapshot_id
    }
}

pub struct Observation {
    identity: Identity,
    metadata_location: String,
    document_sha256: [u8; 32],
    current_snapshot: i64,
    snapshots: Vec<Value>,
}

fn hash(value: &Value) -> Result<[u8; 32], Error> {
    // The full API enables serde_json/preserve_order through its dependency
    // graph. Catalog object key order must not change a source generation.
    fn canonical(value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(key, value)| (key.clone(), canonical(value)))
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .collect(),
            ),
            Value::Array(values) => Value::Array(values.iter().map(canonical).collect()),
            value => value.clone(),
        }
    }
    Ok(Sha256::digest(serde_json::to_vec(&canonical(value)).map_err(|_| Error::Metadata)?).into())
}
fn string(value: &Value) -> Result<&str, Error> {
    value
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 4096 && !v.chars().any(char::is_control))
        .ok_or(Error::Metadata)
}
fn integer(value: &Value) -> Result<i64, Error> {
    value.as_i64().filter(|v| *v >= 0).ok_or(Error::Metadata)
}
fn array(value: &Value, max: usize) -> Result<&[Value], Error> {
    value
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= max)
        .map(Vec::as_slice)
        .ok_or(Error::Metadata)
}
fn selected<'a>(values: &'a Value, key: &str, id: i64) -> Result<&'a Value, Error> {
    let mut ids = BTreeSet::new();
    let mut found = None;
    for value in array(values, 32)? {
        let candidate = integer(&value[key])?;
        if !ids.insert(candidate) {
            return Err(Error::Metadata);
        }
        if candidate == id {
            found = Some(value);
        }
    }
    found.ok_or(Error::Metadata)
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value != "00000000-0000-0000-0000-000000000000"
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn under_location(path: &str, location: &str) -> bool {
    path.strip_prefix(location).is_some_and(|tail| {
        tail.starts_with("/metadata/")
            && !tail.contains(['?', '#', '%', '\\'])
            && tail
                .split('/')
                .skip(1)
                .all(|p| !p.is_empty() && p != "." && p != "..")
    })
}

fn configuration(value: &Value) -> Result<Value, Error> {
    if value.is_null() {
        return Ok(json!({}));
    }
    let values = value.as_object().ok_or(Error::Metadata)?;
    if values.len() > 128
        || values.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > 128
                || key.chars().any(char::is_control)
                // Properties may contain valid multiline JSON (Iceberg name
                // mappings). They are hashed as data, never used as headers or SQL.
                || !value.as_str().is_some_and(|v| v.len() <= 4096)
        })
    {
        return Err(Error::Metadata);
    }
    Ok(value.clone())
}

impl Observation {
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_DOCUMENT {
            return Err(Error::Limit);
        }
        let value: unique_json::Unique =
            serde_json::from_slice(bytes).map_err(|_| Error::Metadata)?;
        let value = value.0;
        if !value.as_object().is_some_and(|object| {
            object
                .keys()
                .all(|key| matches!(key.as_str(), "metadata-location" | "metadata" | "config"))
        }) {
            // Delegated storage credentials and other response extensions need
            // their own host qualification; they cannot silently alter a route.
            return Err(Error::Metadata);
        }
        let metadata = &value["metadata"];
        let format_version = match metadata["format-version"].as_u64() {
            Some(2) => 2,
            Some(3) => {
                integer(&metadata["next-row-id"])?;
                3
            }
            _ => return Err(Error::Metadata),
        };
        let table_uuid = string(&metadata["table-uuid"])?;
        let location = string(&metadata["location"])?;
        // This first adapter profile is the measured S3 catalog table. Do not
        // silently accept a different storage protocol or ambiguous object path.
        let location_tail = location.strip_prefix("s3://").ok_or(Error::Metadata)?;
        if !uuid(table_uuid)
            || location_tail.contains(['?', '#', '%', '\\'])
            || location_tail.split('/').count() < 2
            || location_tail
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
        {
            return Err(Error::Metadata);
        }
        let metadata_location = string(&value["metadata-location"])?;
        if !under_location(metadata_location, location) {
            return Err(Error::Metadata);
        }
        let schema_id = integer(&metadata["current-schema-id"])?;
        let schema = selected(&metadata["schemas"], "schema-id", schema_id)?;
        if schema["type"] != json!("struct") {
            return Err(Error::Metadata);
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for field in array(&schema["fields"], 256)? {
            let id = integer(&field["id"])?;
            let name = string(&field["name"])?;
            if id == 0
                || !ids.insert(id)
                || !names.insert(name)
                || !field["required"].is_boolean()
                || !(field["type"].is_string() || field["type"].is_object())
            {
                return Err(Error::Metadata);
            }
        }
        let spec = selected(
            &metadata["partition-specs"],
            "spec-id",
            integer(&metadata["default-spec-id"])?,
        )?;
        let sort = selected(
            &metadata["sort-orders"],
            "order-id",
            integer(&metadata["default-sort-order-id"])?,
        )?;
        if !spec["fields"].is_array() || !sort["fields"].is_array() {
            return Err(Error::Metadata);
        }
        let identity = Identity {
            format_version,
            table_uuid: table_uuid.to_owned(),
            location: location.to_owned(),
            schema_id,
            schema_sha256: hash(schema)?,
            layout_sha256: hash(&json!([spec, sort]))?,
            read_configuration_sha256: hash(&json!({
                "catalog":configuration(&value["config"])?,
                "table":configuration(&metadata["properties"])?
            }))?,
        };
        let current_snapshot = integer(&metadata["current-snapshot-id"])?;
        let snapshots = array(&metadata["snapshots"], MAX_SNAPSHOTS)?;
        let mut ids = BTreeSet::new();
        for snapshot in snapshots {
            let id = integer(&snapshot["snapshot-id"])?;
            if id == 0 || !ids.insert(id) {
                return Err(Error::Metadata);
            }
            selected(
                &metadata["schemas"],
                "schema-id",
                integer(&snapshot["schema-id"])?,
            )?;
            if integer(&snapshot["sequence-number"])? == 0
                || !under_location(string(&snapshot["manifest-list"])?, location)
            {
                return Err(Error::Metadata);
            }
            integer(&snapshot["timestamp-ms"])?;
        }
        if current_snapshot == 0 || !ids.contains(&current_snapshot) {
            return Err(Error::Metadata);
        }
        Ok(Self {
            identity,
            metadata_location: metadata_location.to_owned(),
            document_sha256: Sha256::digest(bytes).into(),
            current_snapshot,
            snapshots: snapshots.to_vec(),
        })
    }

    pub fn table_uuid(&self) -> &str {
        &self.identity.table_uuid
    }

    pub(crate) fn format_version(&self) -> u64 {
        self.identity.format_version
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn document_digest(&self) -> &[u8; 32] {
        &self.document_sha256
    }

    /// Match a separately qualified native adapter's source interpretation.
    /// The expected schema/layout is host configuration, never analyst SQL.
    pub(crate) fn verify_profile(
        &self,
        location: &str,
        schema: &Value,
        partition: &Value,
        sort: &Value,
    ) -> Result<(), Error> {
        if self.identity.location != location
            || self.identity.schema_sha256 != hash(schema)?
            || self.identity.layout_sha256 != hash(&json!([partition, sort]))?
        {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub fn select(&self, requested: Option<i64>) -> Result<SnapshotPin, Error> {
        let id = requested.unwrap_or(self.current_snapshot);
        let snapshot = self
            .snapshots
            .iter()
            .find(|s| s["snapshot-id"].as_i64() == Some(id))
            .ok_or(Error::SnapshotMissing)?;
        // Cross-schema historical replay requires separate native qualification.
        if snapshot["schema-id"].as_i64() != Some(self.identity.schema_id) {
            return Err(Error::Changed);
        }
        // The qualified v3 view reads data-only snapshots. Live delete files
        // include deletion vectors in the Iceberg total-delete-files count.
        if self.format_version() == 3 {
            delete_policy::verify(snapshot).map_err(|_| Error::UnsupportedDeletes)?;
        }
        Ok(SnapshotPin {
            source: self.identity.clone(),
            snapshot_id: id,
            snapshot_sha256: hash(snapshot)?,
            manifest_list: string(&snapshot["manifest-list"])?.to_owned(),
            observed_metadata_location: self.metadata_location.clone(),
            observed_catalog_sha256: self.document_sha256,
        })
    }

    pub fn verify(&self, pin: &SnapshotPin) -> Result<(), Error> {
        if self.identity != pin.source {
            return Err(Error::Changed);
        }
        let actual = self.select(Some(pin.snapshot_id))?;
        if actual.snapshot_sha256 != pin.snapshot_sha256 {
            return Err(Error::Changed);
        }
        Ok(())
    }

    /// The direct indexed fixture has not qualified native row-level deletes.
    /// Check the selected snapshot, never just the latest head or index age.
    pub fn verify_indexed_deletes(&self, pin: &SnapshotPin) -> Result<(), &'static str> {
        self.verify(pin)
            .map_err(|_| "Indexed snapshot changed or expired")?;
        let snapshot = self
            .snapshots
            .iter()
            .find(|snapshot| snapshot["snapshot-id"].as_i64() == Some(pin.snapshot_id()))
            .ok_or("Indexed snapshot missing")?;
        delete_policy::verify(snapshot)
    }
}
