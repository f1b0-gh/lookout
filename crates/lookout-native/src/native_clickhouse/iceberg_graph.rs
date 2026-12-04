//! Historical interpretation of the qualified cold-only fixture graph.
//! No constructor here enrolls a participant or authorizes a read. Host process,
//! storage/catalog custody and the original native policy need their own fences.
use super::Observation;
use crate::{iceberg_catalog, native_postgres};
use lo_control::cas::Error;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, time::Duration};
use tokio::time::Instant;
use tokio_postgres::{Transaction, types::Type};

const COLUMNS: &str = "`host_group` Nullable(String), `tier` Nullable(String), `owner` Nullable(String), `src_ip` Nullable(String), `message` String";
const PROJECTION: &str = "SQL SECURITY INVOKER AS SELECT toString(event_id) AS event_id, CAST(host_group, 'Nullable(String)') AS host_group, CAST('cold', 'Nullable(String)') AS tier, CAST(owner, 'Nullable(String)') AS owner, CAST(src_ip, 'Nullable(String)') AS src_ip, toString(message) AS message";
const QUERY: &str = "(SELECT toInt32(0) AS section,toJSONString(tuple(toString(uuid),engine,if(length(create_table_query)<=16384,create_table_query,''))) AS document FROM system.tables WHERE database='logs' AND name='events_ice_v' LIMIT 2) UNION ALL \
    (SELECT toInt32(1) AS section,toJSONString(tuple(toString(uuid),engine,if(length(create_table_query)<=16384,create_table_query,''))) AS document FROM system.tables WHERE database='ice' AND name='logs.events_cold' LIMIT 2) UNION ALL \
    (SELECT toInt32(2) AS section,toJSONString(tuple(engine,if(length(engine_full)<=16384,engine_full,''))) AS document FROM system.databases WHERE name='ice' LIMIT 2) UNION ALL \
    (SELECT toInt32(3) AS section,toJSONString(tuple(toInt32(getSetting('readonly')),toInt32(getSetting('query_plan_optimize_prewhere')),toInt32(getSetting('show_data_lake_catalogs_in_system_tables')),toInt64(getSetting('iceberg_snapshot_id')))) AS document)";

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Table(String, String, String);
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Catalog(String, String);
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Reader(i32, i32, i32, i64);

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct NativeGraph {
    view: Table,
    cold: Table,
    catalog: Catalog,
    reader: Reader,
}
impl NativeGraph {
    pub(super) fn decode(
        rows: Vec<(i32, String)>,
        version: &str,
        endpoint: SocketAddr,
        storage: SocketAddr,
    ) -> Result<Self, Error> {
        Self::decode_expected(rows, version, endpoint, storage, None)
    }

    /// Verify the actual setting against a private catalog-selected pin before
    /// normalizing it out of deployment identity. Zero or another valid ID must
    /// never stand in for the original request's snapshot.
    pub(super) fn decode_for_pin(
        rows: Vec<(i32, String)>,
        version: &str,
        endpoint: SocketAddr,
        storage: SocketAddr,
        pin: &iceberg_catalog::SnapshotPin,
    ) -> Result<Self, Error> {
        Self::decode_expected(rows, version, endpoint, storage, Some(pin))
    }

    fn decode_expected(
        rows: Vec<(i32, String)>,
        version: &str,
        endpoint: SocketAddr,
        storage: SocketAddr,
        pin: Option<&iceberg_catalog::SnapshotPin>,
    ) -> Result<Self, Error> {
        if rows.len() != 4 {
            return Err("One complete native Iceberg graph required".into());
        }
        let mut parts: [Option<String>; 4] = [None, None, None, None];
        let mut bytes = 0usize;
        for (section, document) in rows {
            bytes = bytes
                .checked_add(document.len())
                .filter(|n| *n <= 65536)
                .ok_or("Native Iceberg graph exceeds budget")?;
            let part = usize::try_from(section)
                .ok()
                .and_then(|index| parts.get_mut(index))
                .ok_or("Unknown Iceberg graph section")?;
            if part.replace(document).is_some() {
                return Err("Ambiguous native Iceberg graph section".into());
            }
        }
        let [Some(view), Some(cold), Some(catalog), Some(reader)] = parts else {
            return Err("Incomplete native Iceberg graph".into());
        };
        let mut value = Self {
            view: serde_json::from_str(&view)?,
            cold: serde_json::from_str(&cold)?,
            catalog: serde_json::from_str(&catalog)?,
            reader: serde_json::from_str(&reader)?,
        };
        let partition = match version {
            "26.6.8.20004.altinityantalya" => " PARTITION BY toRelativeDayNum(ts)",
            "26.6.8.7" => "",
            _ => return Err("Unqualified native Iceberg version".into()),
        };
        let uuid = &value.view.0;
        // Two explicit demo profiles. The stored host column and its direct
        // projection must agree; accepting an arbitrary extra expression would
        // let a view manufacture the alert pivot key. Both complete definitions
        // remain part of the original graph digest and qualification identity.
        let nanos = value.nanosecond_ts();
        if nanos && version != "26.6.8.20004.altinityantalya" {
            return Err("Unqualified native nanosecond Iceberg version".into());
        }
        let scale = if nanos { 9 } else { 6 };
        let mut columns = format!("{COLUMNS}, `ts` DateTime64({scale}, 'UTC')");
        let mut projection = format!("{PROJECTION}, toDateTime64(ts, {scale}, 'UTC') AS ts");
        if value.has_host() {
            columns.push_str(", `host` String");
            projection.push_str(", toString(host) AS host");
        }
        projection.push_str(" FROM ice.`logs.events_cold`");
        if uuid.len() != 36
            || uuid == "00000000-0000-0000-0000-000000000000"
            || !uuid.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
            || value.view.1 != "View"
            || value.view.2
                != format!(
                    "CREATE VIEW logs.events_ice_v (`event_id` String, {columns}) {projection}"
                )
            || value.cold.0 != "00000000-0000-0000-0000-000000000000"
            || value.cold.1 != "IcebergS3"
            || value.cold.2
                != format!(
                    "CREATE TABLE ice.`logs.events_cold` (`event_id` Int32, {columns}) ENGINE = Iceberg('http://{storage}/warehouse/logs/events_cold/'){partition}"
                )
            || value.catalog.0 != "DataLakeCatalog"
            || value.catalog.1
                != format!(
                    "DataLakeCatalog('http://{endpoint}') SETTINGS catalog_type = 'rest', auth_header = '[HIDDEN]', storage_endpoint = 'http://{storage}', warehouse = 's3://warehouse', aws_access_key_id = '[HIDDEN]', aws_secret_access_key = '[HIDDEN]'"
                )
            || value.reader != Reader(1, 0, 1, pin.map_or(0, |pin| pin.snapshot_id()))
        {
            return Err(
                "Native Iceberg graph, route, schema or reader differs from qualified profile"
                    .into(),
            );
        }
        value.reader.3 = 0;
        Ok(value)
    }

    fn nanosecond_ts(&self) -> bool {
        self.cold.2.contains("`ts` DateTime64(9, 'UTC')")
    }

    fn has_host(&self) -> bool {
        self.view.2.contains("`host` String")
    }
}

/// Stable graph interpretation excludes the catalog head and metadata-file path.
/// No deserializer, authority constructor, or conversion into a MergeTree target.
#[derive(Clone, Serialize)]
pub struct IcebergGraphObservation {
    pub(super) origin: Observation,
    pub(super) endpoint: SocketAddr,
    pub(super) storage: SocketAddr,
    pub(super) native: NativeGraph,
    pub(super) catalog: iceberg_catalog::Identity,
}
impl IcebergGraphObservation {
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(serde_json::to_vec(&(
            "soc-iceberg-cold-graph-v1",
            self.endpoint,
            self.storage,
            &self.native,
            &self.catalog,
        ))?)
        .into())
    }

    /// Call under original authority; identical metadata alone grants no rights.
    pub async fn verify_current(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        reader: &iceberg_catalog::CatalogReader,
        deadline: Instant,
    ) -> Result<(), Error> {
        if reader.endpoint() != self.endpoint {
            return Err("Original Iceberg catalog endpoint changed".into());
        }
        let actual =
            observe_iceberg_graph(tx, pg, &self.origin, reader, self.storage, deadline).await?;
        if actual.digest()? != self.digest()? {
            return Err("Original Iceberg source graph changed".into());
        }
        Ok(())
    }

    /// Validate the private pin on the actual request connection. This checks
    /// source metadata and retention, not read permission; original LO request
    /// guards must enclose planning, execution and subsequent result handoff.
    pub async fn verify_pinned(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        reader: &iceberg_catalog::CatalogReader,
        pin: &iceberg_catalog::SnapshotPin,
        deadline: Instant,
    ) -> Result<(), Error> {
        if reader.endpoint() != self.endpoint {
            return Err("Original Iceberg catalog endpoint changed".into());
        }
        let actual = observe_graph(
            tx,
            pg,
            &self.origin,
            reader,
            self.storage,
            Some(pin),
            deadline,
        )
        .await?;
        if actual.digest()? != self.digest()? {
            return Err("Original pinned Iceberg source graph changed".into());
        }
        Ok(())
    }

    /// Resume only the original private pin, after checking the current source
    /// identity and actual retention. Exact schema/layout equality is the
    /// qualified compatibility boundary; historical schema evolution is refused.
    pub(super) async fn resume_snapshot(
        &self,
        reader: &iceberg_catalog::CatalogReader,
        pin: &iceberg_catalog::SnapshotPin,
        deadline: Instant,
    ) -> Result<iceberg_catalog::SnapshotPin, Error> {
        if reader.endpoint() != self.endpoint {
            return Err("Original Iceberg catalog endpoint changed".into());
        }
        let current = reader.observe(deadline).await?;
        if current.identity() != &self.catalog {
            return Err("Original Iceberg catalog source changed".into());
        }
        current.verify(pin)?;
        // Preserve the original metadata provenance, not the new head's receipt.
        Ok(pin.clone())
    }

    /// Select from a fresh matching catalog. The caller must still install and
    /// verify the pin on the actual query and recheck it before output.
    pub async fn select_snapshot(
        &self,
        reader: &iceberg_catalog::CatalogReader,
        requested: Option<i64>,
        deadline: Instant,
    ) -> Result<iceberg_catalog::SnapshotPin, Error> {
        if reader.endpoint() != self.endpoint {
            return Err("Original Iceberg catalog endpoint changed".into());
        }
        let current = reader.observe(deadline).await?;
        if current.identity() != &self.catalog {
            return Err("Original Iceberg catalog source changed".into());
        }
        Ok(current.select(requested)?)
    }
}

pub(super) fn catalog_profile(
    value: &iceberg_catalog::Observation,
    graph: &NativeGraph,
    version: &str,
) -> Result<(), Error> {
    if value.format_version() == 3 && version != "26.6.8.20004.altinityantalya" {
        return Err("Iceberg v3 requires a qualified native reader".into());
    }
    let time_type = if graph.nanosecond_ts() {
        if value.format_version() != 3 {
            return Err("Nanosecond timestamp requires an Iceberg v3 catalog".into());
        }
        "timestamptz_ns"
    } else {
        "timestamptz"
    };
    let mut fields: Vec<_> = [
        ("event_id", true, "int"),
        ("host_group", false, "string"),
        ("tier", false, "string"),
        ("owner", false, "string"),
        ("src_ip", false, "string"),
        ("message", true, "string"),
        ("ts", true, time_type),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (name, required, ty))| json!({"id":i+1,"name":name,"required":required,"type":ty}))
    .collect();
    if graph.has_host() {
        fields.push(json!({"id":8,"name":"host","required":true,"type":"string"}));
    }
    value.verify_profile(
        "s3://warehouse/logs/events_cold",
        &json!({"type":"struct","schema-id":0,"fields":fields}),
        &json!({"spec-id":0,"fields":[{"name":"ts_day","transform":"day","source-id":7,"field-id":1000}]}),
        &json!({"order-id":0,"fields":[]}),
    )?;
    Ok(())
}

async fn native(
    tx: &Transaction<'_>,
    original: &Observation,
    endpoint: SocketAddr,
    storage: SocketAddr,
    pin: Option<&iceberg_catalog::SnapshotPin>,
) -> Result<NativeGraph, Error> {
    let rows = tx
        .query_typed(
            "SELECT * FROM public.clickhouse_query($1,$2) AS graph(section integer,document text)",
            &[
                (&original.route.server_name, Type::TEXT),
                (&QUERY, Type::TEXT),
            ],
        )
        .await?;
    let rows = rows
        .into_iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect::<Result<Vec<_>, tokio_postgres::Error>>()?;
    match pin {
        Some(pin) => {
            NativeGraph::decode_for_pin(rows, &original.native_version, endpoint, storage, pin)
        }
        None => NativeGraph::decode(rows, &original.native_version, endpoint, storage),
    }
}

/// Actual restricted FDW and catalog observations, bracketed by the same route
/// and role checks. This is a deployment profile with snapshot setting zero;
/// per-request pinned execution requires a separate original-authority path.
pub async fn observe_iceberg_graph(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    reader: &iceberg_catalog::CatalogReader,
    storage: SocketAddr,
    deadline: Instant,
) -> Result<IcebergGraphObservation, Error> {
    observe_graph(tx, pg, original, reader, storage, None, deadline).await
}

async fn observe_graph(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    reader: &iceberg_catalog::CatalogReader,
    storage: SocketAddr,
    pin: Option<&iceberg_catalog::SnapshotPin>,
    deadline: Instant,
) -> Result<IcebergGraphObservation, Error> {
    let bound = deadline.min(Instant::now() + Duration::from_secs(3));
    if Instant::now() >= bound {
        return Err("Iceberg graph observation deadline exhausted".into());
    }
    let value = tokio::time::timeout_at(bound, async {
        let origin = original.refresh(tx, pg).await?;
        let before = native(tx, &origin, reader.endpoint(), storage, pin).await?;
        let catalog_before = reader.observe(bound).await?;
        catalog_profile(&catalog_before, &before, &origin.native_version)?;
        if let Some(pin) = pin {
            catalog_before.verify(pin)?;
        }
        let after = native(tx, &origin, reader.endpoint(), storage, pin).await?;
        let catalog_after = reader.observe(bound).await?;
        catalog_profile(&catalog_after, &after, &origin.native_version)?;
        if let Some(pin) = pin {
            catalog_after.verify(pin)?;
        }
        if before != after || catalog_before.identity() != catalog_after.identity() {
            return Err::<_, Error>("Iceberg source graph changed during observation".into());
        }
        original.refresh(tx, pg).await?;
        Ok(IcebergGraphObservation {
            origin,
            endpoint: reader.endpoint(),
            storage,
            native: after,
            catalog: catalog_after.identity().clone(),
        })
    })
    .await??;
    if Instant::now() >= bound {
        return Err("Iceberg graph observation expired before return".into());
    }
    Ok(value)
}
