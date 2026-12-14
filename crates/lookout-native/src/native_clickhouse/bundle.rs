//! Two fresh bounded metadata snapshots, enclosed by the caller's physical
//! process observations. Batching queries does not cache an adoption or authority.
use super::{
    AdoptionObservation, ExpectedAdoption, Observation, TableObservation, adoption,
    iceberg_graph::{IcebergGraphObservation, NativeGraph},
    source::RuntimeSource,
};
use crate::native_postgres;
use lo_control::cas::Error;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_postgres::{Transaction, types::Type};

#[cfg(test)]
mod tests;

#[derive(Deserialize, PartialEq)]
struct Service(String, String, String, String, String, i32, String);
#[derive(Deserialize, PartialEq)]
struct Table(String, String, String);
#[derive(Deserialize, PartialEq)]
struct Snapshot(
    Service,
    Vec<Table>,
    Vec<adoption::Policy>,
    Vec<adoption::Terminal>,
);

pub(crate) fn query(expected: &ExpectedAdoption<'_>) -> String {
    let mut query = format!(
        "(SELECT toInt32(0) AS section,toJSONString(tuple(toString(serverUUID()),hostName(),version(),currentUser(),currentDatabase(),toInt32(getSetting('readonly')),toJSONString(getSetting('additional_table_filters')))) AS document) UNION ALL \
        (SELECT toInt32(1) AS section,toJSONString(tuple(toString(uuid),engine,if(length(create_table_query)<=16384,create_table_query,''))) AS document FROM system.tables WHERE database='logs' AND name='events_ice_v' LIMIT 2) UNION ALL \
        (SELECT toInt32(2) AS section,toJSONString(tuple(short_name,toString(id),database,table,ifNull(select_filter,''),toInt32(is_restrictive),toInt32(apply_to_all),apply_to_list,apply_to_except)) AS document FROM system.row_policies WHERE {} LIMIT 2) UNION ALL \
        (SELECT toInt32(3) AS section,toJSONString(tuple(query_id,query,user,toString(type),toInt32(exception_code))) AS document FROM system.query_log WHERE query_id={} AND type!='QueryStart' LIMIT 2)",
        expected.target.inventory_selector(),
        adoption::quote(expected.query_id)
    );
    if expected.target == super::PolicyTarget::IcebergCold {
        query.push_str(" UNION ALL (SELECT toInt32(4) AS section,toJSONString(tuple(toString(uuid),engine,if(length(create_table_query)<=16384,create_table_query,''))) AS document FROM system.tables WHERE database='ice' AND name='logs.events_cold' LIMIT 2) UNION ALL \
            (SELECT toInt32(5) AS section,toJSONString(tuple(engine,if(length(engine_full)<=16384,engine_full,''))) AS document FROM system.databases WHERE name='ice' LIMIT 2) UNION ALL \
            (SELECT toInt32(6) AS section,toJSONString(tuple(toInt32(getSetting('readonly')),toInt32(getSetting('query_plan_optimize_prewhere')),toInt32(getSetting('show_data_lake_catalogs_in_system_tables')),toInt64(getSetting('iceberg_snapshot_id')))) AS document)");
    }
    query
}

async fn snapshot(
    tx: &Transaction<'_>,
    route: &super::Route,
    query: &str,
    source: &RuntimeSource,
) -> Result<Snapshot, Error> {
    if route.wildcard.is_some() {
        if source.source.graph().is_some() {
            return Err("Wildcard Iceberg profile is not qualified".into());
        }
        let read = crate::native_wildcard::snapshot(tx, route).await?;
        if source.source.origin().wildcard.as_ref() != Some(&read.profile) {
            return Err("Original wildcard schema or limits changed".into());
        }
        return Snapshot::from_documents(read.documents);
    }
    let server = &route.server_name;
    let rows = tokio::time::timeout(
        crate::observation_timeout(std::time::Duration::from_secs(2)),
        tx.query_typed(
            "SELECT * FROM public.clickhouse_query($1,$2) AS metadata(section integer,document text)",
            &[(&server, Type::TEXT), (&query, Type::TEXT)],
        ),
    )
    .await??;
    if rows.len()
        != if source.source.graph().is_some() {
            7
        } else {
            4
        }
    {
        return Err("One complete native metadata snapshot required".into());
    }
    let documents = rows
        .into_iter()
        .map(|row| Ok((row.try_get(0)?, row.try_get(1)?)))
        .collect::<Result<Vec<_>, tokio_postgres::Error>>()?;
    match source.source.graph() {
        Some(graph) => Snapshot::from_cold_documents(documents, graph, source.pin.as_ref()),
        None => Snapshot::from_documents(documents),
    }
}

fn cold_documents(documents: Vec<(i32, String)>) -> Result<[String; 7], Error> {
    if documents.len() != 7 {
        return Err("One complete seven-section cold metadata snapshot required".into());
    }
    let mut parts: [Option<String>; 7] = std::array::from_fn(|_| None);
    let mut bytes = 11usize;
    for (section, document) in documents {
        bytes = bytes
            .checked_add(document.len())
            .filter(|n| *n <= 65536)
            .ok_or("Native metadata snapshot exceeds budget")?;
        let part = usize::try_from(section)
            .ok()
            .and_then(|i| parts.get_mut(i))
            .ok_or("Unknown cold metadata section")?;
        if part.replace(document).is_some() {
            return Err("Ambiguous cold metadata inventory".into());
        }
    }
    let [
        Some(service),
        Some(view),
        Some(policy),
        Some(terminal),
        Some(cold),
        Some(catalog),
        Some(reader),
    ] = parts
    else {
        return Err("Incomplete cold metadata inventory".into());
    };
    Ok([service, view, policy, terminal, cold, catalog, reader])
}

impl Snapshot {
    fn from_cold_documents(
        documents: Vec<(i32, String)>,
        graph: &IcebergGraphObservation,
        pin: Option<&crate::iceberg_catalog::SnapshotPin>,
    ) -> Result<Self, Error> {
        let [service, view, policy, terminal, cold, catalog, reader] = cold_documents(documents)?;
        // Reuse the logical-table section: a cold observation is still exactly
        // two native snapshots, not an additional standalone graph read.
        let rows = vec![(0, view.clone()), (1, cold), (2, catalog), (3, reader)];
        let native = match pin {
            Some(pin) => NativeGraph::decode_for_pin(
                rows,
                &graph.origin.native_version,
                graph.endpoint,
                graph.storage,
                pin,
            ),
            None => NativeGraph::decode(
                rows,
                &graph.origin.native_version,
                graph.endpoint,
                graph.storage,
            ),
        }?;
        if native != graph.native {
            return Err("Original native Iceberg graph changed".into());
        }
        Self::from_documents(vec![(0, service), (1, view), (2, policy), (3, terminal)])
    }
    fn from_documents(documents: Vec<(i32, String)>) -> Result<Self, Error> {
        if documents.len() != 4 {
            return Err("One complete native metadata snapshot required".into());
        }
        let mut parts: [Option<String>; 4] = [None, None, None, None];
        // Retain the former [service,[table],[policy],[terminal]] JSON budget,
        // including its eleven structural bytes. No row ordering is assumed.
        let mut bytes = 11usize;
        for (section, document) in documents {
            bytes = bytes
                .checked_add(document.len())
                .filter(|bytes| *bytes <= 65536)
                .ok_or("Native metadata snapshot exceeds budget")?;
            let part = usize::try_from(section)
                .ok()
                .and_then(|index| parts.get_mut(index))
                .ok_or("Unknown native metadata section")?;
            if part.replace(document).is_some() {
                return Err("Ambiguous native metadata section".into());
            }
        }
        let [Some(service), Some(table), Some(policy), Some(terminal)] = parts else {
            return Err("Incomplete native metadata inventory".into());
        };
        Ok(Self(
            serde_json::from_str(&service)?,
            vec![serde_json::from_str(&table)?],
            vec![serde_json::from_str(&policy)?],
            vec![serde_json::from_str(&terminal)?],
        ))
    }

    fn verify(
        &self,
        pg: &native_postgres::Observation,
        original: &Observation,
        expected: &ExpectedAdoption<'_>,
        table: Option<&TableObservation>,
        filters: &serde_json::Value,
    ) -> Result<AdoptionObservation, Error> {
        let service = &self.0;
        if service.0 != original.server_uuid
            || service.1 != original.hostname
            || service.2 != original.native_version
            || service.3 != original.native_user
            || service.4 != original.native_database
            || service.5 != 1
            || service.6.len() > 4096
            || &serde_json::from_str::<serde_json::Value>(&service.6)? != filters
        {
            return Err("Original native service, account or readonly profile changed".into());
        }
        let [actual] = self.1.as_slice() else {
            return Err("One native table profile required".into());
        };
        if let Some(table) = table {
            let (uuid, engine, schema) = table.profile();
            let hash: [u8; 32] = Sha256::digest(actual.2.as_bytes()).into();
            if actual.0 != uuid
                || actual.1 != engine
                || actual.2.is_empty()
                || actual.2.len() > 16384
                || &hash != schema
            {
                return Err("Original native table or schema changed".into());
            }
        }
        // The cold variant already compared every graph section with the
        // retained qualified graph in from_cold_documents, including this view.
        let [policy] = self.2.as_slice() else {
            return Err("One complete native policy profile is required".into());
        };
        let [terminal] = self.3.as_slice() else {
            return Err("Exact native terminal is absent or ambiguous".into());
        };
        // Every retained native value has just been compared to the actual
        // response. Carry the independently observed current PG connection.
        // Only the exact typed query profile may differ from enrolled filters;
        // normalize that verified request setting out of deployment identity.
        let mut observed = original.clone();
        observed.postgres = pg.clone();
        Ok(adoption::from_parts(
            observed,
            expected,
            policy.clone(),
            terminal.clone(),
        )?)
    }
}

pub(super) async fn preflight(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
    source: &RuntimeSource,
) -> Result<super::Route, Error> {
    #[cfg(test)]
    let mut trace = super::diagnostics::Trace::new("metadata-preflight");
    source.source.verify_policy_target(expected.target)?;
    adoption::validate_expected(original, expected)?;
    if !original.postgres.same_service_and_roles(pg) {
        return Err("Original PostgreSQL service or role changed".into());
    }
    // These are independent local metadata reads. Finish and validate all
    // three before sending any native query; this does not cache authority.
    #[cfg(test)]
    trace.stage("postgres-before");
    let (current, isolation, route) = tokio::join!(
        pg.verify_current(tx),
        tx.query_typed_one(
            "SELECT pg_catalog.current_setting('transaction_isolation')",
            &[],
        ),
        super::route(tx, &original.native_user),
    );
    current?;
    let isolation: String = isolation?.try_get(0)?;
    if isolation != "read committed" {
        return Err("Current remote routing requires READ COMMITTED".into());
    }
    let route = route?;
    if route != original.route {
        return Err("Original HTTP FDW route changed".into());
    }
    #[cfg(test)]
    trace.complete();
    Ok(route)
}

/// Both native reads stay sequential, with a fresh catalog check between them.
/// The caller must complete postflight after this returns, before using evidence.
pub(super) async fn read(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
    source: &RuntimeSource,
    route: &super::Route,
    deadline: tokio::time::Instant,
) -> Result<AdoptionObservation, Error> {
    #[cfg(test)]
    let mut trace = super::diagnostics::Trace::new("metadata-bundle");
    if route != &original.route {
        return Err("Native bundle requires its original preflight route".into());
    }
    let sql = query(expected);
    #[cfg(test)]
    trace.stage("native-first");
    let before = snapshot(tx, route, &sql, source).await?;
    before.verify(
        pg,
        original,
        expected,
        source.source.table(),
        source.expected_filters(),
    )?;
    #[cfg(test)]
    trace.stage("catalog-first");
    source.verify_catalog(deadline).await?;
    #[cfg(test)]
    trace.stage("native-second");
    let after = snapshot(tx, route, &sql, source).await?;
    let value = after.verify(
        pg,
        original,
        expected,
        source.source.table(),
        source.expected_filters(),
    )?;
    if before != after {
        return Err("Native metadata changed during observation".into());
    }
    #[cfg(test)]
    trace.complete();
    Ok(value)
}

/// Independent closing reads all start after the second native snapshot.
/// Complete them even when another read fails: abandoning a healthy shared
/// service observer must not manufacture a service failure from a route refusal.
pub(super) async fn postflight(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    route: &super::Route,
    source: &RuntimeSource,
    deadline: tokio::time::Instant,
) -> Result<(), Error> {
    #[cfg(test)]
    let mut trace = super::diagnostics::Trace::new("metadata-postflight");
    #[cfg(test)]
    trace.stage("postgres-and-catalog");
    let (current_route, current, catalog) = tokio::join!(
        super::route(tx, &route.native_user),
        pg.verify_current(tx),
        source.verify_catalog(deadline),
    );
    if current_route? != *route {
        return Err("HTTP FDW route changed during observation".into());
    }
    current?;
    catalog?;
    #[cfg(test)]
    trace.complete();
    Ok(())
}

/// Same original adoption checks over the explicitly bound wildcard metadata.
pub(super) async fn observe_wildcard(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
) -> Result<AdoptionObservation, Error> {
    let exact = crate::native_wildcard::metadata_source_sql(expected)?;
    if original
        .route
        .wildcard
        .as_ref()
        .is_none_or(|binding| binding.snapshot_source != exact)
    {
        return Err("Wildcard metadata differs from original adoption".into());
    }
    let read = crate::native_wildcard::snapshot(tx, &original.route).await?;
    if original.wildcard.as_ref() != Some(&read.profile) {
        return Err("Wildcard profile changed".into());
    }
    Snapshot::from_documents(read.documents)?.verify(
        pg,
        original,
        expected,
        None,
        &original.additional_filters,
    )
}
