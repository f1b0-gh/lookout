use super::{Error, Observation, PolicyTarget};
use crate::native_postgres;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio_postgres::{Transaction, types::Type};

/// Exact ordinary native table profile. Views and external tables require their
/// own source graph/catalogue qualification and cannot enter this profile.
#[derive(Clone, Serialize)]
pub struct TableObservation {
    pub(super) origin: Observation,
    uuid: String,
    engine: String,
    schema_sha256: [u8; 32],
}
impl TableObservation {
    pub fn verify_policy_target(&self, target: PolicyTarget) -> Result<(), Error> {
        // This constructor still qualifies only MergeTree. The cold target
        // requires its own observed view/catalog graph before it can be used.
        if target != PolicyTarget::LogicalLogs {
            return Err(Error::Refused(
                "Native policy target does not match the qualified table graph",
            ));
        }
        Ok(())
    }

    pub fn profile(&self) -> (&str, &str, &[u8; 32]) {
        (&self.uuid, &self.engine, &self.schema_sha256)
    }
}
pub async fn observe_table(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
) -> Result<TableObservation, Error> {
    tokio::time::timeout(
        crate::observation_timeout(std::time::Duration::from_secs(2)),
        async {
            let origin = original.refresh(tx, pg).await?;
            let value = read_profile(tx, &origin).await?;
            original.refresh(tx, pg).await?;
            Ok(value)
        },
    )
    .await
    .map_err(Error::Deadline)?
}

/// Internal profile read inside an already checked before/after observation.
/// The caller owns the original service/route/process envelope for the full read.
pub(super) async fn read_profile(
    tx: &Transaction<'_>,
    origin: &Observation,
) -> Result<TableObservation, Error> {
    let sql = "SELECT toString(uuid),engine,if(length(create_table_query)<=16384,create_table_query,'') FROM system.tables WHERE database='logs' AND name='events_ice_v' LIMIT 2";
    let (uuid, engine, ddl): (String, String, String) = if origin.wildcard.is_some() {
        let snapshot = crate::native_wildcard::snapshot(tx, &origin.route).await?;
        if origin.wildcard.as_ref() != Some(&snapshot.profile) {
            return Err(Error::Refused("Original wildcard profile changed"));
        }
        serde_json::from_str(crate::native_wildcard::document(&snapshot, 1)?)?
    } else {
        let rows=tx.query_typed("SELECT * FROM public.clickhouse_query($1,$2) AS metadata(uuid text,engine text,ddl text)",&[(&origin.route.server_name,Type::TEXT),(&sql,Type::TEXT)]).await?;
        let [row] = rows.as_slice() else {
            return Err(Error::Refused("One native table profile required"));
        };
        (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?)
    };
    if uuid.len() != 36
        || uuid == "00000000-0000-0000-0000-000000000000"
        || engine != "MergeTree"
        || ddl.is_empty()
        || ddl.len() > 16384
    {
        return Err(Error::Refused(
            "Unsupported native table generation profile",
        ));
    }
    Ok(TableObservation {
        origin: origin.clone(),
        uuid,
        engine,
        schema_sha256: Sha256::digest(ddl.as_bytes()).into(),
    })
}
