// Adapted from SQLCoord startup/stores.rs; Apache-2.0.
// Changes: maintained Lookout imports/visibility and owned lifecycle; see SOURCE.json.
use super::files::{self, PinnedFile};
use lo_control::cas::Error;
use lo_storage_slatedb::{
    object_store::local::LocalFileSystem,
    policy::{Clock, Config, PolicyStore},
};
use serde::Deserialize;
use std::{path::PathBuf, sync::Arc};
use tokio::time::Instant;

/// Existing local custody. Namespace, identity and encryption key are retained
/// independently; opening must never repair missing or substituted history.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExistingStore {
    root: PathBuf,
    namespace: String,
    identity: [u8; 32],
    protection_key: PinnedFile,
    #[serde(default)]
    observation_seconds: Option<u64>,
}
impl ExistingStore {
    pub(super) fn business_observation_seconds(&self) -> Result<u64, Error> {
        let seconds = self.observation_seconds.unwrap_or(30);
        if !(1..=120).contains(&seconds) {
            return Err("Business store observation limit must be 1 to 120 seconds".into());
        }
        Ok(seconds)
    }
    pub(crate) fn root(&self) -> &std::path::Path {
        &self.root
    }

    pub(super) fn in_demo_run(&self, run: &std::path::Path) -> bool {
        self.root.starts_with(run) && self.protection_key.path.starts_with(run)
    }
    fn inputs(&self, deadline: Instant) -> Result<(Arc<LocalFileSystem>, [u8; 32]), Error> {
        if Instant::now() >= deadline
            || self.identity == [0; 32]
            || self.namespace.len() > 256
            || !self.namespace.split('/').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err("Invalid original SQL store configuration".into());
        }
        files::directory(&self.root)?;
        let key = self
            .protection_key
            .read(32)?
            .try_into()
            .map_err(|_| "SQL store protection requires exactly 32 bytes")?;
        Ok((Arc::new(LocalFileSystem::new_with_prefix(&self.root)?), key))
    }
    pub async fn open_gnap(
        &self,
        clock: Arc<dyn lo_gnap_db::StoreClock>,
        deadline: Instant,
    ) -> Result<Arc<lo_gnap_db::SlateGnapStore>, Error> {
        if self.observation_seconds.is_some() {
            return Err("Observation time limit belongs to the business policy store".into());
        }
        let (objects, key) = self.inputs(deadline)?;
        let store = tokio::time::timeout_at(
            deadline,
            lo_gnap_db::SlateGnapStore::open_existing_admitted(
                &self.namespace,
                objects,
                Arc::new(lo_gnap_db::Aes256Gcm::new(key)?),
                clock,
                lo_gnap_db::StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                self.identity,
            ),
        )
        .await??;
        Ok(Arc::new(store))
    }
    pub(crate) async fn open_business(
        &self,
        clock: Arc<dyn Clock>,
        deadline: Instant,
    ) -> Result<PolicyStore, Error> {
        let (objects, key) = self.inputs(deadline)?;
        let mut config = Config::new(&self.namespace, self.identity);
        config.operation_timeout =
            std::time::Duration::from_secs(self.business_observation_seconds()?);
        Ok(PolicyStore::open_existing(
            objects,
            config,
            Arc::new(lo_storage_slatedb::protection::Aes256Gcm::new(key)?),
            clock,
            deadline,
        )
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::ExistingStore;
    use serde_json::json;

    #[test]
    fn business_store_bounds_its_original_observations() {
        let mut input = json!({"root":"/tmp/lookout/private","namespace":"test",
            "identity":vec![1;32],"protection_key":{"path":"/tmp/lookout/private/key","sha256":vec![2;32]}});
        let read = |input| {
            serde_json::from_value::<ExistingStore>(input)
                .unwrap()
                .business_observation_seconds()
        };
        assert_eq!(read(input.clone()).unwrap(), 30);
        for bound in [1, 120] {
            input["observation_seconds"] = json!(bound);
            assert_eq!(read(input.clone()).unwrap(), bound);
        }
        for invalid in [0, 121] {
            input["observation_seconds"] = json!(invalid);
            assert!(read(input.clone()).is_err());
        }
    }
}
