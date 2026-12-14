// Adapted from SQLCoord startup/host/owners.rs; Apache-2.0.
// Changes: maintained Lookout imports/visibility and owned lifecycle; see SOURCE.json.
use lo_control::cas::Error;
use lo_gnap_db::{SlateGnapStore, StoreClock, StoreError};
use lo_storage_slatedb::policy::{Clock as PolicyClock, PolicyStore};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
pub(crate) struct Clock(AtomicU64);
impl StoreClock for Clock {
    fn now(&self) -> Result<u64, StoreError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StoreError::Clock)?
            .as_secs();
        if now < self.0.fetch_max(now, Ordering::SeqCst) {
            return Err(StoreError::Clock);
        }
        Ok(now)
    }
}
impl PolicyClock for Clock {
    fn unix_seconds(&self) -> Result<u64, lo_storage_slatedb::policy::Error> {
        self.now()
            .map_err(|_| lo_policy_journal::Error::Clock.into())
    }
}

/// Every path closes the acquired original stores through one retained task.
/// Dropping a shutdown waiter does not drop an already-started close future.
pub(crate) struct Stores {
    pub gnap: Option<Arc<SlateGnapStore>>,
    pub business: Option<PolicyStore>,
    pub(super) runtime: tokio::runtime::Handle,
    #[cfg(test)]
    pub(super) close_started: Option<Arc<std::sync::atomic::AtomicBool>>,
}
impl Stores {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            gnap: None,
            business: None,
            runtime: tokio::runtime::Handle::try_current()?,
            #[cfg(test)]
            close_started: None,
        })
    }
    pub fn close(&mut self) -> tokio::task::JoinHandle<Result<(), Error>> {
        #[cfg(test)]
        if let Some(started) = &self.close_started {
            started.store(true, Ordering::SeqCst);
        }
        let gnap = self.gnap.take();
        let business = self.business.take();
        self.runtime.spawn(async move {
            let (business, gnap) = tokio::join!(
                async move {
                    if let Some(store) = business {
                        store.close().await?;
                    }
                    Ok::<(), Error>(())
                },
                async move {
                    if let Some(store) = gnap {
                        store.close().await?;
                    }
                    Ok::<(), Error>(())
                },
            );
            // Observe both original close futures before propagating failure.
            // Dropping this join handle only detaches this same cleanup task.
            business?;
            gnap
        })
    }
}
impl Drop for Stores {
    fn drop(&mut self) {
        if self.gnap.is_some() || self.business.is_some() {
            drop(self.close());
        }
    }
}
