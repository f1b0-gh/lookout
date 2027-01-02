//! Transactional replay for a single request just signed by this process.
//! The proof never crosses a process or task boundary. Its only consumers
//! are the private AS dispatch and read-only resource verification. Neither
//! can release a result before the store commits the exact nonce and parent.
use lo_gnap_db::{GnapStore, StoreError};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) struct PrivateProof<'a> {
    pub store: &'a GnapStore,
    pub key: &'a str,
    pub nonce: &'a str,
    pub used: AtomicBool,
    #[cfg(feature = "grant-benchmark")]
    pub started: std::time::Instant,
}

impl lo_sig::AsyncReplayStore for PrivateProof<'_> {
    type Error = StoreError;
    fn consume<'a>(
        &'a self,
        key_id: &'a str,
        nonce: &'a str,
        deadline: i64,
    ) -> lo_sig::ProviderFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            if key_id != self.key || nonce != self.nonce || self.used.swap(true, Ordering::Relaxed)
            {
                return Err(StoreError::Binding);
            }
            #[cfg(feature = "grant-benchmark")]
            super::phase_times::record(
                "verify",
                self.started,
                self.started,
                std::time::Instant::now(),
                1,
            );
            self.store
                .stage_private_nonce(key_id, nonce, deadline)
                .await
        })
    }
}
