//! Transactional replay for a single request just signed by this process.
//! A queued verifier stops at replay. Only a signed store step can finish
//! it. The authenticated proof stays inside that step. Its only consumers
//! are the private AS dispatch and read-only resource verification. Neither
//! can release a result before the store commits the exact nonce and parent.
use lo_gnap_db::{GnapStore, StoreError};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) struct PrivateProof<'a> {
    pub store: &'a GnapStore,
    pub key: &'a str,
    pub nonce: &'a str,
    pub used: AtomicBool,
    pub pause: Option<&'a BeforeReplay>,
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
            if let Some(pause) = self.pause {
                pause.wait().await;
            }
            self.store
                .stage_private_nonce(key_id, nonce, deadline)
                .await
        })
    }
}

// Each locally signed request has exactly one replay operation. Both
// notifications belong to that request alone. No task runs in the background.
#[derive(Default)]
pub(super) struct BeforeReplay {
    reached: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

impl BeforeReplay {
    async fn wait(&self) {
        self.reached.notify_one();
        self.resume.notified().await;
    }
}

#[cfg(feature = "grant-index")]
pub(super) use queued::Queued;

#[cfg(feature = "grant-index")]
mod queued {
    use super::{
        super::{Error, Host, Result, Signed, boxed},
        BeforeReplay,
    };
    use lo_gnap_http::AuthenticatedRequest;
    use std::{future::Future, pin::Pin, sync::Arc};

    type Verify = Pin<Box<dyn Future<Output = Result<AuthenticatedRequest>> + Send>>;

    /// Keep the original verifier, envelope, LO evidence and guarded clock
    /// together until this exact request runs on the store. Dropping it
    /// before dispatch cannot stage a nonce.
    pub(crate) struct Queued {
        pause: Arc<BeforeReplay>,
        verify: Verify,
    }

    impl Queued {
        pub(crate) async fn prepare(host: &Arc<Host>, signed: Signed) -> Result<Self> {
            let host = host.clone();
            Self::until_replay(|pause| {
                boxed(|| async move { host.authenticate(signed, Some(&pause)).await })
            })
            .await
        }

        async fn until_replay(start: impl FnOnce(Arc<BeforeReplay>) -> Verify) -> Result<Self> {
            let pause = Arc::new(BeforeReplay::default());
            let mut verify = start(pause.clone());
            tokio::select! {
                biased;
                // A proof completed without asking for replay cannot be enqueued.
                result = &mut verify => Err(result.err().unwrap_or(Error::Invalid)),
                () = pause.reached.notified() => Ok(Self { pause: pause.clone(), verify }),
            }
        }

        /// First polled inside signed_grant_step or signed_resource_step.
        pub(crate) async fn finish(self) -> Result<AuthenticatedRequest> {
            self.pause.resume.notify_one();
            self.verify.await
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn waiting(calls: Arc<AtomicUsize>) -> Queued {
            Queued::until_replay(|pause| {
                boxed(|| async move {
                    pause.wait().await;
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(Error::Denied)
                })
            })
            .await
            .unwrap()
        }

        #[tokio::test]
        async fn only_the_taken_request_can_reach_replay() {
            let calls = Arc::new(AtomicUsize::new(0));
            let first = waiting(calls.clone()).await;
            let second = waiting(calls.clone()).await;
            let abandoned = Arc::downgrade(&first.pause);
            let dropped_before_poll = first.finish();
            drop(dropped_before_poll);
            assert!(abandoned.upgrade().is_none());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(matches!(second.finish().await, Err(Error::Denied)));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn a_broken_signature_never_enters_the_queue() {
            let invalid =
                Queued::until_replay(|_| boxed(|| async { Err(Error::Protocol("invalid proof")) }))
                    .await;
            assert!(matches!(invalid, Err(Error::Protocol("invalid proof"))));
        }
    }
}
