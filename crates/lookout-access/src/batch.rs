//! Per-store scheduling. Only the creation step may share a publication.
//! Requests drive the queue, with neither a timer nor a detached worker.
pub(super) struct Gate {
    pub(super) width: usize,
    pub(super) turn: tokio::sync::Mutex<()>,
    // Give claims, continuations and resource admissions a turn before a
    // large burst can consume the whole deadline with creations alone.
    #[cfg(feature = "grant-index")]
    pub(super) preparing: tokio::sync::Semaphore,
    #[cfg(feature = "grant-index")]
    waiting: std::sync::Mutex<ready::Waiting>,
}
impl Gate {
    pub(super) fn new(width: usize) -> Self {
        Self {
            width,
            turn: tokio::sync::Mutex::new(()),
            #[cfg(feature = "grant-index")]
            preparing: tokio::sync::Semaphore::new(2 * width),
            #[cfg(feature = "grant-index")]
            waiting: Default::default(),
        }
    }
}
#[cfg(feature = "grant-index")]
pub(super) use ready::Command;
#[cfg(feature = "grant-index")]
mod ready {
    use super::{
        super::{
            Draft, Error, Host, PreparedRequest, Result, Session, grant_spacing::Reservation,
            random,
        },
        Gate,
    };
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeSet, VecDeque};
    use std::sync::{Arc, Mutex};
    use tokio::sync::{OwnedSemaphorePermit, oneshot};

    // Dynamic GNAP registration bounds the whole staged input to 64 KiB. It can
    // independently fall back to a normal submission when too large.
    // Avoid concurrent fallback for the same parent. The private profile
    // uses ~2.3 KiB per distinct ML-DSA-44 identity, including the encoded
    // public key. Reserve 3 KiB per signer and leave 16 KiB for the other
    // mutations. This is only a scheduling hint. GNAP checks the exact
    // budget, parent, signatures and receipts for every submission.
    const REGISTRY_BUDGET: usize = 48 * 1024;
    const PER_SIGNER: usize = 3 * 1024;

    #[derive(Default)]
    pub(super) struct Waiting {
        queue: VecDeque<(bool, std::sync::Weak<Entry>)>,
        signers: BTreeSet<[u8; 32]>,
        limit: usize,
    }
    impl Waiting {
        fn charge(&mut self, signer: [u8; 32]) {
            if self.limit == 0 || self.signers.contains(&signer) {
                return;
            }
            if self.signers.len() >= self.limit {
                self.limit = 0;
                self.signers.clear();
            } else {
                self.signers.insert(signer);
            }
        }
        fn width(&self, maximum: usize) -> usize {
            if self.limit == 0 { 1 } else { maximum }
        }
    }

    impl Gate {
        pub(crate) fn sized(width: usize, registry_bytes: usize) -> Self {
            let mut gate = Self::new(width);
            let limit = REGISTRY_BUDGET.saturating_sub(registry_bytes) / PER_SIGNER;
            gate.waiting = Mutex::new(Waiting {
                limit,
                ..Default::default()
            });
            gate
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn repeated_keys_are_charged_once_and_exhaustion_stays_serial() {
            let mut pending = Gate::sized(4, REGISTRY_BUDGET - 2 * PER_SIGNER)
                .waiting
                .into_inner()
                .unwrap();
            for id in [1, 1, 2, 2] {
                pending.charge([id; 32]);
                assert_eq!(pending.width(4), 4);
            }
            for id in [3, 1, 2] {
                pending.charge([id; 32]);
                assert_eq!(pending.width(4), 1);
            }
            assert_eq!(
                Gate::sized(4, usize::MAX)
                    .waiting
                    .into_inner()
                    .unwrap()
                    .width(4),
                1
            );
        }
    }

    type Answer = Result<lo_gnap_as::HttpReply>;
    pub(crate) struct Command {
        host: Arc<Host>,
        session: Session,
        version: String,
        request: PreparedRequest,
        // A follower can disappear after handoff. Keep its ownership until
        // both its caller and the actual creation have finished.
        _spacing: Arc<Reservation<'static>>,
        _opening: Arc<OwnedSemaphorePermit>,
    }
    pub(super) struct Entry(Mutex<Option<(Command, oneshot::Sender<Answer>)>>);

    impl Command {
        pub(crate) fn new(
            host: Arc<Host>,
            draft: &Draft,
            request: PreparedRequest,
            spacing: Arc<Reservation<'static>>,
            opening: Arc<OwnedSemaphorePermit>,
        ) -> Result<Self> {
            let id = format!("{:x}", Sha256::digest(random()?.expose().as_bytes()));
            Ok(Self {
                host,
                session: draft.session.clone(),
                version: draft.snapshot.version().to_owned(),
                request: request.with_operation_id(&id).map_err(|_| Error::Invalid)?,
                _spacing: spacing,
                _opening: opening,
            })
        }
        async fn run(self) -> Answer {
            self.host.current_session(&self.session)?;
            self.host.snapshot(Some(&self.version))?;
            self.host
                .owners
                .replay
                .prepare_grant(self.host.dispatch(self.request))
                .await
                .map_err(|_| Error::Unavailable)?
        }
    }

    impl Gate {
        pub(crate) async fn submit(&self, command: Command) -> Answer {
            let store = command.host.owners.replay.clone();
            let provisioned = command.host.owners.server.has_provisioned_appkeys();
            let signer = (!provisioned)
                .then(|| Sha256::digest(command.host.owners.signer.binding().public_key()).into());
            let (send, mut reply) = oneshot::channel();
            let entry = Arc::new(Entry(Mutex::new(Some((command, send)))));
            {
                let mut waiting = self.waiting.lock().map_err(|_| Error::Unavailable)?;
                // Never refund a cancelled or unconfirmed write. A complete
                // reopen recalculates the budget from the retained registry.
                if let Some(signer) = signer {
                    waiting.charge(signer);
                }
                let queue = &mut waiting.queue;
                if queue.len() >= 4096 {
                    queue.retain(|(_, entry)| entry.strong_count() > 0);
                    if queue.len() >= 4096 {
                        return Err(Error::Unavailable);
                    }
                }
                queue.push_back((provisioned, Arc::downgrade(&entry)));
            }
            // One waiter drives the oldest already queued jobs. Cancelling
            // this driver closes their replies as unknown, without retry.
            loop {
                let turn = tokio::select! {
                    biased;
                    result=&mut reply=>return result.map_err(|_|Error::Unavailable)?,
                    turn=self.turn.lock()=>turn,
                };
                let mut jobs = Vec::new();
                let mut senders = Vec::new();
                {
                    let mut waiting = self.waiting.lock().map_err(|_| Error::Unavailable)?;
                    // Preserve FIFO at mixed-profile boundaries. A full
                    // dynamic registry cannot force independent provisioned
                    // clients onto the serial fallback.
                    let mut batch = None;
                    while let Some((static_key, _)) = waiting.queue.front().cloned() {
                        let width = if static_key {
                            self.width
                        } else {
                            waiting.width(self.width)
                        };
                        if jobs.len() >= width || batch.is_some_and(|kind| kind != static_key) {
                            break;
                        }
                        let Some((_, weak)) = waiting.queue.pop_front() else {
                            break;
                        };
                        let Some(item) = weak.upgrade() else { continue };
                        let Some((command, send)) =
                            item.0.lock().map_err(|_| Error::Unavailable)?.take()
                        else {
                            continue;
                        };
                        if send.is_closed() {
                            continue;
                        }
                        if !Arc::ptr_eq(&store, &command.host.owners.replay) {
                            return Err(Error::Invalid);
                        }
                        batch = Some(static_key);
                        jobs.push(Box::pin(command.run()));
                        senders.push(send);
                    }
                }
                if !jobs.is_empty() {
                    let answers = store
                        .dispatch_ready_grants(jobs)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                    if answers.len() != senders.len() {
                        return Err(Error::Unavailable);
                    }
                    for (send, result) in senders.into_iter().zip(answers) {
                        let _cancelled = send.send(result);
                    }
                }
                drop(turn);
            }
        }
    }
}
