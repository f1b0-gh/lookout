//! Per-store scheduling. Creation and follow-up steps drain separately.
//! Requests drive the queue, with neither a timer nor a detached worker.
pub(super) struct Gate {
    #[cfg(feature = "grant-index")]
    pub(super) width: usize,
    pub(super) turn: tokio::sync::Mutex<()>,
    // Limit preparation before signing. An issued grant must not have to
    // rejoin the tail of the entire opening backlog for its first proof.
    // Both pools still feed the same ordered store queue below.
    #[cfg(feature = "grant-index")]
    starting: tokio::sync::Semaphore,
    #[cfg(feature = "grant-index")]
    resuming: tokio::sync::Semaphore,
    #[cfg(feature = "grant-index")]
    waiting: std::sync::Mutex<ready::Waiting>,
}
#[cfg(feature = "grant-index")]
pub(super) enum Preparation {
    Open,
    Resume,
    Resource,
}

impl Gate {
    #[cfg(feature = "grant-index")]
    pub(super) async fn prepare(
        &self,
        step: Preparation,
    ) -> super::Result<tokio::sync::SemaphorePermit<'_>> {
        let pool = match step {
            Preparation::Open => &self.starting,
            Preparation::Resume | Preparation::Resource => &self.resuming,
        };
        #[cfg(feature = "grant-benchmark")]
        let start = std::time::Instant::now();
        let permit = pool
            .acquire()
            .await
            .map_err(|_| super::Error::Unavailable)?;
        #[cfg(feature = "grant-benchmark")]
        {
            let phase = match step {
                Preparation::Open => "open_permit",
                Preparation::Resume => "resume_permit",
                Preparation::Resource => "resource_permit",
            };
            let end = std::time::Instant::now();
            super::phase_times::record(phase, start, end, end, 1);
        }
        Ok(permit)
    }

    pub(super) fn new(width: usize) -> Self {
        #[cfg(not(feature = "grant-index"))]
        debug_assert_eq!(width, 1);
        Self {
            #[cfg(feature = "grant-index")]
            width,
            turn: tokio::sync::Mutex::new(()),
            #[cfg(feature = "grant-index")]
            starting: tokio::sync::Semaphore::new(2 * width),
            #[cfg(feature = "grant-index")]
            resuming: tokio::sync::Semaphore::new(2 * width),
            #[cfg(feature = "grant-index")]
            waiting: Default::default(),
        }
    }
}
#[cfg(feature = "grant-index")]
pub(super) use ready::{Command, Opening, Operation, Reply};
#[cfg(feature = "grant-index")]
mod ready {
    use super::{
        super::{
            Action, Error, Host, Result, Session, Signed, StoreError, boxed,
            grant_spacing::Reservation,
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
        queue: VecDeque<(Kind, std::sync::Weak<Entry>)>,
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

        // The oldest ready job chooses the next group. Search at most
        // the two pools' total capacity for compatible followers. Keep
        // skipped jobs in place and never cross a dynamic registry edit.
        fn take_ready(
            &mut self,
            batch: Option<Kind>,
            count: usize,
            maximum: usize,
        ) -> Option<(Kind, std::sync::Weak<Entry>)> {
            if count >= maximum {
                return None;
            }
            let Some(kind) = batch else {
                return self.queue.pop_front();
            };
            if kind == Kind::Dynamic {
                if count >= self.width(maximum) || self.queue.front()?.0 != kind {
                    return None;
                }
                return self.queue.pop_front();
            }
            let next = self
                .queue
                .iter()
                .take(4 * maximum)
                .take_while(|(waiting, _)| *waiting != Kind::Dynamic)
                .position(|(waiting, _)| *waiting == kind)?;
            self.queue.remove(next)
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
        fn oldest_job_leads_and_compatible_followers_keep_their_order() {
            use Kind::*;
            let mut pending = Waiting::default();
            let kinds = [
                Provisioned,
                FollowUp,
                Interaction,
                Provisioned,
                FollowUp,
                Dynamic,
                Provisioned,
            ];
            for kind in kinds {
                pending.queue.push_back((kind, std::sync::Weak::new()));
            }
            assert!(matches!(
                pending.take_ready(None, 0, 4),
                Some((Provisioned, _))
            ));
            assert!(matches!(
                pending.take_ready(Some(Provisioned), 1, 4),
                Some((Provisioned, _))
            ));
            assert!(pending.take_ready(Some(Provisioned), 2, 4).is_none());
            assert!(matches!(
                pending.take_ready(None, 0, 4),
                Some((FollowUp, _))
            ));
            assert!(pending.take_ready(Some(FollowUp), 1, 1).is_none());
            assert!(matches!(
                pending.take_ready(Some(FollowUp), 1, 4),
                Some((FollowUp, _))
            ));
            assert!(matches!(
                pending.take_ready(None, 0, 4),
                Some((Interaction, _))
            ));
            assert!(matches!(pending.take_ready(None, 0, 4), Some((Dynamic, _))));
            assert!(pending.take_ready(Some(Dynamic), 1, 4).is_none());
            assert!(matches!(
                pending.take_ready(None, 0, 4),
                Some((Provisioned, _))
            ));
            assert!(pending.queue.is_empty());
        }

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

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Kind {
        Dynamic,
        Provisioned,
        Interaction,
        FollowUp,
    }

    pub(crate) enum Operation {
        Create(Signed),
        Interaction {
            handle: String,
            rights: Vec<super::super::Access>,
            finish: String,
        },
        Continue(Signed),
        Resource(Signed, Action),
    }
    pub(crate) enum Reply {
        Http(lo_gnap_as::HttpReply),
        Callback(String),
        Authorization(Box<lo_gnap_as::ResourceAuthorization>),
    }
    type Answer = Result<Reply>;

    // A caller can disappear after handoff. Its in-flight permit and
    // grant spacing remain owned until the driver also finishes.
    pub(crate) type Opening = (Arc<Reservation<'static>>, Arc<OwnedSemaphorePermit>);
    pub(crate) struct Command {
        pub host: Arc<Host>,
        pub session: Session,
        pub version: String,
        pub operation: Operation,
        pub opening: Option<Opening>,
        #[cfg(feature = "grant-benchmark")]
        pub queued: std::time::Instant,
    }
    pub(super) struct Entry(Mutex<Option<(Command, oneshot::Sender<Answer>)>>);

    impl Command {
        fn kind(&self) -> Kind {
            match &self.operation {
                Operation::Create(_) if self.host.owners.server.has_provisioned_appkeys() => {
                    Kind::Provisioned
                }
                Operation::Create(_) => Kind::Dynamic,
                Operation::Interaction { .. } => Kind::Interaction,
                _ => Kind::FollowUp,
            }
        }

        fn guard(
            &self,
        ) -> impl Fn(u64) -> std::result::Result<u64, StoreError> + Send + Sync + 'static + use<>
        {
            let host = self.host.clone();
            let session = self.session.clone();
            let version = self.version.clone();
            move |now| {
                host.current_session(&session)
                    .map_err(|_| StoreError::Binding)?;
                let policy = host
                    .snapshot(Some(&version))
                    .map_err(|_| StoreError::Binding)?;
                let until = session
                    .expires_at()
                    .min(policy.expires_at())
                    .min(host.owners.signer.binding().not_after())
                    .min(host.owners.checkpoint.valid_until);
                if now >= until {
                    return Err(StoreError::Expired);
                }
                Ok(until)
            }
        }

        async fn run(self) -> Answer {
            let Self {
                host,
                session,
                version,
                operation,
                opening: _opening,
                ..
            } = self;
            host.current_session(&session)?;
            host.snapshot(Some(&version))?;
            let store = &host.owners.replay;
            match operation {
                Operation::Create(request) | Operation::Continue(request) => store
                    .prepare_grant(boxed(|| host.dispatch(request)))
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .map(Reply::Http),
                Operation::Interaction {
                    handle,
                    rights,
                    finish,
                } => store
                    .prepare_indexed_claim(boxed(|| {
                        host.bind_and_consent(&session, &version, &handle, &rights, &finish)
                    }))
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .map(Reply::Callback),
                Operation::Resource(request, action) => {
                    boxed(|| host.resource_step(request, action, &session, &version))
                        .await
                        .map(|auth| Reply::Authorization(Box::new(auth)))
                }
            }
        }
    }

    impl Gate {
        pub(crate) async fn submit(&self, command: Command) -> Answer {
            let store = command.host.owners.replay.clone();
            let kind = command.kind();
            let signer = (kind == Kind::Dynamic)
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
                queue.push_back((kind, Arc::downgrade(&entry)));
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
                let mut batch = None;
                {
                    let mut waiting = self.waiting.lock().map_err(|_| Error::Unavailable)?;
                    while let Some((next_kind, weak)) =
                        waiting.take_ready(batch, jobs.len(), self.width)
                    {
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
                        batch = Some(next_kind);
                        jobs.push(command);
                        senders.push(send);
                    }
                }
                if !jobs.is_empty() {
                    #[cfg(feature = "grant-benchmark")]
                    let timing = (
                        std::time::Instant::now(),
                        jobs.iter()
                            .map(|job| {
                                let phase = match &job.operation {
                                    Operation::Create(_) => "create",
                                    Operation::Interaction { .. } => "interaction",
                                    Operation::Continue(_) => "issue",
                                    Operation::Resource(..) => "resource",
                                };
                                (phase, job.queued)
                            })
                            .collect::<Vec<_>>(),
                    );
                    let answers = if matches!(batch, Some(Kind::Interaction | Kind::FollowUp)) {
                        let ready = jobs
                            .into_iter()
                            .map(|job| (job.guard(), boxed(|| job.run())))
                            .collect();
                        if batch == Some(Kind::Interaction) {
                            store.dispatch_ready_interactions(ready).await
                        } else {
                            store.dispatch_ready_steps(ready).await
                        }
                    } else {
                        store
                            .dispatch_ready_grants(
                                jobs.into_iter().map(|job| boxed(|| job.run())).collect(),
                            )
                            .await
                    }
                    .map_err(|_| Error::Unavailable)?;
                    #[cfg(feature = "grant-benchmark")]
                    {
                        let end = std::time::Instant::now();
                        for (phase, queued) in timing.1 {
                            super::super::phase_times::record(
                                phase,
                                queued,
                                timing.0,
                                end,
                                senders.len(),
                            );
                        }
                    }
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

#[cfg(all(test, feature = "grant-index"))]
mod tests {
    use super::{Gate, Preparation};
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Waker},
    };

    #[test]
    fn queued_openings_leave_bounded_room_for_current_grants() {
        let gate = Gate::new(4);
        let starts = gate.starting.try_acquire_many(8).unwrap();
        let mut queued = pin!(gate.prepare(Preparation::Open));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(queued.as_mut().poll(&mut cx).is_pending());

        // Saturate and release the other pool while a real opener waits.
        let resources = gate.resuming.try_acquire_many(8).unwrap();
        let mut proof = pin!(gate.prepare(Preparation::Resource));
        assert!(proof.as_mut().poll(&mut cx).is_pending());
        drop(resources);
        assert!(matches!(
            proof.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(_))
        ));
        let mut resume = pin!(gate.prepare(Preparation::Resume));
        assert!(matches!(
            resume.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(_))
        ));
        assert!(queued.as_mut().poll(&mut cx).is_pending());
        drop(starts);
        assert!(matches!(
            queued.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(_))
        ));
    }
}
