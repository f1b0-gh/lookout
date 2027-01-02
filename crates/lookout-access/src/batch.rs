//! Per-store scheduling. Creation and follow-up steps drain separately.
//! Requests drive the queue, with neither a timer nor a detached worker.
use tokio::sync::{Semaphore, SemaphorePermit};

/// Validated bounds shared by all browser hosts in a directory. Only
/// `openings` is global. Preparation pools and store turns are per ledger.
#[derive(Clone, Copy)]
pub struct GrantLimits {
    pub(super) openings: usize,
    #[cfg(feature = "grant-index")]
    pub(super) width: usize,
    starting: Option<usize>,
    resuming: Option<usize>,
}

impl GrantLimits {
    /// Omitted settings keep serial dispatch free of extra preparation gates.
    /// Indexed batching defaults to eight permits per pool at every batch size.
    pub fn new(
        openings: usize,
        ready_batch: usize,
        opening_preparations: Option<usize>,
        followup_preparations: Option<usize>,
    ) -> super::Result<Self> {
        if !(1..=4096).contains(&openings)
            || !(1..=4).contains(&ready_batch)
            || ready_batch > openings
            || (ready_batch > 1 && !cfg!(feature = "grant-index"))
            || opening_preparations.is_some_and(|n| !(1..=openings).contains(&n))
            || followup_preparations.is_some_and(|n| !(1..=4096).contains(&n))
        {
            return Err(super::Error::Invalid);
        }
        let default = (ready_batch > 1).then_some(8_usize);
        Ok(Self {
            openings,
            #[cfg(feature = "grant-index")]
            width: ready_batch,
            starting: opening_preparations.or(default.map(|n| n.min(openings))),
            resuming: followup_preparations.or(default),
        })
    }

    pub fn opening_preparations(self) -> Option<usize> {
        self.starting
    }

    pub fn followup_preparations(self) -> Option<usize> {
        self.resuming
    }
}

#[derive(Default)]
pub(super) struct Turn {
    #[cfg(feature = "grant-benchmark")]
    finished: Option<std::time::Instant>,
}

pub(super) struct Gate {
    #[cfg(feature = "grant-index")]
    pub(super) width: usize,
    pub(super) turn: std::sync::Arc<tokio::sync::Mutex<Turn>>,
    // Limit preparation before signing. An issued grant must not have to
    // rejoin the tail of the entire opening backlog for its first proof.
    // Both pools still feed the same ordered store queue below.
    starting: Option<Semaphore>,
    resuming: Option<Semaphore>,
    #[cfg(feature = "grant-benchmark")]
    limits: GrantLimits,
    #[cfg(feature = "grant-index")]
    waiting: std::sync::Mutex<ready::Waiting>,
}
pub(super) enum Preparation {
    Open,
    Resume,
    Resource,
}

impl Gate {
    pub(super) async fn prepare(
        &self,
        step: Preparation,
    ) -> super::Result<Option<SemaphorePermit<'_>>> {
        let pool = match step {
            Preparation::Open => &self.starting,
            Preparation::Resume | Preparation::Resource => &self.resuming,
        };
        let Some(pool) = pool else {
            return Ok(None);
        };
        #[cfg(feature = "grant-benchmark")]
        let start = std::time::Instant::now();
        let permit = pool
            .acquire()
            .await
            .map_err(|_| super::Error::Unavailable)?;
        #[cfg(feature = "grant-benchmark")]
        {
            let (phase, capacity) = match step {
                Preparation::Open => ("open_permit", self.limits.starting),
                Preparation::Resume => ("resume_permit", self.limits.resuming),
                Preparation::Resource => ("resource_permit", self.limits.resuming),
            };
            let end = std::time::Instant::now();
            if let Some(capacity) = capacity {
                let occupied = capacity.saturating_sub(pool.available_permits());
                super::phase_times::record(phase, start, end, end, occupied);
            }
        }
        Ok(Some(permit))
    }

    /// An immediate continuation keeps its place. A protocol wait yields
    /// the opening slot and resumes with the independent follow-up pool.
    pub(super) async fn resume<'a>(
        &'a self,
        preparing: Option<SemaphorePermit<'a>>,
        resume_at: tokio::time::Instant,
    ) -> super::Result<Option<SemaphorePermit<'a>>> {
        if tokio::time::Instant::now() >= resume_at {
            return Ok(preparing);
        }
        drop(preparing);
        tokio::time::sleep_until(resume_at).await;
        self.prepare(Preparation::Resume).await
    }

    pub(super) fn new(limits: GrantLimits) -> Self {
        Self {
            #[cfg(feature = "grant-index")]
            width: limits.width,
            turn: Default::default(),
            starting: limits.starting.map(Semaphore::new),
            resuming: limits.resuming.map(Semaphore::new),
            #[cfg(feature = "grant-benchmark")]
            limits,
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
            Action, Error, Host, Result, Session, StoreError, boxed, grant_spacing::Reservation,
            private_proof::Queued,
        },
        Gate, GrantLimits,
    };
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeSet, VecDeque};
    use std::sync::{Arc, Mutex, Weak};
    use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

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
        queue: VecDeque<(Kind, Weak<Entry>)>,
        driver: Option<Weak<Entry>>,
        signers: BTreeSet<[u8; 32]>,
        limit: usize,
    }
    impl Waiting {
        // Elect only the oldest pending caller. A selected follower can
        // leave its answer unread without holding the next store turn.
        fn elect(&mut self) -> Option<Arc<Entry>> {
            if self.driver.is_some() {
                return None;
            }
            while let Some((_, weak)) = self.queue.front() {
                if let Some(entry) = weak.upgrade()
                    && !entry.drive.is_closed()
                {
                    self.driver = Some(weak.clone());
                    return Some(entry);
                }
                self.queue.pop_front();
            }
            None
        }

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
        // four batch widths for compatible followers regardless of pool size. Keep
        // skipped jobs in place and never cross a dynamic registry edit.
        fn take_ready(
            &mut self,
            batch: Option<Kind>,
            count: usize,
            maximum: usize,
        ) -> Option<(Kind, Weak<Entry>)> {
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
        pub(crate) fn sized(limits: GrantLimits, registry_bytes: usize) -> Self {
            let mut gate = Self::new(limits);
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

        fn register(waiting: &Mutex<Waiting>, kind: Kind) -> Ticket<'_> {
            let ticket = Ticket {
                waiting,
                entry: Arc::new(Entry {
                    job: Mutex::new(None),
                    drive: Semaphore::new(0),
                }),
            };
            ticket.enqueue(kind, None).unwrap();
            ticket
        }

        #[test]
        fn unread_followers_do_not_block_the_next_group() {
            let waiting = Mutex::new(Waiting::default());
            let lead = register(&waiting, Kind::Provisioned);
            let next = register(&waiting, Kind::Interaction);
            let follower = register(&waiting, Kind::Provisioned);
            lead.entry.drive.try_acquire().unwrap().forget();
            {
                let mut queue = waiting.lock().unwrap();
                for (i, ticket) in [&lead, &follower].into_iter().enumerate() {
                    let (_, job) = queue
                        .take_ready((i > 0).then_some(Kind::Provisioned), i, 4)
                        .unwrap();
                    assert!(job.ptr_eq(&Arc::downgrade(&ticket.entry)));
                }
            }
            assert!(next.entry.drive.try_acquire().is_err());
            drop(lead);
            next.entry.drive.try_acquire().unwrap().forget();
            assert!(follower.entry.drive.try_acquire().is_err());
            drop(follower);
            assert!(next.entry.drive.try_acquire().is_err());
        }

        #[test]
        fn cancellation_hands_off_even_before_the_new_driver_polls() {
            let waiting = Mutex::new(Waiting::default());
            let active = register(&waiting, Kind::Provisioned);
            let cancelled = register(&waiting, Kind::Interaction);
            let unpolled = register(&waiting, Kind::FollowUp);
            let last = register(&waiting, Kind::Provisioned);
            let stale = cancelled.entry.clone();
            drop(cancelled);
            assert!(stale.drive.is_closed());
            drop(active);
            assert_eq!(unpolled.entry.drive.available_permits(), 1);
            assert_eq!(last.entry.drive.available_permits(), 0);
            drop(unpolled);
            last.entry.drive.try_acquire().unwrap().forget();
            drop(last);
            assert!(waiting.lock().unwrap().queue.is_empty());
            let fresh = register(&waiting, Kind::Interaction);
            assert_eq!(fresh.entry.drive.available_permits(), 1);
        }

        #[tokio::test]
        async fn idle_completion_is_immediate_and_a_cancelled_yield_cannot_pass_twice() {
            use std::{
                future::Future,
                pin::pin,
                task::{Context, Waker},
            };
            let waiting = Mutex::new(Waiting::default());
            let mut cx = Context::from_waker(Waker::noop());
            let alone = register(&waiting, Kind::Provisioned);
            assert!(pin!(alone.finish()).poll(&mut cx).is_ready());
            let lead = register(&waiting, Kind::Provisioned);
            let next = register(&waiting, Kind::Interaction);
            let third = register(&waiting, Kind::FollowUp);
            {
                let mut passing = pin!(lead.finish());
                assert!(passing.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(next.entry.drive.available_permits(), 1);
            assert_eq!(third.entry.drive.available_permits(), 0);
            drop(next);
            assert_eq!(third.entry.drive.available_permits(), 1);
        }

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
        fn wider_preparation_does_not_extend_the_drain_or_its_search() {
            use Kind::*;
            let gate = Gate::new(GrantLimits::new(48, 2, Some(40), Some(8)).unwrap());
            let mut pending = Waiting::default();
            for kind in std::iter::repeat_n(Interaction, 8).chain([Provisioned, Provisioned]) {
                pending.queue.push_back((kind, std::sync::Weak::new()));
            }
            assert!(
                pending
                    .take_ready(Some(Provisioned), 1, gate.width)
                    .is_none()
            );
            pending.queue.pop_front();
            assert!(matches!(
                pending.take_ready(Some(Provisioned), 1, gate.width),
                Some((Provisioned, _))
            ));
            assert!(
                pending
                    .take_ready(Some(Provisioned), 2, gate.width)
                    .is_none()
            );
            assert_eq!(pending.queue.len(), 8);
        }

        #[test]
        fn repeated_keys_are_charged_once_and_exhaustion_stays_serial() {
            let limits = GrantLimits::new(16, 4, Some(12), Some(3)).unwrap();
            let mut pending = Gate::sized(limits, REGISTRY_BUDGET - 2 * PER_SIGNER)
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
                Gate::sized(limits, usize::MAX)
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
        Create(Queued),
        Interaction {
            handle: String,
            rights: Vec<super::super::Access>,
            finish: String,
        },
        Continue(Queued),
        Resource(Queued, Action),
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
    pub(super) struct Entry {
        job: Mutex<Option<(Command, oneshot::Sender<Answer>)>>,
        drive: Semaphore,
    }

    struct Ticket<'a> {
        waiting: &'a Mutex<Waiting>,
        entry: Arc<Entry>,
    }

    impl Ticket<'_> {
        fn enqueue(&self, kind: Kind, signer: Option<[u8; 32]>) -> Result<()> {
            let lead = {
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
                queue.push_back((kind, Arc::downgrade(&self.entry)));
                waiting.elect()
            };
            if let Some(entry) = lead {
                entry.drive.add_permits(1);
            }
            Ok(())
        }
        fn handoff(&self) -> bool {
            // A cancellation can race election before the caller even
            // polls its permit. Close first so the next election skips it.
            self.entry.drive.close();
            let next = {
                let mut waiting = match self.waiting.lock() {
                    Ok(waiting) => waiting,
                    Err(poisoned) => {
                        // Only signal failure. No queued command can run.
                        let queue = std::mem::take(&mut poisoned.into_inner().queue);
                        for (_, weak) in queue {
                            if let Some(entry) = weak.upgrade() {
                                entry.drive.close();
                            }
                        }
                        return false;
                    }
                };
                if !waiting
                    .driver
                    .as_ref()
                    .is_some_and(|driver| driver.ptr_eq(&Arc::downgrade(&self.entry)))
                {
                    return false;
                }
                waiting.driver = None;
                waiting.elect()
            };
            if let Some(entry) = next {
                entry.drive.add_permits(1);
                return true;
            }
            false
        }

        async fn finish(self) {
            if self.handoff() {
                // Let the elected task run before this caller starts more
                // signing work on the same worker. Never wait for arrivals.
                tokio::task::yield_now().await;
            }
        }
    }

    impl Drop for Ticket<'_> {
        fn drop(&mut self) {
            if !self.entry.drive.is_closed() {
                self.handoff();
            }
        }
    }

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

        async fn member(self, turn: Arc<tokio::sync::OwnedMutexGuard<super::Turn>>) -> Answer {
            let store = self.host.owners.replay.clone();
            store
                .run_ready_member(async move {
                    // Cancellation requests an abort. Do not start a later
                    // drain while a selected job is still inside a poll.
                    let _turn = turn;
                    self.run().await
                })
                .await
                .map_err(|_| Error::Unavailable)?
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
                    .prepare_grant(boxed(|| host.dispatch(request.finish())))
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
                    boxed(|| host.resource_step(request.finish(), action, &session, &version))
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
            let ticket = Ticket {
                waiting: &self.waiting,
                entry: Arc::new(Entry {
                    job: Mutex::new(Some((command, send))),
                    drive: Semaphore::new(0),
                }),
            };
            ticket.enqueue(kind, signer)?;
            tokio::select! {
                biased;
                result = &mut reply => return result.map_err(|_| Error::Unavailable)?,
                permit = ticket.entry.drive.acquire() => {
                    permit.map_err(|_| Error::Unavailable)?.forget();
                }
            }
            // The leader always includes its own command. Losing a driver
            // closes the selected replies as unknown, without retry.
            {
                let turn = Arc::new(self.turn.clone().lock_owned().await);
                #[cfg(feature = "grant-benchmark")]
                let mut turn = turn;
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
                            item.job.lock().map_err(|_| Error::Unavailable)?.take()
                        else {
                            continue;
                        };
                        if item.drive.is_closed() || send.is_closed() {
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
                if let Some(batch) = batch {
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
                    let answers = if matches!(batch, Kind::Interaction | Kind::FollowUp) {
                        let ready = jobs
                            .into_iter()
                            .map(|job| (job.guard(), boxed(|| job.member(turn.clone()))))
                            .collect();
                        if batch == Kind::Interaction {
                            store.dispatch_ready_interactions(ready).await
                        } else {
                            store.dispatch_ready_steps(ready).await
                        }
                    } else {
                        store
                            .dispatch_ready_grants(
                                jobs.into_iter()
                                    .map(|job| {
                                        // Dynamic registration can require a standalone
                                        // write. Keep its original dispatch order.
                                        if batch == Kind::Provisioned {
                                            boxed(|| job.member(turn.clone()))
                                        } else {
                                            boxed(|| job.run())
                                        }
                                    })
                                    .collect(),
                            )
                            .await
                    }
                    .map_err(|_| Error::Unavailable)?;
                    #[cfg(feature = "grant-benchmark")]
                    {
                        let end = std::time::Instant::now();
                        // Per store, count each drain once. A gap counts only
                        // if a member was waiting after the previous drain.
                        if let Some(queued) = timing.1.iter().map(|(_, t)| *t).min() {
                            let previous = Arc::get_mut(&mut turn)
                                .ok_or(Error::Unavailable)?
                                .finished
                                .replace(end)
                                .unwrap_or(timing.0);
                            super::super::phase_times::record(
                                "drain",
                                queued.max(previous),
                                timing.0,
                                end,
                                senders.len(),
                            );
                        }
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
                } else {
                    return Err(Error::Unavailable);
                }
                drop(turn);
            }
            ticket.finish().await;
            reply.await.map_err(|_| Error::Unavailable)?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Gate, GrantLimits, Preparation};
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Waker},
    };

    #[test]
    fn limits_are_checked_before_constructing_semaphores() {
        assert!(GrantLimits::new(8, 1, Some(9), None).is_err());
        assert!(GrantLimits::new(8, 1, Some(0), None).is_err());
        assert!(GrantLimits::new(8, 1, None, Some(usize::MAX)).is_err());
        assert!(GrantLimits::new(8, 1, None, Some(0)).is_err());
        assert!(GrantLimits::new(8, 5, None, None).is_err());
        assert!(GrantLimits::new(1, 2, None, None).is_err());
        let serial = GrantLimits::new(8, 1, None, None).unwrap();
        assert_eq!(serial.opening_preparations(), None);
        assert_eq!(serial.followup_preparations(), None);
    }

    #[cfg(feature = "grant-index")]
    #[test]
    fn changing_width_keeps_the_same_preparation_capacity() {
        for width in [2, 3, 4] {
            let limits = GrantLimits::new(16, width, None, None).unwrap();
            assert_eq!(limits.opening_preparations(), Some(8));
            assert_eq!(limits.followup_preparations(), Some(8));
            let gate = Gate::new(GrantLimits::new(16, width, Some(12), Some(3)).unwrap());
            assert_eq!(gate.width, width);
            assert_eq!(gate.starting.unwrap().available_permits(), 12);
            assert_eq!(gate.resuming.unwrap().available_permits(), 3);
        }
    }

    #[tokio::test]
    async fn queued_openings_leave_bounded_room_for_current_grants() {
        let gate = Gate::new(GrantLimits::new(16, 1, Some(12), Some(3)).unwrap());
        let mut starts = Vec::new();
        for _ in 0..12 {
            starts.push(gate.prepare(Preparation::Open).await.unwrap().unwrap());
        }
        let mut queued = pin!(gate.prepare(Preparation::Open));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(queued.as_mut().poll(&mut cx).is_pending());

        // Saturate and release the other pool while a real opener waits.
        let resources = gate.resuming.as_ref().unwrap().try_acquire_many(3).unwrap();
        let mut proof = pin!(gate.prepare(Preparation::Resource));
        assert!(proof.as_mut().poll(&mut cx).is_pending());
        drop(resources);
        assert!(matches!(
            proof.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(Some(_)))
        ));
        let mut resume = pin!(gate.prepare(Preparation::Resume));
        assert!(matches!(
            resume.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(Some(_)))
        ));
        assert!(queued.as_mut().poll(&mut cx).is_pending());
        starts.pop();
        assert!(matches!(
            queued.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(Some(_)))
        ));
    }

    #[tokio::test]
    async fn immediate_continuation_keeps_its_permit_and_waiting_releases_it() {
        use tokio::time::{Duration, Instant};
        let gate = Gate::new(GrantLimits::new(2, 1, Some(1), Some(1)).unwrap());
        let pool = gate.starting.as_ref().unwrap();
        let held = gate.prepare(Preparation::Resource).await.unwrap();
        let start = gate.prepare(Preparation::Open).await.unwrap();
        let immediate = gate.resume(start, Instant::now()).await.unwrap();
        assert_eq!(pool.available_permits(), 0);
        let mut cx = Context::from_waker(Waker::noop());
        {
            let mut wait = pin!(gate.resume(immediate, Instant::now() + Duration::from_secs(60)));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pool.available_permits(), 1);
        }
        // Cancelling a waiter must not leave the next request queued behind it.
        {
            let mut wait = pin!(gate.prepare(Preparation::Resume));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        drop(held);
        assert_eq!(gate.resuming.as_ref().unwrap().available_permits(), 1);
    }
}
