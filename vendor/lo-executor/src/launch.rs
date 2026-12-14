//! Live-process launch consumption for authenticated online assignments.
//!
//! The caller authenticates the authority and checks its current assignment
//! before registering a request. These records are correlation, not permits.
//! No session or consumed launch state is serializable or recoverable. A new
//! process must recover authority state and obtain a newly charged assignment.
#[cfg(target_os = "linux")]
#[path = "scope_channel.rs"]
pub mod scope_channel;
use crate::{digest, package::valid_digest, WorkerPackage};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Convert a freshly sampled deployment-clock duration into an upper bound in
/// whole seconds. Include the qualified maximum amount by which authority time
/// may be ahead of the local clock. Call from the local clock callback, never
/// precompute this value before waiting for a session lock or execution slot.
pub fn time_upper_bound(sample: Duration, skew_bound: Duration) -> Result<u64, Error> {
    let latest = sample.checked_add(skew_bound).ok_or(Error::Invalid)?;
    latest
        .as_secs()
        .checked_add(u64::from(latest.subsec_nanos() != 0))
        .ok_or(Error::Invalid)
}

#[derive(Debug)]
pub enum Error {
    Invalid,
    Capacity,
    Correlation,
    Expired,
    Unavailable,
    Retired,
    Entropy(std::io::Error),
    Execution(String),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid launch binding",
            Self::Capacity => "outstanding launch request capacity exhausted",
            Self::Correlation => "launch response does not match an outstanding request",
            Self::Expired => "launch deadline expired or clock regressed",
            Self::Unavailable => "launch session unavailable",
            Self::Retired => "launch session permanently retired",
            Self::Entropy(_) => "launch incarnation entropy unavailable",
            // Guest/backend errors may contain input. Do not disclose them in
            // the public diagnostic; trusted diagnostics can inspect the value.
            Self::Execution(_) => "isolated computation failed",
        })
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(source) => Some(source),
            _ => None,
        }
    }
}

/// Exact assignment selected by the authority. `context_digest` commits to the
/// domain/manifest, claim, policy revisions, disclosure and execution limits.
/// The host must independently validate that context, not just its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub task: String,
    pub invocation: String,
    pub attempt: u64,
    pub generation: u64,
    pub package: String,
    pub action: String,
    pub input_digest: String,
    pub context_digest: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::resources::shared"
    )]
    pub resource_profile: Option<Arc<crate::resources::Profile>>,
    /// Exclusive deadline in the deployment's trusted clock domain.
    pub not_after: u64,
}
impl Binding {
    pub(crate) fn valid(&self) -> bool {
        label(&self.task)
            && label(&self.invocation)
            && label(&self.action)
            && self.attempt > 0
            && self.generation > 0
            && self.not_after > 0
            && valid_digest(&self.package)
            && valid_digest(&self.input_digest)
            && valid_digest(&self.context_digest)
            && self
                .resource_profile
                .as_ref()
                .is_none_or(|profile| profile.limits().is_ok())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub worker: String,
    pub deployment: String,
    pub incarnation: String,
    /// Never reused within an incarnation, including cancelled requests.
    pub sequence: u64,
    pub binding: Binding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub request: Request,
    pub input: String,
}

/// Private live-launch observation for the original task authority. Only this
/// module can bind a joined scope or its termination evidence to a consumed
/// request. The private inherited scope channel can carry this observation from
/// a host-selected trusted controller; serialized snapshot bytes alone cannot
/// construct it through a public task route.
pub struct ScopeEvent {
    request: Request,
    snapshot: String,
    closed: bool,
}
impl ScopeEvent {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn snapshot(&self) -> &str {
        &self.snapshot
    }
    pub fn closed(&self) -> bool {
        self.closed
    }
}

/// Trusted parent mediation bound to this exact consumed launch. Implementations
/// retain original provider reservations and recheck task authority across waits.
pub trait ImportHost: Send + Sync {
    fn call<'a>(
        &'a self,
        request: &'a Request,
        slot: &'a str,
        tool: &'a crate::typed::ToolRef,
        input: &'a [u8],
    ) -> crate::typed::HostFuture<'a>;
}

/// Fresh reply admission bound to the same consumed request as the import call.
/// Implementations retain original task/source/recipient guards and disclosure
/// charges through emission. This callback must not wait or defer emission.
pub trait ReplyImportHost: ImportHost {
    fn emit_reply(
        &self,
        request: &Request,
        slot: &str,
        tool: &crate::typed::ToolRef,
        input: &[u8],
        outcome: &lo_mcp_wit::CallOutcome,
        reply: &mut crate::typed::ReplyEmitter<'_>,
    ) -> Result<(), String>;
}

/// Trusted forwarding inside an already admitted remote recipient. This is not
/// task/source authorization: the authenticated remote response was released at
/// the authority's transport boundary. Recheck exact consumed-launch/import
/// correlation and local deadlines, then forward the validated payload once.
/// Do not construct a transferable authority permit from response bytes.
pub trait RelayImportHost: ImportHost {
    fn forward_reply(
        &self,
        request: &Request,
        slot: &str,
        tool: &crate::typed::ToolRef,
        input: &[u8],
        outcome: &lo_mcp_wit::CallOutcome,
        reply: &mut crate::typed::ReplyEmitter<'_>,
    ) -> Result<(), String>;
}

struct Pending {
    next: u64,
    clock: u64,
    requests: BTreeMap<u64, Binding>,
    retired: bool,
    live: usize,
    uncertain: bool,
}

/// One trusted live launcher, shared between delivery threads through `Arc`.
/// Creating another session creates another incarnation. Snapshot restoration
/// and process cloning are excluded by this profile's deployment contract.
pub struct Session {
    worker: String,
    deployment: String,
    incarnation: String,
    limit: usize,
    pending: Arc<Mutex<Pending>>,
}
impl Session {
    /// Generate a fresh 256-bit incarnation with OS entropy. The initial
    /// isolated-worker deployment profile supports Linux only.
    pub fn new(worker: &str, deployment: &str, limit: usize) -> Result<Self, Error> {
        if !label(worker) || !label(deployment) || !(1..=1024).contains(&limit) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            worker: worker.into(),
            deployment: deployment.into(),
            incarnation: incarnation()?,
            limit,
            pending: Arc::new(Mutex::new(Pending {
                next: 1,
                clock: 0,
                requests: BTreeMap::new(),
                retired: false,
                live: 0,
                uncertain: false,
            })),
        })
    }

    /// Register only an assignment obtained through the authenticated online
    /// admission exchange. Repeating this method is a new request, not a retry;
    /// transport retries retain the returned request verbatim.
    pub fn request(&self, binding: Binding) -> Result<Request, Error> {
        if !binding.valid() {
            return Err(Error::Invalid);
        }
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if pending.retired {
            return Err(Error::Retired);
        }
        if pending.requests.len() >= self.limit {
            return Err(Error::Capacity);
        }
        let sequence = pending.next;
        pending.next = sequence.checked_add(1).ok_or(Error::Capacity)?;
        pending.requests.insert(sequence, binding.clone());
        Ok(Request {
            worker: self.worker.clone(),
            deployment: self.deployment.clone(),
            incarnation: self.incarnation.clone(),
            sequence,
            binding,
        })
    }

    /// Atomically consume the exact outstanding request before any local launch.
    /// Authentication and fresh authority admission are external prerequisites.
    /// A consumed request stays consumed even if execution subsequently fails.
    /// `clock` must freshly read a local, trusted upper bound on authority time
    /// in seconds (including rounding and qualified skew). It must not perform
    /// network I/O or reenter this session. Unavailable clock bounds must fail.
    pub fn consume(
        &self,
        start: Start,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<Launch, Error> {
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if pending.retired {
            return Err(Error::Retired);
        }
        if !self.matches(&start.request)
            || pending.requests.get(&start.request.sequence) != Some(&start.request.binding)
            || start.input.len() > 8192
            || digest(start.input.as_bytes()) != start.request.binding.input_digest
        {
            return Err(Error::Correlation);
        }
        // Anchor before sampling: clock-read latency and subsequent scheduling
        // consume the remaining interval rather than extending it.
        let sampled_at = Instant::now();
        let now = clock()?;
        if now < pending.clock {
            return Err(Error::Expired);
        }
        pending.clock = now;
        if now >= start.request.binding.not_after {
            return Err(Error::Expired);
        }
        let deadline = sampled_at
            .checked_add(Duration::from_secs(start.request.binding.not_after - now))
            .ok_or(Error::Invalid)?;
        if Instant::now() >= deadline {
            return Err(Error::Expired);
        }
        pending.live = pending.live.checked_add(1).ok_or(Error::Capacity)?;
        pending.requests.remove(&start.request.sequence);
        Ok(Launch {
            start,
            deadline,
            clock: now,
            pending: Arc::clone(&self.pending),
            executing: false,
        })
    }

    /// Permanently close this incarnation and invalidate all pending responses.
    /// Return local quiescence evidence only after every consumed handle was
    /// discarded before execution or completed with local quiescence. Supervised
    /// execution can prove cleanup after an error; an unqualified backend error
    /// or panic leaves uncertainty and permanently prevents evidence.
    /// This never proves that a crashed or independently restored process stopped.
    pub fn retire(&self) -> Result<Option<Retired>, Error> {
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        pending.retired = true;
        pending.requests.clear();
        if pending.live != 0 || pending.uncertain {
            return Ok(None);
        }
        Ok(Some(Retired {
            worker: self.worker.clone(),
            deployment: self.deployment.clone(),
            incarnation: self.incarnation.clone(),
            through_sequence: pending.next - 1,
        }))
    }

    /// Cancel a local outstanding exchange. This neither withdraws the task nor
    /// proves termination, refunds a charge or cancels a provider operation.
    pub fn cancel(&self, request: &Request) -> Result<bool, Error> {
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if !self.matches(request) {
            return Err(Error::Correlation);
        }
        if pending.requests.get(&request.sequence) == Some(&request.binding) {
            pending.requests.remove(&request.sequence);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Irrevocably consume one pending request without closing this session.
    /// The same lock serializes discard with consume. Absence is not proof:
    /// another thread may already own an executable Launch.
    pub fn discard(&self, request: &Request) -> Result<Option<NotStarted>, Error> {
        let mut pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if !self.matches(request) {
            return Err(Error::Correlation);
        }
        if pending.requests.get(&request.sequence) != Some(&request.binding) {
            return Ok(None);
        }
        pending.requests.remove(&request.sequence);
        Ok(Some(NotStarted {
            request: request.clone(),
        }))
    }

    fn matches(&self, request: &Request) -> bool {
        request.worker == self.worker
            && request.deployment == self.deployment
            && request.incarnation == self.incarnation
    }
}

/// A non-cloneable, non-serializable consumed launch. No credentials cross the
/// private worker IPC boundary. Its output remains untrusted domain input.
pub struct Launch {
    start: Start,
    deadline: Instant,
    clock: u64,
    pending: Arc<Mutex<Pending>>,
    executing: bool,
}
impl Drop for Launch {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            // Poisoning or an impossible count must never mint quiescence.
            pending.uncertain |= self.executing || pending.live == 0;
            pending.live = pending.live.saturating_sub(1);
        }
    }
}
impl Launch {
    /// Consume the unique pre-execution handle. Ownership prevents execution
    /// racing this method; dropping self retires its local live-handle count.
    pub fn discard(self) -> Result<NotStarted, Error> {
        let pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
        if self.executing || pending.live == 0 {
            return Err(Error::Unavailable);
        }
        Ok(NotStarted {
            request: self.start.request.clone(),
        })
    }
    pub fn request(&self) -> &Request {
        &self.start.request
    }
    /// Admit the exact consumed Start to a separately governed external receiver.
    /// The callback must synchronously accept the bounded payload under current
    /// task/recipient admission; it must not queue a later, unguarded release.
    /// This method supplies no authority or containment. Once the callback is
    /// entered, success, failure and panic all retain session uncertainty: an
    /// external acknowledgement or result cannot prove local scope quiescence.
    pub fn deliver_external<T>(
        mut self,
        clock: impl FnOnce() -> Result<u64, Error>,
        emit: impl FnOnce(&Start) -> Result<T, String>,
    ) -> Result<T, Error> {
        let sampled_at = Instant::now();
        let now = clock()?;
        if now < self.clock || now >= self.start.request.binding.not_after {
            return Err(Error::Expired);
        }
        let fresh_deadline = sampled_at
            .checked_add(Duration::from_secs(
                self.start.request.binding.not_after - now,
            ))
            .ok_or(Error::Invalid)?;
        {
            let pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
            if pending.retired {
                return Err(Error::Retired);
            }
            if Instant::now() >= self.deadline.min(fresh_deadline) {
                return Err(Error::Expired);
            }
            self.executing = true;
        }
        emit(&self.start).map_err(Error::Execution)
    }
    /// Forward an already admitted remote response to this consumed launch.
    /// This path supplies no source/task authorization or portable permit.
    pub fn execute_typed_with_relay_host(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn RelayImportHost,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let mut once = Some(clock);
        let output = self.execute_inner(
            Worker::RelayHosted(package, &bound),
            || once.take().ok_or(Error::Unavailable)?(),
            None,
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    /// Retain original process-scope registration and closure for remote reply
    /// forwarding. The relay remains bound to this exact consumed launch.
    #[cfg(target_os = "linux")]
    pub fn execute_typed_with_relay_host_registered(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn RelayImportHost,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let output = self.execute_inner(
            Worker::RelayHosted(package, &bound),
            clock,
            Some(&mut observe),
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    /// Every host call receives correlation retained by this consumed launch;
    /// none of these fields is accepted from a guest frame.
    pub fn execute_typed_with_host(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn ImportHost,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let mut once = Some(clock);
        let output = self.execute_inner(
            Worker::Hosted(package, &bound),
            || once.take().ok_or(Error::Unavailable)?(),
            None,
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    #[cfg(target_os = "linux")]
    pub fn execute_typed_with_host_registered(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn ImportHost,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let output =
            self.execute_inner(Worker::Hosted(package, &bound), clock, Some(&mut observe))?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    /// Both import dispatch and reply admission receive the exact request
    /// retained by this consumed launch, never guest-supplied correlation.
    pub fn execute_typed_with_reply_host(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn ReplyImportHost,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let mut once = Some(clock);
        let output = self.execute_inner(
            Worker::ReplyHosted(package, &bound),
            || once.take().ok_or(Error::Unavailable)?(),
            None,
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    #[cfg(target_os = "linux")]
    pub fn execute_typed_with_reply_host_registered(
        self,
        package: &crate::typed::WorkerPackage,
        host: &dyn ReplyImportHost,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let bound = BoundHost {
            request: self.start.request.clone(),
            host,
        };
        let output = self.execute_inner(
            Worker::ReplyHosted(package, &bound),
            clock,
            Some(&mut observe),
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    /// Typed exports consume the same launch handle and original correlation.
    /// A returned tool outcome is not evidence of provider non-application.
    pub fn execute_typed(
        self,
        package: &crate::typed::WorkerPackage,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let mut once = Some(clock);
        let output = self.execute_inner(
            Worker::Typed(package),
            || once.take().ok_or(Error::Unavailable)?(),
            None,
        )?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }
    #[cfg(target_os = "linux")]
    pub fn execute_typed_registered(
        self,
        package: &crate::typed::WorkerPackage,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<lo_mcp_wit::CallOutcome, Error> {
        let output = self.execute_inner(Worker::Typed(package), clock, Some(&mut observe))?;
        lo_mcp_wit::CallOutcome::parse(output.as_bytes())
            .map_err(|_| Error::Execution("typed_output_contract".into()))
    }

    /// Recheck the locally installed package at use through `WorkerPackage`.
    /// Ownership is consumed on both success and failure. Queueing this handle
    /// cannot extend the remaining start window measured at response consumption.
    /// Fresh clock validation also covers suspend or forward clock correction.
    /// `clock` has the same local upper-bound contract as `Session::consume`.
    pub fn execute(
        self,
        package: &WorkerPackage,
        clock: impl FnOnce() -> Result<u64, Error>,
    ) -> Result<String, Error> {
        let mut once = Some(clock);
        self.execute_inner(
            Worker::Pure(package),
            || once.take().ok_or(Error::Unavailable)?(),
            None,
        )
    }

    /// Register the exact joined scope before release and retain closure before
    /// unlinking it. Callbacks must commit through the original task authority;
    /// uncertain writes must return an error, leaving the scope recoverable.
    #[cfg(target_os = "linux")]
    pub fn execute_registered(
        self,
        package: &WorkerPackage,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<String, Error> {
        self.execute_inner(Worker::Pure(package), clock, Some(&mut observe))
    }

    /// Execute installed native code only after retaining its exact joined scope.
    #[cfg(target_os = "linux")]
    pub fn execute_native_registered(
        self,
        package: &crate::native::WorkerPackage,
        clock: impl FnMut() -> Result<u64, Error>,
        mut observe: impl FnMut(ScopeEvent) -> Result<(), String>,
    ) -> Result<String, Error> {
        self.execute_inner(Worker::Native(package), clock, Some(&mut observe))
    }

    fn execute_inner(
        mut self,
        package: Worker<'_>,
        mut clock: impl FnMut() -> Result<u64, Error>,
        observe: Option<&mut dyn FnMut(ScopeEvent) -> Result<(), String>>,
    ) -> Result<String, Error> {
        let sampled_at = Instant::now();
        let now = clock()?;
        if now < self.clock || now >= self.start.request.binding.not_after {
            return Err(Error::Expired);
        }
        let fresh_deadline = sampled_at
            .checked_add(Duration::from_secs(
                self.start.request.binding.not_after - now,
            ))
            .ok_or(Error::Invalid)?;
        if Instant::now() >= self.deadline.min(fresh_deadline) {
            return Err(Error::Expired);
        }
        if package.pin() != self.start.request.binding.package
            || package.resource_profile() != self.start.request.binding.resource_profile.as_deref()
        {
            return Err(Error::Correlation);
        }
        {
            let pending = self.pending.lock().map_err(|_| Error::Unavailable)?;
            if pending.retired {
                return Err(Error::Retired);
            }
            if Instant::now() >= self.deadline.min(fresh_deadline) {
                return Err(Error::Expired);
            }
            // Retirement racing after this point observes a live execution and
            // cannot issue evidence until successful completion and Drop.
            self.executing = true;
        }
        let input = std::mem::take(&mut self.start.input);
        let outcome = if let Some(observe) = observe {
            let request = self.start.request.clone();
            let observer_delivered = std::cell::Cell::new(false);
            package.execute_registered(
                &self.start.request.binding.action,
                input,
                &mut |snapshot, closed| {
                    if !closed && Instant::now() >= self.deadline.min(fresh_deadline) {
                        return Err("registered_launch_expired".into());
                    }
                    // Only this wrapper knows whether persistence was attempted.
                    // Never infer that fact from a caller-supplied error string.
                    observer_delivered.set(true);
                    observe(ScopeEvent {
                        request: request.clone(),
                        snapshot: snapshot.into(),
                        closed,
                    })?;
                    if !closed {
                        // Sampling after persistence covers suspend and clock
                        // corrections during the registration callback. Anchor
                        // before sampling so clock-read latency cannot extend it.
                        let release_sampled = Instant::now();
                        let release_now = clock().map_err(|e| e.to_string())?;
                        if release_now < now || release_now >= request.binding.not_after {
                            return Err("registered_launch_expired".into());
                        }
                        let release_deadline = release_sampled
                            .checked_add(Duration::from_secs(
                                request.binding.not_after - release_now,
                            ))
                            .ok_or("registered_launch_deadline")?;
                        if Instant::now() >= self.deadline.min(fresh_deadline).min(release_deadline)
                        {
                            return Err("registered_launch_expired".into());
                        }
                        if self
                            .pending
                            .lock()
                            .map_err(|_| "launch_session_unavailable")?
                            .retired
                        {
                            return Err("registered_launch_retired".into());
                        }
                    }
                    Ok(())
                },
                &observer_delivered,
            )
        } else {
            package.execute_observed(&self.start.request.binding.action, input)
        };
        if outcome.quiescent {
            self.executing = false;
        }
        outcome.result.map_err(Error::Execution)
    }
}

struct BoundHost<'a, H: ?Sized> {
    request: Request,
    host: &'a H,
}
impl<H: ImportHost + ?Sized> crate::typed::Host for BoundHost<'_, H> {
    fn call<'a>(
        &'a self,
        slot: &'a str,
        tool: &'a crate::typed::ToolRef,
        input: &'a [u8],
    ) -> crate::typed::HostFuture<'a> {
        self.host.call(&self.request, slot, tool, input)
    }
}
impl<H: ReplyImportHost + ?Sized> crate::typed::ReplyHost for BoundHost<'_, H> {
    fn emit_reply(
        &self,
        slot: &str,
        tool: &crate::typed::ToolRef,
        input: &[u8],
        outcome: &lo_mcp_wit::CallOutcome,
        reply: &mut crate::typed::ReplyEmitter<'_>,
    ) -> Result<(), String> {
        self.host
            .emit_reply(&self.request, slot, tool, input, outcome, reply)
    }
}
impl<H: RelayImportHost + ?Sized> crate::typed::RelayHost for BoundHost<'_, H> {
    fn forward_reply(
        &self,
        slot: &str,
        tool: &crate::typed::ToolRef,
        input: &[u8],
        outcome: &lo_mcp_wit::CallOutcome,
        reply: &mut crate::typed::ReplyEmitter<'_>,
    ) -> Result<(), String> {
        self.host
            .forward_reply(&self.request, slot, tool, input, outcome, reply)
    }
}

// Keep backend selection closed: callers cannot supply a backend that claims
// process quiescence. Both protocols use the existing retained-scope transport.
enum Worker<'a> {
    #[cfg(target_os = "linux")]
    Native(&'a crate::native::WorkerPackage),
    Pure(&'a WorkerPackage),
    Typed(&'a crate::typed::WorkerPackage),
    Hosted(&'a crate::typed::WorkerPackage, &'a dyn crate::typed::Host),
    ReplyHosted(
        &'a crate::typed::WorkerPackage,
        &'a dyn crate::typed::ReplyHost,
    ),
    RelayHosted(
        &'a crate::typed::WorkerPackage,
        &'a dyn crate::typed::RelayHost,
    ),
}
impl Worker<'_> {
    fn resource_profile(&self) -> Option<&crate::resources::Profile> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(_) => None,
            Self::Pure(p) => p.resource_profile(),
            Self::Typed(p)
            | Self::Hosted(p, _)
            | Self::ReplyHosted(p, _)
            | Self::RelayHosted(p, _) => p.resource_profile(),
        }
    }
    fn pin(&self) -> &str {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(p) => p.pin(),
            Self::Pure(p) => p.pin(),
            Self::Typed(p)
            | Self::Hosted(p, _)
            | Self::ReplyHosted(p, _)
            | Self::RelayHosted(p, _) => p.pin(),
        }
    }
    fn execute_observed(&self, action: &str, input: String) -> crate::worker::Execution {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(_) => crate::worker::Execution {
                result: Err("native_registration_required".into()),
                quiescent: true,
            },
            Self::Pure(p) => p.execute_observed(action, input),
            Self::Typed(p) => p.execute_observed(action, input),
            Self::Hosted(p, host) => p.execute_host_observed(action, input, *host, None),
            Self::ReplyHosted(p, host) => p.execute_reply_host_observed(action, input, *host, None),
            Self::RelayHosted(p, host) => p.execute_relay_host_observed(action, input, *host, None),
        }
    }
    fn execute_registered(
        &self,
        action: &str,
        input: String,
        observe: &mut crate::worker::ScopeObserver<'_>,
        _observer_delivered: &std::cell::Cell<bool>,
    ) -> crate::worker::Execution {
        match self {
            #[cfg(target_os = "linux")]
            Self::Native(p) => p.execute_registered(action, input, observe, _observer_delivered),
            Self::Pure(p) => p.execute_registered(action, input, observe),
            Self::Typed(p) => p.execute_registered(action, input, observe),
            Self::Hosted(p, host) => p.execute_host_observed(action, input, *host, Some(observe)),
            Self::ReplyHosted(p, host) => {
                p.execute_reply_host_observed(action, input, *host, Some(observe))
            }
            Self::RelayHosted(p, host) => {
                p.execute_relay_host_observed(action, input, *host, Some(observe))
            }
        }
    }
}

/// Trusted local evidence, deliberately neither constructible nor serializable.
/// It covers the complete issued sequence prefix of a permanently closed live
/// incarnation. Transporting a statement about it needs separate authenticated
/// supervisor authority; ordinary worker JSON cannot recreate this value.
pub struct Retired {
    worker: String,
    deployment: String,
    incarnation: String,
    through_sequence: u64,
}

/// Exact local evidence minted only by consuming a launch capability. It is
/// neither constructible nor deserializable outside the launcher.
pub struct NotStarted {
    request: Request,
}
impl NotStarted {
    pub fn covers(&self, request: &Request) -> bool {
        self.request == *request
    }
}
impl Retired {
    pub fn covers(&self, request: &Request) -> bool {
        self.covers_identity(
            &request.worker,
            &request.deployment,
            &request.incarnation,
            request.sequence,
        )
    }
    /// Match a retained authority record without converting its domain binding.
    pub fn covers_identity(
        &self,
        worker: &str,
        deployment: &str,
        incarnation: &str,
        sequence: u64,
    ) -> bool {
        worker == self.worker
            && deployment == self.deployment
            && incarnation == self.incarnation
            && sequence > 0
            && sequence <= self.through_sequence
    }
    pub fn through_sequence(&self) -> u64 {
        self.through_sequence
    }
}

fn label(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

#[cfg(target_os = "linux")]
fn incarnation() -> Result<String, Error> {
    use std::io::Read;
    let mut bytes = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(Error::Entropy)?;
    Ok(digest(&bytes))
}

#[cfg(not(target_os = "linux"))]
fn incarnation() -> Result<String, Error> {
    Err(Error::Unavailable)
}
