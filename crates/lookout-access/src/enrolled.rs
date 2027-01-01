//! Original request authority joined to an actual native enrollment. Historical
//! witnesses cannot construct this owner or extend its original deadline.
use crate::{Error, Host, Lease, Result, data_policy::Binding};
use lo_control::journal::{
    AuthorityEvidence, EnrolledObservation, Publication, PublicationGuard, ResourceObservation,
};
use lo_pdp_sdk::ActivePolicyFence;
use lookout_auth::Session;
use lookout_native::iceberg_catalog::{SnapshotObserver, SnapshotPin};
use serde_json::Value;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::time::Instant;

pub struct EnrolledLease {
    host: Arc<Host>,
    session: Session,
    policy_version: String,
    deadline: u64,
    steady_deadline: Instant,
    data_policy: Binding,
    resource: ResourceObservation<'static>,
    request_evidence: Value,
    events: std::sync::OnceLock<crate::security_events::Watch>,
    snapshot: std::sync::OnceLock<SnapshotObserver>,
}

/// Borrowed final checks while the browser session and original source fences
/// are held. Stage bounded output, then call check immediately before emitting.
/// Neither callback nor this guard may reenter the fenced stores or close this
/// lifecycle; that would attempt to acquire locks already held by publication.
pub struct EnrolledGuard<'a> {
    owner: &'a EnrolledLease,
    business: &'a ActivePolicyFence,
    native: &'a PublicationGuard<'a>,
}
impl EnrolledGuard<'_> {
    fn check_host(&self) -> Result<()> {
        self.owner.check_context_without_session()?;
        self.business.check().map_err(|_| Error::Unavailable)?;
        self.owner.check_context_without_session()
    }
    pub fn check(&self) -> Result<()> {
        self.check_host()?;
        self.native.check().map_err(|_| Error::Denied)?;
        self.check_snapshot_and_host()
    }
    fn check_snapshot_and_host(&self) -> Result<()> {
        if let Some(observer) = self.owner.snapshot.get() {
            observer
                .current(self.owner.work_deadline())
                .map_err(|_| Error::Denied)?;
        }
        self.check_host()
    }
    /// Historical native/configuration/resource witness; not transferable authority.
    /// Retain the business compiler selection metadata separately alongside it.
    pub fn evidence(&self) -> Result<AuthorityEvidence> {
        self.check_host()?;
        // The maintained native evidence method freshly checks the original
        // participants before and after capture/encoding. Bracket it with our
        // independent host/business checks, without duplicating native scans.
        let evidence = self.native.evidence().map_err(|_| Error::Unavailable)?;
        self.check_snapshot_and_host()?;
        Ok(evidence)
    }
}

impl Lease {
    /// Consumes the original independently authorized request. The parent must
    /// be the host's actual enrolled source owner, never an analyst-supplied ID.
    /// Selection is mandatory before native binding; failed binding consumes
    /// this lease, so the caller cannot recover an ungoverned fallback.
    pub fn enroll(self, parent: Arc<EnrolledObservation<'static>>) -> Result<EnrolledLease> {
        self.check()?;
        let Binding::Bound {
            deadline: business_deadline,
            selection,
        } = &self.data_policy
        else {
            return Err(Error::Denied);
        };
        let request_evidence = self.evidence()?;
        let deadline = self
            .deadline
            .min(parent.not_after())
            .min(selection.valid_until());
        let now = self.host.now()?;
        if now >= deadline || parent.is_closed() {
            return Err(Error::Denied);
        }
        let steady_deadline =
            (*business_deadline).min(Instant::now() + Duration::from_secs(deadline - now));
        let resource =
            parent.bind_shared_resource(self.host.owners.server.clone(), self.authorization);
        let bound = EnrolledLease {
            host: self.host,
            session: self.session,
            policy_version: self.policy_version,
            deadline,
            steady_deadline,
            data_policy: self.data_policy,
            resource,
            request_evidence,
            events: std::sync::OnceLock::new(),
            snapshot: std::sync::OnceLock::new(),
        };
        bound.check_context()?;
        Ok(bound)
    }
}

struct Attempt<'a> {
    lease: &'a EnrolledLease,
    complete: bool,
}
impl Attempt<'_> {
    fn complete(mut self) {
        self.complete = true;
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.lease.close();
        }
    }
}
impl EnrolledLease {
    fn check_context_without_session(&self) -> Result<()> {
        if let Some(watch) = self.events.get() {
            watch.check()?;
        }
        self.host.snapshot(Some(&self.policy_version))?;
        let now = self.host.now()?;
        if now >= self.deadline
            || Instant::now() >= self.steady_deadline
            || self.resource.is_closed()
        {
            return Err(Error::Denied);
        }
        self.data_policy.check(now)
    }
    fn check_context(&self) -> Result<()> {
        self.host.current_session(&self.session)?;
        self.check_context_without_session()
    }
    /// Attach a watch captured before admission. It remains with actual delivery;
    /// callers cannot replace a revoked watch with a fresh one on this lease.
    pub fn watch_events(&self, watch: crate::security_events::Watch) -> Result<()> {
        self.events.set(watch).map_err(|_| Error::Denied)?;
        self.check_context()
    }
    /// Keep the original private catalog observer through delivery. If this
    /// request prepares another transaction it must qualify the same catalog
    /// and exact pin. A changed observer cannot replace the original owner.
    pub fn bind_snapshot(&self, observer: SnapshotObserver) -> Result<()> {
        let original = self.snapshot.get_or_init(|| observer.clone());
        if !original.observes_same_pin(&observer) {
            self.close();
            return Err(Error::Denied);
        }
        self.check_context().inspect_err(|_| self.close())
    }
    pub fn snapshot_pin(&self) -> Option<&SnapshotPin> {
        self.snapshot.get().map(SnapshotObserver::pin)
    }
    /// Local supervision only. Actual publication still uses all native fences.
    pub fn check_local(&self) -> Result<()> {
        self.check_context()
    }
    pub fn watches_events(&self) -> bool {
        self.events.get().is_some()
    }
    fn with_event_guard<T>(&self, output: impl FnOnce() -> Result<T>) -> Result<T> {
        match self.events.get() {
            Some(watch) => watch.with_current(output),
            None => output(),
        }
    }
    /// Historical exact-request metadata. Use guard.evidence for fresh source
    /// witnesses; neither record can be deserialized into a live lifecycle.
    pub fn request_evidence(&self) -> &Value {
        &self.request_evidence
    }
    pub fn valid_until(&self) -> u64 {
        self.deadline
    }
    /// The original immutable selection for lowering this request's SQL. This
    /// is not permission to execute; publication still requires this lifecycle.
    pub fn data_selection(&self) -> Result<Arc<lo_pdp_sdk::PreparedCompilation>> {
        self.check_context()?;
        match &self.data_policy {
            Binding::Bound { selection, .. } => Ok(selection.clone()),
            _ => Err(Error::Denied),
        }
    }
    /// Original monotonic ceiling; inspecting it never renews the request.
    pub fn work_deadline(&self) -> Instant {
        self.steady_deadline
    }
    pub fn close(&self) {
        self.resource.close();
        if let Some(snapshot) = self.snapshot.get() {
            snapshot.close();
        }
    }
    pub fn is_closed(&self) -> bool {
        self.resource.is_closed()
    }

    /// Business source first, then the original resource/configuration/native
    /// owners. All owners must remain independent: never reenter the business
    /// store from the configuration provider or native participant callbacks.
    /// The callback performs bounded synchronous output, never returns unstarted
    /// async work. Failure or dropping this future, even unpolled, closes this
    /// child permanently. Sibling queries and the parent enrollment remain live.
    pub fn publish<T>(
        &self,
        publish: impl FnOnce(&EnrolledGuard<'_>) -> Result<T>,
    ) -> impl Future<Output = Result<T>> {
        self.with_output_guard(|guard| {
            guard.check()?;
            publish(guard)
        })
    }

    /// Capture the original authority under the publication fences. The evidence
    /// method checks the native participants around capture and the pinned
    /// catalog before returning the witness.
    pub fn authority_evidence(&self) -> impl Future<Output = Result<AuthorityEvidence>> {
        self.with_output_guard(|guard| guard.evidence())
    }

    /// Each caller must perform its final check inside the callback, immediately
    /// before the socket poll, publication, or evidence capture it guards.
    pub(super) fn with_output_guard<T>(
        &self,
        publish: impl FnOnce(&EnrolledGuard<'_>) -> Result<T>,
    ) -> impl Future<Output = Result<T>> {
        let attempt = Attempt {
            lease: self,
            complete: false,
        };
        async move {
            let result = tokio::time::timeout_at(self.steady_deadline, async {
                self.check_context()?;
                let Binding::Bound { selection, .. } = &self.data_policy else {
                    return Err(Error::Denied);
                };
                let business = selection
                    .fence(self.steady_deadline)
                    .await
                    .inspect_err(|cause| {
                        if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
                            eprintln!("Lookout original business fence refused: {}", cause.code());
                        }
                    })
                    .map_err(|_| Error::Unavailable)?;
                self.check_context()?;
                let result = self
                    .resource
                    .publish_guarded(
                        |_, _| {
                            self.check_context()?;
                            business.check()?;
                            Ok(())
                        },
                        |native| {
                            self.with_event_guard(|| {
                                let _active = self.host.live()?;
                                self.host
                                    .owners
                                    .auth
                                    .with_session(&self.session, || {
                                        let guard = EnrolledGuard {
                                            owner: self,
                                            business: &business,
                                            native,
                                        };
                                        guard.check_host()?;
                                        publish(&guard)
                                    })
                                    .map_err(|_| Error::Denied)
                                    .and_then(|value| value)
                            })
                        },
                    )
                    .await;
                match result {
                    Publication::Withheld(_) => {
                        if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
                            eprintln!("Lookout original native participant withheld publication");
                        }
                        Err(Error::Denied)
                    }
                    Publication::Attempted(value) => value,
                }
            })
            .await
            .map_err(|_| Error::Denied)?;
            if result.is_ok() {
                attempt.complete();
            }
            result
        }
    }
}
