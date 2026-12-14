//! Durable native launch delivery, independent of task admission and transport.
//!
//! Hosts authenticate the coordinator and bind its approved package/context before
//! Prepare/Execute. Receipts are correlation, not self-authenticating evidence.
//! One process owns this journal. A lost reply never permits another launch.
use crate::{
    digest,
    launch::{self, Binding, Request, Session, Start},
    native::WorkerPackage,
    retained_files::Directory,
    supervisor::Recovery,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod control;
pub(crate) mod diagnostics;
pub use control::{Authority, InventoryEntry, InventoryPage, Reader};
pub use diagnostics::{Log, LogPage, MAX_DIAGNOSTICS, MAX_DIAGNOSTIC_PAGE};

const MAX_EVENTS: usize = 16;
const MAX_RECORD: u64 = 262144;
type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Prepared,
    LaunchIntent,
    ScopeRegistered,
    ScopeClosed,
    OutcomeRecorded,
    Cleaned,
    CleanupFailed,
    RecoveryFailed,
    Completed,
    Failed,
    Recovered,
    Abandoned,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub sequence: u64,
    pub observed_at: u64,
    pub phase: Phase,
    pub code: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub format: u8,
    pub request: Request,
    pub phase: Phase,
    pub snapshot: Option<String>,
    pub closed: bool,
    pub cleaned: bool,
    pub never_started: bool,
    pub result: Option<std::result::Result<String, String>>,
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<Log>,
}
impl Receipt {
    /// Check wire structure and monotonic extension of already retained evidence.
    /// The caller must independently authenticate the agent and its current admission.
    pub fn validate(&self, request: &Request, previous: Option<&Self>) -> Result<()> {
        crate::promise::bind(request)?;
        if let Some(log) = &self.diagnostics {
            log.validate(previous.and_then(|old| old.diagnostics.as_ref()))?;
        } else if previous.is_some_and(|old| old.diagnostics.is_some()) {
            return Err("native_diagnostics_regression".into());
        }
        if self.format != 1
            || &self.request != request
            || self.events.is_empty()
            || self.events.len() > MAX_EVENTS
            || self.events.last().is_none_or(|e| e.phase != self.phase)
            || self
                .events
                .first()
                .is_none_or(|e| e.phase != Phase::Prepared)
            || self.events.iter().enumerate().any(|(i, e)| {
                e.sequence != i as u64 + 1 || e.code.as_ref().is_some_and(|c| c.len() > 1024)
            })
            || self
                .snapshot
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 8192)
            || (self.closed && self.snapshot.is_none())
            || (self.cleaned && !self.closed && !self.never_started)
            || (self.never_started && (self.snapshot.is_some() || !self.cleaned))
            || self.result.as_ref().is_some_and(|r| match r {
                Ok(v) => v.len() > 4096 || !self.closed,
                Err(e) => e.len() > 1024,
            })
        {
            return Err("native_journal_receipt_contract".into());
        }
        let has = |phase| self.events.iter().any(|e| e.phase == phase);
        if self.snapshot.is_some() != has(Phase::ScopeRegistered)
            || self.closed != has(Phase::ScopeClosed)
            || self.cleaned != (has(Phase::Cleaned) || has(Phase::Recovered) || self.never_started)
            || (self.never_started && !matches!(self.phase, Phase::Abandoned | Phase::Failed))
            || (self.phase == Phase::Completed && !matches!(&self.result, Some(Ok(_))))
            || (self.result.as_ref().is_some_and(|r| r.is_ok())
                && !matches!(
                    self.phase,
                    Phase::Completed
                        | Phase::Recovered
                        | Phase::RecoveryFailed
                        | Phase::OutcomeRecorded
                        | Phase::Cleaned
                        | Phase::CleanupFailed
                ))
            || (matches!(self.phase, Phase::Failed | Phase::Abandoned)
                && !matches!(&self.result, Some(Err(_))))
        {
            return Err("native_journal_receipt_history".into());
        }
        for pair in self.events.windows(2) {
            let valid = matches!(
                (pair[0].phase, pair[1].phase),
                (Phase::Prepared, Phase::LaunchIntent | Phase::Abandoned)
                    | (Phase::LaunchIntent, Phase::ScopeRegistered | Phase::Failed)
                    | (Phase::ScopeRegistered, Phase::ScopeClosed | Phase::Failed)
                    | (
                        Phase::ScopeClosed,
                        Phase::OutcomeRecorded
                            | Phase::Cleaned
                            | Phase::CleanupFailed
                            | Phase::Failed
                            | Phase::Completed
                            | Phase::Recovered
                    )
                    | (
                        Phase::OutcomeRecorded,
                        Phase::Cleaned | Phase::CleanupFailed | Phase::Recovered
                    )
                    | (Phase::Cleaned, Phase::Completed | Phase::Failed)
                    | (Phase::Failed, Phase::ScopeClosed | Phase::Recovered)
                    | (
                        Phase::CleanupFailed,
                        Phase::Completed | Phase::Failed | Phase::Recovered
                    )
                    | (Phase::Completed, Phase::Recovered)
            );
            let recovery = matches!(pair[1].phase, Phase::RecoveryFailed)
                && matches!(
                    pair[0].phase,
                    Phase::LaunchIntent
                        | Phase::ScopeRegistered
                        | Phase::ScopeClosed
                        | Phase::OutcomeRecorded
                        | Phase::CleanupFailed
                        | Phase::Completed
                        | Phase::Failed
                );
            let recovered = pair[0].phase == Phase::RecoveryFailed
                && matches!(pair[1].phase, Phase::ScopeClosed | Phase::Recovered);
            if !valid && !recovery && !recovered {
                return Err("native_journal_event_transition".into());
            }
        }
        if let Some(old) = previous {
            if self.request != old.request
                || !self.events.starts_with(&old.events)
                || old
                    .snapshot
                    .as_ref()
                    .is_some_and(|s| self.snapshot.as_ref() != Some(s))
                || (old.closed && !self.closed)
                || (old.cleaned && !self.cleaned)
                || (old.never_started && !self.never_started)
                || old
                    .result
                    .as_ref()
                    .is_some_and(|r| self.result.as_ref() != Some(r))
            {
                return Err("native_journal_receipt_regression".into());
            }
        }
        Ok(())
    }
    fn event(&mut self, phase: Phase, code: Option<String>) -> Result<()> {
        if self.events.len() >= MAX_EVENTS {
            return Err("native_journal_event_capacity".into());
        }
        self.phase = phase;
        self.events.push(Event {
            sequence: self.events.len() as u64 + 1,
            observed_at: now().map_err(|e| e.to_string())?,
            phase,
            code,
        });
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    request: Request,
    input: String,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    format: u8,
    worker: String,
    deployment: String,
    limit: usize,
}

pub struct Journal {
    directory: Directory,
    _owner: Directory,
    identity: Identity,
    sessions: BTreeMap<String, Session>,
    poisoned: bool,
}
impl Journal {
    /// The operator provisions this dedicated directory and its disk/inode quota.
    /// Identities, including incomplete reservations, are never forgotten.
    /// Explicit archival compacts terminal records without reopening admission.
    pub fn open(root: &Path, worker: &str, deployment: &str, limit: usize) -> Result<Self> {
        if limit == 0 || limit > 4096 || !label(worker) || !label(deployment) {
            return Err("native_journal_configuration".into());
        }
        let directory = Directory::open(root)?;
        let owner = directory.lock(true)?;
        let identity = Identity {
            format: 1,
            worker: worker.into(),
            deployment: deployment.into(),
            limit,
        };
        if directory.is_empty()? {
            directory.write_new("identity.json", &encode(&identity)?)?;
        }
        let retained: Identity = decode(&directory.read("identity.json", 4096)?)?;
        if identity != retained {
            return Err("native_journal_identity".into());
        }
        control::keys(&directory)?;
        Ok(Self {
            directory,
            _owner: owner,
            identity,
            sessions: BTreeMap::new(),
            poisoned: false,
        })
    }
    fn live(&self) -> Result<()> {
        if self.poisoned {
            Err("native_journal_poisoned".into())
        } else {
            Ok(())
        }
    }
    fn directory_for(&self, request: &Request) -> Result<Directory> {
        self.live()?;
        if request.worker != self.identity.worker || request.deployment != self.identity.deployment
        {
            return Err("native_journal_identity".into());
        }
        self.directory.child(&key(&request.binding)?)
    }
    pub fn input(&self, request: &Request) -> Result<String> {
        let directory = self.directory_for(request)?;
        let assignment: Assignment = decode(&directory.read("assignment.json", 16384)?)?;
        if assignment.request != *request
            || digest(assignment.input.as_bytes()) != request.binding.input_digest
        {
            return Err("native_journal_assignment".into());
        }
        Ok(assignment.input)
    }
    pub fn status(&self, request: &Request) -> Result<Receipt> {
        self.live()?;
        self.reader()?.status(request)
    }
    pub fn reader(&self) -> Result<Reader> {
        self.live()?;
        Ok(Reader {
            directory: self.directory.child(".")?,
            identity: Identity {
                format: self.identity.format,
                worker: self.identity.worker.clone(),
                deployment: self.identity.deployment.clone(),
                limit: self.identity.limit,
            },
        })
    }
    fn persist(&mut self, receipt: &Receipt) -> Result<()> {
        self.live()?;
        receipt.validate(&receipt.request, None)?;
        let directory = self.directory_for(&receipt.request)?;
        self.poisoned = true;
        directory.write_atomic_new(
            &format!("{:04}.json", receipt.events.len() - 1),
            &encode(receipt)?,
        )?;
        self.poisoned = false;
        Ok(())
    }
    pub fn prepare(&mut self, binding: Binding, input: String) -> Result<Receipt> {
        self.live()?;
        if input.len() > 8192 || digest(input.as_bytes()) != binding.input_digest {
            return Err("native_journal_input".into());
        }
        let key = key(&binding)?;
        if let Some(directory) = self.directory.optional_child(&key)? {
            if let Some(bytes) = directory.read_optional("archive.json", MAX_RECORD)? {
                let receipt: Receipt = decode(&bytes)?;
                receipt.validate(&receipt.request, None)?;
                let mut original = receipt.request.binding.clone();
                original.not_after = binding.not_after;
                if original != binding {
                    return Err("native_journal_prepare_conflict".into());
                }
                return self.status(&receipt.request);
            }
            let assignment: Assignment = decode(&directory.read("assignment.json", 16384)?)?;
            let mut original = assignment.request.binding.clone();
            original.not_after = binding.not_after;
            if original != binding || assignment.input != input {
                return Err("native_journal_prepare_conflict".into());
            }
            return self.status(&assignment.request);
        }
        let keys = control::keys(&self.directory)?;
        if keys.len() >= control::MAX_RETAINED {
            return Err("native_journal_retained_capacity".into());
        }
        let mut active = 0;
        for key in keys {
            let directory = self.directory.child(&key)?;
            match directory.read_optional("archive.json", MAX_RECORD)? {
                Some(bytes) => {
                    let receipt: Receipt = decode(&bytes)?;
                    control::validate_archive(&receipt)?;
                    if key != self::key(&receipt.request.binding)? {
                        return Err("native_journal_archive_binding".into());
                    }
                }
                None => active += 1,
            }
        }
        if active >= self.identity.limit {
            return Err("native_journal_capacity".into());
        }
        let session = Session::new(&self.identity.worker, &self.identity.deployment, 1)
            .map_err(|e| e.to_string())?;
        let request = session.request(binding).map_err(|e| e.to_string())?;
        crate::promise::bind(&request)?;
        let mut receipt = Receipt {
            format: 1,
            request: request.clone(),
            phase: Phase::Prepared,
            snapshot: None,
            closed: false,
            cleaned: false,
            never_started: false,
            result: None,
            events: Vec::new(),
            diagnostics: None,
        };
        receipt.event(Phase::Prepared, None)?;
        self.poisoned = true;
        let directory = self.directory.create(&key)?;
        directory.write_new("assignment.json", &encode(&Assignment { request, input })?)?;
        directory.write_new("0000.json", &encode(&receipt)?)?;
        self.poisoned = false;
        self.sessions.insert(key, session);
        Ok(receipt)
    }
    /// Persist launch intent before consuming the sole native process invocation.
    /// Observer delivery is diagnostic: transport loss must not undo local evidence.
    /// The host callback must be bounded and must not panic.
    pub fn execute(
        &mut self,
        request: &Request,
        package: &WorkerPackage,
        root: &Path,
        mut observe: impl FnMut(&Receipt),
    ) -> Result<Receipt> {
        let mut receipt = self.status(request)?;
        if receipt.phase != Phase::Prepared {
            return Ok(receipt);
        }
        if request.binding.package != package.pin() {
            return Err("native_journal_package".into());
        }
        let key = key(&request.binding)?;
        let session = self
            .sessions
            .remove(&key)
            .ok_or("native_journal_prepared_incarnation_lost")?;
        let launch = match session.consume(
            Start {
                request: request.clone(),
                input: self.input(request)?,
            },
            now,
        ) {
            Ok(launch) => launch,
            Err(error) => {
                let retired = session
                    .retire()
                    .map_err(|e| e.to_string())?
                    .ok_or("native_journal_retirement_unconfirmed")?;
                if !retired.covers(request) {
                    return Err("native_journal_retirement_binding".into());
                }
                receipt.never_started = true;
                receipt.cleaned = true;
                receipt.result = Some(Err(error.to_string()));
                receipt.event(Phase::Abandoned, Some("launch_refused".into()))?;
                self.persist(&receipt)?;
                observe(&receipt);
                return Ok(receipt);
            }
        };
        receipt.event(Phase::LaunchIntent, None)?;
        self.persist(&receipt)?;
        observe(&receipt);
        let capture = std::sync::Arc::new(std::sync::Mutex::new(diagnostics::Capture::create(
            &self.directory_for(request)?,
        )?));
        let retained_package = package.retain_closed_scope(capture.clone());
        let result = launch.execute_native_registered(&retained_package, now, |event| {
            if event.request() != request {
                return Err("native_journal_event_binding".into());
            }
            if event.closed() {
                if receipt.snapshot.as_deref() != Some(event.snapshot()) {
                    return Err("native_journal_scope_changed".into());
                }
                Recovery::validate_closed_snapshot(root, event.snapshot())?;
                receipt.closed = true;
                receipt.event(Phase::ScopeClosed, None)?;
            } else {
                if receipt.snapshot.is_some() {
                    return Err("native_journal_duplicate_scope".into());
                }
                Recovery::validate_snapshot(root, event.snapshot())?;
                receipt.snapshot = Some(event.snapshot().into());
                receipt.event(Phase::ScopeRegistered, None)?;
            }
            self.persist(&receipt)?;
            observe(&receipt);
            Ok(())
        });
        self.live()?;
        capture
            .lock()
            .map_err(|_| "native_diagnostics_poisoned")?
            .seal(false, Some("native_execution_interrupted"))?;
        receipt.diagnostics = diagnostics::read(&self.directory_for(request)?)?;
        receipt.result = Some(match result {
            Ok(output) if receipt.closed => Ok(output),
            Ok(_) => Err("native_closure_unconfirmed".into()),
            Err(launch::Error::Execution(detail)) => Err(diagnostic(&detail)),
            Err(error) => Err(error.to_string()),
        });
        if receipt.closed {
            receipt.event(Phase::OutcomeRecorded, None)?;
            self.persist(&receipt)?;
            observe(&receipt);
        }
        if let Some(snapshot) = &receipt.snapshot {
            if receipt.closed {
                match Recovery::cleanup_closed(root, snapshot, Duration::from_secs(2)) {
                    Ok(()) => {
                        receipt.cleaned = true;
                        receipt.event(Phase::Cleaned, None)?;
                    }
                    Err(error) => {
                        receipt.event(Phase::CleanupFailed, Some(diagnostic(&error)))?;
                    }
                }
                self.persist(&receipt)?;
                observe(&receipt);
            }
        } else if let Some(retired) = session.retire().map_err(|e| e.to_string())? {
            if retired.covers(request) {
                receipt.never_started = true;
                receipt.cleaned = true;
            }
        }
        let phase = if receipt.result.as_ref().is_some_and(|r| r.is_ok()) {
            Phase::Completed
        } else {
            Phase::Failed
        };
        receipt.event(
            phase,
            receipt
                .result
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .cloned(),
        )?;
        self.persist(&receipt)?;
        observe(&receipt);
        Ok(receipt)
    }
    /// Permanently refuse a prepared request before any launch intent. The code
    /// is a bounded host diagnostic, not arbitrary guest output.
    pub fn reject_prepared(
        &mut self,
        request: &Request,
        code: &str,
        mut observe: impl FnMut(&Receipt) -> Result<()>,
    ) -> Result<Receipt> {
        if code.is_empty() || code.len() > 1024 {
            return Err("native_journal_diagnostic_limit".into());
        }
        let mut receipt = self.status(request)?;
        if receipt.phase != Phase::Prepared {
            return Err("native_journal_not_prepared".into());
        }
        if let Some(session) = self.sessions.remove(&key(&request.binding)?) {
            let retired = session
                .retire()
                .map_err(|e| e.to_string())?
                .ok_or("native_journal_retirement_unconfirmed")?;
            if !retired.covers(request) {
                return Err("native_journal_retirement_binding".into());
            }
        }
        receipt.never_started = true;
        receipt.cleaned = true;
        receipt.result = Some(Err(code.into()));
        receipt.event(Phase::Abandoned, Some(code.into()))?;
        self.persist(&receipt)?;
        observe(&receipt)?;
        Ok(receipt)
    }
    /// Recover only the exact original scope. A prepared-only record can be
    /// abandoned because no launch intent was ever committed. Intent without a
    /// registered scope remains uncertain, including after process restart.
    pub fn recover(
        &mut self,
        request: &Request,
        root: &Path,
        mut observe: impl FnMut(&Receipt) -> Result<()>,
    ) -> Result<Receipt> {
        let mut receipt = self.status(request)?;
        if receipt.cleaned {
            return Ok(receipt);
        }
        if receipt.phase == Phase::Prepared {
            return self.reject_prepared(request, "prepared_abandoned", observe);
        }
        let recovered = (|| -> Result<()> {
            let snapshot = receipt
                .snapshot
                .clone()
                .ok_or("native_journal_recovery_required")?;
            if !receipt.closed {
                let mut recovery = Recovery::open(root, &snapshot)?;
                let proof = recovery.terminate(Duration::from_secs(2))?;
                if proof.snapshot() != Some(snapshot.as_str()) {
                    return Err("native_journal_termination_binding".into());
                }
                receipt.closed = true;
                receipt.event(Phase::ScopeClosed, Some("recovery_terminated".into()))?;
                self.persist(&receipt)?;
                // A disconnected coordinator must not interrupt physical cleanup.
                let _ = observe(&receipt);
                recovery.remove_closed()?;
            } else {
                Recovery::cleanup_closed(root, &snapshot, Duration::from_secs(2))?;
            }
            Ok(())
        })();
        if let Err(error) = recovered {
            // Retain the first failure in each recovery phase; repeated polling
            // must leave capacity for eventual closure and cleanup evidence.
            if !self.poisoned && receipt.phase != Phase::RecoveryFailed {
                receipt.event(Phase::RecoveryFailed, Some(diagnostic(&error)))?;
                self.persist(&receipt)?;
                let _ = observe(&receipt);
            }
            return Err(error);
        }
        receipt.diagnostics = diagnostics::interrupted(&self.directory_for(request)?)?;
        receipt.cleaned = true;
        receipt.event(Phase::Recovered, None)?;
        self.persist(&receipt)?;
        let _ = observe(&receipt);
        Ok(receipt)
    }
}
fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
fn key(binding: &Binding) -> Result<String> {
    let mut binding = binding.clone();
    binding.not_after = 1;
    Ok(digest(&encode(&binding)?))
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    if b.len() as u64 > MAX_RECORD {
        return Err("native_journal_record_capacity".into());
    }
    Ok(b)
}
fn decode<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|e| e.to_string())
}
fn now() -> std::result::Result<u64, launch::Error> {
    launch::time_upper_bound(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| launch::Error::Invalid)?,
        Duration::ZERO,
    )
}

fn diagnostic(detail: &str) -> String {
    let mut end = detail.len().min(1024);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].to_owned()
}
