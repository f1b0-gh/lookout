//! Actual native participant under its original controller journal. Local writer
//! exclusion is not distributed fencing against unrelated administrators.
mod worker;
use super::{
    ExpectedAdoption, IcebergSource, ProcessObserver, QueryTarget, TableObservation,
    source::Source as NativeSource,
};
use lo_control::{
    Operation,
    cas::{Error, Terminal, Ticket},
    journal::{Binding, ManagedJournal},
    participants::{
        Adoption, ExpectedAdoption as RequiredAdoption, ParticipantState, Requirement, Source,
        SourceFence, Work,
    },
};
use lo_pdp_sdk::ExecutionTarget;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio_postgres::Config;

pub struct ClickHouseParticipant {
    journal: Arc<Mutex<ManagedJournal>>,
    operation: Operation,
    ticket: Ticket,
    worker: worker::Worker,
    target: ExecutionTarget,
    state_digest: [u8; 32],
    terminal_digest: [u8; 32],
    query_target: QueryTarget,
    qualification: Option<crate::control_plan::qualification::Verified>,
}
fn terminal(journal: &ManagedJournal, ticket: &Ticket) -> Result<[u8; 32], Error> {
    match journal.settled_receipt(ticket)? {
        (Terminal::Applied, evidence) if evidence != [0; 32] => Ok(evidence),
        _ => Err("Original native terminal evidence is unavailable".into()),
    }
}
impl ClickHouseParticipant {
    /// Bounded synchronous setup; async hosts should use a blocking worker.
    /// All local configuration writers must share this original journal owner.
    #[allow(clippy::too_many_arguments)] // Explicit independent original bindings.
    pub fn connect(
        config: Config,
        expected: &ExpectedAdoption<'_>,
        table: TableObservation,
        process: ProcessObserver,
        journal: Arc<Mutex<ManagedJournal>>,
        operation: Operation,
        binding: &Binding,
    ) -> Result<Self, Error> {
        Self::connect_source(
            config,
            expected,
            NativeSource::Table(Box::new(table)),
            process,
            journal,
            operation,
            binding,
        )
    }

    /// Cold deployment enrollment. Request execution still needs its separately
    /// installed and verified private snapshot pin; enrollment does not supply it.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_iceberg(
        config: Config,
        expected: &ExpectedAdoption<'_>,
        source: IcebergSource,
        process: ProcessObserver,
        journal: Arc<Mutex<ManagedJournal>>,
        operation: Operation,
        binding: &Binding,
    ) -> Result<Self, Error> {
        Self::connect_source(
            config,
            expected,
            NativeSource::Iceberg(Box::new(source)),
            process,
            journal,
            operation,
            binding,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn connect_source(
        config: Config,
        expected: &ExpectedAdoption<'_>,
        source: NativeSource,
        process: ProcessObserver,
        journal: Arc<Mutex<ManagedJournal>>,
        operation: Operation,
        binding: &Binding,
    ) -> Result<Self, Error> {
        let guard = journal
            .try_lock()
            .map_err(|_| "Native controller is busy or unavailable")?;
        let ticket = guard.ticket(&operation, binding)?;
        let terminal_digest = terminal(&guard, &ticket)?;
        let query_process = process.clone();
        let query_source = source.clone();
        let (worker, initial) = worker::Worker::connect(config, expected, source, process)?;
        if initial.terminal_digest(&operation)? != terminal_digest {
            return Err("Native evidence differs from the original journal terminal".into());
        }
        let target = initial.target(&operation)?;
        target.validate()?;
        let state_digest = initial.profile_digest()?;
        let query_target =
            QueryTarget::new(initial, query_source, query_process, operation.clone())?;
        drop(guard);
        Ok(Self {
            journal,
            operation,
            ticket,
            worker,
            target,
            state_digest,
            terminal_digest,
            query_target,
            qualification: None,
        })
    }
    fn adoption(&self, state_digest: [u8; 32]) -> RequiredAdoption {
        RequiredAdoption {
            operation: self.operation.id().to_owned(),
            direction: self.operation.direction(),
            revision: self.ticket.revision(),
            state_digest,
        }
    }
    pub fn requirement(&self, id: &str) -> Requirement {
        Requirement {
            id: id.to_owned(),
            target: self.target.clone(),
            adoption: self.adoption(self.state_digest),
        }
    }
    /// Retain the checked native binding for request-transaction verification.
    /// This descriptor cannot grant permission or replace the enrolled owner.
    pub fn query_target(&self) -> QueryTarget {
        self.query_target.clone()
    }

    pub fn qualification_candidate(
        &self,
    ) -> Result<crate::control_plan::qualification::Candidate, Error> {
        crate::control_plan::qualification::Candidate::participant(
            "sqlcoord-clickhouse-participant-v1",
            &self.target,
            include_bytes!("participant.rs"),
        )
    }

    /// Qualification is installed once on this actual observer before enrollment.
    pub fn with_qualification(
        mut self,
        artifact: &crate::control_plan::qualification::Artifact,
    ) -> Result<Self, Error> {
        if self.qualification.is_some() {
            return Err("participant qualification is already enrolled".into());
        }
        self.qualification = Some(self.qualification_candidate()?.verify(artifact)?);
        Ok(self)
    }
}
struct Fence<'a> {
    source: &'a ClickHouseParticipant,
    journal: MutexGuard<'a, ManagedJournal>,
}
impl Source for ClickHouseParticipant {
    fn capabilities(&self) -> Result<lo_control::capabilities::Profile, Error> {
        self.qualification
            .as_ref()
            .map(|verified| verified.profile().clone())
            .ok_or_else(|| {
                "participant requires a pinned qualification artifact before release".into()
            })
    }
    fn fence(&self) -> Result<Box<dyn SourceFence + '_>, Error> {
        Ok(Box::new(Fence {
            source: self,
            journal: self
                .journal
                .try_lock()
                .map_err(|_| "Native controller is busy or unavailable")?,
        }))
    }
}
impl SourceFence for Fence<'_> {
    fn current(&self) -> Result<ParticipantState, Error> {
        if terminal(&self.journal, &self.source.ticket)? != self.source.terminal_digest {
            return Err("Original native journal changed".into());
        }
        let current = self.source.worker.current()?;
        let evidence_digest = current.terminal_digest(&self.source.operation)?;
        if evidence_digest != self.source.terminal_digest {
            return Err("Current native evidence differs from original adoption".into());
        }
        let active_digest = current.profile_digest()?;
        Ok(ParticipantState {
            target: current.target(&self.source.operation)?,
            adoption: Adoption::Applied {
                binding: self.source.adoption(active_digest),
                evidence_digest,
            },
            active_revision: self.journal.revision()?,
            active_digest,
            work: Work::Settled,
        })
    }
}
