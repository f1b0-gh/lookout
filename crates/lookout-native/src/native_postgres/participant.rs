//! Native policy participant for the qualified raw-SQL/atomic-marker profile.
//! Every local configuration writer must share this actual ManagedJournal owner.
//! Its lock does not exclude external administrators or fence a remote server.
mod worker;
use super::ExpectedAdoption;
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

/// A live source owner, never deserialized from a receipt. The dedicated bounded
/// observer fails permanently on native I/O/profile failure. Rebuilding a source
/// requires a new enrollment; this object supplies no read authorization.
pub struct PostgresParticipant {
    journal: Arc<Mutex<ManagedJournal>>,
    operation: Operation,
    ticket: Ticket,
    worker: worker::Worker,
    target: ExecutionTarget,
    state_digest: [u8; 32],
    terminal_digest: [u8; 32],
    qualification: Option<crate::control_plan::qualification::Verified>,
}

impl PostgresParticipant {
    /// Synchronous bounded setup; async hosts should call from a blocking worker.
    /// The connection profile is explicitly numeric TCP with NoTls on a trusted
    /// network, as qualified by the local fixture. Other transports need their
    /// own authenticated connector. This observes the native policy participant,
    /// not the gateway's analyst identity mapping or any remote FDW engine.
    pub fn connect(
        config: Config,
        expected: &ExpectedAdoption<'_>,
        journal: Arc<Mutex<ManagedJournal>>,
        operation: Operation,
        binding: &Binding,
    ) -> Result<Self, Error> {
        let guard = journal
            .try_lock()
            .map_err(|_| "Native controller is busy or unavailable")?;
        let ticket = guard.ticket(&operation, binding)?;
        let terminal_digest = terminal(&guard, &ticket)?;
        let (worker, initial) = worker::Worker::connect(config, expected)?;
        if initial.terminal_digest(&operation)? != terminal_digest {
            return Err("Native terminal evidence differs from the original journal".into());
        }
        let target = initial.target(&operation)?;
        target.validate()?;
        let state_digest = initial.profile_digest()?;
        drop(guard);
        Ok(Self {
            journal,
            operation,
            ticket,
            worker,
            target,
            state_digest,
            terminal_digest,
            qualification: None,
        })
    }

    pub fn requirement(&self, id: &str) -> Requirement {
        Requirement {
            id: id.to_owned(),
            target: self.target.clone(),
            adoption: self.adoption(self.state_digest),
        }
    }

    pub fn qualification_candidate(
        &self,
    ) -> Result<crate::control_plan::qualification::Candidate, Error> {
        crate::control_plan::qualification::Candidate::participant(
            "sqlcoord-postgres-participant-v1",
            &self.target,
            include_bytes!("participant.rs"),
        )
    }

    /// Attach independently pinned qualification before installing this actual
    /// source owner in a verified-plan cohort. This does not grant read rights.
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

    fn adoption(&self, state_digest: [u8; 32]) -> RequiredAdoption {
        RequiredAdoption {
            operation: self.operation.id().to_owned(),
            direction: self.operation.direction(),
            revision: self.ticket.revision(),
            state_digest,
        }
    }
}

fn terminal(journal: &ManagedJournal, ticket: &Ticket) -> Result<[u8; 32], Error> {
    match journal.settled_receipt(ticket)? {
        (Terminal::Applied, evidence) if evidence != [0; 32] => Ok(evidence),
        _ => Err("Original native terminal evidence is unavailable".into()),
    }
}

struct Fence<'a> {
    source: &'a PostgresParticipant,
    journal: MutexGuard<'a, ManagedJournal>,
}
impl Source for PostgresParticipant {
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
            return Err("Original native journal evidence changed".into());
        }
        // No LO-store reentry or async wait: the dedicated observer has its own
        // runtime/connection and a bounded synchronous request channel.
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
