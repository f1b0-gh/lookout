//! Original PostgreSQL controller inputs retained by the trusted host.
//!
//! The host keeps these bytes in its existing protected configuration and pins
//! them independently of a received request. They identify historical work;
//! they neither reconstruct authority nor settle, retry or authorize an effect.
use super::{ExpectedAdoption, PostgresParticipant};
use crate::control_plan::qualification::Artifact;
use lo_control::{
    Direction, Operation,
    cas::Error,
    journal::{Binding, ManagedJournal},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const MAX_DOCUMENT: usize = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    operation: Command,
    adoption: Adoption,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    plan: [u8; 32],
    generation: u64,
    tenant: String,
    audience: String,
    method: String,
    target: String,
    direction: String,
    command: String,
    control_domain: String,
    expected_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Adoption {
    schema: String,
    table: String,
    relation_oid: u32,
    policy: String,
    role: String,
    using_expression: String,
}

/// No Debug/Serialize: retained native commands can contain sensitive input.
/// Construction retains the approved bytes rather than reserializing them.
pub struct Original {
    bytes: Arc<[u8]>,
    operation: Operation,
    sql_sha256: String,
    adoption: Adoption,
}
impl Original {
    /// `approved` belongs to independent trusted host configuration. Computing
    /// it from an incoming document does not establish custody or approval.
    pub fn from_document(bytes: &[u8], approved: [u8; 32]) -> Result<Self, Error> {
        if bytes.is_empty()
            || bytes.len() > MAX_DOCUMENT
            || approved == [0; 32]
            || <[u8; 32]>::from(Sha256::digest(bytes)) != approved
        {
            return Err("Retained PostgreSQL configuration differs from its trusted pin".into());
        }
        // Typed decoding also rejects duplicate fields at every object level.
        let document: Document = serde_json::from_slice(bytes)
            .map_err(|_| "Invalid retained PostgreSQL configuration document")?;
        if document.version != 1 {
            return Err("Unsupported retained PostgreSQL configuration version".into());
        }
        let c = document.operation;
        let direction = match c.direction.as_str() {
            "apply" => Direction::Apply,
            "restore" => Direction::Restore,
            _ => return Err("Invalid retained PostgreSQL operation direction".into()),
        };
        let operation = Operation::new(
            c.plan,
            c.generation,
            &c.tenant,
            &c.audience,
            &c.method,
            &c.target,
            direction,
            c.command.into_bytes(),
        )?
        .with_control_revision(&c.control_domain, c.expected_revision)?;
        let sql_sha256 = Sha256::digest(operation.body())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let original = Self {
            bytes: bytes.into(),
            operation,
            sql_sha256,
            adoption: document.adoption,
        };
        original.expected().validate()?;
        Ok(original)
    }

    pub fn document(&self) -> &[u8] {
        &self.bytes
    }
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
    pub fn expected(&self) -> ExpectedAdoption<'_> {
        ExpectedAdoption {
            // Derived from the exact operation, not independently supplied IDs.
            query_id: self.operation.id(),
            sql_sha256: &self.sql_sha256,
            schema: &self.adoption.schema,
            table: &self.adoption.table,
            relation_oid: self.adoption.relation_oid,
            policy: &self.adoption.policy,
            role: &self.adoption.role,
            using_expression: &self.adoption.using_expression,
        }
    }

    /// Read the original protected binding without a clock, token or new write.
    /// A readable binding can still describe unresolved work. This lookup makes
    /// no terminal claim; the observer separately requires exact Applied proof.
    pub fn original_binding(&self, journal: &ManagedJournal) -> Result<Binding, Error> {
        journal.retained_binding(&self.operation)
    }

    /// Reopen only the historical observer, never a live release observation.
    /// The host supplies its original journal owner and authenticated connection
    /// profile. Native evidence, current target and independent qualification
    /// must all verify before this source can be used for a new enrollment.
    /// Call from a blocking worker in async hosts, like PostgresParticipant::connect.
    pub fn connect(
        &self,
        config: tokio_postgres::Config,
        journal: Arc<Mutex<ManagedJournal>>,
        qualification: &Artifact,
    ) -> Result<PostgresParticipant, Error> {
        let binding = {
            let guard = journal
                .try_lock()
                .map_err(|_| "Original PostgreSQL controller is busy or unavailable")?;
            self.original_binding(&guard)?
        };
        PostgresParticipant::connect(
            config,
            &self.expected(),
            journal,
            self.operation.clone(),
            &binding,
        )?
        .with_qualification(qualification)
    }
}
