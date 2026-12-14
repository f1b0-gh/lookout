//! Pinned original ClickHouse controller input, never current read authority.
//! Fresh observations must still match the original settled journal receipt.
use super::{
    ClickHouseParticipant, ExpectedAdoption, ObservedSource, PolicyTarget, ProcessObserver,
    TableObservation,
};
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
    #[serde(default)]
    target: PolicyTarget,
    command_user: String,
    policy: String,
    policy_id: String,
    role: String,
    select_filter: String,
}

/// No Debug/Serialize: original commands can contain private policy inputs.
/// Observations and process identities cannot be imported from this document.
pub struct Original {
    bytes: Arc<[u8]>,
    operation: Operation,
    adoption: Adoption,
}
impl Original {
    /// The approved hash comes from independent operator-owned configuration,
    /// never from an analyst request or a freshly observed native baseline.
    pub fn from_document(bytes: &[u8], approved: [u8; 32]) -> Result<Self, Error> {
        if bytes.is_empty()
            || bytes.len() > MAX_DOCUMENT
            || approved == [0; 32]
            || <[u8; 32]>::from(Sha256::digest(bytes)) != approved
        {
            return Err("Retained ClickHouse configuration differs from its trusted pin".into());
        }
        let document: Document = serde_json::from_slice(bytes)
            .map_err(|_| "Invalid retained ClickHouse configuration document")?;
        if document.version != 1 {
            return Err("Unsupported retained ClickHouse configuration version".into());
        }
        let command = document.operation;
        let direction = match command.direction.as_str() {
            "apply" => Direction::Apply,
            "restore" => Direction::Restore,
            _ => return Err("Invalid retained ClickHouse operation direction".into()),
        };
        if !super::text(&command.command, 16384) {
            return Err("Retained ClickHouse command exceeds its supported profile".into());
        }
        let operation = Operation::new(
            command.plan,
            command.generation,
            &command.tenant,
            &command.audience,
            &command.method,
            &command.target,
            direction,
            command.command.into_bytes(),
        )?
        .with_control_revision(&command.control_domain, command.expected_revision)?;
        let adoption = document.adoption;
        if [
            (&adoption.command_user, 63),
            (&adoption.policy, 63),
            (&adoption.role, 63),
            (&adoption.select_filter, 4096),
        ]
        .iter()
        .any(|(text, max)| !super::text(text, *max))
            || !uuid(&adoption.policy_id)
        {
            return Err("Invalid retained ClickHouse adoption profile".into());
        }
        Ok(Self {
            bytes: bytes.into(),
            operation,
            adoption,
        })
    }
    pub fn document(&self) -> &[u8] {
        &self.bytes
    }
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
    pub fn expected(&self) -> Result<ExpectedAdoption<'_>, Error> {
        Ok(ExpectedAdoption {
            query_id: self.operation.id(),
            query: std::str::from_utf8(self.operation.body())?,
            command_user: &self.adoption.command_user,
            target: self.adoption.target,
            policy: &self.adoption.policy,
            policy_id: &self.adoption.policy_id,
            role: &self.adoption.role,
            select_filter: &self.adoption.select_filter,
        })
    }
    /// Reading a historical binding never establishes current authority or
    /// marks an unresolved command as applied.
    pub fn original_binding(&self, journal: &ManagedJournal) -> Result<Binding, Error> {
        journal.retained_binding(&self.operation)
    }
    /// Call on a blocking startup worker. The participant checks fresh native,
    /// process and route evidence against the original Applied journal terminal,
    /// then requires an independent qualification artifact before enrollment.
    pub fn connect(
        &self,
        config: tokio_postgres::Config,
        table: TableObservation,
        process: ProcessObserver,
        journal: Arc<Mutex<ManagedJournal>>,
        qualification: &Artifact,
    ) -> Result<ClickHouseParticipant, Error> {
        self.observe_participant(
            config,
            ObservedSource::Table(Box::new(table)),
            process,
            journal,
        )?
        .with_qualification(qualification)
    }

    /// Reopen the original settled command against a fresh observed source.
    /// This observer requires independent qualification before release.
    pub fn observe_participant(
        &self,
        config: tokio_postgres::Config,
        source: ObservedSource,
        process: ProcessObserver,
        journal: Arc<Mutex<ManagedJournal>>,
    ) -> Result<ClickHouseParticipant, Error> {
        source.verify_policy_target(self.adoption.target)?;
        let binding = {
            let guard = journal
                .try_lock()
                .map_err(|_| "Original ClickHouse controller is busy or unavailable")?;
            self.original_binding(&guard)?
        };
        ClickHouseParticipant::connect_source(
            config,
            &self.expected()?,
            source,
            process,
            journal,
            self.operation.clone(),
            &binding,
        )
    }
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    const COMMAND: &str =
        "CREATE ROW POLICY retained_filter ON logs.events_ice_v USING owner = 'alice' TO team_dmz";
    fn document() -> Value {
        json!({"version":1,"operation":{"plan":vec![7;32],"generation":1,
            "tenant":"tenant","audience":"https://native.example","method":"POST",
            "target":"https://native.example/policy","direction":"apply","command":COMMAND,
            "control_domain":"native-policy","expected_revision":0},
            "adoption":{"command_user":"controller","policy":"retained_filter",
                "policy_id":"00000000-0000-4000-8000-000000000001","role":"team_dmz",
                "select_filter":"owner = 'alice'"}})
    }
    fn read(value: &Value) -> Result<Original, Error> {
        let bytes = serde_json::to_vec(value).unwrap();
        Original::from_document(&bytes, Sha256::digest(&bytes).into())
    }
    #[test]
    fn original_command_and_query_id_are_bound_to_pinned_operation() {
        let value = document();
        let mut bytes = b" \n".to_vec();
        bytes.extend(serde_json::to_vec(&value).unwrap());
        let original = Original::from_document(&bytes, Sha256::digest(&bytes).into()).unwrap();
        assert_eq!(original.document(), bytes);
        let expected = original.expected().unwrap();
        assert_eq!(expected.query, COMMAND);
        assert_eq!(expected.query_id, original.operation().id());
        assert_eq!(original.operation().body(), COMMAND.as_bytes());
        assert_eq!(expected.policy, "retained_filter");
        assert_eq!(expected.role, "team_dmz");
        assert_eq!(expected.target, super::super::PolicyTarget::LogicalLogs);
    }
    #[test]
    fn cold_target_must_be_named_in_the_pinned_original_adoption() {
        let mut value = document();
        value["operation"]["command"] =
            json!(COMMAND.replace("logs.events_ice_v", "ice.`logs.events_cold`"));
        value["adoption"]["target"] = json!("iceberg_cold");
        let cold = read(&value).unwrap();
        assert_eq!(cold.expected().unwrap().target, PolicyTarget::IcebergCold);
        value["adoption"]["target"] = json!("ice.logs.events_cold");
        assert!(read(&value).is_err());
    }
    #[test]
    fn pin_bounds_duplicates_and_serialized_observations_are_refused() {
        let bytes = serde_json::to_vec(&document()).unwrap();
        assert!(Original::from_document(&bytes, [0; 32]).is_err());
        assert!(Original::from_document(&bytes, [8; 32]).is_err());
        let oversized = vec![b' '; 65537];
        assert!(Original::from_document(&oversized, Sha256::digest(&oversized).into()).is_err());
        let duplicate = String::from_utf8(bytes)
            .unwrap()
            .replace("\"version\":1", "\"version\":1,\"version\":1");
        assert!(
            Original::from_document(
                duplicate.as_bytes(),
                Sha256::digest(duplicate.as_bytes()).into()
            )
            .is_err()
        );
        for (field, injected) in [
            ("query_id", json!("invented")),
            ("query", json!("SELECT 1")),
            ("observation", json!({"terminal":"applied"})),
        ] {
            let mut changed = document();
            changed["adoption"][field] = injected;
            assert!(read(&changed).is_err());
        }
        for (field, value) in [
            ("command_user", json!("")),
            ("role", json!("bad\nrole")),
            ("policy_id", json!("wrong")),
            ("select_filter", json!("x".repeat(4097))),
        ] {
            let mut changed = document();
            changed["adoption"][field] = value;
            assert!(read(&changed).is_err());
        }
    }
}
