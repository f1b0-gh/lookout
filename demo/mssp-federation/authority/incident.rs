//! Native Dogwood evaluation against each owner's closed, local incident journal.
use super::Result;
use lo_gnap_db::{StoreClock, SystemClock};
use lo_pdp::{
    Decision,
    dogwood::{Event, Policy, PolicySchema, ReplayLimits, ServiceSchema},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SCHEMA: &str = r#"namespace SOC {
 entity Analyst; entity Case { active: Bool };
 action "open", "search" appliesTo { principal: Analyst, resource: Case, context: {} };
}"#;
const SERVICE: &str = r#"
 decision event <A>::check { ...inputs(A), callerPrincipal: principalType(A), callerResource: resourceType(A), }
 event <A>::recorded { ...inputs(A), callerPrincipal: principalType(A), callerResource: resourceType(A), }
"#;
const SOURCE: &str = r#"permit(principal, action == SOC::Action::"search", resource)
when { resource.active }
when temporal { formerly within 30m SOC::Action::"open"::recorded{callerPrincipal:principal, callerResource:resource} };"#;

pub struct Incident {
    policy: Policy,
    policy_hash: String,
    tenant: String,
    case: String,
    actor: String,
    active: bool,
    revision: u64,
    source: Option<String>,
    observed: Option<u64>,
    history: Vec<Event>,
}

impl Incident {
    pub fn new(tenant: &str, case: &str, actor: &str) -> Result<Self> {
        let schema = PolicySchema::from_cedarschema_str(SCHEMA).map_err(|_| "incident schema")?;
        let service = ServiceSchema::builder()
            .event_schema_str(SERVICE)
            .build()
            .map_err(|_| "incident event schema")?;
        let policy = Policy::compile(SOURCE, &service, &schema)?;
        let policy_hash = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(SCHEMA, SERVICE, SOURCE))?)
        );
        Ok(Self {
            policy,
            policy_hash,
            tenant: tenant.into(),
            case: case.into(),
            actor: actor.into(),
            active: false,
            revision: 0,
            source: None,
            observed: None,
            history: Vec::new(),
        })
    }
    fn event(
        &self,
        action: &str,
        kind: &str,
        actor: &str,
        now: u64,
        active: bool,
    ) -> Result<Event> {
        Ok(Event::builder_for(&["SOC", "Action"], action, kind)
            .timestamp(now.try_into()?)
            .principal_for("SOC::Analyst", actor)
            .resource_for("SOC::Case", &self.case)
            .entity_for(
                "SOC::Case",
                &self.case,
                [("active", lo_pdp::dogwood::Value::Bool(active))],
            )
            .build())
    }
    pub fn record(&mut self, active: bool, source: &str) -> Result<Value> {
        if source.is_empty() || source.len() > 512 || source.chars().any(char::is_control) {
            return Err("invalid local evidence reference".into());
        }
        let now = SystemClock.now()?;
        let start = i64::try_from(now.saturating_sub(1800))?;
        self.history.retain(|event| event.timestamp() >= start);
        if active && self.history.len() >= 64 {
            return Err("incident history capacity".into());
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or("incident revision overflow")?;
        if active {
            let event = self.event("open", "recorded", &self.actor, now, true)?;
            self.policy.validate_observation(&event)?;
            self.history.push(event);
        }
        self.active = active;
        self.revision = revision;
        self.source = Some(source.into());
        self.observed = Some(now);
        Ok(
            json!({"tenant":self.tenant,"case":self.case,"active":active,"revision":revision,"source":source,"observed_at":now}),
        )
    }
    pub fn evaluate(&self, actor: &str, now: u64) -> Result<Value> {
        let current = self.event("search", "check", actor, now, self.active)?;
        // This owner created the case and is its sole event producer from inception.
        // Before creation its history is empty; pruning occurs only outside the policy horizon.
        let decision = self.policy.evaluate(
            &self.history,
            &current,
            now.saturating_sub(1800),
            ReplayLimits {
                max_events: 64,
                max_evaluation_steps: 1_000_000,
            },
        )?;
        Ok(
            json!({"language":"dogwood","decision":if decision==Decision::Allow{"allow"}else{"deny"},
            "policy_sha256":self.policy_hash,"tenant":self.tenant,"case":self.case,"principal":actor,
            "revision":self.revision,"source":self.source,"observed_at":self.observed,"evaluated_at":now,
            "active":self.active,"journal":"tenant-owner private control pipe","history_records":self.history.len()}),
        )
    }
}
