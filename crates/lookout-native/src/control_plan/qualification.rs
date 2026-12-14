//! Host-owned qualification artifacts, independently pinned before enrollment.
//!
//! The pin must come from trusted host configuration, never from the request
//! supplying the artifact. Verification binds a reviewed qualification result
//! to this adapter/build/target; it does not run the campaign, attest its author,
//! grant authority, or promote Contract evidence to Native qualification.
use lo_control::{capabilities::*, cas::Error};
use lo_pdp_sdk::ExecutionTarget;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path, sync::Arc};

const MAX_ARTIFACT: usize = 65_536;

#[derive(Clone)]
pub struct Artifact {
    reference: String,
    digest: [u8; 32],
    bytes: Arc<[u8]>,
}
impl Artifact {
    pub fn from_bytes(reference: &str, expected: [u8; 32], bytes: &[u8]) -> Result<Self, Error> {
        if !text(reference, 1024)
            || bytes.is_empty()
            || bytes.len() > MAX_ARTIFACT
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha256::digest(bytes)) != expected
        {
            return Err(
                "qualification artifact differs from trusted pin or exceeds its budget".into(),
            );
        }
        Ok(Self {
            reference: reference.into(),
            digest: expected,
            bytes: bytes.into(),
        })
    }
    /// Read once with a bounded allocation. The verified bytes, not a later
    /// pathname lookup, remain attached to the enrolled source.
    pub fn read(path: &Path, expected: [u8; 32]) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_ARTIFACT as u64 + 1)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(
            path.to_str().ok_or("qualification path is not UTF-8")?,
            expected,
            &bytes,
        )
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Actual adapter identity and the capabilities its implementation can expose.
/// This is a qualification input, not a usable capability profile or authority.
pub struct Candidate {
    adapter: String,
    identity: Identity,
}
impl Candidate {
    pub fn participant(
        adapter: &str,
        target: &ExecutionTarget,
        source: &[u8],
    ) -> Result<Self, Error> {
        target.validate()?;
        if !text(adapter, 128) || source.is_empty() {
            return Err("invalid participant qualification identity".into());
        }
        Ok(Self {
            adapter: adapter.into(),
            identity: Identity {
                source: Sha256::digest(source).into(),
                configuration: Sha256::digest(serde_json::to_vec(target)?).into(),
                executable: super::executable()?,
            },
        })
    }
    /// Export binding inputs for the host's qualification workflow. A workflow
    /// must append actual per-capability results and approve the artifact's pin.
    pub fn descriptor(&self) -> Result<Value, Error> {
        Ok(
            json!({"version":1,"adapter":self.adapter,"identity":self.identity,
            "qualification":"contract"}),
        )
    }
    pub fn verify(&self, artifact: &Artifact) -> Result<Verified, Error> {
        let report: Report = serde_json::from_slice(artifact.bytes())?;
        if report.version != 1
            || report.adapter != self.adapter
            || report.qualification != "contract"
            || report.identity.source != self.identity.source
            || report.identity.configuration != self.identity.configuration
            || report.identity.executable != self.identity.executable
            || report.results.len() != Capability::ALL.len()
        {
            return Err("qualification report does not match the actual enrolled adapter".into());
        }
        let mut declarations = Vec::new();
        for capability in Capability::ALL {
            let name = serde_json::to_value(capability)?;
            let rows: Vec<_> = report
                .results
                .iter()
                .filter(|row| name == row.capability)
                .collect();
            if rows.len() != 1 {
                return Err("qualification report omits or duplicates a capability".into());
            }
            let support = match (&rows[0].result, observable(capability)) {
                (ResultKind::Passed { checks }, true) if valid_checks(checks) => {
                    Support::Supported {
                        evidence: vec![EvidenceLink {
                            artifact: artifact.reference.clone(),
                            sha256: artifact.digest,
                        }],
                    }
                }
                (ResultKind::Unsupported { reason }, false) if text(reason, 1024) => {
                    Support::Unsupported {
                        reason: reason.clone(),
                    }
                }
                _ => return Err(
                    "qualification evidence is incomplete or exceeds this observer's capabilities"
                        .into(),
                ),
            };
            declarations.push(Declaration {
                capability,
                support,
            });
        }
        let profile = Profile {
            adapter: self.adapter.clone(),
            identity: self.identity.clone(),
            qualification: Qualification::Contract,
            declarations,
        };
        profile.validate()?;
        Ok(Verified {
            profile,
            artifact: artifact.clone(),
        })
    }
}

/// Immutable result owned by the actual observer. No deserialization or setter.
pub struct Verified {
    profile: Profile,
    artifact: Artifact,
}
impl Verified {
    pub fn profile(&self) -> &Profile {
        &self.profile
    }
    pub fn artifact(&self) -> &Artifact {
        &self.artifact
    }
}

fn observable(capability: Capability) -> bool {
    matches!(
        capability,
        Capability::TargetGeneration | Capability::LocalExclusion | Capability::CorrelatedAdoption
    )
}
fn text(value: &str, budget: usize) -> bool {
    !value.trim().is_empty() && value.len() <= budget && !value.chars().any(char::is_control)
}
fn valid_checks(checks: &[Check]) -> bool {
    !checks.is_empty()
        && checks.len() <= 64
        && checks.iter().enumerate().all(|(index, check)| {
            text(&check.name, 128)
                && !checks[..index].iter().any(|prior| prior.name == check.name)
                && match &check.evidence {
                    Value::Object(value) => !value.is_empty(),
                    Value::Array(value) => !value.is_empty(),
                    _ => false,
                }
        })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    version: u8,
    adapter: String,
    identity: ReportIdentity,
    qualification: String,
    results: Vec<CapabilityResult>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportIdentity {
    source: [u8; 32],
    configuration: [u8; 32],
    executable: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CapabilityResult {
    capability: String,
    result: ResultKind,
}
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ResultKind {
    Passed { checks: Vec<Check> },
    Unsupported { reason: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    name: String,
    evidence: Value,
}
