//! Retained pure-component operations inside a host-provisioned outer sandbox.
//!
//! Wire values are correlation, never admission or termination receipts. The
//! trusted host owns LO admission, clocks, process limits and storage quotas.
use crate::{launch, Descriptor};
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub(crate) mod sandbox;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
pub use store::Broker;

/// The receiver forwards this exact envelope from its retained invocation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub format: u8,
    pub operation: Operation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Initialize {
        token: String,
    },
    Seal {
        token: String,
    },
    Stage {
        descriptor: Descriptor,
        approved: String,
    },
    Inspect {
        pin: String,
    },
    Execute {
        start: launch::Start,
    },
    Observe {
        request: launch::Request,
        request_digest: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Reply {
    Lifecycle { token: String, accepting: bool },
    Package(Installed),
    Execution { record: Box<Record> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    pub pin: String,
    pub descriptor: Descriptor,
}

/// Correlation for stored incoming bytes, not package admission or activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uploaded {
    pub component: String,
    pub bytes: u64,
}

/// This records a computation result, not provider application or scope closure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    /// The execution may have started. Absence of a result never permits retry.
    Uncertain {
        request: launch::Request,
        request_digest: String,
    },
    Completed {
        request: launch::Request,
        request_digest: String,
        result: Result<String, String>,
    },
}

/// Hash the complete canonical request, including its original input.
pub fn request_digest(start: &launch::Start) -> Result<String, String> {
    serde_json::to_vec(start)
        .map(|bytes| crate::digest(&bytes))
        .map_err(|e| e.to_string())
}

/// Decode a bounded response and correlate it to the original retained operation.
/// The caller must independently authenticate the receiver and its environment;
/// neither matching metadata nor a completed record grants task authority or
/// proves termination. Check transport success separately before calling this.
pub fn reply_for(operation: &Operation, bytes: &[u8]) -> Result<Reply, String> {
    if bytes.len() > 16384 {
        return Err("broker_reply_budget".into());
    }
    let response: Result<Reply, String> = crate::worker::decode(bytes)?;
    let reply = response?;
    let valid = match (operation, &reply) {
        (Operation::Initialize { token }, Reply::Lifecycle { token: echoed, .. }) => {
            crate::package::valid_digest(token) && token == echoed
        }
        (
            Operation::Seal { token },
            Reply::Lifecycle {
                token: echoed,
                accepting,
            },
        ) => crate::package::valid_digest(token) && token == echoed && !accepting,
        (
            Operation::Stage {
                descriptor,
                approved,
            },
            Reply::Package(installed),
        ) => {
            installed.pin == *approved
                && installed.descriptor.pin()? == *approved
                && serde_json::to_value(&installed.descriptor).map_err(|e| e.to_string())?
                    == serde_json::to_value(descriptor).map_err(|e| e.to_string())?
        }
        (Operation::Inspect { pin }, Reply::Package(installed)) => {
            installed.pin == *pin && installed.descriptor.pin()? == *pin
        }
        (Operation::Execute { start }, Reply::Execution { record }) => {
            matches_record(record, &start.request, &request_digest(start)?)
        }
        (
            Operation::Observe {
                request,
                request_digest,
            },
            Reply::Execution { record },
        ) => matches_record(record, request, request_digest),
        _ => false,
    };
    if !valid {
        return Err("broker_reply_binding".into());
    }
    Ok(reply)
}

fn matches_record(record: &Record, expected: &launch::Request, digest: &str) -> bool {
    match record {
        Record::Uncertain {
            request,
            request_digest,
        }
        | Record::Completed {
            request,
            request_digest,
            ..
        } => request == expected && request_digest == digest,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn entry(
    control: &std::path::Path,
    artifacts: &std::path::Path,
    incoming: &std::path::Path,
) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let result = (|| {
        if bytes.len() > 16384 {
            return Err("broker_envelope_budget".into());
        }
        let envelope: Envelope = crate::worker::decode(&bytes)?;
        Broker::open(control, artifacts, incoming)?.apply(envelope)
    })();
    let output = serde_json::to_vec(&result).map_err(|e| e.to_string())?;
    if output.len() > 16384 {
        return Err("broker_reply_budget".into());
    }
    std::io::stdout()
        .write_all(&output)
        .map_err(|e| e.to_string())
}

/// Binary intake uses a separate fixed entry, keeping invocation JSON bounded.
#[cfg(target_os = "linux")]
pub(crate) fn upload_entry(
    control: &std::path::Path,
    artifacts: &std::path::Path,
    incoming: &std::path::Path,
    component: &str,
) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let result = Broker::open(control, artifacts, incoming)
        .and_then(|broker| broker.upload(component, &bytes));
    std::io::stdout()
        .write_all(&serde_json::to_vec(&result).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}
