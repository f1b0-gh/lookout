//! LO's adapter for the independently versioned Ladyshell worker contract.
//! Application parsing and observation derivation belong here, not in the host.
use super::{Broker, Envelope, Operation, Reply};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    path::Path,
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Control {
    Probe { format: u8 },
    Initialize { format: u8, token: String },
    Seal { format: u8, token: String },
}

fn control(broker: &Broker, input: &[u8]) -> Result<Value, String> {
    let request: Control = crate::worker::decode(input)?;
    let (format, operation) = match request {
        Control::Probe { format } => (format, None),
        Control::Initialize { format, token } => (format, Some(Operation::Initialize { token })),
        Control::Seal { format, token } => (format, Some(Operation::Seal { token })),
    };
    if format != 1 {
        return Err("sandbox_control_format".into());
    }
    let Some(operation) = operation else {
        return Ok(json!({"format":1,"protocol":"ladyshell-worker-v1"}));
    };
    match broker.apply(Envelope {
        format: 1,
        operation,
    })? {
        Reply::Lifecycle { token, accepting } => {
            Ok(json!({"format":1,"token":token,"accepting":accepting}))
        }
        _ => Err("sandbox_control_reply".into()),
    }
}

fn observation(broker: &Broker, input: &[u8]) -> Result<Reply, String> {
    let original: Envelope = crate::worker::decode(input)?;
    if original.format != 1 {
        return Err("broker_format".into());
    }
    let Operation::Execute { start } = original.operation else {
        return Err("sandbox_observation_requires_execute".into());
    };
    let request_digest = super::request_digest(&start)?;
    // The only reachable broker operation is Observe. Never call apply(original).
    broker.apply(Envelope {
        format: 1,
        operation: Operation::Observe {
            request: start.request,
            request_digest,
        },
    })
}

pub(crate) fn entry(
    mode: &str,
    control_root: &Path,
    artifacts: &Path,
    incoming: &Path,
) -> Result<(), String> {
    let mut input = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() > 16384 {
        return Err("sandbox_input_budget".into());
    }
    let broker = Broker::open(control_root, artifacts, incoming)?;
    let output = match mode {
        "sandbox-control" => serde_json::to_vec(&control(&broker, &input)?),
        "sandbox-observe" => serde_json::to_vec(&observation(&broker, &input)),
        _ => return Err("sandbox_mode".into()),
    }
    .map_err(|e| e.to_string())?;
    if output.len() > 16384 {
        return Err("sandbox_output_budget".into());
    }
    std::io::stdout()
        .write_all(&output)
        .map_err(|e| e.to_string())
}
