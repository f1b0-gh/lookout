//! Optional, bounded timing for the isolated signed-load test. No request,
//! signer, token, grant, store or session identifiers enter these samples.
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

struct Sample {
    phase: &'static str,
    wait: Duration,
    service: Duration,
    width: usize,
}

static TRIAL: Mutex<Option<Vec<Sample>>> = Mutex::new(None);

/// Start an isolated wave in a single test process.
pub fn start() {
    if let Ok(mut trial) = TRIAL.lock() {
        *trial = Some(Vec::new());
    }
}

pub(super) fn record(
    phase: &'static str,
    queued: Instant,
    started: Instant,
    finished: Instant,
    width: usize,
) {
    if let Ok(mut trial) = TRIAL.lock()
        && let Some(data) = trial.as_mut()
        && data.len() < 10_000
    {
        data.push(Sample {
            phase,
            wait: started.duration_since(queued),
            service: finished.duration_since(started),
            width,
        });
    }
}

/// Report a command's wait and elapsed time in its whole drain. Members
/// overlap, so the service times cannot be summed as CPU or storage time.
pub fn finish() -> serde_json::Value {
    use serde_json::json;
    let Some(data) = TRIAL.lock().ok().and_then(|mut trial| trial.take()) else {
        return serde_json::Value::Null;
    };
    let mut result = json!({});
    for phase in [
        "open_permit",
        "resume_permit",
        "resource_permit",
        "sign",
        "create",
        "interaction",
        "claim",
        "consent",
        "issue",
        "resource",
    ] {
        let samples: Vec<_> = data.iter().filter(|s| s.phase == phase).collect();
        if samples.is_empty() {
            continue;
        }
        let mut waits: Vec<_> = samples.iter().map(|s| s.wait.as_micros()).collect();
        let mut times: Vec<_> = samples.iter().map(|s| s.service.as_micros()).collect();
        let mut widths = [0usize; 4];
        for s in &samples {
            widths[s.width - 1] += 1;
        }
        let summary = |v: &mut [u128]| {
            v.sort_unstable();
            let at = |p: usize| v[(v.len() * p).div_ceil(100) - 1];
            json!({"p50":at(50),"p95":at(95),"p99":at(99)})
        };
        if phase.ends_with("_permit") {
            result[phase] = json!({"count": samples.len(), "queue_us":summary(&mut waits)});
            continue;
        }
        result[phase] = json!({"count": samples.len(),"service_us":summary(&mut times)});
        // Claim and consent are intervals inside an interaction. Signing
        // also runs outside the drain. Only queued jobs have drain widths.
        if !matches!(phase, "sign" | "claim" | "consent") {
            result[phase]["members_by_width"] = json!(widths);
            result[phase]["queue_us"] = summary(&mut waits);
        }
    }
    result
}
