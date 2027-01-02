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
    // At permit acquisition this samples occupied slots on that store.
    // At dispatch it counts members of a single ledger group.
    concurrency: usize,
}

static TRIAL: Mutex<Option<Vec<Sample>>> = Mutex::new(None);

// Up to 1,000 callers, each with three preparation permits, three
// signatures, three verifications, four jobs, four drains and two
// interaction intervals. Keep the final resource samples under load.
const MAX_SAMPLES: usize = 19_000;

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
    concurrency: usize,
) {
    if let Ok(mut trial) = TRIAL.lock()
        && let Some(data) = trial.as_mut()
        && data.len() < MAX_SAMPLES
    {
        data.push(Sample {
            phase,
            wait: started.duration_since(queued),
            service: finished.duration_since(started),
            concurrency,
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
        "verify",
        "drain",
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
        let summary = |v: &mut [u128]| {
            v.sort_unstable();
            let at = |p: usize| v[(v.len() * p).div_ceil(100) - 1];
            json!({"p50":at(50),"p95":at(95),"p99":at(99)})
        };
        if phase.ends_with("_permit") {
            let peak = samples.iter().map(|s| s.concurrency).max();
            result[phase] = json!({"count": samples.len(), "queue_us":summary(&mut waits), "peak_occupied":peak});
            continue;
        }
        let mut times: Vec<_> = samples.iter().map(|s| s.service.as_micros()).collect();
        result[phase] = json!({"count": samples.len(),"service_us":summary(&mut times)});
        if phase == "drain" {
            result[phase]["backlog_gap_us"] = summary(&mut waits);
            result[phase]["total_gap_us"] = json!(waits.iter().sum::<u128>());
            result[phase]["total_service_us"] = json!(times.iter().sum::<u128>());
            continue;
        }
        // Only queued jobs have drain widths. Verification ends when
        // the signer asks to consume its nonce.
        if !matches!(phase, "sign" | "verify" | "claim" | "consent") {
            let mut widths = [0usize; 4];
            for s in &samples {
                widths[s.concurrency - 1] += 1;
            }
            result[phase]["members_by_width"] = json!(widths);
            result[phase]["queue_us"] = summary(&mut waits);
        }
    }
    result
}
