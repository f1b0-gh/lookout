//! Test-only phase timing for incomplete observations, including dropped futures.
//! Labels describe trusted adapter steps; no SQL, credentials or policy is logged.
use std::time::Instant;

pub(super) struct Trace {
    operation: &'static str,
    stage: &'static str,
    started: Instant,
    changed: Instant,
    complete: bool,
}
impl Trace {
    pub(super) fn new(operation: &'static str) -> Self {
        let now = Instant::now();
        Self {
            operation,
            stage: "start",
            started: now,
            changed: now,
            complete: false,
        }
    }
    pub(super) fn stage(&mut self, stage: &'static str) {
        self.stage = stage;
        self.changed = Instant::now();
    }
    pub(super) fn complete(&mut self) {
        self.complete = true;
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        if !self.complete && std::env::var_os("SOC_AUTHORIZED_NATIVE_WORK").is_some() {
            eprintln!(
                "native incomplete: operation={} stage={} stage_us={} total_us={}",
                self.operation,
                self.stage,
                self.changed.elapsed().as_micros(),
                self.started.elapsed().as_micros()
            );
        }
    }
}
