//! Opt-in phase timing attached to errors. No I/O or destructor work.
use crate::Error;
use std::time::{Duration, Instant};

/// Diagnostic metadata only; the original failure remains its typed source.
/// API logging may inspect these fixed labels without displaying the cause.
#[derive(Debug)]
pub struct ExecutionFailure {
    phase: &'static str,
    phase_elapsed: Duration,
    total_elapsed: Duration,
    source: Error,
}
impl ExecutionFailure {
    pub fn phase(&self) -> &'static str {
        self.phase
    }
    pub fn phase_elapsed(&self) -> Duration {
        self.phase_elapsed
    }
    pub fn total_elapsed(&self) -> Duration {
        self.total_elapsed
    }
}
impl std::fmt::Display for ExecutionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.source, f)
    }
}
impl std::error::Error for ExecutionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub(super) struct Trace {
    timing: Option<(Instant, Instant)>,
    phase: &'static str,
}
impl Trace {
    pub(super) fn new() -> Self {
        Self {
            timing: std::env::var_os("LOOKOUT_QUERY_TIMINGS").map(|_| {
                let now = Instant::now();
                (now, now)
            }),
            phase: "input-policy",
        }
    }
    pub(super) fn phase(&mut self, phase: &'static str) {
        self.phase = phase;
        if let Some((_, changed)) = &mut self.timing {
            *changed = Instant::now();
        }
    }
    pub(super) fn failure(self, source: Error) -> Error {
        match self.timing {
            Some((started, changed)) => Box::new(ExecutionFailure {
                phase: self.phase,
                phase_elapsed: changed.elapsed(),
                total_elapsed: started.elapsed(),
                source,
            }),
            None => source,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_preserve_typed_causes_and_disabled_error_identity() {
        let now = Instant::now();
        let mut trace = Trace {
            timing: Some((now, now)),
            phase: "input-policy",
        };
        trace.phase("target-verification");
        let error = trace.failure(Box::new(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        let diagnostic = error.downcast_ref::<ExecutionFailure>().unwrap();
        assert_eq!(diagnostic.phase(), "target-verification");
        let source = std::error::Error::source(diagnostic)
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap();
        assert_eq!(source.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(diagnostic.to_string(), source.to_string());

        let original: Error = Box::new(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        let pointer = original.as_ref() as *const _;
        let error = Trace {
            timing: None,
            phase: "execute",
        }
        .failure(original);
        assert!(std::ptr::eq(error.as_ref() as *const _, pointer));
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }
}
