//! Opt-in operational timings, never authorization or execution evidence.
use std::time::{Duration, Instant};

fn record(phase: &str, elapsed: Duration, outcome: &str) -> Option<String> {
    if !matches!(outcome, "ok" | "refused" | "cancelled")
        || !matches!(
            phase,
            "catalog_selection"
                | "cursor_lookup"
                | "cursor_issue"
                | "authority_acquisition"
                | "resource_publication"
                | "fresh_check"
                | "snapshot_observation"
                | "native_observation"
                | "guarded_poll"
                | "admission_persistence"
                | "attempt_persistence"
                | "read_pool_queue"
                | "planning"
                | "execution"
                | "read_commit"
                | "fixed_metadata_preparation"
                | "direct_execution"
                | "direct_schema"
                | "direct_native_preparation"
                | "direct_native_admission_check"
                | "direct_native_execution_check"
                | "direct_native_delivery_check"
                | "alert_execution"
                | "alert_read_commit"
                | "alert_read_pool_queue"
                | "alert_native_preparation"
                | "alert_admission_persistence"
                | "receipt_persistence"
        )
    {
        return None;
    }
    Some(format!(
        "sqlguard_metric phase={phase} elapsed_us={} outcome={outcome}",
        elapsed.as_micros()
    ))
}

/// Dropped in-flight work is measured as cancelled, never as a native outcome.
/// Logging is opt-in and carries only fixed phase labels and aggregate timings.
pub(crate) struct Measurement {
    phase: &'static str,
    started: Option<Instant>,
    outcome: &'static str,
}
impl Measurement {
    pub(crate) fn start(phase: &'static str) -> Self {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let enabled =
            *ENABLED.get_or_init(|| std::env::var("SOC_SQLGUARD_METRICS").as_deref() == Ok("1"));
        Self {
            phase,
            started: enabled.then(Instant::now),
            outcome: "cancelled",
        }
    }
    pub(crate) fn finish(mut self, ok: bool) {
        self.outcome = if ok { "ok" } else { "refused" };
    }
}
impl Drop for Measurement {
    fn drop(&mut self) {
        if let Some(started) = self.started
            && let Some(line) = record(self.phase, started.elapsed(), self.outcome)
        {
            sink().record(line);
        }
    }
}

// A slow stderr consumer must not hold request authority or defeat its deadline.
// The bounded writer may lose telemetry; callers can flush outside request work
// and inspect the counters instead of treating a partial trace as complete.
enum Event {
    Record(String),
    #[cfg(test)]
    Flush(std::sync::mpsc::SyncSender<()>),
}
struct Sink {
    sender: std::sync::mpsc::SyncSender<Event>,
    attempted: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    written: std::sync::Arc<std::sync::atomic::AtomicU64>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl Sink {
    fn new(
        capacity: usize,
        mut write: impl FnMut(&str) -> std::io::Result<()> + Send + 'static,
    ) -> Self {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
            mpsc,
        };
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let written = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let (worker_written, worker_dropped) = (written.clone(), dropped.clone());
        let _ = std::thread::Builder::new()
            .name("sqlguard-metrics".into())
            .spawn(move || {
                while let Ok(event) = receiver.recv() {
                    match event {
                        Event::Record(line) => {
                            if write(&line).is_ok() {
                                worker_written.fetch_add(1, Ordering::Relaxed);
                            } else {
                                worker_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        #[cfg(test)]
                        Event::Flush(done) => {
                            let _ = done.try_send(());
                        }
                    }
                }
            });
        Self {
            sender,
            attempted: AtomicU64::new(0),
            #[cfg(test)]
            written,
            dropped,
        }
    }
    fn record(&self, line: String) {
        use std::sync::atomic::Ordering;
        self.attempted.fetch_add(1, Ordering::Relaxed);
        if self.sender.try_send(Event::Record(line)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[cfg(test)]
    fn flush(&self, timeout: Duration) -> bool {
        use std::sync::mpsc::{self, TrySendError};
        let deadline = Instant::now() + timeout;
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut event = Event::Flush(sender);
        loop {
            match self.sender.try_send(event) {
                Ok(()) => {
                    return receiver
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .is_ok();
                }
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(value)) => event = value,
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
fn sink() -> &'static Sink {
    static SINK: std::sync::OnceLock<Sink> = std::sync::OnceLock::new();
    SINK.get_or_init(|| {
        Sink::new(256, |line| {
            use std::io::Write;
            writeln!(std::io::stderr(), "{line}")
        })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn labels_cannot_carry_sql_or_policy_material() {
        assert_eq!(
            record("SELECT secret", Duration::from_micros(7), "ok"),
            None
        );
        assert_eq!(record("owner=alice", Duration::from_micros(7), "ok"), None);
        assert_eq!(
            record("fresh_check", Duration::from_micros(7), "private failure"),
            None
        );
    }
    #[test]
    fn timing_records_have_explicit_bounded_outcomes() {
        assert_eq!(
            record("fresh_check", Duration::from_micros(7), "refused"),
            Some("sqlguard_metric phase=fresh_check elapsed_us=7 outcome=refused".into())
        );
        assert_eq!(
            record("native_observation", Duration::from_micros(11), "cancelled"),
            Some("sqlguard_metric phase=native_observation elapsed_us=11 outcome=cancelled".into())
        );
    }
    #[test]
    fn slow_writer_cannot_block_request_metrics_and_loss_is_explicit() {
        use std::sync::{atomic::Ordering, mpsc};
        let (started, waiting) = mpsc::channel();
        let (release, proceed) = mpsc::channel();
        let sink = Sink::new(1, move |_| {
            started.send(()).unwrap();
            proceed.recv().unwrap();
            Ok(())
        });
        sink.record("first".into());
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        sink.record("queued".into());
        sink.record("dropped".into());
        assert_eq!(sink.attempted.load(Ordering::Relaxed), 3);
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
        assert!(!sink.flush(Duration::from_millis(5)));
        release.send(()).unwrap();
        waiting.recv_timeout(Duration::from_secs(1)).unwrap();
        release.send(()).unwrap();
        assert!(sink.flush(Duration::from_secs(1)));
        assert_eq!(sink.written.load(Ordering::Relaxed), 2);
    }
    #[test]
    fn unavailable_metric_output_cannot_be_reported_as_a_complete_trace() {
        use std::sync::atomic::Ordering;
        let sink = Sink::new(1, |_| Err(std::io::Error::other("unavailable")));
        sink.record("sample".into());
        assert!(sink.flush(Duration::from_secs(1)));
        assert_eq!(sink.written.load(Ordering::Relaxed), 0);
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
    }
}
