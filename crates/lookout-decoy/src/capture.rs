//! Nonblocking bounded producer; one blocking output owner. No raw request data.
use crate::{Error, Event};
use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    time::Duration,
};

#[derive(Clone)]
pub struct Capture {
    sender: SyncSender<Event>,
    dropped: Arc<AtomicU64>,
    healthy: Arc<AtomicBool>,
}
impl Capture {
    pub fn start(writer: impl Write + Send + 'static, deployment: &str) -> io::Result<Self> {
        Self::start_bounded(writer, deployment, 2048)
    }
    fn start_bounded(
        mut writer: impl Write + Send + 'static,
        deployment: &str,
        capacity: usize,
    ) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Event>(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let healthy = Arc::new(AtomicBool::new(true));
        let losses = dropped.clone();
        let live = healthy.clone();
        let deployment = deployment.to_owned();
        std::thread::Builder::new()
            .name("decoy-events".into())
            .spawn(move || {
                let output = |writer: &mut dyn Write, event: &Event| -> io::Result<()> {
                    serde_json::to_writer(&mut *writer, event)?;
                    writer.write_all(b"\n")?;
                    writer.flush()
                };
                loop {
                    let next = receiver.recv_timeout(Duration::from_secs(1));
                    let count = losses.swap(0, Ordering::Relaxed);
                    if count > 0 {
                        let gap = Event::new(
                            &deployment,
                            "decoy.capture_gap",
                            "capture",
                            "events_dropped",
                        );
                        match gap {
                            Ok(mut event) => {
                                event.dropped_events = Some(count);
                                if output(&mut writer, &event).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    match next {
                        Ok(event) => {
                            if output(&mut writer, &event).is_err() {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                live.store(false, Ordering::Release);
            })?;
        Ok(Self {
            sender,
            dropped,
            healthy,
        })
    }
    pub fn healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
    pub fn record(&self, event: Event) {
        match self.sender.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                let _ = self
                    .dropped
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_add(1))
                    });
            }
            Err(TrySendError::Disconnected(_)) => self.healthy.store(false, Ordering::Release),
        }
    }
    pub(crate) fn transport(&self, deployment: &str, result: &'static str) -> Result<(), Error> {
        self.record(Event::new(
            deployment,
            "decoy.transport_observed",
            "transport",
            result,
        )?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    struct Blocked {
        gate: mpsc::Receiver<()>,
        bytes: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for Blocked {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.bytes.lock().unwrap().is_empty() {
                self.gate.recv().unwrap();
            }
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn stalled_capture_is_bounded_and_reports_loss_when_output_resumes() {
        let (tx, rx) = mpsc::channel();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let capture = Capture::start_bounded(
            Blocked {
                gate: rx,
                bytes: bytes.clone(),
            },
            "test",
            1,
        )
        .unwrap();
        for _ in 0..100 {
            capture
                .record(Event::new("test", "decoy.route_accessed", "session", "observed").unwrap());
        }
        assert!(capture.dropped.load(Ordering::Relaxed) > 0);
        tx.send(()).unwrap();
        for _ in 0..100 {
            if String::from_utf8_lossy(&bytes.lock().unwrap()).contains("events_dropped") {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("missing capture-gap event");
    }
    #[test]
    fn broken_writer_becomes_unhealthy() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::start(Broken, "test").unwrap();
        capture.transport("test", "malformed").unwrap();
        for _ in 0..100 {
            if !capture.healthy() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("writer failure not reported");
    }
}
