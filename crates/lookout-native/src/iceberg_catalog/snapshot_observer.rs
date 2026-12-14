//! Fresh retention checks for one private request pin. This adds a data-source
//! condition, never an authorization. Original LO source fences remain required.
use super::{CatalogConfiguration, Error, SnapshotPin};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    time::Duration,
};
use tokio::time::Instant;

struct Check {
    deadline: Instant,
    reply: SyncSender<Result<(), Error>>,
}

enum Request {
    Check(Check),
    Close,
}

/// Runtime-owned transport and a shared, irreversible failure latch. Cloning
/// retains the original pin and lifecycle; evidence cannot deserialize an owner.
#[derive(Clone)]
pub struct SnapshotObserver {
    sender: SyncSender<Request>,
    closed: Arc<AtomicBool>,
    pin: Arc<SnapshotPin>,
    catalog: Arc<CatalogConfiguration>,
}
impl SnapshotObserver {
    pub fn connect(
        configuration: CatalogConfiguration,
        pin: SnapshotPin,
        deadline: Instant,
    ) -> Result<Self, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        let (sender, receiver) = mpsc::sync_channel::<Request>(1);
        let closed = Arc::new(AtomicBool::new(false));
        let pin = Arc::new(pin);
        let worker_closed = closed.clone();
        let worker_pin = pin.clone();
        let catalog = Arc::new(configuration);
        let worker_catalog = catalog.clone();
        std::thread::Builder::new()
            .name("sqlcoord-snapshot-observer".into())
            .spawn(move || {
                let run = || -> Result<(), Error> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| Error::Transport)?;
                    let reader = runtime.block_on(async { worker_catalog.connect() })?;
                    while let Ok(Request::Check(check)) = receiver.recv() {
                        if worker_closed.load(Ordering::Acquire) {
                            break;
                        }
                        let result = runtime.block_on(async {
                            reader.observe(check.deadline).await?.verify(&worker_pin)
                        });
                        let result = if Instant::now() >= check.deadline {
                            Err(Error::Deadline)
                        } else if worker_closed.load(Ordering::Acquire) {
                            Err(Error::Closed)
                        } else {
                            result
                        };
                        let failed = result.is_err();
                        if failed {
                            worker_closed.store(true, Ordering::Release);
                        }
                        if check.reply.send(result).is_err() || failed {
                            break;
                        }
                    }
                    Ok(())
                };
                let _ = run();
                worker_closed.store(true, Ordering::Release);
            })
            .map_err(|_| Error::Transport)?;
        let observer = Self {
            sender,
            closed,
            pin,
            catalog,
        };
        observer.current(deadline)?;
        Ok(observer)
    }

    pub fn pin(&self) -> &SnapshotPin {
        &self.pin
    }

    pub fn observes_same_pin(&self, other: &Self) -> bool {
        self.catalog == other.catalog && self.pin == other.pin
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // Wake an idle worker even when closed clones retain their senders.
        // A full queue already wakes it; the shared latch prevents another read.
        let _ = self.sender.try_send(Request::Close);
    }

    /// Every successful call performs a new HTTP read on the worker's runtime.
    /// Expiry, contention, disconnect and failed checks close all existing clones.
    pub fn current(&self, deadline: Instant) -> Result<(), Error> {
        let receive = || {
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Deadline);
            }
            let bound = deadline.min(now + Duration::from_secs(3));
            let (reply, result) = mpsc::sync_channel(1);
            self.sender
                .try_send(Request::Check(Check {
                    deadline: bound,
                    reply,
                }))
                .map_err(|_| Error::Closed)?;
            result
                .recv_timeout(bound.saturating_duration_since(Instant::now()))
                .map_err(|_| Error::Deadline)??;
            if Instant::now() >= bound {
                return Err(Error::Deadline);
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            Ok(())
        };
        let result = receive();
        if result.is_err() {
            self.close();
        }
        result
    }
}
