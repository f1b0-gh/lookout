//! Real persistent HTTP connections expose accidental sharing of a transport
//! whose connection tasks belong to a parked current-thread runtime.
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

pub(crate) struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<SocketAddr>>>,
    active_connections: Arc<AtomicUsize>,
    pub(crate) retain_first: Arc<AtomicBool>,
    hold_response: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Server {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let active = active_connections.clone();
        let retain_first = Arc::new(AtomicBool::new(true));
        let retained = retain_first.clone();
        let hold_response = Arc::new(AtomicBool::new(false));
        let held = hold_response.clone();
        let halt = stop.clone();
        let seen = requests.clone();
        let thread = thread::spawn(move || {
            let sequence = Arc::new(AtomicUsize::new(0));
            let mut connections = Vec::new();
            while !halt.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let active = active.clone();
                        active.fetch_add(1, Ordering::SeqCst);
                        let (halt, seen, sequence) = (halt.clone(), seen.clone(), sequence.clone());
                        let retained = retained.clone();
                        let held = held.clone();
                        connections.push(thread::spawn(move || {
                            serve(stream, peer, halt, seen, sequence, retained, held);
                            active.fetch_sub(1, Ordering::SeqCst);
                        }));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("test listener: {error}"),
                }
            }
            for connection in connections {
                connection.join().unwrap();
            }
        });
        Self {
            address,
            stop,
            requests,
            active_connections,
            retain_first,
            hold_response,
            thread: Some(thread),
        }
    }

    pub(crate) async fn observer(&self) -> SnapshotObserver {
        let reader = CatalogReader::local_fixture(self.address, "fixture-token").unwrap();
        let deadline = || Instant::now() + Duration::from_secs(1);
        let pin = reader
            .observe(deadline())
            .await
            .unwrap()
            .select(None)
            .unwrap();
        SnapshotObserver::connect(reader.configuration(), pin, deadline()).unwrap()
    }
}

#[tokio::test]
async fn closing_idle_snapshot_releases_http_transport_with_retained_clone() {
    let server = Server::start();
    let observer = server.observer().await;
    let retained = observer.clone();
    assert!(server.active_connections.load(Ordering::SeqCst) > 0);
    observer.close();
    tokio::time::timeout(Duration::from_secs(1), async {
        while server.active_connections.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("closed snapshot retained its idle HTTP transport");
    assert_eq!(
        retained.current(Instant::now() + Duration::from_secs(1)),
        Err(Error::Closed)
    );
    // A separate request still gets its own live transport after this closure.
    let next = server.observer().await;
    next.current(Instant::now() + Duration::from_secs(1))
        .unwrap();
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn serve(
    mut stream: TcpStream,
    peer: SocketAddr,
    halt: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<SocketAddr>>>,
    sequence: Arc<AtomicUsize>,
    retain_first: Arc<AtomicBool>,
    hold_response: Arc<AtomicBool>,
) {
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut request = Vec::new();
    while !halt.load(Ordering::Acquire) {
        let mut byte = [0u8];
        match stream.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => request.push(byte[0]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => return,
        }
        assert!(request.len() <= 8192);
        if !request.ends_with(b"\r\n\r\n") {
            continue;
        }
        let header = String::from_utf8(std::mem::take(&mut request))
            .unwrap()
            .to_lowercase();
        assert!(header.starts_with("get /v1/namespaces/logs/tables/events_cold http/1.1\r\n"));
        assert!(header.contains("authorization: bearer fixture-token\r\n"));
        seen.lock().unwrap().push(peer);
        while hold_response.load(Ordering::Acquire) && !halt.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(1));
        }
        let snapshot = 71 + sequence.fetch_add(1, Ordering::AcqRel);
        let mut value = document();
        value["metadata"]["current-snapshot-id"] = json!(snapshot);
        let original = value["metadata"]["snapshots"][0].clone();
        value["metadata"]["snapshots"] = json!(
            (71..=snapshot)
                .filter(|id| *id != 71 || retain_first.load(Ordering::Acquire))
                .map(|id| {
                    let mut snapshot = original.clone();
                    snapshot["snapshot-id"] = json!(id);
                    snapshot
                })
                .collect::<Vec<_>>()
        );
        let body = serde_json::to_vec(&value).unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
            body.len()
        );
        if stream.write_all(header.as_bytes()).is_err() || stream.write_all(&body).is_err() {
            return;
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn original_snapshot_observer_reads_fresh_heads_on_its_own_runtime() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    let pin = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    assert_eq!(pin.snapshot_id(), 71);
    let observer = SnapshotObserver::connect(reader.configuration(), pin, deadline()).unwrap();
    let elsewhere = observer.clone();
    thread::spawn(move || {
        elsewhere.current(deadline()).unwrap();
        elsewhere.current(deadline()).unwrap();
    })
    .join()
    .unwrap();
    assert_eq!(
        observer.pin().snapshot_id(),
        71,
        "head replaced the original pin"
    );
    let seen = server.requests.lock().unwrap();
    assert_eq!(seen.len(), 4, "a prior observation was reused");
    assert_ne!(seen[0], seen[1]);
    assert_eq!(seen[1], seen[2]);
    assert_eq!(seen[2], seen[3]);
}

#[tokio::test(flavor = "current_thread")]
async fn missing_snapshot_closes_observer_and_clones_even_after_restoration() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    let pin = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    let observer =
        SnapshotObserver::connect(reader.configuration(), pin.clone(), deadline()).unwrap();
    let clone = observer.clone();
    server.retain_first.store(false, Ordering::Release);
    assert!(observer.current(deadline()).is_err());
    server.retain_first.store(true, Ordering::Release);
    reader
        .observe(deadline())
        .await
        .unwrap()
        .verify(&pin)
        .unwrap();
    assert!(
        clone.current(deadline()).is_err(),
        "restored catalog reopened original observation"
    );
    assert!(observer.current(deadline()).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn expired_snapshot_check_closes_owner_without_starting_a_request() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    let pin = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    let observer = SnapshotObserver::connect(reader.configuration(), pin, deadline()).unwrap();
    let before = server.requests.lock().unwrap().len();
    assert!(
        observer
            .current(Instant::now() - Duration::from_secs(1))
            .is_err()
    );
    assert_eq!(server.requests.lock().unwrap().len(), before);
    assert!(observer.current(deadline()).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn late_success_cannot_reopen_expired_snapshot_observer() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    let pin = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    let observer =
        SnapshotObserver::connect(reader.configuration(), pin.clone(), deadline()).unwrap();
    let clone = observer.clone();
    server.hold_response.store(true, Ordering::Release);
    assert_eq!(
        observer.current(Instant::now() + Duration::from_millis(50)),
        Err(Error::Deadline)
    );
    server.hold_response.store(false, Ordering::Release);
    // Demonstrate a healthy source retaining the pin after the original timeout.
    reader
        .observe(deadline())
        .await
        .unwrap()
        .verify(&pin)
        .unwrap();
    assert_eq!(clone.current(deadline()), Err(Error::Closed));
    assert_eq!(observer.current(deadline()), Err(Error::Closed));
}

#[tokio::test(flavor = "current_thread")]
async fn independent_snapshot_owners_do_not_share_pins_or_failure_latches() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    let first = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    let first = SnapshotObserver::connect(reader.configuration(), first, deadline()).unwrap();
    let second = reader
        .observe(deadline())
        .await
        .unwrap()
        .select(None)
        .unwrap();
    let second = SnapshotObserver::connect(reader.configuration(), second, deadline()).unwrap();
    assert_eq!(first.pin().snapshot_id(), 71);
    assert_eq!(second.pin().snapshot_id(), 73);
    let resumed =
        SnapshotObserver::connect(reader.configuration(), first.pin().clone(), deadline()).unwrap();
    assert!(first.observes_same_pin(&resumed));
    assert!(!first.observes_same_pin(&second));
    let mirror = Server::start().observer().await;
    assert_eq!(first.pin(), mirror.pin());
    assert!(!first.observes_same_pin(&mirror));
    server.retain_first.store(false, Ordering::Release);
    assert_eq!(first.current(deadline()), Err(Error::SnapshotMissing));
    second.current(deadline()).unwrap();
    server.retain_first.store(true, Ordering::Release);
    assert_eq!(first.current(deadline()), Err(Error::Closed));
    second.current(deadline()).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn catalog_transport_on_worker_progresses_with_creator_parked() {
    let server = Server::start();
    let reader = CatalogReader::local_fixture(server.address, "fixture-token").unwrap();
    let deadline = || Instant::now() + Duration::from_secs(1);
    assert_eq!(
        reader
            .observe(deadline())
            .await
            .unwrap()
            .select(None)
            .unwrap()
            .snapshot_id(),
        71
    );
    // Transfer trusted configuration, never the warmed pool. The creator stays
    // synchronously parked while the worker performs two fresh catalog reads.
    let configuration = reader.configuration();
    thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let worker = configuration.connect().unwrap();
                assert_eq!(
                    worker
                        .observe(deadline())
                        .await
                        .unwrap()
                        .select(None)
                        .unwrap()
                        .snapshot_id(),
                    72
                );
                assert_eq!(
                    worker
                        .observe(deadline())
                        .await
                        .unwrap()
                        .select(None)
                        .unwrap()
                        .snapshot_id(),
                    73
                );
            });
    })
    .join()
    .unwrap();
    let seen = server.requests.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_ne!(seen[0], seen[1]);
    assert_eq!(seen[1], seen[2]);
}
