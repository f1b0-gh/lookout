//! Actual bounded channel writes, independently inspected inside admission.
use super::{
    parent::{emit_reply, Pipe},
    Budget, Message,
};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

fn pair(deadline: Instant) -> (Pipe<UnixStream>, UnixStream) {
    let (sender, receiver) = UnixStream::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    (Pipe::new(sender, deadline).unwrap(), receiver)
}
fn response(receiver: &mut UnixStream) -> (u32, String) {
    let mut length = [0; 4];
    receiver.read_exact(&mut length).unwrap();
    let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
    receiver.read_exact(&mut bytes).unwrap();
    match serde_json::from_slice::<Message>(&bytes).unwrap() {
        Message::Return { id, outcome } => (id, outcome),
        _ => panic!("Wrong channel message"),
    }
}
fn empty(receiver: &mut UnixStream) {
    let mut bytes = [0; 1];
    assert_eq!(
        receiver.read(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn complete_reply_is_observable_before_admission_returns() {
    let (mut sender, mut receiver) = pair(Instant::now() + Duration::from_secs(2));
    let mut budget = Budget::default();
    let mut admitted = false;
    emit_reply(
        &mut sender,
        &mut budget,
        17,
        "protected response",
        |reply| {
            admitted = true;
            assert_eq!(reply.payload(), "protected response");
            reply.emit()?;
            // No later poll or broker callback is needed to produce the whole frame.
            assert_eq!(response(&mut receiver), (17, "protected response".into()));
            empty(&mut receiver);
            Ok(())
        },
    )
    .unwrap();
    assert!(admitted);
    assert!(budget.0 > "protected response".len());
    empty(&mut receiver);
}

#[test]
fn refusal_or_missing_emission_never_releases_prepared_reply() {
    for explicit_refusal in [false, true] {
        let (mut sender, mut receiver) = pair(Instant::now() + Duration::from_secs(2));
        let mut called = false;
        let result = emit_reply(&mut sender, &mut Budget::default(), 1, "secret", |_| {
            called = true;
            if explicit_refusal {
                Err("withdrawn".into())
            } else {
                Ok(())
            }
        });
        assert!(called);
        assert!(result.is_err());
        empty(&mut receiver);
    }
}

#[test]
fn a_reply_cannot_be_emitted_twice_even_when_host_swallows_refusal() {
    let (mut sender, mut receiver) = pair(Instant::now() + Duration::from_secs(2));
    let mut called = false;
    let result = emit_reply(&mut sender, &mut Budget::default(), 2, "once", |reply| {
        called = true;
        reply.emit()?;
        assert!(reply.emit().is_err());
        Ok(())
    });
    assert!(called);
    assert!(result.is_err());
    assert_eq!(response(&mut receiver), (2, "once".into()));
    empty(&mut receiver);
}

#[test]
fn expired_preparation_and_exhausted_channel_refuse_before_admission() {
    for expired in [false, true] {
        let (mut sender, mut receiver) = pair(if expired {
            Instant::now() - Duration::from_secs(1)
        } else {
            Instant::now() + Duration::from_secs(2)
        });
        let mut budget = if expired {
            Budget::default()
        } else {
            Budget(super::CHANNEL_BYTES)
        };
        let mut called = false;
        let result = emit_reply(&mut sender, &mut budget, 1, "secret", |_| {
            called = true;
            Ok(())
        });
        assert!(!called);
        assert!(result.is_err());
        empty(&mut receiver);
    }
}

#[test]
fn full_channel_refuses_without_waiting_retry_or_delayed_flush() {
    let (mut socket, mut receiver) = UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let mut filled = 0;
    loop {
        match socket.write(&[0x55; 4096]) {
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            other => panic!("Unexpected fill result: {other:?}"),
        }
    }
    let mut sender = Pipe::new(socket, Instant::now() + Duration::from_secs(2)).unwrap();
    let mut called = false;
    let started = Instant::now();
    let result = emit_reply(&mut sender, &mut Budget::default(), 3, "secret", |reply| {
        called = true;
        assert!(reply.emit().is_err());
        Ok(())
    });
    assert!(called);
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
    let mut drained = vec![0; filled];
    receiver.read_exact(&mut drained).unwrap();
    assert!(drained.iter().all(|b| *b == 0x55));
    empty(&mut receiver);
}

#[test]
fn admission_cannot_keep_an_expired_reply_alive() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let (mut sender, mut receiver) = pair(deadline);
    let mut called = false;
    let result = emit_reply(&mut sender, &mut Budget::default(), 4, "secret", |reply| {
        called = true;
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(10),
        );
        assert!(reply.emit().is_err());
        Ok(())
    });
    assert!(called);
    assert!(result.is_err());
    empty(&mut receiver);
}

#[test]
fn partial_write_is_uncertain_and_never_retried() {
    use std::{
        os::fd::{AsFd, BorrowedFd},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };
    struct Partial {
        socket: UnixStream,
        writes: Arc<AtomicUsize>,
    }
    impl AsFd for Partial {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.socket.as_fd()
        }
    }
    impl Write for Partial {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.socket.write(&bytes[..3])
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (socket, mut receiver) = UnixStream::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    let writes = Arc::new(AtomicUsize::new(0));
    let mut sender = Pipe::new(
        Partial {
            socket,
            writes: writes.clone(),
        },
        Instant::now() + Duration::from_secs(2),
    )
    .unwrap();
    let mut called = false;
    let result = emit_reply(&mut sender, &mut Budget::default(), 5, "secret", |reply| {
        called = true;
        assert!(reply.emit().is_err());
        assert!(reply.emit().is_err());
        Ok(())
    });
    assert!(called);
    assert!(result.is_err());
    assert_eq!(writes.load(Ordering::SeqCst), 1);
    let mut prefix = [0; 3];
    receiver.read_exact(&mut prefix).unwrap();
    assert_eq!(prefix, [0, 0, 0]);
    empty(&mut receiver);
}
