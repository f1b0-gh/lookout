//! TCP publication under one original enrolled request. The trusted executor
//! selects the connection and verifies its native target; this transport grants
//! no permission to choose another endpoint or execute unadmitted SQL.
//!
//! Preparation owns bounded bytes so borrowed resource guards can surround the
//! actual TCP poll. Every Pending socket poll drops all source fences before
//! waiting. Reads remain private to the executor; public delivery is guarded too.
use crate::{EnrolledLease, Error, Result};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

const MAX_WRITE: usize = 65536;
type Step = Poll<io::Result<usize>>;
type Preparing = Pin<Box<dyn Future<Output = Result<Step>> + Send>>;
struct Pending {
    bytes: Arc<[u8]>,
    future: Preparing,
}

pub struct EnrolledSocket {
    inner: Arc<Mutex<TcpStream>>,
    lease: Arc<EnrolledLease>,
    valid_until: Option<std::time::SystemTime>,
    waker: Arc<Mutex<Option<Waker>>>,
    pending: Option<Pending>,
    failed: bool,
}
impl EnrolledSocket {
    pub fn new(inner: TcpStream, lease: Arc<EnrolledLease>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            lease,
            valid_until: None,
            waker: Arc::new(Mutex::new(None)),
            pending: None,
            failed: false,
        }
    }
    /// An additional producer-owned disclosure deadline. Check it inside the
    /// final native fence before each TCP write, including backpressure retries.
    pub fn with_valid_until(mut self, valid_until: Option<std::time::SystemTime>) -> Self {
        self.valid_until = valid_until;
        self
    }
    fn fail(&mut self) {
        self.failed = true;
        self.pending = None;
        self.lease.close();
    }
    fn poll_output(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Step {
        if self.failed {
            return Poll::Ready(Err(denied()));
        }
        // A retry may extend the remaining buffer, but cannot replace the
        // original bounded prefix while its authority is being prepared.
        if self
            .pending
            .as_ref()
            .is_some_and(|p| !bytes.starts_with(&p.bytes))
        {
            self.fail();
            return Poll::Ready(Err(denied()));
        }
        let updated = self
            .waker
            .lock()
            .map(|mut w| *w = Some(cx.waker().clone()))
            .is_ok();
        if !updated {
            self.fail();
            return Poll::Ready(Err(denied()));
        }
        if self.pending.is_none() {
            let bytes: Arc<[u8]> = Arc::from(&bytes[..bytes.len().min(MAX_WRITE)]);
            self.pending = Some(Pending {
                future: Box::pin(prepare(
                    self.inner.clone(),
                    self.lease.clone(),
                    self.valid_until,
                    self.waker.clone(),
                    bytes.clone(),
                )),
                bytes,
            });
        }
        let result = match self
            .pending
            .as_mut()
            .expect("preparation installed")
            .future
            .as_mut()
            .poll(cx)
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result,
        };
        self.pending = None;
        match result {
            Ok(Poll::Ready(Err(error))) => {
                self.fail();
                Poll::Ready(Err(error))
            }
            Ok(result) => result,
            Err(_) => {
                self.fail();
                Poll::Ready(Err(denied()))
            }
        }
    }
}
async fn prepare(
    inner: Arc<Mutex<TcpStream>>,
    lease: Arc<EnrolledLease>,
    valid_until: Option<std::time::SystemTime>,
    waker: Arc<Mutex<Option<Waker>>>,
    bytes: Arc<[u8]>,
) -> Result<Step> {
    lease
        .with_output_guard(|guard| {
            let mut socket = inner.lock().map_err(|_| Error::Unavailable)?;
            let waker = waker
                .lock()
                .map_err(|_| Error::Unavailable)?
                .clone()
                .ok_or(Error::Unavailable)?;
            let mut cx = Context::from_waker(&waker);
            guard.check()?;
            if valid_until.is_some_and(|until| std::time::SystemTime::now() >= until) {
                return Err(Error::Unavailable);
            }
            Ok(Pin::new(&mut *socket).poll_write(&mut cx, &bytes))
        })
        .await
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "enrolled operation authority unavailable",
    )
}
impl Drop for EnrolledSocket {
    fn drop(&mut self) {
        // Idle connection disposal may precede result delivery on another socket
        // under this same request. Abandoning active preparation closes the child.
        if self.pending.is_some() {
            self.lease.close();
        }
    }
}
impl AsyncRead for EnrolledSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inner.lock() {
            Ok(mut socket) => Pin::new(&mut *socket).poll_read(cx, buf),
            Err(_) => Poll::Ready(Err(io::Error::other("enrolled socket unavailable"))),
        }
    }
}
impl AsyncWrite for EnrolledSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_output(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // TcpStream::poll_flush is a no-op: neither it nor this wrapper buffers
        // successful writes. It grants no authority/liveness evidence. Never
        // turn a flush into publication of an abandoned staged write.
        if self.failed || self.pending.is_some() {
            self.fail();
            return Poll::Ready(Err(denied()));
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            self.fail();
        }
        // TcpStream shutdown emits no staged application bytes.
        match self.inner.lock() {
            Ok(mut socket) => Pin::new(&mut *socket).poll_shutdown(cx),
            Err(_) => Poll::Ready(Err(io::Error::other("enrolled socket unavailable"))),
        }
    }
}
