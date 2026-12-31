//! The trusted executor binds one operation to one TCP connection. Reads remain
//! private to that executor; its public reply needs its own guarded socket.
//! Every actual TCP write poll refreshes the original authority. A Pending I/O
//! poll drops its fences before waiting. This does not roll back bytes already
//! accepted by the peer, or make remote commit acknowledgements infallible.
pub use crate::enrolled_io::EnrolledSocket;
use crate::{Publication, SharedLease};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

type Preparing = Pin<Box<dyn Future<Output = crate::Result<Publication>> + Send>>;
pub struct AuthorizedSocket {
    inner: TcpStream,
    lease: SharedLease,
    preparing: Option<Preparing>,
    failed: bool,
}
impl AuthorizedSocket {
    pub fn new(inner: TcpStream, lease: SharedLease) -> Self {
        Self {
            inner,
            lease,
            preparing: None,
            failed: false,
        }
    }
    fn admission(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Publication>> {
        if self.failed {
            return Poll::Ready(Err(denied()));
        }
        let pending = self
            .preparing
            .get_or_insert_with(|| Box::pin(Publication::prepare(self.lease.clone())));
        match pending.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.preparing = None;
                match result {
                    Ok(publication) => Poll::Ready(Ok(publication)),
                    Err(_) => {
                        self.failed = true;
                        Poll::Ready(Err(denied()))
                    }
                }
            }
        }
    }
}
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "operation authority unavailable",
    )
}
impl AsyncRead for AuthorizedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for AuthorizedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Wait for space before opening the original stores. Readiness is a
        // hint only. The actual poll below still requires fresh publication.
        if !self.failed && self.preparing.is_none() {
            std::task::ready!(self.inner.poll_write_ready(cx))?;
        }
        let publication = match self.admission(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(p)) => p,
        };
        match publication.publish(|| Pin::new(&mut self.inner).poll_write(cx, buf)) {
            Ok(result) => result,
            Err(_) => {
                self.failed = true;
                Poll::Ready(Err(denied()))
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Only the concrete, unbuffered TcpStream is wrapped here. Flush
        // publishes no bytes and conveys no authority. As in EnrolledSocket,
        // discard an abandoned admission and keep that socket failed closed.
        if self.preparing.take().is_some() || self.failed {
            self.failed = true;
            return Poll::Ready(Err(denied()));
        }
        Poll::Ready(Ok(()))
    }
    // TcpStream shutdown does not flush a user-space buffer or publish more data.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.preparing = None;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
