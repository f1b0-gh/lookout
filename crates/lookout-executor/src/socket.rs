//! Private connection phases: preparation, guarded analyst work, final metadata.
//! Only Executor owns the phase selector and client. Final metadata is terminal:
//! it cannot return to analyst work or accept a caller callback/statement.
use lookout_access::{EnrolledLease, io::EnrolledSocket};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

pub(super) const PREPARATION: u8 = 0;
pub(super) const ANALYST: u8 = 1;
pub(super) const FINAL_METADATA: u8 = 2;

pub(super) struct Socket {
    // Two private descriptors for the same TCP connection. Exactly one is
    // polled in each phase; no concurrent reader or writer owns either handle.
    metadata: TcpStream,
    guarded: EnrolledSocket,
    lease: Arc<EnrolledLease>,
    requested: Arc<AtomicU8>,
    phase: u8,
}
impl Socket {
    pub fn new(
        stream: TcpStream,
        lease: Arc<EnrolledLease>,
        requested: Arc<AtomicU8>,
    ) -> io::Result<Self> {
        let stream = stream.into_std()?;
        let duplicate = stream.try_clone()?;
        Ok(Self {
            metadata: TcpStream::from_std(stream)?,
            guarded: EnrolledSocket::new(TcpStream::from_std(duplicate)?, lease.clone()),
            lease,
            requested,
            phase: PREPARATION,
        })
    }
    fn transition(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let requested = self.requested.load(Ordering::Acquire);
        if requested == self.phase {
            return Poll::Ready(Ok(()));
        }
        match (self.phase, requested) {
            (PREPARATION, ANALYST) => self.phase = ANALYST,
            (ANALYST, FINAL_METADATA) => {
                // Flush is a no-op for this unbuffered TCP transport, but rejects
                // a pending write. The terminal phase cannot abandon or redirect
                // staged analyst bytes.
                match Pin::new(&mut self.guarded).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => self.phase = FINAL_METADATA,
                }
            }
            _ => {
                self.lease.close();
                return Poll::Ready(Err(io::Error::other(
                    "Invalid private query phase transition",
                )));
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        std::task::ready!(self.transition(cx))?;
        if self.phase == ANALYST {
            Pin::new(&mut self.guarded).poll_read(cx, buf)
        } else {
            Pin::new(&mut self.metadata).poll_read(cx, buf)
        }
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.transition(cx))?;
        if self.phase == ANALYST {
            Pin::new(&mut self.guarded).poll_write(cx, buf)
        } else {
            Pin::new(&mut self.metadata).poll_write(cx, buf)
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.transition(cx))?;
        if self.phase == ANALYST {
            Pin::new(&mut self.guarded).poll_flush(cx)
        } else {
            Pin::new(&mut self.metadata).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.transition(cx))?;
        if self.phase == ANALYST {
            Pin::new(&mut self.guarded).poll_shutdown(cx)
        } else {
            Pin::new(&mut self.metadata).poll_shutdown(cx)
        }
    }
}
