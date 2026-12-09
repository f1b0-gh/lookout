use super::{ReadGrant, denied};
use lo_gnap_client::OwnedResourceObservation;
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

type Refresh = Pin<Box<dyn Future<Output = io::Result<OwnedResourceObservation>> + Send>>;
/// Recheck the retained grant before each database or response write, including a retry after Pending.
pub(crate) struct ReviewedSocket {
    stream: TcpStream,
    grant: Arc<ReadGrant>,
    refresh: Option<Refresh>,
    failed: bool,
}
impl ReviewedSocket {
    pub(crate) fn new(stream: TcpStream, grant: Arc<ReadGrant>) -> Self {
        Self {
            stream,
            grant,
            refresh: None,
            failed: false,
        }
    }
    fn guarded<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.failed {
            return Poll::Ready(Err(denied()));
        }
        let future = self.refresh.get_or_insert_with(|| {
            let grant = self.grant.clone();
            Box::pin(async move { grant.refresh().await })
        });
        let observation = ready!(future.as_mut().poll(cx));
        self.refresh = None;
        let outcome = observation.and_then(|obs| {
            self.grant
                .publish(&obs, || poll(Pin::new(&mut self.stream), cx))
        });
        match outcome {
            Ok(result) => result,
            Err(error) => {
                self.failed = true;
                Poll::Ready(Err(error))
            }
        }
    }
}
impl AsyncRead for ReviewedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for ReviewedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.guarded(cx, |out, cx| {
            out.poll_write(cx, &buf[..buf.len().min(65536)])
        })
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.guarded(cx, |out, cx| out.poll_flush(cx))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.guarded(cx, |out, cx| out.poll_shutdown(cx))
    }
}
