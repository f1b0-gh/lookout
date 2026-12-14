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
/// The private database stages one scoped read under its admission observation.
/// Each write to the browser needs a new online decision, including after backpressure.
pub(crate) struct ReviewedSocket {
    stream: TcpStream,
    grant: Arc<ReadGrant>,
    destination: Destination,
    refresh: Option<Refresh>,
    failed: bool,
}
pub(crate) enum Destination {
    Database,
    Browser,
}
impl ReviewedSocket {
    pub(crate) fn new(stream: TcpStream, grant: Arc<ReadGrant>, destination: Destination) -> Self {
        Self {
            stream,
            grant,
            destination,
            refresh: None,
            failed: false,
        }
    }
    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.failed {
            return Poll::Ready(Err(denied()));
        }
        let current = match self.destination {
            Destination::Database => None,
            Destination::Browser => {
                if self.refresh.is_none() {
                    ready!(self.stream.poll_write_ready(cx))?;
                }
                let future = self.refresh.get_or_insert_with(|| {
                    let grant = self.grant.clone();
                    Box::pin(async move { grant.refresh().await })
                });
                let observation = ready!(future.as_mut().poll(cx));
                self.refresh = None;
                match observation {
                    Ok(observation) => Some(observation),
                    Err(error) => {
                        self.failed = true;
                        return Poll::Ready(Err(error));
                    }
                }
            }
        };
        match self.grant.publish(current.as_ref(), || {
            Pin::new(&mut self.stream).poll_write(cx, &buf[..buf.len().min(65536)])
        }) {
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
        self.write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
