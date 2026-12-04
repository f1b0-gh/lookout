//! Carry opaque HTTP exchanges on an already authenticated beneficiary stream.
use lo_hop::{channel::WicStream, routing::RoutedIo};
use serde_json::{json, Value};
use std::{io, path::Path};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::{timeout, Duration},
};

pub type Stream = WicStream<RoutedIo>;
const MAX_BYTES: usize = 1 << 20;
const MAX_REQUESTS: u32 = 256;
const LOCAL_IO: Duration = Duration::from_secs(90);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn local_bytes(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("local message exceeds byte limit"));
    }
    Ok(bytes)
}

pub(super) async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = reader.read_u32().await? as usize;
    if length > MAX_BYTES {
        return Err(invalid("WIC frame exceeds byte limit"));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub(super) async fn send_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid("message exceeds byte limit"));
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(bytes).await?;
    writer.flush().await
}

struct Counts {
    exchanges: u32,
    backend_unavailable: u32,
    request_bytes: u64,
    response_bytes: u64,
}

impl Counts {
    fn start() -> Self {
        Self {
            exchanges: 0,
            backend_unavailable: 0,
            request_bytes: 0,
            response_bytes: 0,
        }
    }

    fn admit(&self) -> io::Result<()> {
        if self.exchanges >= MAX_REQUESTS {
            return Err(invalid("stream exchange limit exceeded"));
        }
        Ok(())
    }

    fn record(&mut self, request: usize, response: usize) {
        self.exchanges += 1;
        self.backend_unavailable += u32::from(response == 0);
        self.request_bytes += request as u64;
        self.response_bytes += response as u64;
    }

    fn report(&self) -> Value {
        json!({"requests": self.exchanges, "backend_unavailable": self.backend_unavailable, "request_bytes": self.request_bytes,
               "response_bytes": self.response_bytes})
    }
}

pub async fn client(stream: &mut Stream, socket: &Path) -> io::Result<Value> {
    let listener = UnixListener::bind(socket)?;
    let mut counts = Counts::start();
    loop {
        let (mut local, _) = listener.accept().await?;
        let request = timeout(LOCAL_IO, local_bytes(&mut local)).await??;
        if request.is_empty() {
            send_frame(stream, &[]).await?;
            stream.shutdown().await?;
            if !local_bytes(stream).await?.is_empty() {
                return Err(invalid("unexpected trailing WIC data"));
            }
            return Ok(counts.report());
        }
        counts.admit()?;
        stream
            .evidence()
            .ensure_current()
            .await
            .map_err(io::Error::other)?;
        send_frame(stream, &request).await?;
        let reply = read_frame(stream).await?;
        timeout(LOCAL_IO, local.write_all(&reply)).await??;
        local.shutdown().await?;
        counts.record(request.len(), reply.len());
    }
}

fn backend_unavailable(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
    )
}

async fn backend_reply(socket: &Path, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut backend = UnixStream::connect(socket).await?;
    backend.write_all(request).await?;
    backend.shutdown().await?;
    local_bytes(&mut backend).await
}

pub async fn beneficiary(stream: &mut Stream, socket: &Path) -> io::Result<Value> {
    let mut counts = Counts::start();
    loop {
        let request = read_frame(stream).await?;
        if request.is_empty() {
            stream.shutdown().await?;
            if !local_bytes(stream).await?.is_empty() {
                return Err(invalid("unexpected trailing WIC data"));
            }
            return Ok(counts.report());
        }
        counts.admit()?;
        stream
            .evidence()
            .ensure_current()
            .await
            .map_err(io::Error::other)?;
        let reply = match timeout(LOCAL_IO, backend_reply(socket, &request)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) if backend_unavailable(error.kind()) => Vec::new(),
            Err(_) => Vec::new(),
            Ok(Err(error)) => return Err(error),
        };
        // An empty response frame reports a disconnected HTTP backend for this one exchange.
        send_frame(stream, &reply).await?;
        counts.record(request.len(), reply.len());
    }
}

#[tokio::test]
async fn frames_reject_overflow_and_truncation() {
    let mut frame = Vec::new();
    let full = vec![7; MAX_BYTES];
    send_frame(&mut frame, &full).await.unwrap();
    assert_eq!(read_frame(&mut frame.as_slice()).await.unwrap(), full);
    assert!(read_frame(&mut &frame[..frame.len() - 1]).await.is_err());
    let over = MAX_BYTES as u32 + 1;
    assert!(read_frame(&mut over.to_be_bytes().as_slice())
        .await
        .is_err());
    let over = vec![0; MAX_BYTES + 1];
    assert!(local_bytes(&mut over.as_slice()).await.is_err());
    assert!(send_frame(&mut frame, &over).await.is_err());
}
