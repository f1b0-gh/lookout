use super::{Binding, HuntConfig, Reply, Service, access_error, error, tls, unavailable};
use lookout_access::EnrolledLease;
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};

pub(super) enum Transport {
    Unix {
        worker: PathBuf,
        listener: UnixListener,
        _owner: OwnedSocket,
    },
    Https {
        peer: tls::Peer,
        listener: TcpListener,
    },
}

impl Transport {
    pub(super) fn new(config: &HuntConfig) -> io::Result<Self> {
        match (
            &config.worker_socket,
            &config.authority_socket,
            &config.https,
        ) {
            (Some(worker), Some(authority), None) if worker != authority => {
                private_parent(worker)?;
                let (listener, owner) = listen(authority)?;
                Ok(Self::Unix {
                    worker: worker.clone(),
                    listener,
                    _owner: owner,
                })
            }
            (None, None, Some(https)) => {
                if https.authority_listen.port() == 0 {
                    return Err(io::Error::other(
                        "hunt authority requires a fixed listener port",
                    ));
                }
                let peer = tls::Peer::load(https)?;
                let listener = std::net::TcpListener::bind(https.authority_listen)?;
                listener.set_nonblocking(true)?;
                Ok(Self::Https {
                    peer,
                    listener: TcpListener::from_std(listener)?,
                })
            }
            _ => Err(io::Error::other(
                "configure exactly one complete hunt transport",
            )),
        }
    }

    pub(super) async fn accept(&self) -> io::Result<Pending> {
        match self {
            Self::Unix { listener, .. } => Ok(Pending::Unix(listener.accept().await?.0)),
            Self::Https { peer, listener } => Ok(Pending::Https(
                listener.accept().await?.0,
                peer.server.clone(),
            )),
        }
    }

    async fn connect(&self) -> io::Result<(Stream, &str)> {
        match self {
            Self::Unix { worker, .. } => {
                private_parent(worker)?;
                let meta = fs::symlink_metadata(worker)?;
                if !meta.file_type().is_socket() || meta.mode() & 0o077 != 0 || meta.uid() != uid()?
                {
                    return Err(io::Error::other("hunt worker socket refused"));
                }
                let stream = UnixStream::connect(worker).await?;
                peer(&stream)?;
                Ok((Stream::Unix(stream), "localhost"))
            }
            Self::Https { peer, .. } => Ok((
                Stream::Https(Box::new(peer.connect().await?.into())),
                &peer.host,
            )),
        }
    }
}

pub(super) enum Pending {
    Unix(UnixStream),
    Https(TcpStream, tokio_rustls::TlsAcceptor),
}

impl Pending {
    async fn authenticate(self) -> io::Result<Stream> {
        match self {
            Self::Unix(stream) => {
                peer(&stream)?;
                Ok(Stream::Unix(stream))
            }
            Self::Https(tcp, acceptor) => {
                Ok(Stream::Https(Box::new(acceptor.accept(tcp).await?.into())))
            }
        }
    }
}

enum Stream {
    Unix(UnixStream),
    Https(Box<tokio_rustls::TlsStream<TcpStream>>),
}

impl Stream {
    fn reader(&mut self) -> &mut (dyn AsyncRead + Send + Unpin) {
        match self {
            Self::Unix(s) => s,
            Self::Https(s) => s,
        }
    }

    async fn refuse(&mut self) -> io::Result<()> {
        let response = super::http1::AUTHORITY_DENIED;
        match self {
            Self::Unix(s) => s.write_all(response).await,
            Self::Https(s) => {
                s.write_all(response).await?;
                s.flush().await
            }
        }
    }
}

fn uid() -> io::Result<u32> {
    Ok(fs::metadata("/proc/self")?.uid())
}
pub(super) fn private_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing hunt socket directory"))?;
    let meta = fs::symlink_metadata(parent)?;
    if !path.is_absolute()
        || parent.canonicalize()? != parent
        || !meta.is_dir()
        || meta.uid() != uid()?
        || meta.mode() & 0o077 != 0
        || path.file_name().is_none()
    {
        return Err(io::Error::other(
            "hunt socket requires a canonical private owned parent",
        ));
    }
    Ok(())
}
pub(super) struct OwnedSocket {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if private_parent(&self.path).is_ok()
            && fs::symlink_metadata(&self.path).is_ok_and(|m| {
                m.file_type().is_socket() && m.dev() == self.dev && m.ino() == self.ino
            })
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
pub(super) fn listen(path: &Path) -> io::Result<(UnixListener, OwnedSocket)> {
    private_parent(path)?;
    let listener = UnixListener::bind(path)?;
    let meta = fs::symlink_metadata(path)?;
    let owned = OwnedSocket {
        path: path.into(),
        dev: meta.dev(),
        ino: meta.ino(),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, owned))
}
fn peer(stream: &UnixStream) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid()? {
        return Err(io::Error::other("hunt socket peer refused"));
    }
    Ok(())
}
enum Output<'a> {
    Unix(&'a UnixStream),
    Tcp(&'a TcpStream),
}

impl Output<'_> {
    async fn writable(&self) -> io::Result<()> {
        match self {
            Self::Unix(s) => s.writable().await,
            Self::Tcp(s) => s.writable().await,
        }
    }
    fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(s) => s.try_write(bytes),
            Self::Tcp(s) => s.try_write(bytes),
        }
    }
}

async fn guarded_write(
    stream: &mut Stream,
    lease: &EnrolledLease,
    bytes: &[u8],
) -> Result<(), Reply> {
    match stream {
        Stream::Unix(s) => publish(Output::Unix(s), lease, bytes).await,
        Stream::Https(tls) => {
            for chunk in bytes.chunks(16 * 1024) {
                let (tcp, encrypted) = match tls.as_mut() {
                    tokio_rustls::TlsStream::Client(s) => {
                        let (tcp, session) = s.get_mut();
                        (tcp, tls::records(session, chunk))
                    }
                    tokio_rustls::TlsStream::Server(s) => {
                        let (tcp, session) = s.get_mut();
                        (tcp, tls::records(session, chunk))
                    }
                };
                publish(
                    Output::Tcp(tcp),
                    lease,
                    &encrypted.map_err(|_| unavailable(true))?,
                )
                .await?;
            }
            Ok(())
        }
    }
}

async fn publish(stream: Output<'_>, lease: &EnrolledLease, mut bytes: &[u8]) -> Result<(), Reply> {
    while !bytes.is_empty() {
        stream.writable().await.map_err(|_| unavailable(true))?;
        match lease
            .publish(|_| Ok(stream.try_write(bytes)))
            .await
            .inspect_err(|cause| {
                if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
                    eprintln!("Lookout hunt native socket publication refused: {cause:?}");
                }
            })
            .map_err(access_error)?
        {
            Ok(0) => return Err(unavailable(true)),
            Ok(written) => bytes = &bytes[written..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
            Err(_) => return Err(unavailable(true)),
        }
    }
    Ok(())
}
pub(super) async fn callback(service: Arc<Service>, pending: Pending) -> io::Result<()> {
    let started = std::time::Instant::now();
    // The listener learns the original grant deadline from the authenticated binding.
    let (mut stream, request) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = pending.authenticate().await?;
        let request = crate::transport::read_request(&mut stream.reader()).await?;
        Ok::<_, io::Error>((stream, request))
    })
    .await??;
    let checked = async {
        if request.method() != http::Method::POST || request.uri() != "/v1/authority/check" {
            return None;
        }
        let binding: Binding = serde_json::from_slice(request.body()).ok()?;
        let hunts = service.hunts.as_ref()?;
        let authority = hunts
            .authorities
            .lock()
            .ok()?
            .get(&binding.authority_id)?
            .clone();
        if authority.binding != binding {
            return None;
        }
        let gate = tokio::time::timeout_at(
            authority.delivery.0.work_deadline(),
            hunts.native_output.clone().lock_owned(),
        )
        .await
        .ok()?;
        let membership = tokio::time::timeout_at(
            authority.delivery.0.work_deadline(),
            service.check_hunt_authority(&authority),
        )
        .await
        .ok()?
        .inspect_err(|_| {
            crate::query::trace(
                "hunt_callback_refused",
                started,
                &authority.delivery.0,
                None,
            )
        })
        .ok()?;
        crate::query::trace(
            "hunt_callback_metadata",
            started,
            &authority.delivery.0,
            None,
        );
        Some((authority, membership, gate))
    }
    .await;
    if let Some((authority, mut membership, _native_output)) = checked {
        let driver = membership
            .driver
            .as_mut()
            .ok_or_else(|| io::Error::other("case membership unavailable"))?;
        let lease = &authority.delivery.0;
        let publish = guarded_write(&mut stream, lease, super::http1::AUTHORITY_ALLOWED);
        tokio::select! {
            biased;
            _ = driver => return Err(io::Error::other("case membership lock ended")),
            result = tokio::time::timeout_at(lease.work_deadline(), publish) => {
                result?.map_err(|_| {
                    crate::query::trace("hunt_callback_write_refused", started, lease, None);
                    io::Error::other("hunt authority ended")
                })?;
            }
        }
        crate::query::trace(
            "hunt_callback_complete",
            started,
            &authority.delivery.0,
            None,
        );
    } else {
        stream.refuse().await?;
    }
    Ok(())
}
pub(super) async fn worker(
    transport: &Transport,
    operation: &str,
    body: &[u8],
    lease: &EnrolledLease,
    native_output: tokio::sync::OwnedMutexGuard<()>,
) -> Result<Vec<u8>, Reply> {
    let (mut stream, host) = transport.connect().await.map_err(|_| unavailable(false))?;
    let request = super::http1::worker_request(operation, host, body);
    let started = std::time::Instant::now();
    crate::query::trace("hunt_worker_connected", started, lease, None);
    guarded_write(&mut stream, lease, &request).await?;
    drop(native_output);
    crate::query::trace("hunt_worker_sent", started, lease, None);
    let stream = stream.reader();
    let mut buffer = Vec::new();
    let end = loop {
        if let Some(i) = buffer.windows(4).position(|v| v == b"\r\n\r\n") {
            break i + 4;
        }
        let mut chunk = [0u8; 1024];
        if buffer.len() >= 8192 {
            return Err(unavailable(true));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| unavailable(true))?;
        if n == 0 {
            return Err(unavailable(true));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut response = httparse::Response::new(&mut headers);
    if !response
        .parse(&buffer[..end])
        .map_err(|_| unavailable(true))?
        .is_complete()
    {
        return Err(unavailable(true));
    }
    if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
        eprintln!(
            "Lookout hunt worker status={:?} elapsed={:?}",
            response.code,
            started.elapsed()
        );
    }
    match response.code {
        Some(200..=202) => (),
        Some(400 | 422) => return Err(error(400, "invalid_request")),
        Some(403 | 404) => return Err(error(403, "denied")),
        Some(409) => return Err(error(409, "conflict")),
        Some(429) => return Err(error(429, "capacity")),
        _ => return Err(unavailable(operation != "/v1/hunts/view")),
    }
    let mut length = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(unavailable(true));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !header.value.iter().all(u8::is_ascii_digit) {
                return Err(unavailable(true));
            }
            length = std::str::from_utf8(header.value)
                .ok()
                .and_then(|s| s.parse::<usize>().ok());
            if length.is_none() {
                return Err(unavailable(true));
            }
        }
    }
    let length = length
        .filter(|n| *n <= 4 * 1024 * 1024)
        .ok_or_else(|| unavailable(true))?;
    let mut result = buffer.split_off(end);
    let received = result.len();
    if received > length {
        return Err(unavailable(true));
    }
    result.resize(length, 0);
    stream
        .read_exact(&mut result[received..])
        .await
        .map_err(|_| unavailable(true))?;
    Ok(result)
}
