//! Private inherited channel from a trusted local controller to its authority.
//!
//! This is local bootstrap, not a worker route or remote attestation protocol.
//! The host selects the controller executable and gives only it the child end
//! of a fresh socket pair. The controller must keep that endpoint out of guest
//! processes. A parsed snapshot alone never establishes launch provenance.
use super::{Request, ScopeEvent};
use crate::supervisor::{configured_root, Recovery};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, String>;
const MAX_FRAME: usize = 16_384;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: u8,
    request: Request,
    snapshot: String,
    closed: bool,
}
struct Endpoint {
    stream: UnixStream,
    timeout: Duration,
    available: bool,
    registered: Option<(Request, String)>,
}
impl Endpoint {
    fn new(stream: UnixStream, timeout: Duration) -> Result<Self> {
        bound(timeout)?;
        Ok(Self {
            stream,
            timeout,
            available: true,
            registered: None,
        })
    }
    fn begin(&mut self) -> Result<Instant> {
        if !self.available {
            return Err("scope_channel_closed".into());
        }
        // An error, including a failed persistence callback, permanently poisons
        // the exchange. A missed acknowledgement is never a retry permission.
        self.available = false;
        Ok(Instant::now() + self.timeout)
    }
    fn check(&self, event: &ScopeEvent) -> Result<()> {
        match (&self.registered, event.closed) {
            (None, false) => Ok(()),
            (Some((request, snapshot)), true)
                if request == &event.request && snapshot == &event.snapshot =>
            {
                Ok(())
            }
            _ => Err("scope_channel_sequence".into()),
        }
    }
    fn finish(&mut self, event: &ScopeEvent) {
        if !event.closed {
            self.registered = Some((event.request.clone(), event.snapshot.clone()));
            self.available = true;
        } else {
            self.shutdown();
        }
    }
    fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
    fn read(&mut self, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            self.stream
                .set_read_timeout(Some(remaining(deadline)?))
                .map_err(io_error)?;
            match self.stream.read(bytes) {
                Ok(0) => return Err("scope_channel_eof".into()),
                Ok(n) => bytes = &mut bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            }
        }
        remaining(deadline)?;
        Ok(())
    }
    fn write(&mut self, mut bytes: &[u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            self.stream
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(io_error)?;
            match self.stream.write(bytes) {
                Ok(0) => return Err("scope_channel_write_zero".into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(e)),
            }
        }
        remaining(deadline)?;
        Ok(())
    }
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        self.shutdown();
    }
}
fn bound(timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > Duration::from_secs(120) {
        return Err("scope_channel_timeout_bound".into());
    }
    Ok(())
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "scope_channel_timeout".into())
}
fn io_error(error: std::io::Error) -> String {
    format!("scope_channel_io: {error}")
}

/// The controller endpoint accepts only live launch events. It cannot mint one
/// from bytes. Guest stdin must be replaced by the executor's private protocol.
pub struct Sender {
    endpoint: Endpoint,
}
impl Sender {
    /// Use only in the trusted controller spawned with this module's endpoint
    /// as stdin. The duplicate is close-on-exec; no address or listener exists.
    pub fn from_stdin(timeout: Duration) -> Result<Self> {
        bound(timeout)?;
        let fd = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3).map_err(|e| e.to_string())?;
        let stream = UnixStream::from(fd);
        stream.peer_addr().map_err(io_error)?;
        Ok(Self {
            endpoint: Endpoint::new(stream, timeout)?,
        })
    }
    /// Wait for the authority to persist this observation before returning to
    /// the existing launch gate (or permitting closed-group removal).
    pub fn observe(&mut self, event: ScopeEvent) -> Result<()> {
        let result = self.exchange(&event);
        if result.is_err() {
            self.endpoint.shutdown();
        }
        result
    }
    fn exchange(&mut self, event: &ScopeEvent) -> Result<()> {
        let endpoint = &mut self.endpoint;
        let deadline = endpoint.begin()?;
        endpoint.check(event)?;
        let bytes = serde_json::to_vec(&Frame {
            version: 1,
            request: event.request.clone(),
            snapshot: event.snapshot.clone(),
            closed: event.closed,
        })
        .map_err(|_| "scope_channel_encoding")?;
        if bytes.len() > MAX_FRAME {
            return Err("scope_channel_frame_budget".into());
        }
        endpoint.write(&(bytes.len() as u32).to_be_bytes(), deadline)?;
        endpoint.write(&bytes, deadline)?;
        let mut ack = [0];
        endpoint.read(&mut ack, deadline)?;
        if ack != [1] {
            return Err("scope_channel_acknowledgement".into());
        }
        endpoint.finish(event);
        Ok(())
    }
}

/// Host end bound to its configured local root and its own controller launch.
/// No public constructor accepts a socket, address, JSON or claimed worker PID.
pub struct Receiver {
    endpoint: Endpoint,
    root: PathBuf,
}

/// Give the fresh child endpoint only to a host-selected trusted controller.
/// The callback owns process spawning (sync or async-runtime Command), must
/// consume/drop its Command after spawning, and must arrange child reaping.
/// It must not retain/duplicate the endpoint or pass it to untrusted processes.
/// The returned process handle remains the caller's responsibility on errors.
pub fn spawn<T>(
    root: &Path,
    timeout: Duration,
    spawn_controller: impl FnOnce(Stdio) -> Result<T>,
) -> Result<(T, Receiver)> {
    bound(timeout)?;
    let root = configured_root(root)?;
    let (host, child) = UnixStream::pair().map_err(io_error)?;
    let endpoint = Endpoint::new(host, timeout)?;
    let child = spawn_controller(Stdio::from(OwnedFd::from(child)))?;
    Ok((child, Receiver { endpoint, root }))
}
impl Receiver {
    /// Validate one observation and acknowledge only after `persist` succeeds.
    /// Returns true for closure. The callback must use the original task's
    /// authority/journal and check the full retained assignment. Transport uses
    /// one total deadline; synchronous persistence cannot be preempted, but a
    /// callback finishing after that deadline receives no acknowledgement.
    pub fn observe(&mut self, persist: impl FnOnce(&ScopeEvent) -> Result<()>) -> Result<bool> {
        let result = self.exchange(persist);
        if result.is_err() {
            self.endpoint.shutdown();
        }
        result
    }
    fn exchange(&mut self, persist: impl FnOnce(&ScopeEvent) -> Result<()>) -> Result<bool> {
        let endpoint = &mut self.endpoint;
        let deadline = endpoint.begin()?;
        let mut length = [0; 4];
        endpoint.read(&mut length, deadline)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_FRAME {
            return Err("scope_channel_frame_budget".into());
        }
        let mut bytes = vec![0; length];
        endpoint.read(&mut bytes, deadline)?;
        let frame: Frame = serde_json::from_slice(&bytes).map_err(|_| "scope_channel_encoding")?;
        if frame.version != 1 {
            return Err("scope_channel_version".into());
        }
        let event = ScopeEvent {
            request: frame.request,
            snapshot: frame.snapshot,
            closed: frame.closed,
        };
        endpoint.check(&event)?;
        if event.closed {
            Recovery::validate_closed_snapshot(&self.root, &event.snapshot)?;
        } else {
            Recovery::validate_snapshot(&self.root, &event.snapshot)?;
        }
        remaining(deadline)?;
        persist(&event)?;
        endpoint.write(&[1], deadline)?;
        endpoint.finish(&event);
        Ok(event.closed)
    }
}
