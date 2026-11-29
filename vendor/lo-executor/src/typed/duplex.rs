//! Private framed worker channel. Sequence numbers are local transport ordering,
//! never task IDs, reservations or evidence about provider effects.
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};

const FRAME_BYTES: usize = 65536;
const CHANNEL_BYTES: usize = 512 * 1024;
pub(super) const CALLS: u32 = 32;

#[cfg(all(test, target_os = "linux"))]
mod reply_tests;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub(super) enum Message {
    Call {
        id: u32,
        slot: String,
        input: String,
    },
    Return {
        id: u32,
        outcome: String,
    },
    Finished {
        result: Result<String, String>,
    },
}
#[derive(Default)]
pub(super) struct Budget(usize);
impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), String> {
        if bytes == 0 || bytes > FRAME_BYTES || self.0 + bytes + 4 > CHANNEL_BYTES {
            return Err("typed_channel_budget".into());
        }
        self.0 += bytes + 4;
        Ok(())
    }
}
pub(super) fn read<T: DeserializeOwned>(
    input: &mut impl Read,
    budget: &mut Budget,
) -> Result<T, String> {
    let mut length = [0; 4];
    input
        .read_exact(&mut length)
        .map_err(|_| "typed_channel_read")?;
    let length = u32::from_be_bytes(length) as usize;
    budget.charge(length)?;
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|_| "typed_channel_read")?;
    crate::worker::decode(&bytes).map_err(|_| "typed_channel_frame".into())
}
pub(super) fn write(
    value: &impl Serialize,
    output: &mut impl Write,
    budget: &mut Budget,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|_| "typed_channel_frame")?;
    budget.charge(bytes.len())?;
    output
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| output.write_all(&bytes))
        .and_then(|_| output.flush())
        .map_err(|_| "typed_channel_write".into())
}

// No detached I/O threads. Nonblocking pipes and poll apply the same absolute
// deadline to partial headers, payloads, writes, host waits and final EOF.
#[cfg(target_os = "linux")]
mod parent {
    use super::*;
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use std::{
        os::fd::AsFd,
        time::{Duration, Instant},
    };
    pub(super) struct Pipe<T> {
        inner: T,
        deadline: Instant,
    }
    impl<T: AsFd> Pipe<T> {
        pub(super) fn new(inner: T, deadline: Instant) -> Result<Self, String> {
            let flags = rustix::fs::fcntl_getfl(&inner).map_err(|_| "typed_channel_flags")?;
            rustix::fs::fcntl_setfl(&inner, flags | rustix::fs::OFlags::NONBLOCK)
                .map_err(|_| "typed_channel_flags")?;
            Ok(Self { inner, deadline })
        }
        fn ready(&self, flags: PollFlags) -> std::io::Result<()> {
            loop {
                let remaining = self.deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                let mut fds = [PollFd::new(&self.inner, flags)];
                let timeout = Timespec::try_from(remaining).map_err(std::io::Error::other)?;
                match poll(&mut fds, Some(&timeout)) {
                    Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                    Ok(_) => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    impl<T: AsFd + Read> Read for Pipe<T> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            loop {
                self.ready(PollFlags::IN)?;
                match self.inner.read(buf) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue
                    }
                    result => return result,
                }
            }
        }
    }
    impl<T: AsFd + Write> Write for Pipe<T> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            loop {
                self.ready(PollFlags::OUT)?;
                match self.inner.write(buf) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue
                    }
                    result => return result,
                }
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    pub(super) fn emit_reply<T: AsFd + Write>(
        output: &mut Pipe<T>,
        budget: &mut Budget,
        id: u32,
        outcome: &str,
        admit: impl FnOnce(&mut crate::typed::ReplyEmitter<'_>) -> Result<(), String>,
    ) -> Result<(), String> {
        if Instant::now() >= output.deadline {
            return Err("typed_reply_deadline".into());
        }
        let bytes = serde_json::to_vec(&Message::Return {
            id,
            outcome: outcome.into(),
        })
        .map_err(|_| "typed_channel_frame")?;
        budget.charge(bytes.len())?;
        let mut frame = Vec::with_capacity(bytes.len() + 4);
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&bytes);
        let mut reply = crate::typed::ReplyEmitter::new(outcome, || {
            if Instant::now() >= output.deadline {
                return Err("typed_reply_deadline".into());
            }
            // Bypass Pipe::write: it polls and retries. Admission covers exactly
            // this nonblocking attempt; partial/error outcomes remain uncertain.
            let written = output
                .inner
                .write(&frame)
                .map_err(|_| "typed_reply_write")?;
            if written != frame.len() {
                return Err("typed_reply_partial".into());
            }
            if Instant::now() >= output.deadline {
                return Err("typed_reply_deadline".into());
            }
            Ok(())
        });
        admit(&mut reply)?;
        reply.finish()
    }
    pub(in crate::typed) struct ReplyPort<'a> {
        input: &'a mut Pipe<std::process::ChildStdin>,
        budget: &'a mut Budget,
        id: u32,
        attempted: bool,
        completed: bool,
    }
    impl ReplyPort<'_> {
        fn begin(&mut self) -> Result<(), String> {
            self.completed = false;
            if std::mem::replace(&mut self.attempted, true) {
                return Err("typed_reply_already_attempted".into());
            }
            Ok(())
        }
        pub(in crate::typed) fn plain(&mut self, outcome: String) -> Result<(), String> {
            self.begin()?;
            write(
                &Message::Return {
                    id: self.id,
                    outcome,
                },
                self.input,
                self.budget,
            )?;
            self.completed = true;
            Ok(())
        }
        pub(in crate::typed) fn admitted(
            &mut self,
            outcome: &str,
            admit: impl FnOnce(&mut crate::typed::ReplyEmitter<'_>) -> Result<(), String>,
        ) -> Result<(), String> {
            self.begin()?;
            emit_reply(self.input, self.budget, self.id, outcome, admit)?;
            self.completed = true;
            Ok(())
        }
    }
    pub(in crate::typed) fn exchange(
        child: &mut std::process::Child,
        request: &impl Serialize,
        timeout: Duration,
        mut call: impl FnMut(&str, &str, Instant, &mut ReplyPort<'_>) -> Result<(), String>,
    ) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        let mut input = Pipe::new(child.stdin.take().ok_or("typed_channel_stdin")?, deadline)?;
        let mut output = Pipe::new(child.stdout.take().ok_or("typed_channel_stdout")?, deadline)?;
        let mut budget = Budget::default();
        write(request, &mut input, &mut budget)?;
        let mut next = 1;
        let result = loop {
            match read(&mut output, &mut budget)? {
                Message::Call {
                    id,
                    slot,
                    input: arguments,
                } if id == next && id <= CALLS => {
                    // Consume before dispatch; any error ends this channel.
                    next += 1;
                    let mut port = ReplyPort {
                        input: &mut input,
                        budget: &mut budget,
                        id,
                        attempted: false,
                        completed: false,
                    };
                    call(&slot, &arguments, deadline, &mut port)?;
                    if !port.completed {
                        return Err("typed_reply_not_emitted".into());
                    }
                }
                Message::Finished { result } => break result,
                _ => return Err("typed_channel_order".into()),
            }
        };
        drop(input);
        let mut trailing = [0];
        if output
            .read(&mut trailing)
            .map_err(|_| "typed_channel_eof")?
            != 0
        {
            return Err("typed_channel_trailing".into());
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|_| "worker_wait")? {
                if !status.success() {
                    return Err("worker_failed".into());
                }
                return result;
            }
            if Instant::now() >= deadline {
                return Err("worker_deadline".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
#[cfg(target_os = "linux")]
pub(super) use parent::exchange;

pub(super) struct Client(std::sync::Mutex<ClientIo>);
struct ClientIo {
    input: std::io::Stdin,
    output: std::io::Stdout,
    budget: Budget,
    next: u32,
}
impl Client {
    pub(super) fn new(budget: Budget) -> Self {
        Self(std::sync::Mutex::new(ClientIo {
            input: std::io::stdin(),
            output: std::io::stdout(),
            budget,
            next: 1,
        }))
    }
    pub(super) fn finish(&self, result: Result<String, String>) -> Result<(), String> {
        let mut io = self.0.lock().map_err(|_| "typed_channel_lock")?;
        let ClientIo { output, budget, .. } = &mut *io;
        write(&Message::Finished { result }, output, budget)
    }
}
impl super::Host for Client {
    fn call<'a>(
        &'a self,
        slot: &'a str,
        _tool: &'a super::ToolRef,
        input: &'a [u8],
    ) -> super::HostFuture<'a> {
        Box::pin(async move {
            // This first profile serializes imports. Refuse concurrent use instead
            // of buffering unbounded guest calls or holding an authority guard.
            let mut io = self.0.try_lock().map_err(|_| "typed_channel_busy")?;
            let ClientIo {
                input: reader,
                output,
                budget,
                next,
            } = &mut *io;
            let id = *next;
            if id > CALLS {
                return Err("typed_host_call_budget".into());
            }
            *next += 1;
            write(
                &Message::Call {
                    id,
                    slot: slot.into(),
                    input: std::str::from_utf8(input)
                        .map_err(|_| "typed_host_input")?
                        .into(),
                },
                output,
                budget,
            )?;
            let Message::Return {
                id: received,
                outcome,
            } = read(reader, budget)?
            else {
                return Err("typed_channel_order".into());
            };
            if received != id {
                return Err("typed_channel_order".into());
            }
            lo_mcp_wit::CallOutcome::parse(outcome.as_bytes())
                .map_err(|_| "typed_host_output".into())
        })
    }
}
