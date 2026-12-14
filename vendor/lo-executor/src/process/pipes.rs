//! One owner for both pipe directions; no detached work outlives the exchange.
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::{
    io::{ErrorKind, Read, Write},
    os::fd::AsFd,
    process::Child,
    time::{Duration, Instant},
};

fn nonblocking<T: AsFd>(pipe: T) -> Result<T, String> {
    let flags = rustix::fs::fcntl_getfl(&pipe).map_err(|e| e.to_string())?;
    rustix::fs::fcntl_setfl(&pipe, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| e.to_string())?;
    Ok(pipe)
}

pub(super) fn exchange(
    child: &mut Child,
    bytes: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut eof = false;
    exchange_captured(child, bytes, limit, deadline, &mut |_| Ok(()), &mut eof)
}
pub(super) fn exchange_captured(
    child: &mut Child,
    bytes: &[u8],
    limit: usize,
    deadline: Instant,
    capture: &mut impl FnMut(&[u8]) -> Result<(), String>,
    eof: &mut bool,
) -> Result<Vec<u8>, String> {
    // Take both pipes before configuring them so any setup error closes both.
    let input = child.stdin.take();
    let output = child.stdout.take();
    let mut input = Some(nonblocking(input.ok_or("worker_stdin")?)?);
    let mut output = Some(nonblocking(output.ok_or("worker_stdout")?)?);
    let mut stderr = child.stderr.take().map(nonblocking).transpose()?;
    *eof = stderr.is_none();
    let mut sent = 0;
    let mut write_error = None;
    let mut received = Vec::new();
    let mut buffer = [0; 4096];

    loop {
        if Instant::now() >= deadline {
            return Err("worker_deadline".into());
        }
        let exited = child.try_wait().map_err(|e| e.to_string())?;
        if sent == bytes.len() {
            input.take(); // Deliver EOF even when the input was empty.
        }
        if let Some(pipe) = &mut input {
            match pipe.write(&bytes[sent..]) {
                Ok(0) => write_error = Some("worker_stdin_closed".into()),
                Ok(n) => sent += n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => write_error = Some(e.to_string()),
            }
            if sent == bytes.len() || write_error.is_some() {
                input.take();
            }
        }
        if let Some(pipe) = &mut output {
            let available = buffer.len().min(limit + 1 - received.len());
            match pipe.read(&mut buffer[..available]) {
                Ok(0) => {
                    output.take();
                }
                Ok(n) => {
                    let required = received.len() + n;
                    if required > limit {
                        return Err("worker_output_budget".into());
                    }
                    if required > received.capacity() {
                        let capacity = received
                            .capacity()
                            .saturating_mul(2)
                            .max(256)
                            .max(required)
                            .min(limit);
                        received
                            .try_reserve_exact(capacity - received.len())
                            .map_err(|_| "worker_output_allocation")?;
                    }
                    received.extend_from_slice(&buffer[..n]);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if let Some(pipe) = &mut stderr {
            match pipe.read(&mut buffer) {
                Ok(0) => {
                    stderr.take();
                    *eof = true;
                }
                Ok(n) => capture(&buffer[..n])?,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        if let Some(status) = exited {
            if stderr.is_none() && !status.success() {
                return Err("worker_failed".into());
            }
            // Preserve the worker's failure status over an early broken pipe.
            // On successful exit, incomplete input still invalidates the reply.
            if stderr.is_none() {
                if let Some(error) = write_error {
                    return Err(error);
                }
            }
            if input.is_none() && output.is_none() && stderr.is_none() {
                return Ok(received);
            }
        }

        // Pipes can outlive the direct child, or EOF can precede its exit.
        // Periodically check its status even when no descriptor becomes ready.
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout = Timespec::try_from(remaining.min(Duration::from_millis(5)))
            .map_err(|e| e.to_string())?;
        let mut descriptors = Vec::with_capacity(3);
        if let Some(pipe) = &input {
            descriptors.push(PollFd::new(pipe, PollFlags::OUT));
        }
        if let Some(pipe) = &output {
            descriptors.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(pipe) = &stderr {
            descriptors.push(PollFd::new(pipe, PollFlags::IN));
        }
        let ready = poll(&mut descriptors, Some(&timeout));
        match ready {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}
