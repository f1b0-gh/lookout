//! Bounded synchronous IPC for isolated local workers.
#[cfg(unix)]
mod pipes;
#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
struct Owned(std::process::Child, Option<crate::admission::Permit>);
#[cfg(unix)]
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        loop {
            match self.0.wait() {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    if let Some(permit) = self.1.take() {
                        permit.retire();
                    }
                    break;
                }
            }
        }
    }
}

/// Unix pipe IPC with a four-second exchange deadline and no helper threads.
/// Unsupported platforms refuse before spawning. Only the direct child is
/// owned here; descendant termination evidence requires the cgroup supervisor.
pub fn run_command(
    command: std::process::Command,
    bytes: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    if limit > 65536 || bytes.len() > limit {
        return Err("worker_input_budget".into());
    }
    run_command_with_limits(command, bytes, limit, std::time::Duration::from_secs(4))
}

/// Explicit bounded IPC budget. The deadline starts before spawning and covers
/// the entire exchange; direct-child cleanup remains independently owned.
/// Limits cannot exceed the largest registered component profile.
/// Existing `run_command` callers retain their 64 KiB/four-second bounds.
pub fn run_command_with_limits(
    command: std::process::Command,
    bytes: &[u8],
    limit: usize,
    timeout: std::time::Duration,
) -> Result<Vec<u8>, String> {
    validate_limits(bytes, limit, timeout)?;
    let deadline = std::time::Instant::now() + timeout;
    run_with(command, |child| {
        exchange_until(child, bytes, limit, deadline)
    })
}

fn validate_limits(bytes: &[u8], limit: usize, timeout: std::time::Duration) -> Result<(), String> {
    let maximum = crate::ComponentProfile::BoundedAnalysisV1;
    if limit > maximum.wire_bytes() || bytes.len() > limit {
        return Err("worker_input_budget".into());
    }
    if timeout.is_zero() || timeout > maximum.timeout() {
        return Err("worker_timeout_budget".into());
    }
    Ok(())
}

pub(crate) fn run_with<T>(
    command: std::process::Command,
    exchange: impl FnOnce(&mut std::process::Child) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(unix)]
    {
        let permit = crate::admission::WORKERS.acquire()?;
        let mut command = command;
        let mut child = Owned(
            command
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?,
            Some(permit),
        );
        exchange(&mut child.0)
    }
    #[cfg(not(unix))]
    {
        let _ = (command, exchange);
        Err("worker_ipc_unix_required".into())
    }
}

/// The caller owns cleanup and quiescence evidence. No child is detached here.
pub(crate) fn exchange(
    child: &mut std::process::Child,
    bytes: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    if limit > 65536 || bytes.len() > limit {
        return Err("worker_input_budget".into());
    }
    exchange_until(
        child,
        bytes,
        limit,
        std::time::Instant::now() + std::time::Duration::from_secs(4),
    )
}

/// Preserve a deadline established before process startup across partial IO.
pub(crate) fn exchange_until(
    child: &mut std::process::Child,
    bytes: &[u8],
    limit: usize,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, String> {
    if limit > crate::ComponentProfile::BoundedAnalysisV1.wire_bytes() || bytes.len() > limit {
        return Err("worker_input_budget".into());
    }
    #[cfg(unix)]
    {
        pipes::exchange(child, bytes, limit, deadline)
    }
    #[cfg(not(unix))]
    {
        let _ = (child, deadline);
        Err("worker_ipc_unix_required".into())
    }
}

/// The confined intermediary inherits the private pipes and owns its child.
#[cfg(target_os = "linux")]
pub(crate) fn inherited(
    mut command: std::process::Command,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let permit = crate::admission::WORKERS.acquire()?;
    let mut child = Owned(
        command
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|_| "worker_spawn")?,
        Some(permit),
    );
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.0.try_wait().map_err(|_| "worker_wait")? {
            return if status.success() {
                Ok(())
            } else {
                Err("worker_failed".into())
            };
        }
        if std::time::Instant::now() >= deadline {
            return Err("worker_deadline".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn exchange_captured(
    child: &mut std::process::Child,
    bytes: &[u8],
    limit: usize,
    capture: &mut crate::native_journal::diagnostics::Capture,
) -> Result<Vec<u8>, String> {
    if limit > 65536 || bytes.len() > limit {
        return Err("worker_input_budget".into());
    }
    let mut eof = false;
    let result = pipes::exchange_captured(
        child,
        bytes,
        limit,
        std::time::Instant::now() + std::time::Duration::from_secs(4),
        &mut |bytes| capture.append(bytes),
        &mut eof,
    );
    capture.seal(eof, result.as_ref().err().map(String::as_str))?;
    result
}
