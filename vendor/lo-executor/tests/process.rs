#![cfg(target_os = "linux")]

use lo_executor::process::run_command;
use std::{os::unix::fs::DirBuilderExt, process::Command, time::Duration};

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "lo-process-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Exclusive creation rejects an existing path; only this user can
        // replace the fixture's PID file or redirect its shell output.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn shell(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command
}

fn resources() -> (usize, usize) {
    (
        std::fs::read_dir("/proc/self/task").unwrap().count(),
        std::fs::read_dir("/proc/self/fd").unwrap().count(),
    )
}

fn assert_deadline(elapsed: Duration) {
    assert!(
        (Duration::from_millis(3500)..Duration::from_secs(6)).contains(&elapsed),
        "the four-second deadline must neither fire early nor wait for pipe owners: {elapsed:?}"
    );
}

#[test]
fn inherited_pipes_release_callers_resources() {
    // Isolate resource counts from the other tests and their child processes.
    const CHILD: &str = "LO_PROCESS_RESOURCE_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inherited_pipes_release_callers_resources",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    // Keep the descendant alive well past the exchange deadline, then clean it
    // up before asserting. It is deliberately outside cgroup supervision.
    let directory = Directory::new();
    let pid_file = directory.0.join("descendant");
    for (exit, expected) in [(0, "worker_deadline"), (7, "worker_failed")] {
        let before = resources();
        let mut command = shell(&format!(
            "sleep 30 & printf '%s' \"$!\" > \"$1\"; exit {exit}"
        ));
        command.arg("fixture").arg(&pid_file);
        let start = std::time::Instant::now();
        let result = run_command(command, b"", 128);
        let elapsed = start.elapsed();
        let after = resources();
        let pid = std::fs::read_to_string(&pid_file).unwrap().parse().unwrap();
        let descendant = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(pid).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        rustix::process::pidfd_send_signal(&descendant, rustix::process::Signal::KILL).unwrap();
        std::fs::remove_file(&pid_file).unwrap();
        assert_eq!(result, Err(expected.into()));
        assert!(elapsed < Duration::from_secs(6), "{elapsed:?}");
        if exit == 0 {
            assert_deadline(elapsed);
        }
        assert_eq!(
            after, before,
            "threads and descriptors must be released on exit {exit}"
        );
    }
}

#[test]
fn drains_stdout_while_stdin_is_backpressured() {
    let input = vec![42; 65536];
    let output = run_command(
        shell("head -c 65536 /dev/zero; test \"$(wc -c)\" -eq 65536"),
        &input,
        65536,
    )
    .unwrap();
    assert_eq!(output, vec![0; 65536]);
}

#[test]
fn closes_empty_stdin_and_accepts_empty_output() {
    assert_eq!(run_command(shell("cat"), b"", 0), Ok(Vec::new()));
}

#[test]
fn small_replies_do_not_retain_the_entire_output_allowance() {
    for payload in [vec![], b"ok".to_vec(), vec![b'x'; 300]] {
        let output = run_command(shell("cat"), &payload, 65_536).unwrap();
        assert_eq!(output, payload);
        let maximum = if output.is_empty() {
            0
        } else {
            output.len().max(256).next_power_of_two()
        };
        assert!(
            output.capacity() <= maximum,
            "{} bytes retained capacity {} with maximum {maximum}",
            output.len(),
            output.capacity()
        );
    }
}

#[test]
fn preserves_output_and_requires_successful_exit() {
    assert_eq!(
        run_command(shell("cat"), b"payload", 7),
        Ok(b"payload".to_vec())
    );
    assert_eq!(
        run_command(shell("printf ok; exit 7"), b"", 2),
        Err("worker_failed".into())
    );
}

#[test]
fn rejects_output_overflow_without_waiting_for_producer_exit() {
    let start = std::time::Instant::now();
    assert_eq!(
        run_command(shell("exec yes x"), b"", 128),
        Err("worker_output_budget".into())
    );
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn deadline_covers_blocked_stdin_and_closed_stdout() {
    let input = vec![1; 65536];
    let start = std::time::Instant::now();
    assert_eq!(
        run_command(shell("exec 1>&-; exec sleep 30"), &input, 65536),
        Err("worker_deadline".into())
    );
    assert_deadline(start.elapsed());
}

#[test]
fn deadline_also_covers_process_exit_after_eof() {
    let start = std::time::Instant::now();
    assert_eq!(
        run_command(shell("exec 0<&- 1>&-; exec sleep 30"), b"", 128),
        Err("worker_deadline".into())
    );
    assert_deadline(start.elapsed());
}

#[test]
fn rejects_invalid_budget_before_launch() {
    let command = || Command::new("/lo-executor-test-nonexistent-command");
    assert_eq!(
        run_command(command(), b"too long", 1),
        Err("worker_input_budget".into())
    );
    assert_eq!(
        run_command(command(), b"", 65537),
        Err("worker_input_budget".into())
    );
}
