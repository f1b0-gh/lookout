//! Real process lifecycle checks. PID descriptors prevent cleanup from signaling
//! an unrelated process if the kernel reuses a numeric PID.
#![cfg(target_os = "linux")]

use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fd::OwnedFd,
    process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal},
};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Process(OwnedFd);
impl Process {
    fn open(pid: u32) -> Self {
        Self(pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty()).unwrap())
    }
    fn exited(&self, duration: Duration) -> bool {
        let mut descriptors = [PollFd::new(&self.0, PollFlags::IN)];
        poll(
            &mut descriptors,
            Some(&Timespec::try_from(duration).unwrap()),
        )
        .unwrap();
        descriptors[0].revents().contains(PollFlags::IN)
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = pidfd_send_signal(&self.0, Signal::KILL);
    }
}

fn worker(parent: Option<u32>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
    command
        .env_clear()
        .args(["run", "/nonexistent-before-ipc"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(parent) = parent {
        command.env("LO_EXECUTOR_PARENT", parent.to_string());
    }
    command
}

#[test]
fn unbound_and_substituted_parent_refused_before_reading_ipc() {
    // A missing parent check would leave this worker waiting for our open pipe.
    for expected in [None, Some(1), Some(std::process::id() + 1)] {
        let mut child = OwnedChild(worker(expected).stdin(Stdio::piped()).spawn().unwrap());
        let process = Process::open(child.0.id());
        assert!(
            process.exited(Duration::from_secs(2)),
            "unbound worker read IPC"
        );
        assert!(!child.0.wait().unwrap().success());
    }
}

#[test]
fn launcher_sigkill_terminates_worker_even_with_independently_held_ipc() {
    kill_launcher(false);
}

#[test]
fn launcher_dying_before_worker_entry_is_refused() {
    kill_launcher(true);
}

fn kill_launcher(before_entry: bool) {
    let mut launcher = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "launcher_child", "--ignored", "--nocapture"])
            .env(
                "LO_EXECUTOR_TEST_BEFORE_ENTRY",
                if before_entry { "1" } else { "0" },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    // The grandparent retains the pipe; EOF cannot explain worker termination.
    let _input = launcher.0.stdin.take().unwrap();
    let mut output = BufReader::new(launcher.0.stdout.take().unwrap());
    let pid = loop {
        let mut line = String::new();
        assert_ne!(output.read_line(&mut line).unwrap(), 0);
        if let Some(pid) = line.trim().strip_prefix("WORKER=") {
            break pid.parse::<u32>().unwrap();
        }
    };
    let process = Process::open(pid);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            !process.exited(Duration::ZERO),
            "worker exited before IPC barrier"
        );
        let ready = if before_entry {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .unwrap()
                .rsplit_once(')')
                .unwrap()
                .1
                .starts_with(" T ")
        } else {
            std::fs::read_to_string(format!("/proc/{pid}/wchan"))
                .unwrap()
                .contains("pipe_read")
        };
        if ready {
            break;
        }
        assert!(Instant::now() < deadline, "worker never reached IPC read");
        std::thread::sleep(Duration::from_millis(1));
    }
    launcher.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(launcher.0.wait().unwrap().signal(), Some(9));
    if before_entry {
        // exec occurs only after the launcher has been reaped. Merely arming
        // PDEATHSIG without checking the expected parent would miss this case.
        pidfd_send_signal(&process.0, Signal::CONT).unwrap();
    }
    assert!(
        process.exited(Duration::from_secs(2)),
        "worker survived its launcher while IPC remained open"
    );
}

#[test]
#[ignore = "Spawned by launcher_sigkill_terminates_worker_even_with_independently_held_ipc"]
fn launcher_child() {
    let mut command = if std::env::var("LO_EXECUTOR_TEST_BEFORE_ENTRY").as_deref() == Ok("1") {
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .args(["-c", "kill -STOP $$; exec \"$@\"", "launcher-barrier"])
            .arg(env!("CARGO_BIN_EXE_lo-executor-worker"))
            .args(["run", "/nonexistent-before-ipc"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    } else {
        worker(Some(std::process::id()))
    };
    let _child = OwnedChild(command.stdin(Stdio::inherit()).spawn().unwrap());
    println!("WORKER={}", _child.0.id());
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

fn descendants(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut pending = vec![pid];
    while let Some(parent) = pending.pop() {
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
            continue;
        };
        for task in tasks {
            let Ok(task) = task else { continue };
            let Ok(children) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for child in children.split_whitespace() {
                let child: u32 = child.parse().unwrap();
                if !found.contains(&child) {
                    assert!(found.len() < 32, "unexpected worker process tree size");
                    found.push(child);
                    pending.push(child);
                }
            }
        }
    }
    found
}

#[test]
fn launcher_sigkill_terminates_the_isolated_runtime_tree() {
    let mut launcher = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "isolated_launcher_child",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut input = launcher.0.stdin.take().unwrap();
    let output = launcher.0.stdout.take().unwrap();
    let (sent, received) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if line.unwrap() == "PACKAGE_ADMITTED" {
                let _ = sent.send(());
                return;
            }
        }
    });
    received.recv_timeout(Duration::from_secs(10)).unwrap();
    input.write_all(b"x").unwrap();
    let host_namespace = std::fs::read_link("/proc/self/ns/pid").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut observed = std::collections::BTreeMap::new();
    let guest = loop {
        let mut guest = None;
        for pid in descendants(launcher.0.id()) {
            if let std::collections::btree_map::Entry::Vacant(entry) = observed.entry(pid) {
                // The test owns this subtree. Open a stable handle before any
                // subsequent signal or exit observation, including cleanup.
                if let Ok(fd) = pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty())
                {
                    entry.insert(Process(fd));
                }
            }
            let command = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let mut arguments = command.split(|b| *b == 0);
            if arguments.next() == Some(b"/worker/runtime".as_slice())
                && arguments.next() == Some(b"compute".as_slice())
                && std::fs::read_link(format!("/proc/{pid}/ns/pid"))
                    .is_ok_and(|namespace| namespace != host_namespace)
                && observed.contains_key(&pid)
            {
                guest = Some(pid);
            }
        }
        if let Some(guest) = guest {
            break guest;
        }
        assert!(
            Instant::now() < deadline,
            "isolated runtime was not observed"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    let runtime = &observed[&guest];
    assert!(!runtime.exited(Duration::ZERO));
    // A stopped runtime cannot finish naturally or service a graceful cancel.
    // The trusted parent's death must terminate its PID namespace as well.
    pidfd_send_signal(&runtime.0, Signal::STOP).unwrap();
    let describe = |pid: u32| {
        (
            std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default(),
            String::from_utf8_lossy(
                &std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default(),
            )
            .into_owned(),
        )
    };
    let before: Vec<_> = observed.keys().map(|pid| (*pid, describe(*pid))).collect();
    assert!(
        observed.len() >= 3,
        "missing launcher/namespace/runtime layers"
    );
    launcher.0.kill().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(launcher.0.wait().unwrap().signal(), Some(9));
    let deadline = Instant::now() + Duration::from_secs(2);
    for (pid, process) in &observed {
        assert!(
            process.exited(deadline.saturating_duration_since(Instant::now())),
            "descendant {pid} survived launcher death; before={before:?}; after={:?}",
            describe(*pid)
        );
    }
}

#[test]
#[ignore = "Spawned by launcher_sigkill_terminates_the_isolated_runtime_tree"]
fn isolated_launcher_child() {
    use std::io::Read;
    let root = std::path::Path::new("tests/fixtures/pending");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("artifact.json")).unwrap()).unwrap();
    let descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let package = lo_executor::WorkerPackage::admit(
        std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &root.join("components"),
        descriptor,
        artifact["pin"].as_str().unwrap(),
    )
    .unwrap();
    println!("PACKAGE_ADMITTED");
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
    let _ = package.execute("test.pending", "{}".into());
    panic!("launcher was not killed during isolated execution");
}
