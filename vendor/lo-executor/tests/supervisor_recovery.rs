//! Exact-group recovery never reconstructs a runnable launch.
#![cfg(target_os = "linux")]
use lo_executor::supervisor::{Recovery, Supervisor};
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal},
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
fn root() -> PathBuf {
    std::env::var_os("LO_EXECUTOR_CGROUP_ROOT")
        .map(PathBuf::from)
        .expect("delegated root")
}
fn binary() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_recovery_kills_exact_registered_group_and_keeps_it_until_closure_commit() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let path = scope.path().to_owned();
    let mut sibling = Supervisor::new(&root()).unwrap();
    let other = sibling
        .spawn(binary(), Path::new("/bin/sleep"), &["30".into()])
        .unwrap();
    let other_fd = pidfd_open(
        Pid::from_raw(other.id() as i32).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    let mut prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/sleep"),
            &["30".into()],
            Duration::from_secs(2),
        )
        .unwrap();
    let registration = prepared.retain().unwrap();
    assert!(
        prepared.retain().is_err(),
        "one group cannot be registered twice"
    );
    let child = prepared.release().unwrap();
    let fd = pidfd_open(
        Pid::from_raw(child.id() as i32).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    pidfd_send_signal(&fd, Signal::STOP).unwrap();
    let mut recovery = Recovery::open(&root(), registration.snapshot()).unwrap();
    assert!(
        recovery.remove_closed().is_err(),
        "cannot unlink an unclosed group"
    );
    let proof = recovery.terminate(Duration::from_secs(2)).unwrap();
    assert_eq!(proof.snapshot(), Some(registration.snapshot()));
    let mut pollfd = [PollFd::new(&fd, PollFlags::IN)];
    assert_eq!(poll(&mut pollfd, Some(&Timespec::default())).unwrap(), 1);
    assert!(
        path.exists(),
        "kill must not erase the recovery identity before journal commit"
    );
    drop(recovery); // crash after kill, before durable closure
    assert!(path.exists());
    let mut resumed = Recovery::open(&root(), registration.snapshot()).unwrap();
    resumed.terminate(Duration::from_secs(2)).unwrap();
    resumed.remove_closed().unwrap();
    assert!(!path.exists());
    assert!(
        Recovery::open(&root(), registration.snapshot()).is_err(),
        "absence is not termination evidence"
    );
    let mut pollfd = [PollFd::new(&other_fd, PollFlags::IN)];
    assert_eq!(poll(&mut pollfd, Some(&Timespec::default())).unwrap(), 0);
    sibling.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_recovery_refuses_changed_boot_root_group_or_name_without_signalling() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let mut prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/sleep"),
            &["30".into()],
            Duration::from_secs(2),
        )
        .unwrap();
    let record = prepared.retain().unwrap();
    let child = prepared.release().unwrap();
    let fd = pidfd_open(
        Pid::from_raw(child.id() as i32).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    let original: serde_json::Value = serde_json::from_str(record.snapshot()).unwrap();
    for (field, value) in [
        (
            "boot",
            serde_json::json!("00000000-0000-0000-0000-000000000000"),
        ),
        ("root", serde_json::json!([1, 1])),
        ("group", serde_json::json!([1, 1])),
        ("name", serde_json::json!("../cgroup.kill")),
        ("version", serde_json::json!(2)),
    ] {
        let mut bad = original.clone();
        bad[field] = value;
        assert!(Recovery::open(&root(), &serde_json::to_string(&bad).unwrap()).is_err());
        let mut pollfd = [PollFd::new(&fd, PollFlags::IN)];
        assert_eq!(poll(&mut pollfd, Some(&Timespec::default())).unwrap(), 0);
    }
    scope.terminate(Duration::from_secs(2)).unwrap();
    scope.remove_closed().unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_recovery_kills_stopped_descendant_after_supervisor_sigkill() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    struct Owner(std::process::Child);
    impl Drop for Owner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut owner = Owner(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "recovery_owner", "--ignored", "--nocapture"])
            .env_clear()
            .env("LO_EXECUTOR_CGROUP_ROOT", root())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = owner.0.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if let Some(record) = line.unwrap().strip_prefix("RECOVERY=") {
                let _ = sender.send(serde_json::from_str::<serde_json::Value>(record).unwrap());
                break;
            }
        }
    });
    let record = receiver.recv_timeout(Duration::from_secs(3)).unwrap();
    reader.join().unwrap();
    let pid = record["pid"].as_u64().unwrap() as i32;
    let process = pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap();
    let snapshot = record["snapshot"].as_str().unwrap();
    let mut recovery = Recovery::open(&root(), snapshot).unwrap();
    pidfd_send_signal(&process, Signal::STOP).unwrap();
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
    let mut fd = [PollFd::new(&process, PollFlags::IN)];
    assert_eq!(
        poll(&mut fd, Some(&Timespec::default())).unwrap(),
        0,
        "descendant must survive supervisor death for this cut"
    );
    assert_eq!(
        recovery
            .terminate(Duration::from_secs(2))
            .unwrap()
            .snapshot(),
        Some(snapshot)
    );
    assert_eq!(poll(&mut fd, Some(&Timespec::default())).unwrap(), 1);
    recovery.remove_closed().unwrap();
}

#[test]
#[ignore = "private supervisor owner entrypoint"]
fn recovery_owner() {
    use std::io::{BufRead, BufReader, Read, Write};
    let mut scope = Supervisor::new(&root()).unwrap();
    let mut prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/sh"),
            &["-c".into(), "sleep 30 & echo $!; wait".into()],
            Duration::from_secs(2),
        )
        .unwrap();
    let record = prepared.retain().unwrap();
    let child = prepared.release().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid: u32 = line.trim().parse().unwrap();
    println!(
        "RECOVERY={}",
        serde_json::json!({"snapshot":record.snapshot(),"pid":pid})
    );
    std::io::stdout().flush().unwrap();
    let mut byte = [0];
    std::io::stdin().read_exact(&mut byte).unwrap();
    panic!("supervisor must be killed at the cut");
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_closed_observation_requires_exact_present_empty_group_without_signalling() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let mut prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/sleep"),
            &["30".into()],
            Duration::from_secs(2),
        )
        .unwrap();
    let record = prepared.retain().unwrap();
    let child = prepared.release().unwrap();
    let fd = pidfd_open(
        Pid::from_raw(child.id() as i32).unwrap(),
        PidfdFlags::empty(),
    )
    .unwrap();
    pidfd_send_signal(&fd, Signal::STOP).unwrap();
    Recovery::validate_snapshot(&root(), record.snapshot()).unwrap();
    assert!(
        Recovery::validate_closed_snapshot(&root(), record.snapshot()).is_err(),
        "live stopped work is not closure"
    );
    let mut pollfd = [PollFd::new(&fd, PollFlags::IN)];
    assert_eq!(
        poll(&mut pollfd, Some(&Timespec::default())).unwrap(),
        0,
        "observation must not terminate work"
    );
    scope.terminate(Duration::from_secs(2)).unwrap();
    Recovery::validate_closed_snapshot(&root(), record.snapshot()).unwrap();
    scope.remove_closed().unwrap();
    assert!(
        Recovery::validate_closed_snapshot(&root(), record.snapshot()).is_err(),
        "absence supplies no closure evidence"
    );
}
