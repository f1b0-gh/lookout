//! Startup handshake qualification against a real delegated cgroup-v2 root.
#![cfg(target_os = "linux")]

use lo_executor::supervisor::Supervisor;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use std::{
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

fn root() -> PathBuf {
    std::env::var_os("LO_EXECUTOR_CGROUP_ROOT")
        .map(PathBuf::from)
        .expect("explicit delegated test root required")
}
fn binary() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn helper(scope: &Supervisor, program: &str) -> OwnedChild {
    let metadata = std::fs::metadata(scope.path()).unwrap();
    OwnedChild(
        Command::new(binary())
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .arg("supervised-gated")
            .arg(scope.path())
            .arg(metadata.dev().to_string())
            .arg(metadata.ino().to_string())
            .arg(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}
fn ready(child: &mut Child) {
    let stdout = child.stdout.as_mut().unwrap();
    let mut fd = [PollFd::new(&*stdout, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut fd,
            Some(&Timespec::try_from(Duration::from_secs(2)).unwrap()),
        )
        .unwrap(),
        1,
        "helper did not report readiness within the startup bound"
    );
    let mut byte = [0];
    stdout.read_exact(&mut byte).expect("helper readiness");
    assert_eq!(byte, *b"R");
}
fn finished(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "helper did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_gate_joins_before_ready_and_preserves_following_input() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let mut child = helper(&scope, "/bin/cat");
    ready(&mut child.0);
    // Readiness is emitted by the helper after joining, before exec. Checking
    // the actual executable catches an implementation that only delays stdin.
    assert_eq!(
        std::fs::read_link(format!("/proc/{}/exe", child.0.id())).unwrap(),
        binary().canonicalize().unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(scope.path().join("cgroup.procs")).unwrap(),
        format!("{}\n", child.0.id())
    );
    child
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"Gpayload\xff")
        .unwrap();
    drop(child.0.stdin.take());
    assert!(finished(&mut child.0).success());
    let mut output = Vec::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .take(64)
        .read_to_end(&mut output)
        .unwrap();
    assert_eq!(output, b"payload\xff");
    scope.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_gate_refuses_eof_or_an_invalid_release() {
    for release in [None, Some(b'X')] {
        let mut scope = Supervisor::new(&root()).unwrap();
        let mut child = helper(&scope, "/bin/true");
        ready(&mut child.0);
        if let Some(byte) = release {
            child.0.stdin.as_mut().unwrap().write_all(&[byte]).unwrap();
        }
        drop(child.0.stdin.take());
        assert!(
            !finished(&mut child.0).success(),
            "target executed without release"
        );
        scope.terminate(Duration::from_secs(2)).unwrap();
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_prepared_drop_cancels_execution_and_closes_the_scope() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let path = scope.path().to_owned();
    let prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2),
        )
        .unwrap();
    let pid = prepared.pid();
    assert_eq!(
        std::fs::read_to_string(path.join("cgroup.procs")).unwrap(),
        format!("{pid}\n")
    );
    assert_eq!(
        std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
        binary().canonicalize().unwrap()
    );
    drop(prepared);
    assert!(!path.exists());
    assert!(scope.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
    // The owner reaps the helper; it cannot leave a waitable zombie behind.
    assert!(matches!(
        rustix::process::waitpid(
            rustix::process::Pid::from_raw(pid as i32),
            rustix::process::WaitOptions::NOHANG
        ),
        Err(rustix::io::Errno::CHILD)
    ));
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_prepared_release_executes_once_with_native_arguments() {
    use std::os::unix::ffi::OsStringExt;
    let mut scope = Supervisor::new(&root()).unwrap();
    let prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/echo"),
            &[std::ffi::OsString::from_vec(vec![0xff])],
            Duration::from_secs(2),
        )
        .unwrap();
    let child = prepared.release().unwrap();
    assert!(finished(child).success());
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(64)
        .read_to_end(&mut output)
        .unwrap();
    assert_eq!(output, b"\xff\n");
    assert!(scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2)
        )
        .is_err());
    scope.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_prepared_startup_timeout_reaps_and_permanently_closes() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let path = scope.path().to_owned();
    // A frozen leaf prevents the joined helper from reporting readiness.
    std::fs::write(path.join("cgroup.freeze"), b"1").unwrap();
    let start = Instant::now();
    let error = scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_millis(50),
        )
        .err()
        .expect("frozen preparation must time out");
    assert_eq!(error, "supervisor_startup_timeout");
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!path.exists());
    assert!(scope.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_prepared_invalid_timeout_never_launches() {
    let mut scope = Supervisor::new(&root()).unwrap();
    for bound in [Duration::ZERO, Duration::from_secs(31)] {
        assert!(scope
            .prepare(binary(), Path::new("/bin/true"), &[], bound)
            .is_err());
        assert!(std::fs::read_to_string(scope.path().join("cgroup.procs"))
            .unwrap()
            .is_empty());
    }
    let child = scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2),
        )
        .unwrap()
        .release()
        .unwrap();
    assert!(finished(child).success());
    scope.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_duplicate_prepare_cannot_cancel_a_released_child() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let child = scope
        .prepare(binary(), Path::new("/bin/cat"), &[], Duration::from_secs(2))
        .unwrap()
        .release()
        .unwrap();
    let pid = child.id();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    assert!(scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2)
        )
        .is_err());
    assert_eq!(
        std::fs::read_to_string(scope.path().join("cgroup.procs")).unwrap(),
        format!("{pid}\n")
    );
    input.write_all(b"still admitted").unwrap();
    drop(input);
    let mut fd = [PollFd::new(&output, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut fd,
            Some(&Timespec::try_from(Duration::from_secs(2)).unwrap())
        )
        .unwrap(),
        1
    );
    let mut bytes = [0; 14];
    output.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"still admitted");
    scope.terminate(Duration::from_secs(2)).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_gated_helper_dies_with_owner_before_release() {
    use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
    use std::io::{BufRead, BufReader};
    let mut scope = Supervisor::new(&root()).unwrap();
    let marker = std::env::temp_dir().join(format!("{}-gate-marker", scope.id()));
    assert!(!marker.exists());
    let mut owner = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "gated_owner", "--ignored", "--nocapture"])
            .env_clear()
            .env("LO_GATE_SCOPE", scope.path())
            .env("LO_GATE_MARKER", &marker)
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
            let line = line.unwrap();
            if let Some(pid) = line.strip_prefix("GATED=") {
                let _ = sender.send(pid.parse::<i32>().unwrap());
                break;
            }
        }
    });
    let pid = receiver.recv_timeout(Duration::from_secs(3)).unwrap();
    reader.join().unwrap();
    let process = pidfd_open(Pid::from_raw(pid).unwrap(), PidfdFlags::empty()).unwrap();
    assert_eq!(
        std::fs::read_link(format!("/proc/{pid}/exe")).unwrap(),
        binary().canonicalize().unwrap()
    );
    pidfd_send_signal(&process, Signal::STOP).unwrap();
    owner.0.kill().unwrap();
    assert!(!finished(&mut owner.0).success());
    let mut fd = [PollFd::new(&process, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut fd,
            Some(&Timespec::try_from(Duration::from_secs(2)).unwrap())
        )
        .unwrap(),
        1,
        "stopped gated helper survived owner death"
    );
    assert!(fd[0].revents().contains(PollFlags::IN));
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert!(!marker.exists(), "target executed before a release");
}

#[test]
#[ignore = "private child entrypoint"]
fn gated_owner() {
    let path = PathBuf::from(std::env::var_os("LO_GATE_SCOPE").unwrap());
    let metadata = std::fs::metadata(&path).unwrap();
    let marker = std::env::var_os("LO_GATE_MARKER").unwrap();
    let mut child = OwnedChild(
        Command::new(binary())
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .arg("supervised-gated")
            .arg(path)
            .arg(metadata.dev().to_string())
            .arg(metadata.ino().to_string())
            .args(["/bin/sh", "-c", "printf executed > \"$1\"", "gate-target"])
            .arg(marker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    ready(&mut child.0);
    println!("GATED={}", child.0.id());
    std::io::stdout().flush().unwrap();
    let mut release = [0];
    std::io::stdin().read_exact(&mut release).unwrap();
    child.0.stdin.as_mut().unwrap().write_all(&release).unwrap();
    assert!(finished(&mut child.0).success());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_dead_prepared_helper_cannot_be_released_or_replaced() {
    use rustix::process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal};
    let mut scope = Supervisor::new(&root()).unwrap();
    let path = scope.path().to_owned();
    let prepared = scope
        .prepare(
            binary(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2),
        )
        .unwrap();
    let pid = prepared.pid();
    let process = pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty()).unwrap();
    pidfd_send_signal(&process, Signal::KILL).unwrap();
    let mut fd = [PollFd::new(&process, PollFlags::IN)];
    assert_eq!(
        poll(
            &mut fd,
            Some(&Timespec::try_from(Duration::from_secs(2)).unwrap())
        )
        .unwrap(),
        1
    );
    assert!(prepared.release().is_err());
    assert!(!path.exists());
    assert!(scope.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
    assert!(matches!(
        rustix::process::waitpid(
            Pid::from_raw(pid as i32),
            rustix::process::WaitOptions::NOHANG
        ),
        Err(rustix::io::Errno::CHILD)
    ));
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_helper_failure_before_readiness_closes_without_exec() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let path = scope.path().to_owned();
    assert!(scope
        .prepare(
            Path::new("/bin/false"),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2)
        )
        .is_err());
    assert!(!path.exists());
    assert!(scope.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
}
