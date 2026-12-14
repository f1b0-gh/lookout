//! Explicit Linux cgroup-v2 qualification; only fresh owned leaves are mutated.
#![cfg(target_os = "linux")]

use lo_executor::supervisor::Supervisor;
use rustix::{
    event::{poll, PollFd, PollFlags, Timespec},
    fd::OwnedFd,
    process::{pidfd_open, pidfd_send_signal, Pid, PidfdFlags, Signal},
};
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    time::Duration,
};

fn root() -> PathBuf {
    std::env::var_os("LO_EXECUTOR_CGROUP_ROOT")
        .map(PathBuf::from)
        .expect("explicit delegated test root required")
}
fn binary() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
}
struct Process(OwnedFd);
impl Process {
    fn open(pid: u32) -> Self {
        Self(pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty()).unwrap())
    }
    fn exited(&self) -> bool {
        let mut fd = [PollFd::new(&self.0, PollFlags::IN)];
        poll(&mut fd, Some(&Timespec::default())).unwrap();
        fd[0].revents().contains(PollFlags::IN)
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = pidfd_send_signal(&self.0, Signal::KILL);
    }
}
fn launch(scope: &mut Supervisor) -> (Process, Process) {
    let args: Vec<OsString> = ["--exact", "contained_launcher", "--ignored", "--nocapture"]
        .into_iter()
        .map(OsString::from)
        .collect();
    let child = scope
        .spawn(binary(), &std::env::current_exe().unwrap(), &args)
        .unwrap();
    let launcher = Process::open(child.id());
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if let Some(pid) = line.strip_prefix("DESCENDANT=") {
                let _ = sender.send(pid.parse::<u32>().unwrap());
                return;
            }
        }
    });
    let descendant = Process::open(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
    (launcher, descendant)
}

#[test]
fn ordinary_filesystem_cannot_supply_termination_evidence() {
    let root = std::env::temp_dir().join(format!("lo-cgroup-impostor-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("cgroup.kill"), b"untouched").unwrap();
    assert!(Supervisor::new(&root).is_err());
    assert_eq!(
        std::fs::read(root.join("cgroup.kill")).unwrap(),
        b"untouched"
    );
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    std::fs::remove_file(root.join("cgroup.kill")).unwrap();
    std::fs::remove_dir(root).unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_stopped_descendant_is_killed_after_launcher_exit_without_affecting_sibling() {
    let membership = std::fs::read("/proc/self/cgroup").unwrap();
    let mut first = Supervisor::new(&root()).unwrap();
    let mut sibling = Supervisor::new(&root()).unwrap();
    let first_path = first.path().to_owned();
    let (launcher, descendant) = launch(&mut first);
    let (other_launcher, other_descendant) = launch(&mut sibling);
    pidfd_send_signal(&descendant.0, Signal::STOP).unwrap();
    pidfd_send_signal(&launcher.0, Signal::KILL).unwrap();
    let proof = first.terminate(Duration::from_secs(2)).unwrap();
    assert_eq!(proof.id(), first.id());
    assert!(launcher.exited());
    assert!(descendant.exited());
    assert!(!first_path.exists());
    assert!(!other_launcher.exited());
    assert!(!other_descendant.exited());
    assert!(first.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
    assert_eq!(
        first.terminate(Duration::from_secs(2)).unwrap().id(),
        proof.id()
    );
    sibling.terminate(Duration::from_secs(2)).unwrap();
    assert!(other_launcher.exited() && other_descendant.exited());
    assert_eq!(std::fs::read("/proc/self/cgroup").unwrap(), membership);
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_frozen_startup_cannot_join_after_termination() {
    let mut scope = Supervisor::new(&root()).unwrap();
    std::fs::write(scope.path().join("cgroup.freeze"), b"1").unwrap();
    let child = scope
        .spawn(binary(), Path::new("/bin/sleep"), &["30".into()])
        .unwrap();
    let process = Process::open(child.id());
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert!(process.exited());
    assert!(!scope.path().exists());
    assert!(scope.spawn(binary(), Path::new("/bin/true"), &[]).is_err());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_helper_preserves_native_argument_bytes() {
    use std::{io::Read, os::unix::ffi::OsStringExt};
    let mut scope = Supervisor::new(&root()).unwrap();
    let child = scope
        .spawn(
            binary(),
            Path::new("/bin/echo"),
            &[OsString::from_vec(vec![0xff])],
        )
        .unwrap();
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(16)
        .read_to_end(&mut output)
        .unwrap();
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert_eq!(output, b"\xff\n");
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_missing_group_withholds_evidence_but_reaps_its_helper() {
    let mut scope = Supervisor::new(&root()).unwrap();
    // Remove only our fresh, empty leaf before the helper can join it.
    std::fs::remove_dir(scope.path()).unwrap();
    let child = scope
        .spawn(binary(), Path::new("/bin/sleep"), &["30".into()])
        .unwrap();
    let pid = Pid::from_raw(child.id() as i32).unwrap();
    let process = Process::open(child.id());
    assert!(scope.terminate(Duration::from_secs(2)).is_err());
    drop(scope);
    let mut fd = [PollFd::new(&process.0, PollFlags::IN)];
    poll(
        &mut fd,
        Some(&Timespec::try_from(Duration::from_secs(2)).unwrap()),
    )
    .unwrap();
    assert!(process.exited());
    // After the owning handle has been dropped it is safe for this check to
    // reap an accidental zombie, then fail. It cannot race a future Child::kill.
    assert!(
        matches!(
            rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::NOHANG),
            Err(rustix::io::Errno::CHILD)
        ),
        "cleanup returned without reaping the owned helper"
    );
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_failed_isolated_execution_can_retire_only_after_supervised_cleanup() {
    use lo_executor::launch::{Binding, Session, Start};
    let fixture = Path::new("tests/fixtures/pending");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.join("artifact.json")).unwrap()).unwrap();
    let descriptor = serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let package = lo_executor::WorkerPackage::admit_supervised(
        binary(),
        &fixture.join("components"),
        descriptor,
        artifact["pin"].as_str().unwrap(),
        &root(),
    )
    .unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session
        .request(Binding {
            task: "task".into(),
            invocation: "invocation".into(),
            attempt: 1,
            generation: 1,
            package: artifact["pin"].as_str().unwrap().into(),
            action: "test.pending".into(),
            input_digest: lo_executor::digest(b"{}"),
            context_digest: "ab".repeat(32),
            not_after: 100,
            resource_profile: None,
        })
        .unwrap();
    let launch = session
        .consume(
            Start {
                request: request.clone(),
                input: "{}".into(),
            },
            || Ok(50),
        )
        .unwrap();
    assert!(launch.execute(&package, || Ok(50)).is_err());
    let proof = session
        .retire()
        .unwrap()
        .expect("verified cgroup cleanup must resolve this live session");
    assert!(proof.covers(&request));
    assert!(session.request(request.binding).is_err());
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_cleanup_does_not_erase_an_earlier_unqualified_failure() {
    use lo_executor::launch::{Binding, Session, Start};
    let fixture = Path::new("tests/fixtures/pending");
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.join("artifact.json")).unwrap()).unwrap();
    let descriptor: lo_executor::Descriptor =
        serde_json::from_value(artifact["descriptor"].clone()).unwrap();
    let pin = artifact["pin"].as_str().unwrap();
    let ordinary = lo_executor::WorkerPackage::admit(
        binary(),
        &fixture.join("components"),
        descriptor.clone(),
        pin,
    )
    .unwrap();
    let supervised = lo_executor::WorkerPackage::admit_supervised(
        binary(),
        &fixture.join("components"),
        descriptor,
        pin,
        &root(),
    )
    .unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    for (index, package) in [&ordinary, &supervised].into_iter().enumerate() {
        let request = session
            .request(Binding {
                task: "task".into(),
                invocation: "invocation".into(),
                attempt: index as u64 + 1,
                generation: index as u64 + 1,
                package: pin.into(),
                action: "test.pending".into(),
                input_digest: lo_executor::digest(b"{}"),
                context_digest: "ab".repeat(32),
                not_after: 100,
                resource_profile: None,
            })
            .unwrap();
        let launch = session
            .consume(
                Start {
                    request,
                    input: "{}".into(),
                },
                || Ok(50),
            )
            .unwrap();
        assert!(launch.execute(package, || Ok(50)).is_err());
    }
    assert!(
        session.retire().unwrap().is_none(),
        "one group's cleanup cannot clear unrelated uncertainty"
    );
}

#[test]
#[ignore = "private child entrypoint"]
fn contained_launcher() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .unwrap();
    println!("DESCENDANT={}", child.id());
    std::io::stdout().flush().unwrap();
    let _ = child.wait();
}
