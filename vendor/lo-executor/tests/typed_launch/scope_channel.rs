//! Real separate controller, gated guest and original scope callbacks.
use super::*;
use lo_executor::{launch::scope_channel, supervisor::Recovery};
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};
fn root() -> PathBuf {
    std::env::var_os("LO_EXECUTOR_CGROUP_ROOT")
        .expect("delegated root")
        .into()
}
fn spawn(mode: &str, output: &Path, timeout: Duration) -> (Child, scope_channel::Receiver) {
    scope_channel::spawn(&root(), timeout, |stdin| {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "scope_channel::controller",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env("LO_EXECUTOR_CGROUP_ROOT", root())
            .env("LO_SCOPE_MODE", mode)
            .env("LO_SCOPE_OUTPUT", output)
            .stdin(stdin)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())
    })
    .unwrap()
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_channel_persists_real_registration_and_closure_before_acknowledgement() {
    let output = Fixture::new();
    let (mut child, mut receiver) = spawn("success", &output.root, Duration::from_secs(10));
    let mut original = None;
    assert!(!receiver
        .observe(|event| {
            assert!(!event.closed());
            assert!(!output.root.join("result").exists());
            original = Some((event.request().clone(), event.snapshot().to_owned()));
            std::fs::write(output.root.join("registration"), event.snapshot()).unwrap();
            Ok(())
        })
        .unwrap());
    assert!(receiver
        .observe(|event| {
            let (request, snapshot) = original.as_ref().unwrap();
            assert_eq!(event.request(), request);
            assert_eq!(event.snapshot(), snapshot);
            assert!(event.closed());
            Recovery::validate_closed_snapshot(&root(), snapshot).unwrap();
            assert!(!output.root.join("result").exists());
            std::fs::write(output.root.join("closure"), snapshot).unwrap();
            Ok(())
        })
        .unwrap());
    assert!(receiver
        .observe(|_| panic!("closed channel callback"))
        .is_err());
    assert!(child.wait().unwrap().success());
    assert!(output.root.join("result").exists());
    assert!(Recovery::validate_snapshot(&root(), &original.unwrap().1).is_err());
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_channel_failed_registration_ack_keeps_scope_for_recovery() {
    let output = Fixture::new();
    let (mut child, mut receiver) = spawn("refused", &output.root, Duration::from_secs(10));
    let mut snapshot = None;
    assert!(receiver
        .observe(|event| {
            snapshot = Some(event.snapshot().to_owned());
            Err("original journal write uncertain".into())
        })
        .is_err());
    assert!(receiver
        .observe(|_| panic!("poisoned channel callback"))
        .is_err());
    assert!(child.wait().unwrap().success());
    assert!(!output.root.join("result").exists());
    let snapshot = snapshot.unwrap();
    let mut recovery = Recovery::open(&root(), &snapshot).unwrap();
    recovery.terminate(Duration::from_secs(2)).unwrap();
    recovery.remove_closed().unwrap();
}
#[test]
#[ignore = "private child controller entry; invoked only by qualified channel tests"]
fn controller() {
    let mode = std::env::var("LO_SCOPE_MODE").unwrap();
    let output = PathBuf::from(std::env::var_os("LO_SCOPE_OUTPUT").unwrap());
    if mode.starts_with("raw-") {
        use std::{io::Write, os::unix::net::UnixStream};
        let mut wire = UnixStream::from(rustix::io::dup(std::io::stdin()).unwrap());
        match mode.as_str() {
            "raw-oversized" => wire.write_all(&16385u32.to_be_bytes()).unwrap(),
            "raw-truncated" => {
                wire.write_all(&100u32.to_be_bytes()).unwrap();
                wire.write_all(b"{").unwrap();
            }
            "raw-json" => {
                wire.write_all(&2u32.to_be_bytes()).unwrap();
                wire.write_all(b"{}").unwrap();
            }
            "raw-slow" => {
                for byte in [0, 0, 0, 2, b'{', b'}'] {
                    if wire.write_all(&[byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(400));
                }
            }
            _ => panic!("unknown controller mode"),
        }
        return;
    }
    let timeout = if mode == "late" {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(10)
    };
    let mut sender = scope_channel::Sender::from_stdin(timeout).unwrap();
    let fixture = Fixture::new();
    let package = fixture.supervised(&root()).unwrap();
    let session = Session::new("worker", "deployment", 1).unwrap();
    let request = session.request(fixture.binding(INPUT)).unwrap();
    let launch = session
        .consume(
            Start {
                request,
                input: INPUT.into(),
            },
            || Ok(50),
        )
        .unwrap();
    let result = launch.execute_typed_registered(
        &package,
        || Ok(51),
        |event| {
            let closed = event.closed();
            let snapshot = event.snapshot().to_owned();
            let mut frame =
                json!({"version":1,"request":event.request(),"snapshot":snapshot,"closed":true});
            sender.observe(event)?;
            if mode.starts_with("invalid-") {
                use std::{
                    io::{Read, Write},
                    os::unix::net::UnixStream,
                };
                assert!(!closed);
                match mode.as_str() {
                    "invalid-request" => frame["request"]["sequence"] = json!(999),
                    "invalid-snapshot" => frame["snapshot"] = json!("different"),
                    "invalid-duplicate" => frame["closed"] = json!(false),
                    "invalid-live-closure" => {}
                    _ => panic!("unknown invalid event"),
                }
                let mut wire = UnixStream::from(rustix::io::dup(std::io::stdin()).unwrap());
                wire.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let bytes = serde_json::to_vec(&frame).unwrap();
                wire.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
                wire.write_all(&bytes).unwrap();
                let mut ack = [0];
                assert!(wire.read_exact(&mut ack).is_err());
                return Err("controller invalid observation refused".into());
            }
            assert_eq!(
                std::fs::read_to_string(output.join(if closed {
                    "closure"
                } else {
                    "registration"
                }))
                .unwrap(),
                snapshot
            );
            Ok(())
        },
    );
    if mode == "refused" || mode == "late" || mode.starts_with("invalid-") {
        assert!(result.is_err());
    } else {
        assert!(matches!(result.unwrap(), CallOutcome::Complete(_)));
        std::fs::write(output.join("result"), "completed").unwrap();
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_channel_refuses_malformed_and_slow_frames_without_callbacks() {
    for mode in ["raw-oversized", "raw-truncated", "raw-json", "raw-slow"] {
        let output = Fixture::new();
        let (mut child, mut receiver) = spawn(mode, &output.root, Duration::from_secs(1));
        let started = std::time::Instant::now();
        let error = receiver
            .observe(|_| panic!("malformed observation admitted"))
            .unwrap_err();
        if mode == "raw-oversized" {
            assert_eq!(error, "scope_channel_frame_budget");
        }
        if mode == "raw-json" {
            assert_eq!(error, "scope_channel_encoding");
        }
        if mode == "raw-slow" {
            assert!(
                started.elapsed() < Duration::from_millis(1600),
                "frame fragments must not renew the total deadline"
            );
        }
        assert!(receiver
            .observe(|_| panic!("failed channel reused"))
            .is_err());
        assert!(child.wait().unwrap().success());
    }
}
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_channel_late_commit_does_not_release_guest_or_erase_scope() {
    let output = Fixture::new();
    let (mut child, mut receiver) = spawn("late", &output.root, Duration::from_secs(10));
    let mut snapshot = None;
    assert!(receiver
        .observe(|event| {
            snapshot = Some(event.snapshot().to_owned());
            std::thread::sleep(Duration::from_millis(200));
            std::fs::write(output.root.join("registration"), event.snapshot()).unwrap();
            Ok(())
        })
        .is_err());
    assert!(child.wait().unwrap().success());
    assert!(!output.root.join("result").exists());
    let mut recovery = Recovery::open(&root(), &snapshot.unwrap()).unwrap();
    recovery.terminate(Duration::from_secs(2)).unwrap();
    recovery.remove_closed().unwrap();
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_channel_rejects_substitution_duplicate_and_live_closure_before_persistence() {
    for mode in [
        "invalid-request",
        "invalid-snapshot",
        "invalid-duplicate",
        "invalid-live-closure",
    ] {
        let output = Fixture::new();
        let (mut child, mut receiver) = spawn(mode, &output.root, Duration::from_secs(10));
        let mut snapshot = None;
        assert!(!receiver
            .observe(|event| {
                snapshot = Some(event.snapshot().to_owned());
                Ok(())
            })
            .unwrap());
        let error = receiver
            .observe(|_| panic!("invalid second observation persisted"))
            .unwrap_err();
        assert_eq!(
            error,
            if mode == "invalid-live-closure" {
                "supervisor_group_populated"
            } else {
                "scope_channel_sequence"
            }
        );
        assert!(child.wait().unwrap().success());
        assert!(!output.root.join("result").exists());
        let mut recovery = Recovery::open(&root(), &snapshot.unwrap()).unwrap();
        recovery.terminate(Duration::from_secs(2)).unwrap();
        recovery.remove_closed().unwrap();
    }
}
#[test]
fn invalid_channel_timeout_never_spawns_controller() {
    for timeout in [Duration::ZERO, Duration::from_secs(121)] {
        let result: Result<((), _), _> =
            scope_channel::spawn(Path::new("/not-provisioned"), timeout, |_| {
                panic!("invalid configuration spawned controller")
            });
        assert_eq!(result.err().unwrap(), "scope_channel_timeout_bound");
        assert_eq!(
            scope_channel::Sender::from_stdin(timeout).err().unwrap(),
            "scope_channel_timeout_bound"
        );
    }
}
