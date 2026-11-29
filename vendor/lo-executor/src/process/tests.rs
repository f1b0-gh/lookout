use super::*;
use std::io::Read;

#[test]
fn live_children_hold_admission_until_cleanup() {
    use std::{sync::mpsc, time::Duration};
    // Saturation must not consume the global slots of concurrently run tests.
    const CHILD: &str = "LO_WORKER_CAPACITY_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process::tests::live_children_hold_admission_until_cleanup",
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
    let mut releases = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..16 {
        let (ready, wait) = mpsc::channel();
        let (release, blocked) = mpsc::channel();
        releases.push(release);
        workers.push(std::thread::spawn(move || {
            let mut command = std::process::Command::new("/bin/sleep");
            command.arg("60");
            run_with(command, |_| {
                ready.send(()).unwrap();
                blocked.recv().unwrap();
                Ok(())
            })
        }));
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
    }
    let extra = run_with(std::process::Command::new("/bin/true"), |_| Ok(()));
    for release in releases {
        release.send(()).unwrap();
    }
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    assert_eq!(extra, Err("native_worker_capacity".into()));
    assert!(run_with(std::process::Command::new("/bin/true"), |_| Ok(())).is_ok());
}

#[test]
fn child_failure_precedes_stdin_error() {
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "exec 0<&-; printf ready; sleep 1; exit 7"]);
    let result = run_with(command, |child| {
        // The marker proves the child closed stdin before exchange writes.
        let mut ready = [0; 5];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready");
        exchange(child, b"input", 128)
    });
    assert_eq!(result, Err("worker_failed".into()));
}

#[test]
fn successful_child_does_not_hide_stdin_error() {
    // Other tests spawning concurrently can briefly inherit an unrelated pipe's
    // reader before exec closes it. Isolate this EPIPE test so closing fd 0
    // actually removes the last reader before the tiny write is attempted.
    const CHILD: &str = "LO_STDIN_ERROR_TEST";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process::tests::successful_child_does_not_hide_stdin_error",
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
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "exec 0<&-; printf ready; sleep 1; exit 0"]);
    let result = run_with(command, |child| {
        let mut ready = [0; 5];
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready");
        exchange(child, b"input", 128)
    });
    assert!(result.is_err());
    assert_ne!(result, Err("worker_failed".into()));
    assert_ne!(result, Err("worker_deadline".into()));
}
