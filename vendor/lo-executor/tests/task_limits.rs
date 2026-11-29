#![cfg(target_os = "linux")]
use lo_executor::{
    resources::{Mapping, Profile},
    supervisor::Supervisor,
};
use lo_promise::execution::Resources;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn profile(tasks: u64) -> Profile {
    Profile::new(
        "bounded-tasks",
        Resources {
            slots: 1,
            cpu: 1,
            memory: 64,
            io: 0,
            staging: 0,
        },
        Mapping {
            cpu_quota_per_unit_us: 100_000,
            cpu_period_us: 100_000,
            memory_bytes_per_unit: 1024 * 1024,
        },
    )
    .unwrap()
    .with_task_limit(tasks)
    .unwrap()
}

fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("delegated root"))
}

fn helper() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "lo-task-limit-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Even with broken enforcement this creates at most three children/threads.
// They stay live for observation, and have an independent finite lifetime.
const PROBE: &str = r#"
import errno, pathlib, subprocess, sys, threading, time
mode, destination = sys.argv[1:]
children = []
def create():
    if mode == 'process':
        return subprocess.Popen(['/bin/sleep', '30'])
    task = threading.Thread(target=time.sleep, args=(30,), daemon=True)
    task.start()
    return task
try:
    for _ in range(2):
        children.append(create())
    try:
        children.append(create())
    except OSError as error:
        if mode != 'process' or error.errno != errno.EAGAIN:
            raise
        result = 'refused'
    except RuntimeError:
        if mode != 'thread':
            raise
        result = 'refused'
    else:
        result = 'admitted'
    pathlib.Path(destination).write_text(result)
    time.sleep(30)
finally:
    if mode == 'process':
        for child in children:
            child.terminate()
        for child in children:
            child.wait()
"#;

fn bounded_creation(mode: &str) {
    let scratch = Scratch::new();
    let status = scratch.0.join("result");
    let root = root();
    let mut scope = Supervisor::new(&root).unwrap();
    let leaf = scope.path().to_owned();
    scope.apply_limits(&profile(3).limits().unwrap()).unwrap();
    let child = scope
        .spawn(
            helper(),
            Path::new("/usr/bin/python3"),
            &[
                "-c".into(),
                PROBE.into(),
                mode.into(),
                status.as_os_str().into(),
            ],
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let result = loop {
        if let Ok(result) = std::fs::read_to_string(&status) {
            if !result.is_empty() {
                break result;
            }
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "probe exited before observation"
        );
        assert!(
            Instant::now() < deadline,
            "bounded task probe did not report"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    // This assertion must fail without enforcement, after real task creation.
    assert_eq!(result, "refused", "a fourth {mode} task was admitted");
    assert_eq!(
        std::fs::read_to_string(leaf.join("pids.max"))
            .unwrap()
            .trim(),
        "3"
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("pids.current"))
            .unwrap()
            .trim(),
        "3"
    );
    let events = std::fs::read_to_string(leaf.join("pids.events")).unwrap();
    let rejected: u64 = events
        .lines()
        .find_map(|line| line.strip_prefix("max "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        rejected > 0,
        "the kernel must record the task admission refusal"
    );

    // A full execution leaf must not consume the sibling's independent budget.
    single_task(&root);
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert!(!leaf.exists(), "terminated scope must be removed");
}

fn single_task(root: &Path) {
    let mut scope = Supervisor::new(root).unwrap();
    let leaf = scope.path().to_owned();
    scope.apply_limits(&profile(1).limits().unwrap()).unwrap();
    // The trusted helper joins before its private readiness handshake. One
    // task is enough to release and exec; no extra helper thread is required.
    let prepared = scope
        .prepare(
            helper(),
            Path::new("/bin/true"),
            &[],
            Duration::from_secs(2),
        )
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(leaf.join("pids.max"))
            .unwrap()
            .trim(),
        "1"
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("pids.current"))
            .unwrap()
            .trim(),
        "1"
    );
    let child = prepared.release().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "single-task launch did not finish"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert!(!leaf.exists());
}

#[test]
#[ignore = "requires delegated cpu, memory and pids controllers"]
fn qualified_task_limit_refuses_extra_process_and_preserves_sibling_progress() {
    bounded_creation("process");
}

#[test]
#[ignore = "requires delegated cpu, memory and pids controllers"]
fn qualified_task_limit_counts_threads_and_preserves_sibling_progress() {
    bounded_creation("thread");
}

#[test]
#[ignore = "requires delegated cpu, memory and pids controllers"]
fn qualified_single_task_limit_preserves_gated_startup_and_termination() {
    single_task(&root());
}

#[test]
#[ignore = "requires cpu/memory delegation with no pids controller enabled"]
fn qualified_missing_pids_controller_fences_launch_and_reconfiguration() {
    let mut scope = Supervisor::new(&root()).unwrap();
    let leaf = scope.path().to_owned();
    assert!(!leaf.join("pids.max").exists());
    assert!(scope.apply_limits(&profile(3).limits().unwrap()).is_err());
    assert_eq!(
        std::fs::read_to_string(leaf.join("cpu.max"))
            .unwrap()
            .trim(),
        "100000 100000"
    );
    assert_eq!(
        std::fs::read_to_string(leaf.join("memory.max"))
            .unwrap()
            .trim(),
        "67108864"
    );
    assert!(scope.apply_limits(&profile(1).limits().unwrap()).is_err());
    assert!(scope.spawn(helper(), Path::new("/bin/true"), &[]).is_err());
    assert!(std::fs::read_to_string(leaf.join("cgroup.procs"))
        .unwrap()
        .trim()
        .is_empty());
    scope.terminate(Duration::from_secs(2)).unwrap();
    assert!(!leaf.exists());
}
