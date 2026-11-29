//! Intake is a storage primitive. The trusted host supplies separate admission.
#![cfg(target_os = "linux")]
use lo_executor::{
    broker::{Envelope, Operation},
    digest,
};
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "lo-upload-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        for name in ["control", "artifacts", "incoming"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let fixture = Self(root);
        // Initialize in the actual worker and wait for its exit. The parallel
        // test runner must never own an initializer lock that another thread's
        // fork could inherit before exec closes CLOEXEC descriptors.
        fixture
            .lifecycle(Operation::Initialize {
                token: "a".repeat(64),
            })
            .unwrap();
        fixture
    }
    fn lifecycle(&self, operation: Operation) -> Result<serde_json::Value, String> {
        self.invoke(
            "broker",
            None,
            &serde_json::to_vec(&Envelope {
                format: 1,
                operation,
            })
            .unwrap(),
        )
    }
    fn path(&self, component: &str) -> PathBuf {
        self.0.join("incoming").join(format!("{component}.wasm"))
    }
    fn upload(&self, component: &str, bytes: &[u8]) -> Result<serde_json::Value, String> {
        self.invoke("broker-upload", Some(component), bytes)
    }
    fn invoke(
        &self,
        mode: &str,
        component: Option<&str>,
        bytes: &[u8],
    ) -> Result<serde_json::Value, String> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"));
        command
            .env_clear()
            .arg(mode)
            .arg(self.0.join("control"))
            .arg(self.0.join("artifacts"))
            .arg(self.0.join("incoming"));
        if let Some(component) = component {
            command.arg(component);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(bytes);
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "intake transport failed: {output:?}"
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn exact_intake_is_retained_once_and_never_overwrites_a_partial_file() {
    let fixture = Fixture::new();
    let bytes = b"synthetic bytes; staging separately validates the component";
    let component = digest(bytes);
    let receipt = fixture.upload(&component, bytes).unwrap();
    assert_eq!(receipt["component"], component);
    assert_eq!(receipt["bytes"], bytes.len());
    assert_eq!(fs::read(fixture.path(&component)).unwrap(), bytes);
    assert!(fixture.upload(&component, bytes).is_err());
    assert_eq!(fs::read(fixture.path(&component)).unwrap(), bytes);

    let other = b"different complete input";
    let other_digest = digest(other);
    fs::write(fixture.path(&other_digest), &other[..4]).unwrap();
    assert!(fixture.upload(&other_digest, other).is_err());
    assert_eq!(fs::read(fixture.path(&other_digest)).unwrap(), &other[..4]);
}

#[test]
fn malformed_short_oversize_and_substituted_input_cannot_publish() {
    let fixture = Fixture::new();
    let component = digest(b"original");
    assert!(fixture.upload(&component, b"orig").is_err());
    assert!(!fixture.path(&component).exists());
    assert!(fixture.upload("../outside", b"original").is_err());
    let oversize = vec![0; 2 * 1024 * 1024 + 1];
    let oversized_digest = digest(&oversize);
    assert!(fixture.upload(&oversized_digest, &oversize).is_err());
    assert!(!fixture.path(&oversized_digest).exists());
    assert!(fixture.upload(&digest(b""), b"").is_err());
    assert_eq!(fs::read_dir(fixture.0.join("incoming")).unwrap().count(), 0);
}

#[test]
fn sealed_generation_refuses_intake_without_changing_original_bytes() {
    let fixture = Fixture::new();
    fixture
        .lifecycle(Operation::Seal {
            token: "b".repeat(64),
        })
        .unwrap();
    let bytes = b"after seal";
    assert_eq!(
        fixture.upload(&digest(bytes), bytes).unwrap_err(),
        "broker_sealed"
    );
    assert_eq!(fs::read_dir(fixture.0.join("incoming")).unwrap().count(), 0);
}

#[test]
fn intake_cannot_pass_an_active_exclusive_lifecycle_lock() {
    let fixture = Fixture::new();
    let lock = fs::File::open(fixture.0.join("control")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let bytes = b"intake racing lifecycle";
    assert_eq!(
        fixture.upload(&digest(bytes), bytes).unwrap_err(),
        "broker_busy"
    );
    assert!(!fixture.path(&digest(bytes)).exists());
}

#[test]
#[ignore = "requires Linux bubblewrap and user namespaces for an actual bounded filesystem"]
fn actual_enospc_retains_partial_intake_and_refuses_overwrite_after_space_is_freed() {
    let status = Command::new("python3")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/broker_upload_disk.py"))
        .arg(env!("CARGO_BIN_EXE_lo-executor-worker"))
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn existing_links_are_never_followed_or_opened_for_writing() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let bytes = b"upload";
    let component = digest(bytes);
    let outside = fixture.0.join("outside");
    fs::write(&outside, b"keep").unwrap();
    symlink(&outside, fixture.path(&component)).unwrap();
    assert!(fixture.upload(&component, bytes).is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
    fs::remove_file(fixture.path(&component)).unwrap();
    fs::hard_link(&outside, fixture.path(&component)).unwrap();
    assert!(fixture.upload(&component, bytes).is_err());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
}
