//! Native startup tests use owned local fixture stores, never deployed custody.
use super::{
    files::{self, PinnedFile},
    owners::Stores,
    stores::ExistingStore,
};
use lo_gnap_db::{GnapStore, StoreClock, StoreError, StoreOptions};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::time::{Duration, Instant};

pub(crate) struct Directory(PathBuf);
impl Directory {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let run = PathBuf::from(
            std::env::var("LOOKOUT_RUN").expect("set LOOKOUT_RUN to an owned /tmp/lookout run"),
        );
        assert!(run.starts_with("/tmp/lookout") && run.is_absolute());
        assert_eq!(run.canonicalize().unwrap(), run);
        let path = run.join(format!(
            "native-startup-tests-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    pub(crate) fn directory(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    pub(crate) fn file(&self, name: &str, bytes: &[u8]) -> PinnedFile {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        PinnedFile {
            path,
            sha256: Sha256::digest(bytes).into(),
        }
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Clock;
impl StoreClock for Clock {
    fn now(&self) -> Result<u64, StoreError> {
        Ok(1000)
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}
fn snapshot(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut result = Vec::new();
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            result.extend(snapshot(&path));
        } else {
            result.push((path.clone(), std::fs::read(path).unwrap()));
        }
    }
    result.sort();
    result
}

#[test]
fn pinned_files_refuse_changed_bytes_symlinks_public_permissions_and_unbounded_reads() {
    let dir = Directory::new();
    let file = dir.file("input", b"original");
    assert_eq!(file.read(8).unwrap(), b"original");
    for limit in [0, 7, 1_048_577] {
        assert!(file.read(limit).is_err());
    }
    let retained = file.read(8).unwrap();
    std::fs::write(&file.path, b"replaced").unwrap();
    assert!(file.read(8).is_err());
    assert_eq!(
        retained, b"original",
        "parsing must use already pinned bytes"
    );
    let file = dir.file("input", b"original");
    std::fs::set_permissions(&file.path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(file.read(8).is_err());
    let file = dir.file("input", b"original");
    let alias = dir.0.join("alias");
    symlink(&file.path, &alias).unwrap();
    assert!(
        PinnedFile {
            path: alias,
            sha256: file.sha256
        }
        .read(8)
        .is_err()
    );
    let alias = dir.0.join("parent-alias");
    symlink(&dir.0, &alias).unwrap();
    assert!(
        PinnedFile {
            path: alias.join("input"),
            sha256: file.sha256
        }
        .read(8)
        .is_err()
    );
    assert!(
        PinnedFile {
            path: file.path,
            sha256: [0; 32]
        }
        .read(8)
        .is_err()
    );
}

#[test]
fn startup_json_refuses_nested_and_escaped_duplicate_members() {
    for bytes in [
        br#"{"owner":1,"owner":2}"#.as_slice(),
        br#"{"nested":[{"owner":1,"\u006fwner":2}]}"#,
        b"{} {}",
    ] {
        assert!(files::unique(bytes).is_err());
    }
    let input = br#"{"values":[true,false,null,-1,18446744073709551615,1.5,"text"]}"#;
    assert_eq!(
        files::unique(input).unwrap(),
        serde_json::from_slice::<serde_json::Value>(input).unwrap()
    );
}

fn config(root: &Path, key: &PinnedFile, identity: u8) -> ExistingStore {
    serde_json::from_value(json!({"root":root,"namespace":"original-gnap","identity":vec![identity;32],"protection_key":{"path":key.path,"sha256":key.sha256}})).unwrap()
}
async fn provision(group: &lo_gnap_db::LedgerFixture) -> Arc<GnapStore> {
    let store = GnapStore::provision_ledger(
        "original-gnap",
        group.endpoint(),
        Arc::new(lo_gnap_db::Aes256Gcm::new([17; 32]).unwrap()),
        Arc::new(Clock),
        StoreOptions::default(),
        lo_gnap_db::Admission::default(),
        [7; 32],
    )
    .await
    .unwrap();
    Arc::new(store)
}

#[tokio::test]
async fn retained_gnap_reopen_refuses_missing_changed_identity_and_key_and_keeps_replay() {
    let dir = Directory::new();
    let root = dir.directory("gnap");
    let key = dir.file("key", &[17; 32]);
    let original = config(&root, &key, 7);
    let group = lo_gnap_db::LedgerFixture::start("original-gnap")
        .await
        .unwrap();
    assert!(
        original
            .open_gnap(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert!(snapshot(&root).is_empty());
    let store = provision(&group).await;
    assert!(
        store
            .consume_nonce("original-key", "original-proof", 1100)
            .await
            .unwrap()
    );
    store.close().await.unwrap();
    drop(store);
    let before = snapshot(&root);
    assert!(
        config(&root, &key, 8)
            .open_gnap(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert_eq!(snapshot(&root), before);
    let wrong = dir.file("wrong-key", &[18; 32]);
    assert!(
        config(&root, &wrong, 7)
            .open_gnap(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert_eq!(snapshot(&root), before);
    let reopened = original
        .open_gnap(group.endpoint(), Arc::new(Clock), deadline())
        .await
        .unwrap();
    assert!(
        !reopened
            .consume_nonce("original-key", "original-proof", 1100)
            .await
            .unwrap()
    );
    assert!(
        reopened
            .consume_nonce("original-key", "new-proof", 1100)
            .await
            .unwrap()
    );
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn dropping_shutdown_waiter_and_owner_still_closes_original_store() {
    for drop_owner in [false, true] {
        let group = lo_gnap_db::LedgerFixture::start("original-gnap")
            .await
            .unwrap();
        let store = provision(&group).await;
        assert!(store.consume_nonce("key", "accepted", 1100).await.unwrap());
        let mut owners = Stores::new().unwrap();
        owners.gnap = Some(store.clone());
        if drop_owner {
            drop(owners);
        } else {
            drop(owners.close());
            drop(owners);
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if store.consume_nonce("key", "accepted", 1100).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached cleanup must finish while the runtime remains alive");
    }
}

impl lo_storage_host::policy::Clock for Clock {
    fn unix_seconds(&self) -> Result<u64, lo_storage_host::policy::Error> {
        Ok(1000)
    }
}
#[tokio::test]
async fn retained_business_store_rejects_missing_or_substituted_identity_without_repair() {
    use lo_storage_host::{
        policy::{Config, open_vsr},
        protection::Aes256Gcm,
    };
    let dir = Directory::new();
    let root = dir.directory("business");
    let key = dir.file("key", &[17; 32]);
    let original = config(&root, &key, 7);
    let group = lo_gnap_db::LedgerFixture::start("original-gnap")
        .await
        .unwrap();
    assert!(
        original
            .open_business(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert!(snapshot(&root).is_empty());
    let store = open_vsr(
        &group.endpoint(),
        Config::new("original-gnap", [7; 32]),
        Arc::new(Aes256Gcm::new([17; 32]).unwrap()),
        Arc::new(Clock),
        deadline(),
        true,
    )
    .await
    .unwrap();
    store.close().await.unwrap();
    drop(store);
    let before = snapshot(&root);
    assert!(
        config(&root, &key, 8)
            .open_business(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert_eq!(snapshot(&root), before);
    let wrong = dir.file("wrong-key", &[18; 32]);
    assert!(
        config(&root, &wrong, 7)
            .open_business(group.endpoint(), Arc::new(Clock), deadline())
            .await
            .is_err()
    );
    assert_eq!(snapshot(&root), before);
    original
        .open_business(group.endpoint(), Arc::new(Clock), deadline())
        .await
        .unwrap()
        .close()
        .await
        .unwrap();
}

#[test]
fn cleanup_owner_refuses_missing_runtime_without_panicking() {
    assert!(Stores::new().is_err());
}

#[test]
fn pinned_file_accepts_canonical_hex_and_legacy_bytes_but_refuses_ambiguous_digests() {
    let dir = Directory::new();
    let original = dir.file("input", b"original");
    let hex = format!("{:x}", Sha256::digest(b"original"));
    for digest in [json!(hex), json!(original.sha256)] {
        let file: PinnedFile =
            serde_json::from_value(json!({"path":original.path,"sha256":digest})).unwrap();
        assert_eq!(file.read(8).unwrap(), b"original");
    }
    for digest in [
        json!(""),
        json!("a".repeat(63)),
        json!("a".repeat(65)),
        json!("A".repeat(64)),
        json!("g".repeat(64)),
        json!(vec![0; 31]),
        json!(vec![0; 33]),
        json!(vec![256; 32]),
        json!({"hash":hex}),
    ] {
        assert!(
            serde_json::from_value::<PinnedFile>(json!({"path":original.path,"sha256":digest}))
                .is_err()
        );
    }
}

#[tokio::test]
async fn demo_release_refuses_empty_business_and_external_protection_key() {
    let run = Directory::new();
    assert!(super::validate_demo_business(b"{}", &run.0).await.is_err());
    let other = Directory::new();
    let pin = |path: PathBuf| json!({"path":path,"sha256":"11".repeat(32)});
    let config = json!({
        "store":{"root":run.0.join("store"),"namespace":"demo-test","identity":vec![1;32],
                 "protection_key":pin(other.0.join("key"))},
        "contracts":[pin(run.0.join("contract"))],"mapping":pin(run.0.join("mapping")),
        "fields":pin(run.0.join("fields")),"consumer":"lookout"
    });
    let error = super::validate_demo_business(&serde_json::to_vec(&config).unwrap(), &run.0)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("in this run"));
}
