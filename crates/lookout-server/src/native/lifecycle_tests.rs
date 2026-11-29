//! Real signed GNAP/journal lifecycle with a synthetic fenced participant.
//! This is contract evidence, not qualification of a deployed native source.
use super::*;
use crate::native::trust::PinnedClient;
use lo_control::{Approval, Direction, capabilities::*, journal::Publication, participants::*};
use lo_gnap_as::{
    ServerConfig,
    policy_management::{DeploymentCommand, DeploymentManager, deployment_principal},
};
use lo_gnap_core::{BrowserSessionId, Principal, Secret, VerifiedIdentity};
use lo_gnap_db::{Admission, SessionTokens, StoreError, StoreOptions};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lo_pdp_sdk::{ActivationRequest, DeploymentContract, ExecutionTarget, TargetGeneration};
use lo_policy_journal::evidence::PolicyEvidenceReference;
use serde_json::{Value, json};
use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{MutexGuard, atomic::AtomicU64},
};

struct TestClock(AtomicU64);
impl StoreClock for TestClock {
    fn now(&self) -> std::result::Result<u64, StoreError> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
struct SourceFixture {
    requirement: Requirement,
    available: Mutex<bool>,
}
struct Fence<'a>(&'a SourceFixture, MutexGuard<'a, bool>);
impl Source for SourceFixture {
    fn capabilities(&self) -> Result<Profile> {
        Ok(Profile {
            adapter: "scheduled-source-contract-fixture".into(),
            identity: Identity {
                source: [1; 32],
                configuration: [2; 32],
                executable: [3; 32],
            },
            qualification: Qualification::Contract,
            declarations: Capability::ALL
                .into_iter()
                .map(|capability| Declaration {
                    capability,
                    support: if matches!(
                        capability,
                        Capability::TargetGeneration
                            | Capability::LocalExclusion
                            | Capability::CorrelatedAdoption
                    ) {
                        Support::Supported {
                            evidence: vec![EvidenceLink {
                                artifact: "native/lifecycle_tests.rs".into(),
                                sha256: [4; 32],
                            }],
                        }
                    } else {
                        Support::Unsupported {
                            reason: "Synthetic contract fixture".into(),
                        }
                    },
                })
                .collect(),
        })
    }
    fn fence(&self) -> Result<Box<dyn SourceFence + '_>> {
        Ok(Box::new(Fence(
            self,
            self.available.lock().map_err(|_| "fixture poisoned")?,
        )))
    }
}
impl SourceFence for Fence<'_> {
    fn current(&self) -> Result<ParticipantState> {
        if !*self.1 {
            return Err("synthetic native drift".into());
        }
        let r = &self.0.requirement;
        Ok(ParticipantState {
            target: r.target.clone(),
            adoption: Adoption::Applied {
                binding: r.adoption.clone(),
                evidence_digest: [8; 32],
            },
            active_revision: r.adoption.revision,
            active_digest: r.adoption.state_digest,
            work: Work::Settled,
        })
    }
}
struct Lab {
    root: PathBuf,
    clock: Arc<TestClock>,
    material: Value,
    source: Arc<SourceFixture>,
    operations: Vec<Operation>,
    contract: Vec<u8>,
    policy: Vec<u8>,
    approver: VerifiedIdentity,
}
impl Lab {
    async fn new() -> Self {
        let run = PathBuf::from(std::env::var("LOOKOUT_RUN").unwrap());
        crate::config::private_directory(&run).unwrap();
        assert!(run.starts_with("/tmp/lookout/"));
        let nonce = crate::state::seed().unwrap();
        let root = run.join(format!(
            "source-schedule-{}",
            nonce
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["gnap", "journal"] {
            let path = root.join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let material = serde_json::to_value(
            crate::state::generate(
                "https://control.example",
                "https://release.example",
                1000,
                10000,
            )
            .unwrap(),
        )
        .unwrap();
        let observed = |value: &str| TargetGeneration::Observed {
            source: "contract-fixture".into(),
            value: value.into(),
        };
        let source = Arc::new(SourceFixture {
            available: Mutex::new(true),
            requirement: Requirement {
                id: "fixture-source".into(),
                target: ExecutionTarget {
                    endpoint: "https://source.example/native".into(),
                    controller_generation: 2,
                    native_incarnation: observed("process-1"),
                    account_mapping: observed("mapping-1"),
                    semantic_profile: observed("profile-1"),
                },
                adoption: ExpectedAdoption {
                    operation: "original-native-adoption".into(),
                    direction: Direction::Apply,
                    revision: 1,
                    state_digest: [9; 32],
                },
            },
        });
        let cohort =
            Arc::new(Cohort::new(vec![(source.requirement.clone(), source.clone())]).unwrap());
        let operations = (0..4)
            .map(|revision| {
                Operation::new(
                    [7; 32],
                    2,
                    "tenant",
                    "https://release.example",
                    "PUT",
                    "https://source.example/release",
                    Direction::Apply,
                    b"approved".to_vec(),
                )
                .unwrap()
                .with_control_revision("schedule-test", revision)
                .unwrap()
                .with_participants(cohort.clone())
                .unwrap()
            })
            .collect::<Vec<_>>();
        let identity = |name: &str| {
            VerifiedIdentity::from_provider(
                Principal {
                    issuer: "https://fixture.example".into(),
                    subject: name.into(),
                },
                BrowserSessionId(name.into()),
                990,
                5000,
            )
            .unwrap()
        };
        let editor = identity("editor");
        let activator = identity("activator");
        let approver = identity("approver");
        let snapshot = json!({"version":1,"generation":2,"expires_at":10000,"source":"permit(principal, action, resource);","actions":["apply","restore"],"catalogue":operations.iter().map(Operation::right).collect::<Vec<_>>()});
        let policy = serde_json::to_vec(&snapshot).unwrap();
        let bundle =
            json!({"version":1,"expires_at":10000,"policy":{"kind":"control","document":snapshot}});
        let contract = serde_json::to_vec(&json!({"version":1,"policy_id":"scheduled-test","purpose":"control",
            "policy_scope":{"tenant":"tenant","audience":"https://release.example"},"activation_scope":{"tenant":"tenant","audience":"https://release.example/activation"},
            "editors":[deployment_principal(editor.principal()).unwrap()],"activators":[deployment_principal(activator.principal()).unwrap()],"consumers":["test-controller"],
            "valid_until":10000,"mapping_digest":"11".repeat(32),"template":bundle})).unwrap();
        let lab = Self {
            root,
            clock,
            material,
            source,
            operations,
            contract,
            policy,
            approver,
        };
        let store = lab.store(true).await;
        for actor in [&editor, &activator, &lab.approver] {
            store
                .put_session(
                    actor,
                    SessionTokens {
                        authentication_id_token: None,
                        id_token: Secret::new("synthetic-test-token".into()),
                        access_token: None,
                        refresh_token: None,
                    },
                )
                .await
                .unwrap();
        }
        let manager = DeploymentManager::new(
            store.clone(),
            DeploymentContract::from_document(&lab.contract).unwrap(),
            lab.clock.clone(),
        );
        manager.provision("initial", 5000).await.unwrap();
        manager
            .prepare_from_session(
                editor.session(),
                DeploymentCommand::Publish {
                    expected: None,
                    change_id: "publish",
                    document: &serde_json::to_vec(&bundle).unwrap(),
                    accept_before: 5000,
                },
            )
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        let candidate = manager.candidate_revision(None).await.unwrap().unwrap();
        manager
            .prepare_from_session(
                activator.session(),
                DeploymentCommand::Activate(&ActivationRequest {
                    expected: 0,
                    change_id: "activate",
                    target: Some(PolicyEvidenceReference {
                        revision: candidate.revision,
                        digest: candidate.digest,
                    }),
                    accept_before: 5000,
                }),
            )
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        ManagedJournal::provision(&lab.root.join("journal"), "schedule-test").unwrap();
        store.close().await.unwrap();
        lab
    }
    fn field<T: serde::de::DeserializeOwned>(&self, name: &str) -> T {
        serde_json::from_value(self.material[name].clone()).unwrap()
    }
    async fn store(&self, provision: bool) -> Arc<SlateGnapStore> {
        let objects = Arc::new(
            lo_gnap_db::object_store::local::LocalFileSystem::new_with_prefix(
                self.root.join("gnap"),
            )
            .unwrap(),
        );
        let protector = Arc::new(lo_gnap_db::Aes256Gcm::new(self.field("protection")).unwrap());
        Arc::new(if provision {
            SlateGnapStore::provision_admitted(
                "schedule-test",
                objects,
                protector,
                self.clock.clone(),
                StoreOptions::default(),
                Admission::default(),
                self.field("owner"),
            )
            .await
            .unwrap()
        } else {
            SlateGnapStore::open_existing_admitted(
                "schedule-test",
                objects,
                protector,
                self.clock.clone(),
                StoreOptions::default(),
                Admission::default(),
                self.field("owner"),
            )
            .await
            .unwrap()
        })
    }
    async fn schedule(&self, store: Arc<SlateGnapStore>) -> Schedule {
        let binding = lo_appkey::Binding::decode(&self.field::<Vec<u8>>("binding")).unwrap();
        let keyset = lo_appkey::KeySet::decode(&self.field::<Vec<u8>>("keyset")).unwrap();
        let key_id = lo_sig_appkey::key_id(&binding);
        let client = ClientTrust {
            key_id: key_id.clone(),
            client: PinnedClient::new(
                binding,
                keyset,
                self.field("events"),
                lo_sig_appkey::TrustedCheckpoint {
                    aid: lo_kernel::Aid(self.field("aid")),
                    head: (lo_kernel::Sn(1), self.field("head")),
                    observed_at: 1000,
                    valid_until: 10000,
                },
            )
            .unwrap(),
        };
        let policy = SharedPolicy::new(
            PolicySnapshot::from_document(&self.policy).unwrap(),
            self.clock.now().unwrap(),
        )
        .unwrap();
        let authority = Arc::new(
            ControlAuthority::new(
                policy.clone(),
                self.operations
                    .iter()
                    .enumerate()
                    .map(|(index, operation)| Approval {
                        id: format!("approval-{index}"),
                        revision: 1,
                        key: key_id.clone(),
                        identity: self.approver.clone(),
                        operation: operation.clone(),
                        expires_at: 5000,
                    })
                    .collect(),
                self.clock.clone(),
            )
            .unwrap(),
        );
        let issuer = lo_gnap_jwt::native::JwtIssuer::from_seed(
            &self.field("jwt_seed"),
            "https://control.example",
            "test-key",
            "https://release.example",
        )
        .unwrap();
        issuer
            .replace_from_seed_until(&self.field("jwt_seed"), "test-key", &[], 10000)
            .unwrap();
        let server = Arc::new(
            Server::new(
                ServerConfig {
                    origin: "https://control.example".into(),
                    grant_lifetime: 3600,
                    token_lifetime: 3600,
                    management_lifetime: 3600,
                },
                store.clone(),
                policy,
                issuer,
                self.clock.clone(),
            )
            .unwrap()
            .with_required_preauthorizer(authority.clone()),
        );
        let manager = DeploymentManager::new(
            store.clone(),
            DeploymentContract::from_document(&self.contract).unwrap(),
            self.clock.clone(),
        );
        Schedule {
            operations: self.operations.clone(),
            journal: ManagedJournal::open(&self.root.join("journal"), "schedule-test").unwrap(),
            server,
            selected: Arc::new(manager.prepare_active("test-controller").await.unwrap()),
            authority,
            clock: self.clock.clone(),
            store,
            client,
            seed: self.field("application_seed"),
            origin: "https://control.example".into(),
            expires_at: 5000,
            pause: None,
        }
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn signed_schedule_rotates_once_retains_old_ceiling_reopens_and_exhausts() {
    let lab = Lab::new().await;
    let store = lab.store(false).await;
    let enrollment = Enrollment::scheduled(lab.schedule(store.clone()).await)
        .await
        .unwrap();
    let first = enrollment.enroll().await.unwrap();
    assert_eq!(first.not_after(), 1301);
    lab.clock.0.store(1241, Ordering::SeqCst);
    let (a, b) = tokio::join!(enrollment.enroll(), enrollment.enroll());
    let second = a.unwrap();
    assert!(Arc::ptr_eq(&second, &b.unwrap()));
    assert_ne!(first.operation_id(), second.operation_id());
    assert_eq!(second.not_after(), 1542);
    assert!(
        !first.is_closed(),
        "rotation must not close active old children"
    );
    assert!(matches!(
        first.publish(|_, _| Ok(()), |_| ()).await,
        Publication::Attempted(())
    ));
    lab.clock.0.store(1301, Ordering::SeqCst);
    assert!(matches!(
        first.publish(|_, _| Ok(()), |_| ()).await,
        Publication::Withheld(_)
    ));
    assert!(matches!(
        second.publish(|_, _| Ok(()), |_| ()).await,
        Publication::Attempted(())
    ));
    enrollment.close();
    drop(enrollment);
    store.close().await.unwrap();
    drop((store, first, second));
    let store = lab.store(false).await;
    let restarted = Enrollment::scheduled(lab.schedule(store.clone()).await)
        .await
        .unwrap();
    let third = restarted.enroll().await.unwrap();
    assert_eq!(third.operation_id(), lab.operations[2].id());
    // An idle server can receive its next request after the current proof has
    // expired. Time expiry alone does not close that original parent gate.
    lab.clock.0.store(1642, Ordering::SeqCst);
    let fourth = restarted.enroll().await.unwrap();
    assert_eq!(fourth.operation_id(), lab.operations[3].id());
    lab.clock.0.store(1883, Ordering::SeqCst);
    assert!(
        restarted.enroll().await.is_err(),
        "schedule exhaustion must refuse"
    );
    restarted.close();
    drop((restarted, third, fourth));
    store.close().await.unwrap();
}

#[tokio::test]
async fn scheduled_release_refuses_wrong_signer_expiry_and_changed_native_state() {
    let lab = Lab::new().await;
    let store = lab.store(false).await;
    let mut schedule = lab.schedule(store.clone()).await;
    schedule.seed = [43; 32];
    assert!(schedule.issue().await.is_err());
    assert_eq!(schedule.journal.revision().unwrap(), 0);
    schedule.seed = lab.field("application_seed");
    *lab.source.available.lock().unwrap() = false;
    assert!(schedule.issue().await.is_err());
    assert_eq!(schedule.journal.revision().unwrap(), 0);
    *lab.source.available.lock().unwrap() = true;
    assert!(schedule.issue().await.is_ok());
    lab.clock.0.store(5000, Ordering::SeqCst);
    assert!(schedule.issue().await.is_err());
    drop(schedule);
    store.close().await.unwrap();
}

#[tokio::test]
async fn cancelled_rotation_closes_before_and_after_grant_without_retrying() {
    let lab = Lab::new().await;
    for (index, stage) in [TestStage::BeforeGrant, TestStage::AfterGrant]
        .into_iter()
        .enumerate()
    {
        let store = lab.store(false).await;
        let enrollment = Arc::new(
            Enrollment::scheduled(lab.schedule(store.clone()).await)
                .await
                .unwrap(),
        );
        let pause = Arc::new(TestPause {
            stage,
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            arrivals: std::sync::atomic::AtomicUsize::new(0),
        });
        enrollment.schedule.as_ref().unwrap().lock().await.pause = Some(pause.clone());
        lab.clock.0.fetch_add(241, Ordering::SeqCst);
        let task = tokio::spawn({
            let enrollment = enrollment.clone();
            async move { enrollment.enroll().await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), pause.entered.notified())
            .await
            .unwrap();
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert!(enrollment.closed.load(Ordering::SeqCst));
        assert!(
            enrollment.enroll().await.is_err(),
            "cancelled owner must not issue another grant"
        );
        let schedule = enrollment.schedule.as_ref().unwrap().lock().await;
        assert_eq!(schedule.journal.revision().unwrap(), index as u64 + 1);
        assert!(
            !schedule.journal.pending().unwrap(),
            "cancellation happened before reservation"
        );
        assert_eq!(pause.arrivals.load(Ordering::SeqCst), 1);
        drop(schedule);
        enrollment.shutdown().await;
        drop(enrollment);
        store.close().await.unwrap();
    }
}

#[tokio::test]
async fn dropping_close_waiter_or_owner_keeps_stores_until_release_drains() {
    let lab = Lab::new().await;
    for drop_owner in [false, true] {
        let store = lab.store(false).await;
        let enrollment = Arc::new(
            Enrollment::scheduled(lab.schedule(store.clone()).await)
                .await
                .unwrap(),
        );
        let release = enrollment.schedule.as_ref().unwrap().lock().await;
        let started = Arc::new(AtomicBool::new(false));
        let mut stores = crate::native::owners::Stores::new().unwrap();
        stores.gnap = Some(store.clone());
        stores.close_started = Some(started.clone());
        let owner = crate::native::Owner {
            enrollment: Some(enrollment.clone()),
            stores: Some(stores),
            _journal: None,
        };
        if drop_owner {
            drop(owner);
        } else {
            let waiter = tokio::spawn(owner.close());
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !enrollment.closed.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            waiter.abort();
            assert!(waiter.await.unwrap_err().is_cancelled());
        }
        tokio::task::yield_now().await;
        assert!(
            !started.load(Ordering::SeqCst),
            "store close must wait for the original release owner"
        );
        assert!(
            store
                .get_session(lab.approver.session())
                .await
                .unwrap()
                .is_some()
        );
        drop(release);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if started.load(Ordering::SeqCst)
                    && store
                        .consume_nonce("shutdown-test", "closed", 5000)
                        .await
                        .is_err()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached ordered cleanup must finish");
        drop(enrollment);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while Arc::strong_count(&store) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cleanup must release its store before reopening the retained directory");
    }
}
