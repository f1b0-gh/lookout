// Adapted from LO policy_rs_control fixture; public LO APIs, synthetic keys only.
#[path = "demo_approval.rs"]
mod demo_approval;
use crate::{Clock, native as support};
use control::{Approval, ControlAuthority, Direction, Operation};
use lo_control as control;
use lo_gnap_as::policy_management::{DeploymentCommand, DeploymentManager, deployment_principal};
use lo_gnap_as::{Server, ServerConfig};
use lo_gnap_core::*;
use lo_gnap_db::*;
use lo_gnap_http::*;
use lo_gnap_jwt::native::JwtIssuer;
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lo_pdp_sdk::{ActivationRequest, DeploymentContract};
use lo_policy_journal::evidence::PolicyEvidenceReference;
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
impl lo_sig::Clock for Clock {
    type Error = StoreError;
    fn now(&self) -> Result<i64, StoreError> {
        Ok(StoreClock::now(self)? as i64)
    }
}
pub struct Lab {
    pub server: Arc<Server>,
    pub store: Arc<GnapStore>,
    pub clock: Arc<Clock>,
    pub fixture: Arc<support::Fixture>,
    pub nonce: AtomicU64,
    pub policy: SharedPolicy,
    pub authority: Arc<ControlAuthority>,
    pub operations: Vec<Operation>,
    pub base: u64,
}
pub fn operation(direction: Direction) -> Operation {
    operation_at(direction, 0)
}
pub fn operation_at(direction: Direction, revision: u64) -> Operation {
    Operation::new(
        [7; 32],
        2,
        "tenant-a",
        "https://control.example",
        "PUT",
        "https://participant.example/control",
        direction,
        br#"{"profile":"fixture-profile-v1","generation":2}"#.to_vec(),
    )
    .unwrap()
    .with_control_revision("release-fixture", revision)
    .unwrap()
}

pub fn snapshot(generation: u64, source: &str, operations: &[Operation]) -> PolicySnapshot {
    snapshot_at(generation, source, operations, 1000)
}
pub fn snapshot_at(
    generation: u64,
    source: &str,
    operations: &[Operation],
    base: u64,
) -> PolicySnapshot {
    PolicySnapshot::from_document(
        &serde_json::to_vec(&serde_json::json!({
            "version": 1, "generation": generation, "expires_at": base + 1000,
            "source": source, "actions": ["apply", "restore"],
            "catalogue": operations.iter().map(Operation::right).collect::<Vec<_>>()
        }))
        .unwrap(),
    )
    .unwrap()
}
impl Lab {
    pub async fn for_operations(
        operations: Vec<Operation>,
        fixture: Arc<support::Fixture>,
        clock: Arc<Clock>,
    ) -> Self {
        let base = StoreClock::now(clock.as_ref()).unwrap();
        Self::configured_with_fixture(Vec::new(), clock, fixture, operations, base, None).await
    }
    pub async fn enrolled(
        cohort: Arc<control::participants::Cohort>,
        fixture: Arc<support::Fixture>,
        clock: Arc<Clock>,
        store: Arc<GnapStore>,
    ) -> Self {
        let base = StoreClock::now(clock.as_ref()).unwrap();
        let operation = operation(Direction::Apply)
            .with_participants(cohort)
            .unwrap();
        Self::configured_with_fixture(
            Vec::new(),
            clock,
            fixture,
            vec![operation],
            base,
            Some(store),
        )
        .await
    }
    pub async fn enrolled_at(
        cohort: Arc<control::participants::Cohort>,
        fixture: Arc<support::Fixture>,
        clock: Arc<Clock>,
        revisions: &[u64],
    ) -> Self {
        let base = StoreClock::now(clock.as_ref()).unwrap();
        Self::configured_with_fixture(
            Vec::new(),
            clock,
            fixture,
            revisions
                .iter()
                .map(|revision| {
                    operation_at(Direction::Apply, *revision)
                        .with_participants(cohort.clone())
                        .unwrap()
                })
                .collect(),
            base,
            None,
        )
        .await
    }
    async fn configured_with_fixture(
        management: Vec<control::ManagementApproval>,
        clock: Arc<Clock>,
        fixture: Arc<support::Fixture>,
        operations: Vec<Operation>,
        base: u64,
        shared_store: Option<Arc<GnapStore>>,
    ) -> Self {
        let (store, jwt_seed) = if let Some(path) = std::env::var_os("LOOKOUT_DEMO_ADOPTION_STORE")
        {
            use std::io::Write;
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            let root = std::path::PathBuf::from(path);
            let campaign =
                std::path::PathBuf::from(std::env::var_os("LOOKOUT_NATIVE_CAMPAIGN_ROOT").unwrap());
            assert_eq!(root.parent(), Some(campaign.as_path()));
            assert!(
                campaign.starts_with("/tmp/lookout/")
                    && campaign.canonicalize().unwrap() == campaign
            );
            assert!(
                base > 1_000_000_000
                    && operations.len() == 1
                    && operations[0].control_revision() == Some(("native-remote", 0))
            );
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap();
            let objects = root.join("objects");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&objects)
                .unwrap();
            let identity = support::demo_seed();
            let key = support::demo_seed();
            let jwt_seed = support::demo_seed();
            let store = GnapStore::provision_ledger(
                "demo-native-adoption",
                crate::placement::endpoint(&objects).unwrap(),
                Arc::new(Aes256Gcm::new(key).unwrap()),
                clock.clone(),
                StoreOptions::default(),
                Admission::default(),
                identity,
            )
            .await
            .unwrap();
            let mut custody = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(root.join("original-custody.json"))
                .unwrap();
            custody.write_all(&serde_json::to_vec(&json!({"version":1,"purpose":"synthetic demo controller adoption","namespace":"demo-native-adoption","objects":objects,
                "identity":identity,"protection_key":key,"issuer_seed":jwt_seed,"binding":fixture.binding.encode(),"keyset":fixture.set.encode(),
                "events":fixture.kel,"observed_at":fixture.checkpoint.observed_at,"valid_until":fixture.checkpoint.valid_until})).unwrap()).unwrap();
            custody.sync_all().unwrap();
            (Arc::new(store), jwt_seed)
        } else if let Some(store) = shared_store {
            (store, [44; 32])
        } else {
            (
                Arc::new(
                    lo_gnap_db::LedgerFixture::start("control-test")
                        .await
                        .unwrap()
                        .into_store(
                            Arc::new(Aes256Gcm::new([17; 32]).unwrap()),
                            clock.clone(),
                            StoreOptions::default(),
                            Admission::default(),
                            [11; 32],
                        )
                        .await
                        .unwrap(),
                ),
                [44; 32],
            )
        };
        let policy = SharedPolicy::new(
            snapshot_at(1, "permit(principal, action, resource);", &operations, base),
            base,
        )
        .unwrap();
        let key = lo_sig_appkey::key_id(&fixture.binding);
        let identity = if std::env::var_os("LOOKOUT_DEMO_ADOPTION_STORE").is_some() {
            demo_approval::verify(&store).await.unwrap()
        } else {
            VerifiedIdentity::from_provider(
                Principal {
                    issuer: "https://operators.example".into(),
                    subject: "change-worker".into(),
                },
                BrowserSessionId("trusted-host-binding".into()),
                base - 10,
                base + 900,
            )
            .unwrap()
        };
        let approvals = operations
            .iter()
            .enumerate()
            .map(|(i, operation)| Approval {
                id: format!("approved-change-{i}"),
                revision: 1,
                key: key.clone(),
                identity: identity.clone(),
                operation: operation.clone(),
                expires_at: base
                    + if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
                        900
                    } else if i == 0 {
                        100
                    } else {
                        200
                    },
            })
            .collect();
        let authority = Arc::new(
            ControlAuthority::new(policy.clone(), approvals, clock.clone())
                .unwrap()
                .with_management_approvals(management)
                .unwrap(),
        );
        let server = Server::new(
            ServerConfig {
                origin: "https://as.example".into(),
                grant_lifetime: 300,
                token_lifetime: if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
                    300
                } else {
                    200
                },
                management_lifetime: 300,
            },
            store.clone(),
            policy.clone(),
            JwtIssuer::from_seed(
                &jwt_seed,
                "https://as.example",
                "as-key",
                "https://control.example",
            )
            .unwrap(),
            clock.clone(),
        )
        .unwrap()
        .with_preauthorizer(authority.clone());
        Self {
            server: Arc::new(server),
            store,
            clock,
            fixture,
            nonce: AtomicU64::new(0),
            policy,
            authority,
            operations,
            base,
        }
    }
    pub async fn proof(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> AuthenticatedRequest {
        let seconds = if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
            240
        } else {
            30
        };
        self.proof_with_lifetime(method, uri, token, body, seconds)
            .await
    }
    pub(super) async fn proof_with_lifetime(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Vec<u8>,
        seconds: i64,
    ) -> AuthenticatedRequest {
        let fixture = &self.fixture;
        let mut headers = vec![];
        if !body.is_empty() {
            headers.push(("content-type".into(), b"application/json".to_vec()));
        }
        if let Some(token) = token {
            headers.push(("authorization".into(), format!("GNAP {token}").into_bytes()));
        }
        let signer = lo_sig_appkey::HttpSigner::new(&fixture.key, &fixture.binding).unwrap();
        let now = lo_sig::Clock::now(self.clock.as_ref()).unwrap();
        let request = sign_request(
            RequestEnvelope::new(method, uri, headers, body).unwrap(),
            &signer,
            now,
            now + seconds,
            &format!("control-{}", self.nonce.fetch_add(1, Ordering::SeqCst)),
        )
        .unwrap();
        let refs = fixture.refs();
        authenticate_request(
            request,
            ProofContext {
                view: fixture.view(&refs),
                clock: self.clock.as_ref(),
                replay: self.store.as_ref(),
            },
        )
        .await
        .unwrap()
    }
    pub async fn issue(&self, operation: &Operation) -> AccessToken {
        let body = serde_json::to_vec(&serde_json::json!({
            "client": {"key": lo_sig_appkey::key_id(&self.fixture.binding)},
            "access_token": {"access": [operation.access()]}
        }))
        .unwrap();
        let proof = self
            .proof("POST", "https://as.example/gnap/grant", None, body)
            .await;
        let reply = self.server.dispatch(&proof).await.unwrap();
        assert_eq!(reply.status, 200, "{:?}", reply.body);
        match parse_response(&reply.body).unwrap().access_token.unwrap() {
            TokenResponses::Single(token) => token,
            _ => panic!("one operation requires one token"),
        }
    }
}

fn administrator(name: &str, base: u64) -> VerifiedIdentity {
    VerifiedIdentity::from_provider(
        Principal {
            issuer: "https://admins.example".into(),
            subject: name.into(),
        },
        BrowserSessionId(format!("admin-{name}")),
        base - 10,
        base + 800,
    )
    .unwrap()
}
fn bundle(lab: &Lab, generation: u64, source: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"version":1,"expires_at":lab.base+1000,"policy":{"kind":"control","document":{
        "version":1,"generation":generation,"expires_at":lab.base+1000,"source":source,
        "actions":["apply","restore"],"catalogue":lab.operations.iter().map(Operation::right).collect::<Vec<_>>()
    }}})).unwrap()
}
pub async fn manager(lab: &Lab) -> DeploymentManager {
    manager_for(lab, "tenant-a", "https://control.example").await
}
async fn manager_for(lab: &Lab, tenant: &str, audience: &str) -> DeploymentManager {
    if std::env::var_os("LOOKOUT_DEMO_ADOPTION_STORE").is_none() {
        for id in [
            administrator("editor", lab.base),
            administrator("activator", lab.base),
        ] {
            lab.store
                .put_session(
                    &id,
                    SessionTokens {
                        authentication_id_token: None,
                        id_token: Secret::new("fixture-admin-token".into()),
                        access_token: None,
                        refresh_token: None,
                    },
                )
                .await
                .unwrap();
        }
    }
    let editor = lab
        .store
        .get_session(&BrowserSessionId("admin-editor".into()))
        .await
        .unwrap()
        .unwrap()
        .identity;
    let activator = lab
        .store
        .get_session(&BrowserSessionId("admin-activator".into()))
        .await
        .unwrap()
        .unwrap()
        .identity;
    let template: serde_json::Value =
        serde_json::from_slice(&bundle(lab, 1, "permit(principal, action, resource);")).unwrap();
    let contract = DeploymentContract::from_document(&serde_json::to_vec(&json!({
        "version":1,"policy_id":"role-controller","purpose":"control",
        "policy_scope":{"tenant":tenant,"audience":audience},
        "activation_scope":{"tenant":tenant,"audience":format!("{audience}/activation")},
        "editors":[deployment_principal(editor.principal()).unwrap()],
        "activators":[deployment_principal(activator.principal()).unwrap()],
        "consumers":["controller-a"],"valid_until":lab.base+1000,"mapping_digest":"11".repeat(32),"template":template
    })).unwrap()).unwrap();
    let manager = DeploymentManager::new(lab.store.clone(), contract, lab.clock.clone());
    manager.provision("initial", lab.base + 500).await.unwrap();
    manager
}

pub async fn publish(
    lab: &Lab,
    manager: &DeploymentManager,
    revision: u64,
    source: &str,
) -> PolicyRevision {
    manager
        .prepare_from_session(
            &BrowserSessionId("admin-editor".into()),
            DeploymentCommand::Publish {
                expected: revision.checked_sub(1),
                change_id: &format!("publish-{revision}"),
                document: &bundle(lab, revision + 1, source),
                accept_before: lab.base + 500,
            },
        )
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    manager
        .candidate_revision(Some(revision))
        .await
        .unwrap()
        .unwrap()
}
pub async fn select(manager: &DeploymentManager, expected: u64, target: Option<&PolicyRevision>) {
    select_at(manager, expected, target, 1000).await
}
pub async fn select_at(
    manager: &DeploymentManager,
    expected: u64,
    target: Option<&PolicyRevision>,
    base: u64,
) {
    manager
        .prepare_from_session(
            &BrowserSessionId("admin-activator".into()),
            DeploymentCommand::Activate(&ActivationRequest {
                expected,
                change_id: &format!("select-{expected}"),
                target: target.map(|record| PolicyEvidenceReference {
                    revision: record.revision,
                    digest: record.digest.clone(),
                }),
                accept_before: base + 500,
            }),
        )
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
}
