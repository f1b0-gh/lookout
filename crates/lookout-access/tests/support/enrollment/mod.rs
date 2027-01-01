//! Signed configuration/resource composition with a synthetic fenced source.
//! This proves lifecycle binding, not native PostgreSQL/ClickHouse qualification.
mod cold_pin;
#[allow(dead_code)]
mod lab;
pub mod native_api;
pub mod native_participant;
pub mod native_query;
pub mod retained_api;
use crate::{Clock, Result, native};
use lo_control::{
    Direction,
    capabilities::*,
    cas::Error,
    journal::{Authority, ManagedJournal},
    participants::{
        Adoption, Cohort, ExpectedAdoption, ParticipantState, Requirement, Source, SourceFence,
        Work,
    },
};
use lo_pdp_sdk::{CompilerMapping, ExecutionTarget, ManagedCompiler, TargetGeneration};
use lookout_access::{EnrolledLease, Host, SessionGrant};
use lookout_auth::Session;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct FixtureSource {
    requirement: Requirement,
    available: Mutex<bool>,
}
struct Fence<'a>(&'a FixtureSource, MutexGuard<'a, bool>);
impl Source for FixtureSource {
    fn capabilities(&self) -> std::result::Result<Profile, Error> {
        Ok(Profile {
            adapter: "lookout-enrollment-contract-fixture".into(),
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
                                artifact: "support/enrollment/mod.rs".into(),
                                sha256: [4; 32],
                            }],
                        }
                    } else {
                        Support::Unsupported {
                            reason: "synthetic contract fixture".into(),
                        }
                    },
                })
                .collect(),
        })
    }
    fn fence(&self) -> std::result::Result<Box<dyn SourceFence + '_>, Error> {
        Ok(Box::new(Fence(
            self,
            self.available
                .lock()
                .map_err(|_| "fixture source poisoned")?,
        )))
    }
}
impl SourceFence for Fence<'_> {
    fn current(&self) -> std::result::Result<ParticipantState, Error> {
        if !*self.1 {
            return Err("fixture source withdrawn".into());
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
fn source() -> Arc<FixtureSource> {
    let observed = |value: &str| TargetGeneration::Observed {
        source: "contract-fixture".into(),
        value: value.into(),
    };
    Arc::new(FixtureSource {
        available: Mutex::new(true),
        requirement: Requirement {
            id: "fixture-native".into(),
            target: ExecutionTarget {
                endpoint: "https://participant.example/native".into(),
                controller_generation: 2,
                native_incarnation: observed("process-1"),
                account_mapping: observed("mapping-1"),
                semantic_profile: observed("schema-1"),
            },
            adoption: ExpectedAdoption {
                operation: "adopted-fixture-command".into(),
                direction: Direction::Apply,
                revision: 1,
                state_digest: [9; 32],
            },
        },
    })
}
fn fixture_cohort(source: &Arc<FixtureSource>) -> Result<Arc<Cohort>> {
    Ok(Arc::new(Cohort::new(vec![(
        source.requirement.clone(),
        source.clone(),
    )])?))
}

/// Prepare the binary-bound release plan at startup, before any short-lived grant.
pub(crate) fn prepare_release() -> Result<()> {
    let operation =
        lab::operation(Direction::Apply).with_participants(fixture_cohort(&source())?)?;
    lookout_native::control_plan::release(operation)?;
    Ok(())
}

async fn selected_lease(
    host: &Arc<Host>,
    alice: &Session,
    grant: &mut SessionGrant,
    compiler: &ManagedCompiler,
    mapping: &CompilerMapping,
) -> Result<lookout_access::Lease> {
    let mut lease = host
        .admit(
            alice,
            grant,
            "POST",
            "/api/cases/00000000-0000-4000-8000-000000000001/queries",
            br#"{"sql":"SELECT owner FROM logs"}"#.to_vec(),
        )
        .await?;
    lease.bind_data_policy(compiler, mapping).await?;
    Ok(lease)
}
#[allow(clippy::too_many_arguments)]
pub async fn check(
    host: &Arc<Host>,
    grant_store: Arc<lo_gnap_db::GnapStore>,
    clock: &Arc<Clock>,
    alice: &Session,
    grant: &mut SessionGrant,
    compiler: &ManagedCompiler,
    mapping: &CompilerMapping,
    material: Arc<native::Fixture>,
    auth: &lookout_auth::BrowserAuth,
) -> Result<EnrolledLease> {
    let disposable = crate::signin(auth, clock, "alice").await?;
    let mut disposable_grant = crate::next_grant(host, &disposable).await?;
    let source = source();
    let cohort = fixture_cohort(&source)?;
    // Publication captures the controller and resource authorizations together.
    // Both must observe the exact same open GNAP database. The business policy
    // keeps its own independent store and fence.
    let lab = lab::Lab::enrolled(cohort, material, clock.clone(), grant_store).await;
    let manager = lab::manager(&lab).await;
    let revision = lab::publish(&lab, &manager, 0, "permit(principal, action, resource);").await;
    lab::select_at(&manager, 0, Some(&revision), lab.base).await;
    let selected = Arc::new(manager.prepare_active("controller-a").await?);
    let operation = &lab.operations[0];
    let token = lab.issue(operation).await;
    let proof = lab
        .proof(
            "POST",
            &operation.endpoint(),
            Some(token.value.expose()),
            operation.body().to_vec(),
        )
        .await;
    // scripts/native.py scopes TMPDIR to the owned Lookout run. Keep artifacts.
    let root = std::env::temp_dir();
    assert!(root.starts_with("/tmp/lookout/"));
    let directory = root.join(format!("enrollment-{}-{}", std::process::id(), lab.base));
    std::fs::create_dir(&directory)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let mut journal = ManagedJournal::provision(&directory, "release-fixture")?;
    let parent = lookout_native::control_plan::enroll(
        operation.clone(),
        &mut journal,
        Authority {
            server: &lab.server,
            proof: &proof,
            clock: lab.clock.as_ref(),
            selected: &selected,
            provider: &lab.authority,
        },
    )
    .await?;
    let parent = Arc::new(parent.into_owned(
        lab.server.clone(),
        selected.clone(),
        lab.authority.clone(),
        lab.clock.clone(),
    )?);
    let unbound = host
        .admit(alice, grant, "GET", "/api/alerts", vec![])
        .await
        .map_err(|error| format!("admit unbound request: {error}"))?;
    assert!(
        unbound.enroll(parent.clone()).is_err(),
        "native execution without a business selection"
    );
    let admitted = selected_lease(host, alice, grant, compiler, mapping).await?;
    let original = admitted.evidence()?;
    let first = admitted.enroll(parent.clone())?;
    assert_eq!(first.request_evidence(), &original);
    assert!(first.valid_until() <= original["valid_until"].as_u64().unwrap());
    assert_eq!(
        first
            .publish(|guard| {
                let observed = serde_json::to_value(guard.evidence()?).unwrap();
                assert_eq!(
                    observed["resource"]["original"],
                    original["resource_authorization"]
                );
                assert_eq!(observed["participants"].as_array().unwrap().len(), 1);
                Ok(7)
            })
            .await?,
        7
    );
    let cold = selected_lease(host, alice, grant, compiler, mapping)
        .await
        .map_err(|error| format!("cold request admission: {error}"))?
        .enroll(parent.clone())
        .map_err(|error| format!("cold request enrollment: {error}"))?;
    cold_pin::withdraw_before_output(cold)
        .await
        .map_err(|error| format!("cold publication regression: {error}"))?;
    eprintln!("cold publication regression: unavailable catalog withheld output");
    assert!(!parent.is_closed());
    // A native signed event must remain attached through enrolled publication.
    // Fixture signing proves the receiver/lease boundary, not deployed delivery.
    let watched = selected_lease(host, alice, grant, compiler, mapping)
        .await?
        .enroll(parent.clone())?;
    let signer = lo_gnap_jwt::set::SetSigner::from_seed(
        &[53; 32],
        "https://gnap.example",
        "set",
        "lookout",
    )?;
    let events = lookout_access::security_events::Receiver::new(signer.verifier());
    watched.watch_events(events.watch()?)?;
    watched.check_local()?;
    assert!(
        watched.watch_events(events.watch()?).is_err(),
        "watch replacement must fail"
    );
    let jwt = signer.sign(&lo_gnap_jwt::set::SetClaims {
        iss: "https://gnap.example".into(),
        aud: "lookout".into(),
        jti: "native-work-revocation".into(),
        iat: 100,
        events: std::collections::BTreeMap::from([(
            "https://logusoperandi.org/events/grant-revoked".into(),
            serde_json::json!({"sub_id":{"format":"opaque","id":"grant"},"event_timestamp":100}),
        )]),
    })?;
    events.receive(&jwt, 100)?;
    assert!(watched.check_local().is_err());
    let mut published = false;
    assert!(
        watched
            .publish(|_| {
                published = true;
                Ok(())
            })
            .await
            .is_err()
    );
    assert!(!published, "revoked work reached enrolled output");
    let second = Arc::new(
        selected_lease(host, alice, grant, compiler, mapping)
            .await?
            .enroll(parent.clone())?,
    );
    drop(first.publish::<()>(|_| panic!("unpolled publication executed")));
    assert!(
        first.is_closed(),
        "cancellation left the original request open"
    );
    assert!(first.publish(|_| Ok(())).await.is_err());
    assert!(
        !parent.is_closed(),
        "query abandonment closed the shared enrollment"
    );
    assert_eq!(second.publish(|_| Ok(9)).await?, 9);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut receiver, _) = listener.accept().await?;
    let mut socket = lookout_access::io::EnrolledSocket::new(stream, second.clone());
    let idle = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(tokio::io::AsyncWrite::poll_flush(
            std::pin::Pin::new(&mut socket),
            cx,
        ))
    })
    .await;
    assert!(
        matches!(idle, std::task::Poll::Ready(Ok(()))),
        "idle TCP flush started unnecessary observation"
    );
    socket.write_all(b"prefix").await?;
    let mut prefix = [0; 6];
    receiver.read_exact(&mut prefix).await?;
    assert_eq!(&prefix, b"prefix");
    // Like Tokio TCP, flush has no buffered bytes to publish even after writes.
    // The next framed request must acquire its own write authority.
    let pending = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(tokio::io::AsyncWrite::poll_flush(
            std::pin::Pin::new(&mut socket),
            cx,
        ))
    })
    .await;
    assert!(
        matches!(pending, std::task::Poll::Ready(Ok(()))),
        "unbuffered TCP flush started unnecessary observation"
    );
    socket.write_all(b"permitted-native").await?;
    socket.flush().await?;
    let mut bytes = [0; 16];
    receiver.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"permitted-native");
    let payload = vec![b'x'; 70_000];
    let written = socket.write(&payload).await?;
    assert_eq!(written, 65_536, "one poll exceeded the staged write budget");
    socket.write_all(&payload[written..]).await?;
    let mut received = vec![0; payload.len()];
    receiver.read_exact(&mut received).await?;
    assert_eq!(received, payload);
    for abandon_by_flush in [false, true] {
        let changed = Arc::new(
            selected_lease(host, alice, grant, compiler, mapping)
                .await?
                .enroll(parent.clone())?,
        );
        let changed_stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (mut changed_receiver, _) = listener.accept().await?;
        let mut changed_socket =
            lookout_access::io::EnrolledSocket::new(changed_stream, changed.clone());
        let pending = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(tokio::io::AsyncWrite::poll_write(
                std::pin::Pin::new(&mut changed_socket),
                cx,
                b"original",
            ))
        })
        .await;
        assert!(
            pending.is_pending(),
            "fixture did not stage the original write"
        );
        let error = if abandon_by_flush {
            changed_socket.flush().await.unwrap_err()
        } else {
            changed_socket.write_all(b"replacement").await.unwrap_err()
        };
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(changed.is_closed());
        drop(changed_socket);
        let mut changed_bytes = Vec::new();
        changed_receiver.read_to_end(&mut changed_bytes).await?;
        assert!(
            changed_bytes.is_empty(),
            "changed staged write leaked bytes"
        );
        assert!(!parent.is_closed());
    }
    *source.available.lock().unwrap() = false;
    socket.flush().await?; // No bytes and no claim of authority.
    assert!(!second.is_closed());
    assert_eq!(
        socket.write_all(b"forbidden").await.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    drop(socket);
    let mut rest = vec![];
    receiver.read_to_end(&mut rest).await?;
    assert!(
        rest.is_empty(),
        "withdrawn enrolled source leaked socket bytes"
    );
    assert!(
        second
            .publish::<()>(|_| panic!("withdrawn source published"))
            .await
            .is_err()
    );
    *source.available.lock().unwrap() = true;
    assert!(
        second.publish(|_| Ok(())).await.is_err(),
        "restoring a source reopened the refused query"
    );
    // A separately admitted query may still use this live parent. Return it so
    // the caller can withdraw the actual business policy and check composition.
    let third = selected_lease(host, alice, grant, compiler, mapping)
        .await?
        .enroll(parent.clone())?;
    assert_eq!(third.publish(|_| Ok(11)).await?, 11);
    let logged_out = selected_lease(host, &disposable, &mut disposable_grant, compiler, mapping)
        .await?
        .enroll(parent.clone())?;
    assert_eq!(logged_out.publish(|_| Ok(13)).await?, 13);
    auth.logout(
        disposable.token().expose(),
        auth.origin(),
        disposable.csrf().expose(),
    )?;
    assert!(
        logged_out
            .publish::<()>(|_| panic!("logged-out session published"))
            .await
            .is_err()
    );
    assert!(logged_out.is_closed());
    assert!(!parent.is_closed());
    assert_eq!(third.publish(|_| Ok(15)).await?, 15);
    // The owned parent retains server/store/source owners across this scope.
    Ok(third)
}
