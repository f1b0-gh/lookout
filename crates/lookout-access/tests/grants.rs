//! Real signed GNAP transitions and signed OIDC with test-only identities/keys.
use lo_gnap_db::{Aes256Gcm, StoreClock, StoreError, StoreOptions};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lookout_access::{Action, Config, Error, Host, Owners, catalogue};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
#[path = "support/business.rs"]
mod business;
#[path = "support/enrollment/mod.rs"]
mod enrollment;
#[allow(dead_code)]
#[path = "support/native.rs"]
mod native;
#[path = "../../lookout-auth/tests/support/mod.rs"]
mod oidc;
#[path = "../../lookout-server/src/placement.rs"]
mod placement;
#[path = "support/restart.rs"]
mod restart;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
fn fail(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    message.into()
}
fn require(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}
// These test browsers intentionally share one client key. Only a
// pre-submission refusal permits a new attempt after the indicated delay.
async fn next_grant(
    host: &Arc<Host>,
    session: &lookout_auth::Session,
) -> Result<lookout_access::SessionGrant> {
    match host.open(session).await {
        Err(Error::GrantInProgress { retry_after }) => {
            tokio::time::sleep(retry_after).await;
            Ok(host.open(session).await?)
        }
        result => Ok(result?),
    }
}
struct Clock {
    started: std::time::Instant,
    // Restart children share one epoch with the external test IdP. A rounded
    // sample taken before spawn would lose startup time and fractional seconds.
    epoch: Option<std::time::SystemTime>,
    offset: AtomicU64,
}
impl StoreClock for Clock {
    fn now(&self) -> std::result::Result<u64, StoreError> {
        let elapsed = match self.epoch {
            Some(epoch) => std::time::SystemTime::now()
                .duration_since(epoch)
                .map_err(|_| StoreError::Clock)?,
            None => self.started.elapsed(),
        };
        Ok(1000 + elapsed.as_secs() + self.offset.load(Ordering::SeqCst))
    }
}
fn policy(generation: u64, issuer: &str, allow: bool) -> Result<PolicySnapshot> {
    Ok(PolicySnapshot::from_document(&policy_bytes(
        generation, issuer, allow,
    )?)?)
}
fn policy_bytes(generation: u64, issuer: &str, allow: bool) -> Result<Vec<u8>> {
    let source = if allow {
        format!(
            "permit(principal, action, resource) when {{ principal.issuer == {} && principal.subject != \"outsider\" && (principal.subject != \"reviewer\" || action == Action::\"alerts.read\") }};",
            json!(issuer)
        )
    } else {
        "forbid(principal, action, resource);".into()
    };
    Ok(serde_json::to_vec(
        &json!({"version":1,"generation":generation,"expires_at":1900,"source":source,"actions":Action::ALL.map(|a|a.name()),"catalogue":catalogue("lookout:lab")}),
    )?)
}
async fn signin(
    auth: &lookout_auth::BrowserAuth,
    clock: &Clock,
    subject: &str,
) -> Result<lookout_auth::Session> {
    let start = auth.begin()?;
    let lifespan = if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        900
    } else {
        300
    };
    let callback =
        oidc::authorize(&start.authorization_url, subject, clock.now()?, lifespan).await?;
    Ok(auth.finish(start.browser.expose(), &callback).await?)
}
#[test]
fn grants_bind_signed_in_analysts_and_current_policy() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(grants(false, false, false)))?
}
#[test]
fn retained_evidence_uses_current_policy_without_native_execution() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(grants(false, true, false)))?
}
#[test]
#[ignore = "requires the owned PostgreSQL/Antalya native participant fixture"]
fn native_participant_binds_original_signed_command() -> Result<()> {
    assert!(std::env::var_os("LOOKOUT_NATIVE_TEST_DATABASE_URL").is_some());
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(async {
        let material = Arc::new(restart::local_material()?);
        let clock = Arc::new(Clock {
            started: std::time::Instant::now(),
            epoch: None,
            offset: AtomicU64::new(0),
        });
        enrollment::native_participant::check(material, clock).await
    }))?
}
#[test]
#[ignore = "explicit fresh wall-clock controller for a disposable standalone native demo source"]
fn provision_demo_native_adoption() -> Result<()> {
    let root = std::path::PathBuf::from(std::env::var("LOOKOUT_DEMO_ADOPTION_STORE")?);
    let campaign = std::path::PathBuf::from(std::env::var("LOOKOUT_NATIVE_CAMPAIGN_ROOT")?);
    assert_eq!(root.parent(), Some(campaign.as_path()));
    assert!(campaign.starts_with("/tmp/lookout/") && campaign.canonicalize()? == campaign);
    assert_eq!(std::env::var("LOOKOUT_NATIVE_PROFILE")?, "pg_wildcard");
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(async {
        let material = Arc::new(native::Fixture::live_demo()?);
        let clock = Arc::new(Clock {
            started: std::time::Instant::now(),
            epoch: Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000)),
            offset: AtomicU64::new(0),
        });
        enrollment::native_participant::check(material, clock).await
    }))?
}

#[test]
#[ignore = "requires a live qualified native fixture and its independently pinned report"]
fn native_enrolled_query_uses_the_signed_in_analyst() -> Result<()> {
    assert!(std::env::var_os("LOOKOUT_NATIVE_QUALIFICATION_SHA256").is_some());
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(grants(true, false, false)))?
}
#[test]
#[ignore = "requires a live qualified native fixture and case PostgreSQL"]
fn native_api_query_retains_and_delivers_for_the_signed_in_analyst() -> Result<()> {
    assert!(std::env::var_os("LOOKOUT_NATIVE_QUALIFICATION_SHA256").is_some());
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(grants(true, true, false)))?
}
#[test]
#[ignore = "requires a qualified native source, built Astrok site and Chromium"]
fn native_browser_investigation_handoff() -> Result<()> {
    assert!(std::env::var_os("LOOKOUT_NATIVE_QUALIFICATION_SHA256").is_some());
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(grants(true, true, true)))?
}
#[test]
#[ignore = "requires a qualified native source, built Astrok site and Chromium"]
fn native_process_restart_preserves_investigation() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(restart::check()))?
}
#[test]
#[ignore = "child process of native_process_restart_preserves_investigation only"]
fn native_restart_child() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(restart::child()))?
}
async fn grants(native_query: bool, native_api: bool, native_browser: bool) -> Result<()> {
    // Provisioning is outside the test's session/proof lifetime, just as at startup.
    let started = std::time::Instant::now();
    let material = Arc::new(restart::local_material()?);
    if !native_query && !native_api {
        enrollment::prepare_release()?;
    }
    eprintln!(
        "signed fixture startup completed in {:?}",
        started.elapsed()
    );
    let clock = Arc::new(Clock {
        started: std::time::Instant::now(),
        epoch: restart::clock_epoch()?,
        offset: AtomicU64::new(0),
    });
    let issuer = if restart::context()?.is_some() {
        None
    } else if native_browser {
        let sampled = clock.clone();
        Some(oidc::Issuer::start_browser(Arc::new(move || Ok(sampled.now()?))).await?)
    } else {
        Some(oidc::Issuer::start().await?)
    };
    let issuer_origin = match &issuer {
        Some(issuer) => issuer.origin.clone(),
        None => std::env::var("LOOKOUT_RESTART_ISSUER")?,
    };
    let native_source = if native_query {
        enrollment::native_participant::prepare(material.clone(), clock.clone(), true)
            .await
            .map_err(|e| format!("native source preparation: {e}"))?
    } else {
        None
    };
    if native_query {
        eprintln!("native query: qualified source prepared");
    }
    let sampled = clock.clone();
    let auth = Arc::new(lookout_auth::BrowserAuth::new(
        oidc::provider(&issuer_origin).await?,
        Arc::new(move || sampled.now().map_err(|_| lookout_auth::Error::Clock)),
        16,
    )?);
    let alice = signin(&auth, &clock, "alice").await?;
    restart::save_session(&alice)?;
    let bob = signin(&auth, &clock, "reviewer").await?;
    let eve = signin(&auth, &clock, "outsider").await?;
    let policy = SharedPolicy::new(policy(1, &issuer_origin, true)?, clock.now()?)?;
    let store = Arc::new(if let Some(context) = restart::context()? {
        restart::gnap_store(&context, clock.clone()).await?
    } else {
        lo_gnap_db::LedgerFixture::start("lookout-access-test")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new([17; 32])?),
                clock.clone(),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                [11; 32],
            )
            .await?
    });
    let joined = std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1");
    let server = lo_gnap_as::Server::new(
        lo_gnap_as::ServerConfig {
            origin: "https://as.example".into(),
            grant_lifetime: if joined { 240 } else { 120 },
            token_lifetime: if joined { 180 } else { 60 },
            management_lifetime: if joined { 240 } else { 120 },
        },
        store.clone(),
        policy.clone(),
        lo_gnap_jwt::native::JwtIssuer::from_seed(
            &[44; 32],
            "https://as.example",
            "as-key",
            "https://client.example",
        )?,
        clock.clone(),
    )?;
    let signer =
        lo_gnap_client::SoftwareSigner::from_seed(&[0x71; 32], &material.binding.encode())?;
    let server = lookout_access::browser_server(server, &signer)?;
    let host = Host::new(
        Config {
            resource_origin: "https://client.example".into(),
            resource: "lookout:lab".into(),
        },
        Owners {
            server,
            auth: auth.clone(),
            policy: policy.clone(),
            signer,
            keyset: material.set.clone().into(),
            events: material.kel.clone().into(),
            checkpoint: material.checkpoint.clone().into(),
            replay: store.clone(),
            clock: clock.clone(),
        },
    )?;
    assert!(matches!(host.open(&eve).await, Err(Error::Denied)));
    let mut alice_grant = host.open(&alice).await?;
    let mut bob_grant = next_grant(&host, &bob).await?;
    assert!(
        matches!(
            host.admit(&bob, &mut alice_grant, "GET", "/api/alerts", vec![])
                .await,
            Err(Error::Denied)
        ),
        "another browser must not use Alice's grant"
    );
    let mut lease = host
        .admit(&alice, &mut alice_grant, "GET", "/api/alerts", vec![])
        .await?;
    lease.check()?;
    lease.refresh().await?;
    assert_eq!(lease.publish(|| 42).await?, 42);
    let evidence = lease.evidence()?;
    assert_eq!(evidence["owner"]["subject"], "alice");
    assert_eq!(evidence["action"], "alerts.read");
    assert!(evidence["resource_authorization"]["claims"]["jti"].is_string());
    let bob_lease = host
        .admit(&bob, &mut bob_grant, "GET", "/api/alerts", vec![])
        .await?;
    assert_eq!(bob_lease.evidence()?["owner"]["subject"], "reviewer");
    assert!(matches!(
        host.admit(&bob, &mut bob_grant, "POST", "/api/cases", b"{}".to_vec())
            .await,
        Err(Error::Denied)
    ));
    let query_path = "/api/cases/00000000-0000-4000-8000-000000000001/queries";
    let query = host
        .admit(
            &alice,
            &mut alice_grant,
            "POST",
            query_path,
            br#"{"sql":"select 1"}"#.to_vec(),
        )
        .await?;
    let query_evidence = query.evidence()?;
    assert_eq!(query_evidence["action"], "query.execute");
    assert_eq!(query_evidence["method"], "POST");
    assert_eq!(query_evidence["path"], query_path);
    assert_ne!(query_evidence["body_sha256"], evidence["body_sha256"]);
    if native_query {
        eprintln!("native query: browser grants admitted");
    }
    business::check(
        &host,
        store.clone(),
        &clock,
        &alice,
        &bob,
        &mut alice_grant,
        &mut bob_grant,
        material.clone(),
        &auth,
        native_source,
        native_api,
        native_browser,
    )
    .await
    .map_err(|e| format!("business/native query: {e}"))?;
    if native_query || native_api {
        store.close().await?;
        return Ok(());
    }
    for (method, path, body) in [
        ("GET", "/api/alerts?actor=reviewer", vec![]),
        ("GET", "/api/alerts", vec![1]),
        ("POST", "/api/cases", vec![0; 65537]),
        (
            "POST",
            "/api/cases/00000000-0000-4000-8000-000000000001/%71ueries",
            vec![],
        ),
        (
            "GET",
            "/api/cases/00000000-0000-4000-8000-000000000001/",
            vec![],
        ),
    ] {
        assert!(matches!(
            host.admit(&alice, &mut alice_grant, method, path, body)
                .await,
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        host.admit(&alice, &mut alice_grant, "POST", "/api/alerts", vec![])
            .await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        host.admit(
            &alice,
            &mut alice_grant,
            "GET",
            "https://evil.example/api/alerts",
            vec![]
        )
        .await,
        Err(Error::Invalid)
    ));
    auth.logout(
        alice.token().expose(),
        "https://client.example",
        alice.csrf().expose(),
    )?;
    assert!(matches!(lease.check(), Err(Error::Denied)));
    let mut published = false;
    assert!(matches!(
        lease.publish(|| published = true).await,
        Err(Error::Denied)
    ));
    assert!(!published);
    assert!(matches!(
        host.admit(&alice, &mut alice_grant, "GET", "/api/alerts", vec![])
            .await,
        Err(Error::Denied)
    ));
    policy.replace(policy_document(2, &issuer_origin, false)?, clock.now()?)?;
    assert!(matches!(bob_lease.check(), Err(Error::StalePolicy)));
    assert!(matches!(
        host.admit(&bob, &mut bob_grant, "GET", "/api/alerts", vec![])
            .await,
        Err(Error::StalePolicy)
    ));
    // A replacement that permits the same action still cannot resurrect an old grant.
    policy.replace(policy_document(3, &issuer_origin, true)?, clock.now()?)?;
    assert!(matches!(
        host.admit(&bob, &mut bob_grant, "GET", "/api/alerts", vec![])
            .await,
        Err(Error::StalePolicy)
    ));
    let mut current = next_grant(&host, &bob).await?;
    let mut expiring = host
        .admit(&bob, &mut current, "GET", "/api/alerts", vec![])
        .await?;
    let deadline = expiring.evidence()?["valid_until"].clone();
    expiring.refresh().await?;
    assert_eq!(expiring.evidence()?["valid_until"], deadline);
    clock.offset.fetch_add(31, Ordering::SeqCst);
    assert!(matches!(expiring.check(), Err(Error::Denied)));
    assert!(matches!(
        expiring.publish(|| published = true).await,
        Err(Error::Denied)
    ));
    assert!(!published);
    host.admit(&bob, &mut current, "GET", "/api/alerts", vec![])
        .await?
        .check()?;
    // Observe actual TCP bytes, not only a handler response or a preflight check.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let socket = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut receiver, _) = listener.accept().await?;
    let lease = host
        .admit(&bob, &mut current, "GET", "/api/alerts", vec![])
        .await?;
    let lease = Arc::new(tokio::sync::Mutex::new(lease));
    let mut socket = lookout_access::io::AuthorizedSocket::new(socket, lease.clone());
    // Both flushes must complete on the first poll, even with the lease locked.
    // Waiting for a remote admission on this path would otherwise deadlock.
    let immediate_flush = |stream: &mut lookout_access::io::AuthorizedSocket| {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(stream), &mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
    };
    {
        let _held = lease.lock().await;
        immediate_flush(&mut socket);
    }
    socket.write_all(b"first").await?;
    {
        let _held = lease.lock().await;
        immediate_flush(&mut socket);
    }
    let mut received = [0; 5];
    receiver.read_exact(&mut received).await?;
    assert_eq!(&received, b"first");
    // Dropping a write while admission is pending must never make its bytes
    // available to flush, or let another write take over the pending decision.
    let stream = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    stream.writable().await?;
    let mut abandoned = lookout_access::io::AuthorizedSocket::new(stream, lease.clone());
    {
        let _held = lease.lock().await;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            tokio::io::AsyncWrite::poll_write(
                std::pin::Pin::new(&mut abandoned),
                &mut cx,
                b"abandoned",
            )
            .is_pending()
        );
    }
    assert_eq!(
        abandoned.flush().await.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        abandoned.write_all(b"later").await.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    drop(abandoned);
    assert_eq!(peer.read(&mut received).await?, 0);
    policy.replace(policy_document(4, &issuer_origin, false)?, clock.now()?)?;
    assert_eq!(
        socket
            .write_all(b"denied")
            .await
            .expect_err("stale policy wrote to socket")
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        socket.flush().await.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    drop(socket);
    let mut rest = vec![];
    receiver.read_to_end(&mut rest).await?;
    assert!(rest.is_empty(), "unauthorized bytes reached peer");
    store.close().await?;
    Ok(())
}
fn policy_document(generation: u64, issuer: &str, allow: bool) -> Result<PolicySnapshot> {
    policy(generation, issuer, allow)
}
