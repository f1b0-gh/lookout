//! Real signed OIDC/GNAP cache admission with controlled elapsed time.
use lo_gnap_db::{Aes256Gcm, StoreClock, StoreError, StoreOptions};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lookout_access::{Action, Config, Error, Host, Owners, catalogue};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
#[allow(dead_code)]
#[path = "support/native.rs"]
mod native;
#[path = "../../lookout-auth/tests/support/mod.rs"]
mod oidc;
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

struct Clock {
    started: std::time::Instant,
    offset: AtomicU64,
}
impl StoreClock for Clock {
    fn now(&self) -> std::result::Result<u64, StoreError> {
        Ok(1000 + self.started.elapsed().as_secs() + self.offset.load(Ordering::SeqCst))
    }
}
fn policy(generation: u64, allow: bool) -> Result<PolicySnapshot> {
    Ok(PolicySnapshot::from_document(&serde_json::to_vec(
        &json!({
            "version":1,"generation":generation,"expires_at":1900,
            "source":if allow {"permit(principal,action,resource);"} else {"forbid(principal,action,resource);"},
            "actions":Action::ALL.map(|action|action.name()),"catalogue":catalogue("lookout:lab")
        }),
    )?)?)
}
async fn signin(
    auth: &lookout_auth::BrowserAuth,
    clock: &Clock,
    lifetime: u64,
) -> Result<lookout_auth::Session> {
    let start = auth.begin()?;
    let callback =
        oidc::authorize(&start.authorization_url, "alice", clock.now()?, lifetime).await?;
    Ok(auth.finish(start.browser.expose(), &callback).await?)
}

#[test]
fn sequential_new_requests_replace_short_grants_without_extending_old_leases() -> Result<()> {
    lookout_access::runtime()?.block_on(async {
        tokio::spawn(async {
            let material = native::Fixture::new()?;
            let clock = Arc::new(Clock {
                started: std::time::Instant::now(),
                offset: AtomicU64::new(0),
            });
            let issuer = oidc::Issuer::start().await?;
            let sampled = clock.clone();
            let auth = Arc::new(lookout_auth::BrowserAuth::new(
                oidc::provider(&issuer.origin).await?,
                Arc::new(move || sampled.now().map_err(|_| lookout_auth::Error::Clock)),
                16,
            )?);
            let alice = signin(&auth, &clock, 300).await?;
            let policy_owner = SharedPolicy::new(policy(1, true)?, clock.now()?)?;
            let store = Arc::new(
                lo_gnap_db::LedgerFixture::start("lookout-grant-freshness")
                    .await?
                    .into_store(
                        Arc::new(Aes256Gcm::new([0x83; 32])?),
                        clock.clone(),
                        StoreOptions::default(),
                        lo_gnap_db::Admission::default(),
                        [11; 32],
                    )
                    .await?,
            );
            let server = lo_gnap_as::Server::new(
                lo_gnap_as::ServerConfig {
                    origin: "https://as.example".into(),
                    grant_lifetime: 120,
                    token_lifetime: 60,
                    management_lifetime: 120,
                },
                store.clone(),
                policy_owner.clone(),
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
            // Use the host's immediate redirect for this one trusted signer.
            // Separate grants still observe the per-signer start limit.
            let server = lookout_access::browser_server(server, &signer)?;
            let host = Host::new(
                Config {
                    resource_origin: "https://client.example".into(),
                    resource: "lookout:lab".into(),
                },
                Owners {
                    server,
                    auth: auth.clone(),
                    policy: policy_owner.clone(),
                    signer,
                    keyset: material.set.into(),
                    events: material.kel.into(),
                    checkpoint: material.checkpoint.into(),
                    replay: store.clone(),
                    clock: clock.clone(),
                },
            )?;
            let path = "/api/cases/00000000-0000-4000-8000-000000000001/queries";
            let mut cache = None;
            let first = host
                .admit_cached(&alice, &mut cache, "POST", path, b"first".to_vec())
                .await?;
            let first_evidence = first.evidence()?;
            let first_token = first_evidence["resource_authorization"]["claims"]["jti"].clone();
            let first_until = first_evidence["valid_until"]
                .as_u64()
                .ok_or("missing first ceiling")?;
            clock.offset.fetch_add(25, Ordering::SeqCst);
            // The token still covers a complete new proof window: reuse it.
            let mut second = host
                .admit_cached(&alice, &mut cache, "POST", path, b"second".to_vec())
                .await?;
            let second_evidence = second.evidence()?;
            assert_eq!(
                second_evidence["resource_authorization"]["claims"]["jti"],
                first_token
            );
            let second_until = second_evidence["valid_until"]
                .as_u64()
                .ok_or("missing second ceiling")?;
            clock.offset.fetch_add(20, Ordering::SeqCst);
            // Moving the fixture's policy clock does not advance the monotonic
            // grant limiter. Pace this shared signer on the test client side.
            // The second request remains live under its own original proof.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let third = host
                .admit_cached(&alice, &mut cache, "POST", path, b"third".to_vec())
                .await?;
            let third_evidence = third.evidence()?;
            assert_ne!(
                third_evidence["resource_authorization"]["claims"]["jti"],
                first_token
            );
            assert!(
                third_evidence["valid_until"]
                    .as_u64()
                    .ok_or("missing third ceiling")?
                    >= clock.now()? + 28
            );
            assert_eq!(second.evidence()?["valid_until"], second_until);
            assert_eq!(second.publish(|| 42).await?, 42);
            assert!(matches!(first.check(), Err(Error::Denied)));
            assert!(first_until < clock.now()?);
            // A short actor window cannot be extended by replacing its grant.
            // Reuse the same token when that independent ceiling is the limit.
            let short = signin(&auth, &clock, 40).await?;
            let mut short_cache = None;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let short_first = host
                .admit_cached(
                    &short,
                    &mut short_cache,
                    "POST",
                    path,
                    b"short-first".to_vec(),
                )
                .await?;
            let short_token =
                short_first.evidence()?["resource_authorization"]["claims"]["jti"].clone();
            clock.offset.fetch_add(20, Ordering::SeqCst);
            let short_next = host
                .admit_cached(
                    &short,
                    &mut short_cache,
                    "POST",
                    path,
                    b"short-next".to_vec(),
                )
                .await?;
            assert_eq!(
                short_next.evidence()?["resource_authorization"]["claims"]["jti"],
                short_token
            );
            assert!(
                short_next.evidence()?["valid_until"]
                    .as_u64()
                    .ok_or("missing short ceiling")?
                    <= short.expires_at()
            );
            assert!(matches!(
                host.admit_cached(
                    &alice,
                    &mut short_cache,
                    "POST",
                    path,
                    b"other-browser".to_vec()
                )
                .await,
                Err(Error::Denied)
            ));
            assert!(short_cache.is_none());
            // Refreshing the cache cannot restore a withdrawn current policy.
            policy_owner.replace(policy(2, false)?, clock.now()?)?;
            assert!(matches!(
                host.admit_cached(&alice, &mut cache, "POST", path, b"refused".to_vec())
                    .await,
                Err(Error::StalePolicy)
            ));
            assert!(cache.is_none());
            assert!(matches!(
                host.admit_cached(&alice, &mut cache, "POST", path, b"still-refused".to_vec())
                    .await,
                Err(Error::Denied)
            ));
            assert!(cache.is_none());
            policy_owner.replace(policy(3, true)?, clock.now()?)?;
            assert!(matches!(third.check(), Err(Error::StalePolicy)));
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let current = host
                .admit_cached(&alice, &mut cache, "POST", path, b"current".to_vec())
                .await?;
            auth.logout(
                alice.token().expose(),
                "https://client.example",
                alice.csrf().expose(),
            )?;
            assert!(matches!(
                host.admit_cached(&alice, &mut cache, "POST", path, b"logged-out".to_vec())
                    .await,
                Err(Error::Denied)
            ));
            assert!(cache.is_none());
            assert!(matches!(current.check(), Err(Error::Denied)));
            store.close().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        })
        .await?
    })
}
