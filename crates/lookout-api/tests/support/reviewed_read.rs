//! Exercise the real HTTP parser, browser S256 login, two P-384 holders, PostgreSQL and response writes.
use super::{Clock, Result, fail, native, policy, require};
use lo_gnap_client::{HttpOptions, IntrospectionClient, SoftwareSigner};
use lo_gnap_db::{Aes256Gcm, StoreClock, StoreOptions, SystemClock};
use lo_gnap_http::RequestEnvelope;
use lookout_access::{Config, Host, Owners};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
#[path = "reviewed_authority.rs"]
mod authority;
use authority::*;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
#[path = "reviewed_keys.rs"]
mod keys;
use keys::credential;
async fn browser(
    auth: &lookout_auth::BrowserAuth,
    http: &reqwest::Client,
    subject: &str,
) -> Result<lookout_auth::Session> {
    let start = auth.begin()?;
    let mut url = url::Url::parse(&start.authorization_url)?;
    url.query_pairs_mut()
        .append_pair("demo_subject", subject)
        .append_pair("demo_now", "1000")
        .append_pair("demo_age", "0")
        .append_pair("demo_lifetime", "300")
        .append_pair("demo_hardware", "true");
    let authorized = http.get(url).send().await?;
    assert_eq!(authorized.status(), 302);
    let callback = url::Url::parse(authorized.headers()["location"].to_str()?)?;
    Ok(auth
        .finish(
            start.browser.expose(),
            callback.query().ok_or("callback query")?,
        )
        .await?)
}
#[test]
fn signed_browser_identity_uses_the_provisioned_tls_issuer() -> Result<()> {
    let rt = lookout_access::runtime()?;
    rt.block_on(async {
        let gateway = Gateway::new().await?;
        let root = gateway.roots.clone();
        let origin = gateway.origin.clone();
        let serving = gateway.serve(None);
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(&root)?)
            .build()?;
        let metadata = http
            .get(format!("{origin}/.well-known/openid-configuration"))
            .send()
            .await?;
        require(metadata.status() == 200, "discovery status")?;
        let provider = lookout_auth::OidcProvider::discover(
            lookout_auth::OidcConfig::public_client(
                &origin,
                "enroll-demo",
                AUDIENCE,
                lookout_auth::Transport::Https,
            )?
            .with_ca_pem(&root)?,
        )
        .await
        .map_err(|e| format!("discovery: {e:?}"))?;
        let auth = lookout_auth::BrowserAuth::new(provider, Arc::new(|| Ok(1000)), 16)?;
        let session = browser(&auth, &http, "alice")
            .await
            .map_err(|e| format!("PKCE: {e}"))?;
        assert_eq!(session.identity().principal().issuer, origin);
        assert_eq!(session.identity().principal().subject, "alice");
        serving.abort();
        Ok(())
    })
}
async fn fixture_host(
    auth: Arc<lookout_auth::BrowserAuth>,
    issuer: &str,
    clock: Arc<Clock>,
) -> Result<Arc<Host>> {
    let material = native::Fixture::new()?;
    let forbid = lo_gnap_policy::SharedPolicy::new(policy(1, issuer, false)?, clock.now()?)?;
    let store = Arc::new(
        lo_gnap_db::LedgerFixture::start("lookout-deny-local")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new([12; 32])?),
                clock.clone(),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                [11; 32],
            )
            .await?,
    );
    let server = Arc::new(lo_gnap_as::Server::new(
        lo_gnap_as::ServerConfig {
            origin: "https://as.example".into(),
            grant_lifetime: 120,
            token_lifetime: 60,
            management_lifetime: 120,
        },
        store.clone(),
        forbid.clone(),
        lo_gnap_jwt::native::JwtIssuer::from_seed(
            &[23; 32],
            "https://as.example",
            "fixture-key",
            AUDIENCE,
        )?,
        clock.clone(),
    )?);
    Ok(Host::new(
        Config {
            resource_origin: auth.origin().to_owned(),
            resource: "lookout:lab".into(),
        },
        Owners {
            server,
            auth,
            policy: forbid,
            signer: lo_gnap_client::SoftwareSigner::from_seed(
                &[0x71; 32],
                &material.binding.encode(),
            )?,
            keyset: material.set.into(),
            events: material.kel.into(),
            checkpoint: material.checkpoint.into(),
            replay: store,
            clock,
        },
    )?)
}
async fn publication(
    admin: &tokio_postgres::Client,
    candidate: char,
    event: char,
    rule: &str,
) -> Result<Value> {
    let candidate = candidate.to_string().repeat(64);
    let source = event.to_string().repeat(64);
    let receipt = "a".repeat(64);
    let format = "detectr.finding-publication/1";
    let id = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(
            format, "finding", &receipt, &candidate
        ))?)
    );
    let observed = "2026-11-29T02:15:03.123456789Z";
    let publication = json!({"format":format,"tenant":"A","kind":"finding","publication_id":id,"candidate_id":candidate,"receipt_sha256":receipt,"source_event_id":source,
        "observed_at":observed,"event":{"@timestamp":observed,"ecspect":{"class":"detection","activity":"alert"},"event":{"id":id,"kind":"alert","action":"alert","category":["intrusion_detection"],"dataset":"detectr.matches"},"rule":{"id":rule}}});
    admin
        .query_one(
            "SELECT lookout.project_detectr($1::text,$2::text,$3::text)",
            &[&"A", &id, &publication.to_string()],
        )
        .await?;
    Ok(json!({"publication_id":id,"source_event_id":source,"receipt_sha256":receipt}))
}
/// A private qualification may replay the independently verified original bytes on this disposable DB.
async fn adopted_source(
    admin: &tokio_postgres::Client,
) -> Result<(Value, lookout_store::site_alerts::SiteAlerts)> {
    let source = std::env::var_os("LOOKOUT_TEST_REVIEWED_SOURCE");
    let (team, profile, finding) = if let Some(path) = source {
        let input: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        let original = input["publication_json"]
            .as_str()
            .ok_or("publication bytes")?;
        let projection = &input["existing_projection"];
        assert_eq!(
            format!("{:x}", Sha256::digest(original.as_bytes())),
            projection["sha256"]
        );
        let publication: Value = serde_json::from_str(original)?;
        let profile = input["source_profile"].clone();
        assert_eq!(profile["tenant"], "A");
        assert_eq!(profile["site"], "site-a1");
        assert_eq!(profile["publications"].as_array().unwrap().len(), 1);
        let pin = &profile["publications"][0];
        for field in ["publication_id", "source_event_id", "receipt_sha256"] {
            assert_eq!(pin[field], publication[field]);
        }
        assert_eq!(pin["publication_id"], projection["publication_id"]);
        assert_eq!(pin["receipt_sha256"], projection["revision"]);
        assert_eq!(pin["source_event_id"], projection["source_event_id"]);
        (
            projection["team_id"]
                .as_str()
                .ok_or("existing team")?
                .to_owned(),
            Some(profile),
            Some(original.to_owned()),
        )
    } else {
        (
            "00000000-0000-0000-0000-000000000020".to_owned(),
            None,
            None,
        )
    };
    admin
        .execute(
            "INSERT INTO lookout.team(id,name) VALUES ($1::text::uuid,'Fixture')",
            &[&team],
        )
        .await?;
    admin
        .execute(
            "INSERT INTO lookout.registry_tenant(tenant,team_id) VALUES ('A',$1::text::uuid)",
            &[&team],
        )
        .await?;
    let profile = if let (Some(profile), Some(finding)) = (profile, finding) {
        let id = profile["publications"][0]["publication_id"]
            .as_str()
            .ok_or("publication")?;
        admin
            .query_one(
                "SELECT lookout.project_detectr('A',$1,$2)",
                &[&id, &finding],
            )
            .await?;
        profile
    } else {
        json!({"tenant":"A","site":"site-a1","publications":[publication(admin,'c','1',"site-a1-observed").await?]})
    };
    let adopted = profile["publications"][0].clone();
    Ok((
        adopted,
        lookout_store::site_alerts::SiteAlerts::from_profile(&serde_json::to_vec(&profile)?)?,
    ))
}
async fn read(
    origin: &str,
    session: &lookout_auth::Session,
    signer: &SoftwareSigner,
    seq: u64,
    path: &str,
) -> Result<(u16, Vec<u8>)> {
    read_with_token(origin, session, signer, seq, path, "fixture-bound-token").await
}
async fn read_with_token(
    origin: &str,
    session: &lookout_auth::Session,
    signer: &SoftwareSigner,
    seq: u64,
    path: &str,
    token: &str,
) -> Result<(u16, Vec<u8>)> {
    let (status, body, _) = presented_read(origin, Some(session), signer, seq, path, token).await?;
    Ok((status, body))
}
async fn presented_read(
    origin: &str,
    session: Option<&lookout_auth::Session>,
    signer: &SoftwareSigner,
    seq: u64,
    path: &str,
    token: &str,
) -> Result<(u16, Vec<u8>, bool)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let address = origin.strip_prefix("http://").ok_or("loopback reader")?;
    let public = format!("{AUDIENCE}{path}");
    let target = RequestEnvelope::new(
        "GET",
        &public,
        vec![(
            "authorization".into(),
            format!("gNaP   {token}").into_bytes(),
        )],
        vec![],
    )?;
    let at = now();
    let signed = signer.sign_envelope(&target, at, at + 30, &format!("{seq:032x}"))?;
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: client.example\r\n").into_bytes();
    if let Some(session) = session {
        request.extend_from_slice(
            format!(
                "Cookie: __Host-lookout_session={}\r\n",
                session.token().expose()
            )
            .as_bytes(),
        );
    }
    for (key, value) in signed.headers {
        request.extend_from_slice(key.as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(&value);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    let mut connection = tokio::net::TcpStream::connect(address).await?;
    connection.write_all(&request).await?;
    let mut received = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connection.read_to_end(&mut received),
    )
    .await??;
    if received.is_empty() {
        return Ok((0, received, false));
    }
    let boundary = received
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete HTTP headers")?;
    let status = std::str::from_utf8(&received[..boundary])?
        .split_whitespace()
        .nth(1)
        .ok_or("HTTP status")?
        .parse()?;
    let challenge = std::str::from_utf8(&received[..boundary])?
        .lines()
        .any(|line| line.eq_ignore_ascii_case("www-authenticate: GNAP"));
    Ok((status, received[boundary + 4..].to_vec(), challenge))
}
#[test]
fn reviewed_read_returns_only_site_data_and_withdrawal_stops_publication() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(exercise()))?
}
async fn exercise() -> Result<()> {
    let mut config: tokio_postgres::Config = std::env::var("LOOKOUT_TEST_DATABASE_URL")?.parse()?;
    require(
        config.get_dbname() == Some("lookout_slice_test"),
        "refusing non-fixture database",
    )?;
    let address = match config.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(s)) => std::net::SocketAddr::new(
            s.parse()?,
            config.get_ports().first().copied().unwrap_or(5432),
        ),
        _ => return Err(fail("fixture requires loopback database")),
    };
    require(
        address.ip().is_loopback(),
        "fixture requires loopback database",
    )?;
    let (mut admin, driver) = config.connect(tokio_postgres::NoTls).await?;
    let admin_driver = tokio::spawn(driver);
    admin
        .query_one("SELECT pg_advisory_lock(824721)", &[])
        .await?;
    admin
        .batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await?;
    lookout_store::migrate(&mut admin).await?;
    // Give the limited reader its own disposable credential. A password-only
    // test cluster cannot sign in this role with the administrator's password.
    let login = admin
        .query_one(
            "SELECT secret, format('CREATE ROLE lookout_review_fixture LOGIN NOINHERIT PASSWORD %L', secret)
             FROM (SELECT gen_random_uuid()::text AS secret) AS generated",
            &[],
        )
        .await?;
    admin.batch_execute(login.get(1)).await?;
    config.password(login.get::<_, &str>(0));
    admin.batch_execute("GRANT USAGE ON SCHEMA lookout TO lookout_review_fixture;
        GRANT SELECT ON lookout.registry_tenant,lookout.detectr_alert_overview TO lookout_review_fixture").await?;
    let initial=admin.query_one("SELECT has_function_privilege('lookout_review_fixture','lookout.retain_active_site_route(text)','EXECUTE'),has_any_column_privilege('lookout_review_fixture','lookout.registry_tenant','UPDATE')",&[]).await?;
    assert!(!initial.get::<_, bool>(0) && !initial.get::<_, bool>(1));
    admin
        .batch_execute("BEGIN; SET LOCAL ROLE lookout_review_fixture")
        .await?;
    let direct = admin
        .query("SELECT team_id FROM lookout.registry_tenant FOR SHARE", &[])
        .await
        .unwrap_err();
    assert_eq!(
        direct.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    admin.batch_execute("ROLLBACK").await?;
    admin.batch_execute("GRANT EXECUTE ON FUNCTION lookout.retain_active_site_route(text) TO lookout_review_fixture").await?;
    let (adopted, source) = adopted_source(&admin).await?;
    let foreign = publication(&admin, 'd', '2', "site-a2-private").await?;
    let admin = Arc::new(admin);
    let gateway = Gateway::new().await?;
    let roots = gateway.roots.clone();
    let issuer = gateway.origin.clone();
    let replay = Arc::new(
        lo_gnap_db::LedgerFixture::start("lookout-reviewed-proof")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new([13; 32])?),
                Arc::new(SystemClock),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                [11; 32],
            )
            .await?,
    );
    let (holder, verifier) = credential(0x31, replay.clone())?;
    let (presenter, rs_verifier) = credential(0x42, replay.clone())?;
    let (foreign_key, _) = credential(0x53, replay)?;
    let parent: String = admin.query_one(
        "SELECT alert_id::text FROM lookout.detectr_alert_overview WHERE finding->>'publication_id'=$1",
        &[&adopted["publication_id"].as_str().ok_or("publication id")?],
    ).await?.get(0);
    let occurrence = adopted["source_event_id"].as_str().ok_or("occurrence")?;
    let event_path = format!("/api/alerts/{parent}/source-events/{occurrence}");
    let log = "<Event>Synthetic source fixture</Event>";
    let decision = Arc::new(Decision {
        source_uri: format!("{AUDIENCE}{event_path}"),
        source_resource: format!("{RESOURCE}:{parent}:source-event:{occurrence}"),
        mode: AtomicU8::new(ALLOW),
        observations: Default::default(),
        issuer: issuer.clone(),
        holder: holder.key_id(),
        verifier: rs_verifier,
        database: admin.clone(),
    });
    let gateway_task = gateway.serve(Some(decision.clone()));
    let clock = Arc::new(Clock {
        started: std::time::Instant::now(),
        offset: AtomicU64::new(0),
    });
    let provider = lookout_auth::OidcProvider::discover(
        lookout_auth::OidcConfig::public_client(
            &issuer,
            "enroll-demo",
            AUDIENCE,
            lookout_auth::Transport::Https,
        )?
        .with_ca_pem(&roots)?,
    )
    .await?;
    let auth = Arc::new(lookout_auth::BrowserAuth::new(
        provider,
        Arc::new(|| Ok(1000)),
        16,
    )?);
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(&roots)?)
        .build()?;
    let alice = browser(&auth, &http, "alice").await?;
    let bob = browser(&auth, &http, "bob").await?;
    let host = fixture_host(auth.clone(), &issuer, clock).await?;
    config
        .application_name("lookout-reviewed-reader")
        .user("lookout_review_fixture");
    let reader = lookout_api::EnrolledSiteAlerts {
        source,
        public_uri: URI.into(),
        resource_id: RESOURCE.into(),
        verifier,
        authority: IntrospectionClient::new_pinned(
            &format!("{issuer}/gnap/introspect"),
            &format!("{issuer}/gnap/grant"),
            AUDIENCE,
            ALIAS,
            presenter,
            HttpOptions {
                ca_pem: Some(roots),
                ..HttpOptions::default()
            },
        )?,
    };
    let service = Arc::new(
        lookout_api::Service::new(
            auth,
            host,
            lookout_api::Database::loopback(address, config)?,
        )
        .with_reviewed_site(
            lookout_api::ReviewedSite::new(reader, issuer, BINDING.into(), ALIAS.into())
                .with_source_event(
                    parent.clone(),
                    occurrence.into(),
                    SOURCE_BINDING.into(),
                    log.into(),
                )?,
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(service.serve(listener, async move {
        let _ = stopped.await;
    }));
    let path = "/api/alerts";
    let (status, bytes) = read(&origin, &alice, &holder, 1, path).await?;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(decision.observations.load(Ordering::SeqCst), 2);
    let rows: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(
        rows[0]["detectr"]["publication_id"],
        adopted["publication_id"]
    );
    assert_eq!(rows[0]["detectr"]["site"], "site-a1");
    assert!(!String::from_utf8_lossy(&bytes).contains(foreign["publication_id"].as_str().unwrap()));
    assert_eq!(rows[0]["detectr"]["source_event_path"], event_path);
    assert!(!String::from_utf8_lossy(&bytes).contains(log));
    for (seq, path, token, account, key) in [
        (
            10,
            event_path.as_str(),
            "fixture-bound-token",
            &alice,
            &holder,
        ),
        (11, path, SOURCE_TOKEN, &alice, &holder),
        (12, event_path.as_str(), SOURCE_TOKEN, &bob, &holder),
        (13, event_path.as_str(), SOURCE_TOKEN, &alice, &foreign_key),
        (
            14,
            "/api/alerts/wrong/source-events/other",
            SOURCE_TOKEN,
            &alice,
            &holder,
        ),
    ] {
        let (status, body, challenge) =
            presented_read(&origin, Some(account), key, seq, path, token).await?;
        assert_eq!(status, if seq == 13 { 401 } else { 403 });
        assert_eq!(
            challenge,
            seq != 14,
            "only an enrolled resource is challenged"
        );
        assert!(!String::from_utf8_lossy(&body).contains(log));
    }
    let (status, body) =
        read_with_token(&origin, &alice, &holder, 15, &event_path, SOURCE_TOKEN).await?;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"alert_id":parent, "source_event_id":occurrence,"content":log})
    );
    admin
        .execute(
            "UPDATE lookout.registry_tenant SET active=false WHERE tenant='A'",
            &[],
        )
        .await?;
    let (status, body) =
        read_with_token(&origin, &alice, &holder, 17, &event_path, SOURCE_TOKEN).await?;
    assert_eq!(status, 403);
    assert!(!String::from_utf8_lossy(&body).contains(log));
    admin
        .execute(
            "UPDATE lookout.registry_tenant SET active=true WHERE tenant='A'",
            &[],
        )
        .await?;
    for mode in [WITHDRAWN, FOREIGN_AUDIENCE] {
        decision.mode.store(mode, Ordering::SeqCst);
        let (status, _, challenge) = presented_read(
            &origin,
            Some(&alice),
            &holder,
            u64::from(mode) + 16,
            &event_path,
            SOURCE_TOKEN,
        )
        .await?;
        assert_eq!(status, 403, "authority mode {mode}");
        assert!(challenge);
    }
    for mode in [AS_ERROR, MALFORMED_RESPONSE, INCONSISTENT_AUDIENCE] {
        decision.mode.store(mode, Ordering::SeqCst);
        let (status, body, challenge) = presented_read(
            &origin,
            Some(&alice),
            &holder,
            u64::from(mode) + 16,
            &event_path,
            SOURCE_TOKEN,
        )
        .await?;
        assert_eq!(status, 503, "authority mode {mode}");
        assert!(!challenge);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error":"unavailable"})
        );
    }
    decision.mode.store(ALLOW, Ordering::SeqCst);
    let direct = |path: &str| {
        http.get(format!("{origin}{path}"))
            .header("host", "client.example")
    };
    let unknown = format!("/api/alerts/{parent}/source-events/{}", "0".repeat(64));
    assert_ne!(unknown, event_path);
    let before = decision.observations.load(Ordering::SeqCst);
    for (seq, path, token) in [
        (30, path, "fixture-bound-token"),
        (31, event_path.as_str(), SOURCE_TOKEN),
        (32, unknown.as_str(), SOURCE_TOKEN),
    ] {
        let anonymous = direct(path).send().await?;
        assert_eq!(anonymous.status(), 401);
        assert_eq!(anonymous.headers()["www-authenticate"], "GNAP");
        let anonymous_body = anonymous.bytes().await?;
        assert_eq!(
            serde_json::from_slice::<Value>(&anonymous_body)?,
            json!({"error":"invalid_session"})
        );
        let (status, body, challenge) =
            presented_read(&origin, None, &holder, seq, path, token).await?;
        assert_eq!(status, 401);
        assert!(challenge);
        assert_eq!(body.as_slice(), anonymous_body.as_ref());
    }
    assert_eq!(decision.observations.load(Ordering::SeqCst), before);
    let authenticated = direct(path).header(
        "cookie",
        format!("__Host-lookout_session={}", alice.token().expose()),
    );
    for fields in [vec![], vec!["GNAP a=b"], vec!["GNAP a", "GNAP b"]] {
        let mut request = authenticated.try_clone().ok_or("repeatable GET")?;
        for field in fields {
            request = request.header("authorization", field);
        }
        let denied = request.send().await?;
        assert_eq!(denied.status(), 401);
        assert_eq!(denied.headers()["www-authenticate"], "GNAP");
    }

    decision.mode.store(ALLOW, Ordering::SeqCst);
    admin
        .batch_execute("REVOKE EXECUTE ON FUNCTION lookout.retain_active_site_route(text) FROM lookout_review_fixture")
        .await?;
    let (status, body) = read(&origin, &alice, &holder, 8, path).await?;
    assert_eq!(status, 503);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"error":"unavailable"})
    );
    admin
        .batch_execute("GRANT EXECUTE ON FUNCTION lookout.retain_active_site_route(text) TO lookout_review_fixture")
        .await?;
    assert_eq!(read(&origin, &bob, &holder, 2, path).await?.0, 403);
    assert_eq!(read(&origin, &alice, &foreign_key, 3, path).await?.0, 401);
    assert_eq!(
        read(&origin, &alice, &holder, 4, "/api/cases").await?.0,
        403
    );
    decision.mode.store(FOREIGN_SITE, Ordering::SeqCst);
    assert_eq!(read(&origin, &alice, &holder, 5, path).await?.0, 403);
    decision.mode.store(REVOKE_AFTER_SELECT, Ordering::SeqCst);
    let (status, response) = read(&origin, &alice, &holder, 6, path).await?;
    if status == 0 {
        assert!(
            response.is_empty(),
            "a refused output write must release no response bytes"
        );
    } else {
        assert_eq!(
            status, 403,
            "a confirmed withdrawal during the SQL read must return denial"
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&response)?,
            json!({"error":"denied"})
        );
    }
    assert_eq!(decision.mode.load(Ordering::SeqCst), WITHDRAWN);
    let before = decision.observations.load(Ordering::SeqCst);
    assert_eq!(read(&origin, &alice, &holder, 7, path).await?.0, 403);
    assert_eq!(decision.observations.load(Ordering::SeqCst) - before, 1);
    let actors: i64 = admin
        .query_one("SELECT count(*) FROM lookout.actor", &[])
        .await?
        .get(0);
    let membership: i64 = admin
        .query_one("SELECT count(*) FROM lookout.membership", &[])
        .await?
        .get(0);
    assert_eq!((actors, membership), (0, 0));
    let _ = stop.send(());
    serving.await??;
    gateway_task.abort();
    admin_driver.abort();
    Ok(())
}
