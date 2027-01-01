//! Real signed GNAP transitions and signed OIDC with test-only identities/keys.
use lo_gnap_db::{Aes256Gcm, StoreClock, StoreError, StoreOptions};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lookout_access::{Action, Config, Host, Owners, catalogue};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
#[allow(dead_code)]
#[path = "../../lookout-access/tests/support/native.rs"]
mod native;
#[path = "../../lookout-auth/tests/support/mod.rs"]
mod oidc;
#[path = "support/reviewed_read.rs"]
mod reviewed_read;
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
const POLICY_EXPIRY: u64 = 1900;
struct Clock {
    started: std::time::Instant,
    offset: AtomicU64,
}
impl StoreClock for Clock {
    fn now(&self) -> std::result::Result<u64, StoreError> {
        Ok(1000 + self.started.elapsed().as_secs() + self.offset.load(Ordering::SeqCst))
    }
}
fn policy(generation: u64, issuer: &str, allow: bool) -> Result<PolicySnapshot> {
    let source = if allow {
        format!(
            "permit(principal, action, resource) when {{ principal.issuer == {} && principal.subject != \"outsider\" && (principal.subject != \"reviewer\" || action == Action::\"alerts.read\") }};",
            json!(issuer)
        )
    } else {
        "forbid(principal, action, resource);".into()
    };
    Ok(PolicySnapshot::from_document(&serde_json::to_vec(
        &json!({"version":1,"generation":generation,"expires_at":POLICY_EXPIRY,"source":source,"actions":Action::ALL.map(|a|a.name()),"catalogue":catalogue("lookout:lab")}),
    )?)?)
}
async fn signin(
    auth: &lookout_auth::BrowserAuth,
    clock: &Clock,
    subject: &str,
) -> Result<lookout_auth::Session> {
    let start = auth.begin()?;
    let callback = oidc::authorize(&start.authorization_url, subject, clock.now()?, 300).await?;
    Ok(auth.finish(start.browser.expose(), &callback).await?)
}
#[test]
fn inbox_and_case_creation_use_session_identity_and_current_membership() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(api(Scenario::Workflow)))?
}

#[test]
#[ignore = "timing sample with a real signed grant, ledger and disposable PostgreSQL"]
fn signed_inbox_latency() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(api(Scenario::InboxLatency)))?
}

enum Scenario {
    Workflow,
    InboxLatency,
}

async fn api(scenario: Scenario) -> Result<()> {
    // Provisioning is outside the test's session/proof lifetime, just as at startup.
    let started = std::time::Instant::now();
    let material = native::Fixture::for_case_workflow(POLICY_EXPIRY)?;
    eprintln!(
        "native public trust fixture prepared in {:?}",
        started.elapsed()
    );
    let issuer = oidc::Issuer::start().await?;
    let clock = Arc::new(Clock {
        started: std::time::Instant::now(),
        offset: AtomicU64::new(0),
    });
    let sampled = clock.clone();
    let auth = Arc::new(lookout_auth::BrowserAuth::new(
        oidc::provider(&issuer.origin).await?,
        Arc::new(move || sampled.now().map_err(|_| lookout_auth::Error::Clock)),
        16,
    )?);
    let alice = signin(&auth, &clock, "alice").await?;
    let bob = signin(&auth, &clock, "reviewer").await?;
    let eve = signin(&auth, &clock, "outsider").await?;
    let policy = SharedPolicy::new(policy(1, &issuer.origin, true)?, clock.now()?)?;
    let store = Arc::new(
        lo_gnap_db::LedgerFixture::start("lookout-access-test")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new([17; 32])?),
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
            keyset: material.set.into(),
            events: material.kel.into(),
            checkpoint: material.checkpoint.into(),
            replay: store.clone(),
            clock: clock.clone(),
        },
    )?;
    let database_url = std::env::var("LOOKOUT_TEST_DATABASE_URL")?;
    let config: tokio_postgres::Config = database_url.parse()?;
    require(
        config.get_dbname() == Some("lookout_slice_test"),
        "refusing non-fixture database",
    )?;
    let (mut admin, connection) = config.connect(tokio_postgres::NoTls).await?;
    let admin_driver = tokio::spawn(connection);
    admin
        .query_one("SELECT pg_advisory_lock(824721)", &[])
        .await?;
    admin
        .batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await?;
    lookout_store::migrate(&mut admin)
        .await
        .map_err(|e| fail(&format!("migration: {e:?}")))?;
    admin.batch_execute("INSERT INTO lookout.team(id,name) VALUES ('00000000-0000-0000-0000-000000000020','Investigators')").await?;
    for (id, subject) in [(1, "alice"), (2, "reviewer"), (3, "recovery-operator")] {
        let id = format!("00000000-0000-0000-0000-{id:012}");
        admin.execute("INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES($1::text::uuid,$2,$3,$3)", &[&id,&issuer.origin,&subject]).await?;
    }
    admin.batch_execute("INSERT INTO lookout.membership(team_id,actor_id) VALUES
        ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001'),
        ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000002');
    INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title,context) VALUES
        ('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000020','antalya:test','alert-42','pub-1','LSASS access','LSASS process access was observed. Approval information was not supplied.');").await?;
    let ip: std::net::IpAddr = match config.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(host)) => host.parse()?,
        _ => return Err(fail("fixture requires a loopback TCP database")),
    };
    let address =
        std::net::SocketAddr::new(ip, config.get_ports().first().copied().unwrap_or(5432));
    let site_directory = std::env::temp_dir().join(format!("http-site-{}", std::process::id()));
    assert!(site_directory.starts_with("/tmp/lookout/"));
    std::fs::create_dir(&site_directory)?;
    std::fs::create_dir(site_directory.join("_astro"))?;
    std::fs::write(
        site_directory.join("index.html"),
        b"<!doctype html><title>Lookout integration</title>",
    )?;
    let site = lookout_api::StaticSite::load(&site_directory)?;
    std::fs::remove_dir_all(&site_directory)?;
    let service = Arc::new(
        lookout_api::Service::new(
            auth.clone(),
            host,
            lookout_api::Database::loopback(address, config)?,
        )
        .with_site(site),
    );
    let request = http::Request::builder()
        .uri("/api/alerts")
        .header("host", "client.example")
        .body(vec![])?;
    assert_eq!(invoke(&service, request).await?.0, 401);
    if matches!(scenario, Scenario::InboxLatency) {
        for sample in 0..6 {
            let request = incoming(&alice, "GET", "/api/alerts", None)?;
            let started = std::time::Instant::now();
            let reply = service.handle(request).await;
            let handler = started.elapsed();
            let (result, bytes) = wire(reply).await?;
            let total = started.elapsed();
            result?;
            let (status, inbox) = parse_reply(&bytes)?;
            eprintln!(
                "inbox sample={sample} status={status} handler_ms={} delivery_ms={} total_ms={}",
                handler.as_millis(),
                (total - handler).as_millis(),
                total.as_millis()
            );
            assert_eq!(status, 200);
            assert_eq!(inbox[0]["title"], "LSASS access");
        }
        drop(service);
        drop(admin);
        admin_driver.await??;
        store.close().await?;
        return Ok(());
    }
    let (status, inbox) = invoke(&service, incoming(&alice, "GET", "/api/alerts", None)?).await?;
    assert_eq!(status, 200);
    assert_eq!(inbox[0]["title"], "LSASS access");
    assert_eq!(inbox[0]["team_id"], "00000000-0000-0000-0000-000000000020");
    assert_eq!(
        inbox[0]["context"],
        "LSASS process access was observed. Approval information was not supplied."
    );
    assert_eq!(
        invoke(&service, incoming(&eve, "GET", "/api/alerts", None)?)
            .await?
            .0,
        403
    );
    let nonmember = signin(&auth, &clock, "recovery-operator").await?;
    assert_eq!(
        invoke(&service, incoming(&nonmember, "GET", "/api/alerts", None)?).await?,
        (200, json!([]))
    );
    let unknown = signin(&auth, &clock, "incident-operator").await?;
    assert_eq!(
        invoke(&service, incoming(&unknown, "GET", "/api/alerts", None)?)
            .await?
            .0,
        403
    );
    let command = json!({"alert_id":"00000000-0000-0000-0000-000000000010","title":"Confirm authorization","request_key":"case-request-1"});
    for (field, value) in [
        ("actor_id", "00000000-0000-0000-0000-000000000002"),
        ("context", "invented publisher context"),
    ] {
        let mut forged = command.clone();
        forged[field] = json!(value);
        assert_eq!(
            invoke(
                &service,
                incoming(&alice, "POST", "/api/cases", Some(forged))?
            )
            .await?
            .0,
            400
        );
    }
    let mut csrf = incoming(&alice, "POST", "/api/cases", Some(command.clone()))?;
    csrf.headers_mut().insert(
        "origin",
        http::HeaderValue::from_static("https://evil.example"),
    );
    assert_eq!(invoke(&service, csrf).await?.0, 403);
    assert_eq!(
        invoke(
            &service,
            incoming(&bob, "POST", "/api/cases", Some(command.clone()))?
        )
        .await?
        .0,
        403
    );
    assert_eq!(
        invoke(
            &service,
            incoming(&nonmember, "POST", "/api/cases", Some(command.clone()))?
        )
        .await?
        .0,
        403
    );
    let (status, created) = invoke(
        &service,
        incoming(&alice, "POST", "/api/cases", Some(command.clone()))?,
    )
    .await?;
    assert_eq!(status, 201);
    let case = created["id"].as_str().ok_or_else(|| fail("case ID"))?;
    let (status, overview) = invoke(
        &service,
        incoming(&alice, "GET", &format!("/api/cases/{case}"), None)?,
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(overview["alert"]["context"], inbox[0]["context"]);
    assert_eq!(overview["conclusion"], "unassessed");
    let path = format!("/api/cases/{case}/status");
    let close = json!({"status":"closed","expected_revision":1,"request_key":"close-1"});
    for denied in [&bob, &nonmember] {
        assert_eq!(
            invoke(
                &service,
                incoming(denied, "POST", &path, Some(close.clone()))?
            )
            .await?
            .0,
            403
        );
    }
    let receipt = invoke(
        &service,
        incoming(&alice, "POST", &path, Some(close.clone()))?,
    )
    .await?;
    assert_eq!(
        receipt,
        (200, json!({"id":case,"status":"closed","revision":2}))
    );
    assert_eq!(
        invoke(&service, incoming(&alice, "POST", &path, Some(close))?).await?,
        receipt
    );
    let stale = json!({"status":"open","expected_revision":1,"request_key":"reopen-1"});
    assert_eq!(
        invoke(&service, incoming(&alice, "POST", &path, Some(stale))?)
            .await?
            .0,
        409
    );
    // Query-route and replay checks are separate requests under current rights,
    // not a lifetime test of the initial inbox grant.
    let alice = signin(&auth, &clock, "alice").await?;
    let query_path = format!("/api/cases/{case}/queries");
    let query = json!({"sql":"SELECT id,owner FROM logs LIMIT 5", "from":"2026-11-27T10:00:00Z", "to":"2026-11-27T10:01:00Z"});
    for caller in [&nonmember, &bob] {
        assert_eq!(
            invoke(
                &service,
                incoming(caller, "POST", &query_path, Some(query.clone()))?
            )
            .await?
            .0,
            403,
            "query route bypassed current case or resource authority"
        );
    }
    assert_eq!(
        invoke(
            &service,
            incoming(
                &alice,
                "POST",
                "/api/cases/00000000-0000-0000-0000-000000000099/queries",
                Some(query.clone())
            )?
        )
        .await?
        .0,
        403
    );
    let mut forged_query = query.clone();
    forged_query["actor_id"] = json!("00000000-0000-0000-0000-000000000002");
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", &query_path, Some(forged_query))?
        )
        .await?
        .0,
        400
    );
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", &query_path, Some(query))?
        )
        .await?,
        (503, json!({"error":"unavailable"})),
        "missing native enrollment became an executable fallback"
    );
    let alice = signin(&auth, &clock, "alice").await?;
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", "/api/cases", Some(command.clone()))?
        )
        .await?,
        (201, created.clone())
    );
    let mut changed = command.clone();
    changed["title"] = json!("changed request");
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", "/api/cases", Some(changed))?
        )
        .await?
        .0,
        409
    );
    let bob = signin(&auth, &clock, "reviewer").await?;
    let (_, inbox) = invoke(&service, incoming(&bob, "GET", "/api/alerts", None)?).await?;
    assert_eq!(
        inbox[0]["cases"]
            .as_array()
            .ok_or_else(|| fail("cases"))?
            .len(),
        1
    );
    assert_eq!(inbox[0]["cases"][0]["id"], case);
    let actor: String = admin
        .query_one(
            "SELECT created_by::text FROM lookout.investigation WHERE id=$1::text::uuid",
            &[&case],
        )
        .await?
        .get(0);
    assert_eq!(actor, "00000000-0000-0000-0000-000000000001");
    let search_alice = signin(&auth, &clock, "alice").await?;
    let search_reviewer = signin(&auth, &clock, "reviewer").await?;
    let search_nonmember = signin(&auth, &clock, "recovery-operator").await?;
    searches_workflow(&service, &search_alice, &search_reviewer, &search_nonmember).await?;
    let generation_alice = signin(&auth, &clock, "alice").await?;
    let generation_reviewer = signin(&auth, &clock, "reviewer").await?;
    let generation_nonmember = signin(&auth, &clock, "recovery-operator").await?;
    generation_boundaries(
        &service,
        &generation_alice,
        &generation_reviewer,
        &generation_nonmember,
    )
    .await?;
    // These are independent membership checks, not an expiry test of the
    // initial scenario's cached token. Establish the same permitted command
    // under a fresh signed session before withdrawing membership, then keep
    // that session/grant unchanged for the required refusal.
    let alice = signin(&auth, &clock, "alice").await?;
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", "/api/cases", Some(command.clone()))?
        )
        .await?,
        (201, created.clone())
    );
    admin
        .execute(
            "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
            &[&actor],
        )
        .await?;
    assert_eq!(
        invoke(
            &service,
            incoming(&alice, "POST", "/api/cases", Some(command))?
        )
        .await?
        .0,
        403
    );
    // A host upgraded before the operator adds case.status must still be
    // able to issue the other rights in the existing policy.
    let mut rights = catalogue("lookout:lab");
    rights.retain(|right| right.checks[0].action != Action::ChangeStatus.name());
    let actions: Vec<_> = rights.iter().map(|right| &right.checks[0].action).collect();
    let legacy = PolicySnapshot::from_document(&serde_json::to_vec(&json!({
        "version":1,"generation":2,"expires_at":POLICY_EXPIRY,
        "source":format!("permit(principal, action, resource) when {{ principal.issuer == {} }};",json!(issuer.origin)),
        "actions":actions,"catalogue":rights
    }))?)?;
    policy.replace(legacy, clock.now()?)?;
    // A separate browser on the same host still uses this fixture's one key.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    http_workflow(service.clone(), &clock, &path).await?;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    // A response prepared while authorized must still be checked at TCP publication.
    // Obtain this independent request before replacement; do not accidentally
    // test an already expired cached token from the earlier inbox scenario.
    let bob = signin(&auth, &clock, "reviewer").await?;
    let reply = service
        .handle(incoming(&bob, "GET", "/api/alerts", None)?)
        .await;
    policy.replace(policy_document(3, &issuer.origin, false)?, clock.now()?)?;
    let (written, bytes) = wire(reply).await?;
    assert!(
        written.is_err(),
        "expected publication refusal at {}, got {:?}",
        clock.now()?,
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.lines().next())
    );
    assert!(bytes.is_empty());
    drop(service);
    drop(admin);
    admin_driver.await??;
    store.close().await?;
    Ok(())
}
async fn generation_boundaries(
    service: &lookout_api::Service,
    alice: &lookout_auth::Session,
    reviewer: &lookout_auth::Session,
    nonmember: &lookout_auth::Session,
) -> Result<()> {
    let path = "/api/teams/00000000-0000-0000-0000-000000000020/sql-proposals";
    let catalogue = "/api/teams/00000000-0000-0000-0000-000000000020/catalogue";
    let command =
        json!({"question":"Count logs","from":"2026-11-01T00:00:00Z","to":"2026-11-02T00:00:00Z"});
    let mut csrf = incoming(alice, "POST", path, Some(command.clone()))?;
    csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(invoke(service, csrf).await?.0, 403);
    let mut forged = command.clone();
    forged["columns"] = json!([]);
    assert_eq!(
        invoke(service, incoming(alice, "POST", path, Some(forged))?)
            .await?
            .0,
        400
    );
    // Existing alert access cannot disclose a catalogue or use a provider.
    assert_eq!(
        invoke(
            service,
            incoming(reviewer, "POST", path, Some(command.clone()))?
        )
        .await?
        .0,
        403
    );
    assert_eq!(
        invoke(service, incoming(reviewer, "GET", catalogue, None)?)
            .await?
            .0,
        403
    );
    assert_eq!(
        invoke(
            service,
            incoming(nonmember, "POST", path, Some(command.clone()))?
        )
        .await?
        .0,
        403
    );
    assert_eq!(
        invoke(service, incoming(nonmember, "GET", catalogue, None)?)
            .await?
            .0,
        403
    );
    let (status, body) = invoke(service, incoming(alice, "POST", path, Some(command))?).await?;
    assert_eq!(status, 503);
    assert_eq!(body, json!({"error":"generation_unavailable"}));
    Ok(())
}

async fn searches_workflow(
    service: &lookout_api::Service,
    alice: &lookout_auth::Session,
    reviewer: &lookout_auth::Session,
    nonmember: &lookout_auth::Session,
) -> Result<()> {
    let path = "/api/teams/00000000-0000-0000-0000-000000000020/searches";
    let id = "00000000-0000-4000-8000-000000000077";
    let command = json!({"id":id,"title":"Saved SQL draft","sql":"SELECT ts FROM logs", "visibility":"team", "expected_revision":0,"request_key":"search-create-1"});
    let mut csrf = incoming(alice, "POST", path, Some(command.clone()))?;
    csrf.headers_mut().remove("x-csrf-token");
    assert_eq!(invoke(service, csrf).await?.0, 403);
    // Alert access grants no authored-search rights.
    assert_eq!(
        invoke(service, incoming(reviewer, "GET", path, None)?)
            .await?
            .0,
        403
    );
    assert_eq!(
        invoke(
            service,
            incoming(nonmember, "POST", path, Some(command.clone()))?
        )
        .await?
        .0,
        403
    );
    let (status, receipt) = invoke(
        service,
        incoming(alice, "POST", path, Some(command.clone()))?,
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(receipt, json!({"id":id,"revision":1}));
    assert_eq!(
        invoke(
            service,
            incoming(alice, "POST", path, Some(command.clone()))?
        )
        .await?,
        (200, receipt)
    );
    let read = format!("{path}/{id}");
    let (status, loaded) = invoke(service, incoming(alice, "GET", &read, None)?).await?;
    assert_eq!(status, 200);
    assert_eq!(loaded["sql"], "SELECT ts FROM logs");
    assert_eq!(loaded["owner_id"], "00000000-0000-0000-0000-000000000001");
    assert_eq!(loaded["revision"], 1);
    let (status, list) = invoke(service, incoming(alice, "GET", path, None)?).await?;
    assert_eq!(status, 200);
    assert_eq!(list["items"][0]["id"], id);
    assert_eq!(list["next_after"], serde_json::Value::Null);
    let (status, page) = invoke(
        service,
        incoming(alice, "GET", &format!("{path}/after/{id}"), None)?,
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["next_after"], serde_json::Value::Null);
    let mut changed = command;
    changed["sql"] = "SELECT owner FROM logs".into();
    assert_eq!(
        invoke(service, incoming(alice, "POST", path, Some(changed))?)
            .await?
            .0,
        409
    );
    let deletion = json!({"id":id,"expected_revision":1,"request_key":"search-delete-1"});
    let delete = format!("{read}/delete");
    assert_eq!(
        invoke(service, incoming(alice, "POST", &delete, Some(deletion))?)
            .await?
            .0,
        200
    );
    assert_eq!(
        invoke(service, incoming(alice, "GET", &read, None)?)
            .await?
            .0,
        403
    );
    Ok(())
}
async fn http_workflow(
    service: Arc<lookout_api::Service>,
    clock: &Clock,
    status_path: &str,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(service.serve(listener, async move {
        let _ = stopped.await;
    }));
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(25))
        .build()?;
    let page = client
        .get(format!("{origin}/"))
        .header("host", "client.example")
        .send()
        .await?;
    assert_eq!(
        page.status().as_u16(),
        200,
        "public application build was not served"
    );
    assert_eq!(page.headers()["content-type"], "text/html; charset=utf-8");
    assert_eq!(
        page.text().await?,
        "<!doctype html><title>Lookout integration</title>"
    );
    let missing_session = client
        .get(format!("{origin}/api/alerts"))
        .header("host", "client.example")
        .send()
        .await?;
    assert_eq!(
        missing_session.status().as_u16(),
        401,
        "static routes bypassed API authentication"
    );
    let start = client
        .get(format!("{origin}/auth/login"))
        .header("host", "client.example")
        .send()
        .await?;
    assert_eq!(start.status().as_u16(), 302);
    let browser = start
        .headers()
        .get("set-cookie")
        .ok_or_else(|| fail("browser cookie"))?
        .to_str()?;
    assert!(browser.contains("Secure") && browser.contains("HttpOnly"));
    let browser = browser
        .split(';')
        .next()
        .ok_or_else(|| fail("browser cookie pair"))?
        .to_owned();
    let authorization = start
        .headers()
        .get("location")
        .ok_or_else(|| fail("authorization URL"))?
        .to_str()?;
    let query = oidc::authorize(authorization, "reviewer", clock.now()?, 300).await?;
    let callback = client
        .get(format!("{origin}/auth/callback?{query}"))
        .header("host", "client.example")
        .header("cookie", browser)
        .send()
        .await?;
    assert_eq!(callback.status().as_u16(), 303);
    let session = callback
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("__Host-lookout_session="))
        .ok_or_else(|| fail("session cookie"))?
        .split(';')
        .next()
        .ok_or_else(|| fail("session cookie pair"))?
        .to_owned();
    let identity = client
        .get(format!("{origin}/auth/session"))
        .header("host", "client.example")
        .header("cookie", &session)
        .send()
        .await?;
    assert_eq!(identity.status().as_u16(), 200);
    let identity: serde_json::Value = serde_json::from_slice(&identity.bytes().await?)?;
    assert_eq!(identity["subject"], "reviewer");
    let inbox = client
        .get(format!("{origin}/api/alerts"))
        .header("host", "client.example")
        .header("cookie", &session)
        .send()
        .await?;
    assert_eq!(inbox.status().as_u16(), 200);
    assert_eq!(
        inbox
            .headers()
            .get("cache-control")
            .ok_or_else(|| fail("cache control"))?,
        "no-store"
    );
    let inbox: serde_json::Value = serde_json::from_slice(&inbox.bytes().await?)?;
    assert_eq!(inbox[0]["title"], "LSASS access");
    // The same signed session can read alerts but the legacy catalogue
    // cannot grant permission to reopen the case.
    let reopen = client
        .post(format!("{origin}{status_path}"))
        .header("host", "client.example")
        .header("cookie", &session)
        .header("origin", "https://client.example")
        .header(
            "x-csrf-token",
            identity["csrf"].as_str().ok_or_else(|| fail("csrf"))?,
        )
        .header("content-type", "application/json")
        .body(
            json!({"status":"open","expected_revision":2,"request_key":"legacy-reopen"})
                .to_string(),
        )
        .send()
        .await?;
    assert_eq!(reopen.status().as_u16(), 403);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reopen.bytes().await?)?,
        json!({"error":"denied"})
    );
    let logout = client
        .post(format!("{origin}/auth/logout"))
        .header("host", "client.example")
        .header("cookie", &session)
        .header("origin", "https://client.example")
        .header(
            "x-csrf-token",
            identity["csrf"].as_str().ok_or_else(|| fail("csrf"))?,
        )
        .header("content-length", "0")
        .send()
        .await?;
    assert_eq!(logout.status().as_u16(), 204);
    let refused = client
        .get(format!("{origin}/api/alerts"))
        .header("host", "client.example")
        .header("cookie", &session)
        .send()
        .await?;
    assert_eq!(refused.status().as_u16(), 401);
    let _ = shutdown.send(());
    serving.await??;
    Ok(())
}
fn policy_document(generation: u64, issuer: &str, allow: bool) -> Result<PolicySnapshot> {
    policy(generation, issuer, allow)
}
fn incoming(
    session: &lookout_auth::Session,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<http::Request<Vec<u8>>> {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "client.example")
        .header(
            "cookie",
            format!("__Host-lookout_session={}", session.token().expose()),
        );
    if method == "POST" {
        builder = builder
            .header("origin", "https://client.example")
            .header("x-csrf-token", session.csrf().expose())
            .header("content-type", "application/json");
    }
    Ok(builder.body(
        body.map(|v| serde_json::to_vec(&v))
            .transpose()?
            .unwrap_or_default(),
    )?)
}
async fn wire(reply: lookout_api::Reply) -> Result<(std::io::Result<()>, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (server, _) = listener.accept().await?;
    let write = tokio::spawn(reply.write_to(server));
    let mut bytes = vec![];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        client.read_to_end(&mut bytes),
    )
    .await??;
    Ok((write.await?, bytes))
}
async fn invoke(
    service: &lookout_api::Service,
    request: http::Request<Vec<u8>>,
) -> Result<(u16, serde_json::Value)> {
    let (result, bytes) = wire(service.handle(request.clone()).await).await?;
    result?;
    let reply = parse_reply(&bytes)?;
    if reply != (429, json!({"error":"grant_rate_limited"})) {
        return Ok(reply);
    }
    // Only this explicit refusal precedes grant submission and any effect.
    // These browsers share one signer. Never retry an ambiguous response.
    let seconds: u64 = std::str::from_utf8(&bytes)?
        .lines()
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .ok_or_else(|| fail("missing grant retry delay"))?
        .1
        .trim()
        .parse()?;
    assert!((1..=5).contains(&seconds));
    tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
    let (result, bytes) = wire(service.handle(request).await).await?;
    result?;
    parse_reply(&bytes)
}
fn parse_reply(bytes: &[u8]) -> Result<(u16, serde_json::Value)> {
    let text = std::str::from_utf8(bytes)?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| fail("HTTP reply"))?;
    require(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "private response must not be cached",
    )?;
    let status = headers
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| fail("status"))?
        .parse()?;
    Ok((status, serde_json::from_str(body)?))
}
