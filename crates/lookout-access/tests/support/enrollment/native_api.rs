//! HTTP delivery and PostgreSQL retention with actual signed source enrollment.
use super::{lab, native_query};
use crate::{Clock, Result, native};
use lo_control::{journal::ManagedJournal, participants::Cohort};
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler};
use lookout_access::Host;
use lookout_auth::{BrowserAuth, Session};
use lookout_native::native_clickhouse::ClickHouseParticipant;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
#[path = "native_browser.rs"]
pub(crate) mod browser;
#[path = "native_hunts.rs"]
mod hunts;

struct SourceState {
    journal: ManagedJournal,
    current: Option<Arc<lo_control::journal::EnrolledObservation<'static>>>,
}
struct Enrollment {
    lab: lab::Lab,
    selected: Arc<lo_gnap_as::policy_management::DeploymentPolicy>,
    state: Mutex<SourceState>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    share_parent: bool,
}
impl lookout_api::SourceEnrollment for Enrollment {
    fn enroll(&self) -> lookout_api::EnrollmentFuture<'_> {
        Box::pin(async move {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            use lo_gnap_db::StoreClock;
            let mut state = self.state.lock().await;
            let now = self.lab.clock.now()?;
            if native_query::cold() {
                let parent = state
                    .current
                    .as_ref()
                    .ok_or("missing original cold release")?;
                if parent.is_closed() || parent.not_after() <= now {
                    return Err("original cold release expired or closed".into());
                }
                return Ok(parent.clone());
            }
            if let Some(parent) = &state.current
                && !parent.is_closed()
                && parent.not_after() > now + 120
            {
                return Ok(parent.clone());
            }
            let parent =
                native_query::enroll_current(&self.lab, &self.selected, &mut state.journal).await?;
            if self.share_parent {
                state.current = Some(parent.clone());
            }
            Ok(parent)
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn check(
    host: &Arc<Host>,
    clock: &Arc<Clock>,
    alice: &Session,
    auth: &Arc<BrowserAuth>,
    compiler: Arc<ManagedCompiler>,
    mapping: CompilerMapping,
    material: Arc<native::Fixture>,
    source: Arc<ClickHouseParticipant>,
    native_browser: bool,
) -> Result<()> {
    let target = source.query_target();
    let cohort = Arc::new(Cohort::new(vec![(source.requirement("remote"), source)])?);
    // The browser handoff includes Bob deliberately executing a second query.
    // Authorize its next journal revision explicitly; opening saved evidence
    // still consumes no source enrollment and cannot reuse Alice's authority.
    let join = std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1");
    let revisions: &[u64] = if join {
        &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    } else if native_browser {
        &[0, 1]
    } else {
        &[0]
    };
    let lab = lab::Lab::enrolled_at(cohort, material, clock.clone(), revisions).await;
    let manager = lab::manager(&lab).await;
    let revision = lab::publish(&lab, &manager, 0, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 0, Some(&revision), lab.base).await;
    let revision = lab::publish(&lab, &manager, 1, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 1, Some(&revision), lab.base).await;
    let selected = Arc::new(manager.prepare_active("controller-a").await?);
    lab.policy.replace(
        lo_gnap_policy::PolicySnapshot::from_document(selected.control_document()?)?,
        lo_gnap_db::StoreClock::now(lab.clock.as_ref())?,
    )?;
    let directory = std::env::temp_dir().join(format!("native-api-{}", std::process::id()));
    assert!(directory.starts_with("/tmp/lookout/"));
    std::fs::create_dir(&directory)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let mut journal = ManagedJournal::provision(&directory, "release-fixture")?;
    for operation in &lab.operations {
        lookout_native::control_plan::release(operation.clone())?;
    }
    let cases = native_query::case_fixture(alice).await?;
    let case_config: tokio_postgres::Config =
        std::env::var("LOOKOUT_TEST_DATABASE_URL")?.parse()?;
    let case_address = lookout_executor::CaseDatabase::loopback(case_config.clone())?.address();
    let executor = Arc::new(lookout_executor::Executor::local(
        std::env::var("LOOKOUT_NATIVE_TEST_DATABASE_URL")?.parse()?,
        "team_dmz",
        target,
        CompilerMapping::from_host_document(mapping.host_document())?,
        native_query::fields(),
    )?);
    let enrollments = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let retained_policy = lookout_api::DataPolicy::new(
        compiler.clone(),
        CompilerMapping::from_host_document(mapping.host_document())?,
        native_query::fields(),
    )?;
    // A fixed server completes its signed source release before accepting a
    // request. The POST still acquires its own browser and query authorization.
    let startup_parent = if native_query::cold() {
        Some(native_query::enroll_current(&lab, &selected, &mut journal).await?)
    } else {
        None
    };
    let reopen_config = case_config.clone();
    let mut service = lookout_api::Service::new(
        auth.clone(),
        host.clone(),
        lookout_api::Database::loopback(case_address, case_config)?,
    )
    .with_data_policy(
        lookout_api::DataPolicy::new(compiler, mapping, native_query::fields())?
            .with_observation_seconds(if join { 120 } else { 30 })?,
    )
    .with_queries(lookout_api::QuerySource::new(
        executor,
        Arc::new(Enrollment {
            lab,
            selected,
            state: Mutex::new(SourceState {
                journal,
                current: startup_parent,
            }),
            calls: enrollments.clone(),
            share_parent: join,
        }),
    ));
    if join {
        return hunts::check(service, &cases.client, auth, alice, clock).await;
    }
    if native_browser {
        let site = lookout_api::StaticSite::load(&std::path::PathBuf::from(std::env::var(
            "LOOKOUT_WEB_DIST",
        )?))?;
        service = service.with_site(site);
        return browser::check(Arc::new(service), &cases.client, alice, clock, enrollments).await;
    }
    let service = Arc::new(service);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(45))
        .build()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut address = listener.local_addr()?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(service.serve(listener, async {
        let _ = stopped.await;
    }));
    let mut stop = Some(stop);
    let mut server = Some(server);
    let body = if native_query::cold() {
        native_query::COLD_BODY
    } else if std::env::var("LOOKOUT_NATIVE_PROFILE").as_deref() == Ok("pg_wildcard") {
        r#"{"sql":"SELECT id,owner FROM logs WHERE wc_match(src_ip,'*ed*') ORDER BY id LIMIT 5","from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}"#
    } else {
        r#"{"sql":"SELECT id,owner FROM logs ORDER BY id LIMIT 5","from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}"#
    };
    let started = std::time::Instant::now();
    let response = client
        .post(format!(
            "http://{address}/api/cases/00000000-0000-4000-8000-000000000001/queries"
        ))
        .header("host", "client.example")
        .header(
            "cookie",
            format!("__Host-lookout_session={}", alice.token().expose()),
        )
        .header("origin", "https://client.example")
        .header("x-csrf-token", alice.csrf().expose())
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await;
    // Always stop and join the listener before propagating HTTP failure.
    let response = async {
      let response = match response {
        Ok(response) => {
            let status = response.status();
            response.bytes().await.map(|bytes| (status, bytes))
        }
        Err(error) => Err(error),
      }?;
      let public: Value = serde_json::from_slice(&response.1)?;
      assert_eq!(response.0, reqwest::StatusCode::OK, "native query failed before evidence save");
      if native_query::cold() {
          return Ok(response);
      }
      let command = json!({"query_id":public["id"], "request_key":"native-api-save-1", "label":"Alice source rows", "note":"Observed three rows; investigate their context.", "row_indices":[0,2]});
      let mut saved = None;
      for _ in 0..2 {
        let reply = client.post(format!("http://{address}/api/cases/00000000-0000-4000-8000-000000000001/evidence"))
          .header("host", "client.example")
          .header("cookie", format!("__Host-lookout_session={}", alice.token().expose()))
          .header("origin", "https://client.example")
          .header("x-csrf-token", alice.csrf().expose())
          .header("content-type", "application/json")
          .body(command.to_string()).send().await?;
        assert_eq!(reply.status(), reqwest::StatusCode::CREATED, "evidence save failed");
        let body: Value = serde_json::from_slice(&reply.bytes().await?)?;
        assert_eq!(body.as_object().ok_or("saved evidence object")?.len(), 3);
        if let Some(saved) = &saved { assert!(saved == &body, "replay created another evidence and note"); }
        saved = Some(body);
      }
      let saved = saved.ok_or("saved evidence")?;
      let id = saved["evidence_id"].as_str().ok_or("saved evidence id")?;
      let retained = cases.client.query_one("SELECT e.rows,n.body,e.actor_id=n.actor_id FROM lookout.evidence e JOIN lookout.note n ON n.evidence_id=e.id WHERE e.id=$1::text::uuid", &[&id]).await?;
      assert_eq!(retained.get::<_, Value>(0), json!([{"id":1,"owner":"alice"},{"id":5,"owner":"alice"}]));
      assert_eq!(retained.get::<_, String>(1), command["note"].as_str().ok_or("note")?);
      assert!(retained.get::<_, bool>(2));
      // Destroy the executing service before constructing a service with only
      // current data policy and the case database. No executor, query target,
      // source enrollment provider or historical receipt enters this constructor.
      let _ = stop.take().ok_or("running query service")?.send(());
      server.take().ok_or("query service task")?.await??;
      let reopened = Arc::new(lookout_api::Service::new(
        auth.clone(), host.clone(), lookout_api::Database::loopback(case_address, reopen_config)?,
      ).with_data_policy(retained_policy));
      let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
      address = listener.local_addr()?;
      let (next_stop, stopped) = tokio::sync::oneshot::channel();
      stop = Some(next_stop);
      server = Some(tokio::spawn(reopened.serve(listener, async { let _ = stopped.await; })));
      // Separate signed OIDC sessions and separate GNAP grants. The deployed
      // business fixture grants Bob broader rows; Charlie remains owner-only.
      let bob = crate::signin(auth, clock, "bob").await?;
      let charlie = crate::signin(auth, clock, "charlie").await?;
      for (actor, session) in [("00000000-0000-4000-8000-000000000005", &bob), ("00000000-0000-4000-8000-000000000006", &charlie)] {
        let principal = session.identity().principal();
        cases.client.execute("INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES($1::text::uuid,$2,$3,$3)", &[&actor,&principal.issuer,&principal.subject]).await?;
        cases.client.execute("INSERT INTO lookout.membership(team_id,actor_id) VALUES('00000000-0000-4000-8000-000000000003',$1::text::uuid)", &[&actor]).await?;
      }
      let path = format!("/api/cases/00000000-0000-4000-8000-000000000001/evidence/{id}");
      let query_unavailable = client.post(format!("http://{address}/api/cases/00000000-0000-4000-8000-000000000001/queries"))
        .header("host", "client.example")
        .header("cookie", format!("__Host-lookout_session={}", bob.token().expose()))
        .header("origin", "https://client.example")
        .header("x-csrf-token", bob.csrf().expose())
        .header("content-type", "application/json")
        .body(body).send().await?;
      assert_eq!(query_unavailable.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE, "unconfigured native execution became available");
      let detail = client.get(format!("http://{address}{path}"))
        .header("host", "client.example")
        .header("cookie", format!("__Host-lookout_session={}", bob.token().expose()))
        .send().await?;
      assert_eq!(detail.status(), reqwest::StatusCode::OK, "independent analyst could not open saved evidence");
      let detail: Value = serde_json::from_slice(&detail.bytes().await?)?;
      assert_eq!(detail.as_object().ok_or("public evidence object")?.len(), 9);
      assert_eq!(detail["availability"], "available");
      assert_eq!(detail["rows"], json!([{"id":1,"owner":"alice"},{"id":5,"owner":"alice"}]));
      assert_eq!(detail["label"], command["label"]);
      assert_eq!(detail["actor"]["id"], "00000000-0000-4000-8000-000000000002");
      assert_eq!(detail["notes"][0]["body"], command["note"]);
      assert_eq!(detail["notes"][0]["actor"], detail["actor"]);
      assert_eq!(detail["query"].as_object().ok_or("public query")?.len(), 4);
      assert_eq!(detail["query"]["sql"], public["query"]["sql"]);
      assert!(detail.get("source").is_none() && detail.get("policy").is_none());
      let overview = client.get(format!("http://{address}/api/cases/00000000-0000-4000-8000-000000000001"))
        .header("host", "client.example")
        .header("cookie", format!("__Host-lookout_session={}", bob.token().expose()))
        .send().await?;
      assert_eq!(overview.status(), reqwest::StatusCode::OK);
      let overview: Value = serde_json::from_slice(&overview.bytes().await?)?;
      assert_eq!(overview["recent_evidence"][0]["id"], id);
      assert_eq!(overview["recent_evidence"][0].as_object().ok_or("evidence reference")?.len(), 4);
      assert!(!overview.to_string().contains(command["note"].as_str().ok_or("note")?));
      let denied = client.get(format!("http://{address}{path}"))
        .header("host", "client.example")
        .header("cookie", format!("__Host-lookout_session={}", charlie.token().expose()))
        .send().await?;
      assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN, "membership bypassed current row policy");
      cases.client.execute("UPDATE lookout.membership SET active=false WHERE actor_id='00000000-0000-4000-8000-000000000005'", &[]).await?;
      let denied = client.get(format!("http://{address}{path}"))
        .header("host", "client.example")
        .header("cookie", format!("__Host-lookout_session={}", bob.token().expose()))
        .send().await?;
      assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN, "revoked membership still read evidence");
      let query_count: i64 = cases.client.query_one("SELECT count(*) FROM lookout.query_execution", &[]).await?.get(0);
      assert_eq!(query_count, 1, "opening retained evidence reran telemetry");
      assert_eq!(enrollments.load(std::sync::atomic::Ordering::SeqCst), 1, "retained access requested another native enrollment");
      Ok::<_, Box<dyn std::error::Error + Send + Sync>>(response)
    }.await;
    if let Some(stop) = stop {
        let _ = stop.send(());
    }
    if let Some(server) = server {
        server.await??;
    }
    let (status, bytes) = response?;
    let public: Value = serde_json::from_slice(&bytes)?;
    let code = public
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("none");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "native query HTTP status after {:?}, code {code}",
        started.elapsed()
    );
    let object = public.as_object().ok_or("query response object")?;
    assert_eq!(object.len(), 6, "unexpected public query fields");
    assert_eq!(
        public["origin"],
        json!({"kind":"manual","reference_unavailable":false})
    );
    assert_eq!(public["completion"], "complete");
    assert_eq!(public["query"], serde_json::from_str::<Value>(body)?);
    let expected = if native_query::cold() {
        json!([{"event_id":"1","owner":"alice"},{"event_id":"2","owner":"alice"}])
    } else {
        json!([{"id":1,"owner":"alice"},{"id":4,"owner":"alice"},{"id":5,"owner":"alice"}])
    };
    assert_eq!(public["rows"], expected);
    let id = public["id"].as_str().ok_or("execution id")?;
    let stored = cases.client.query_one(
        "SELECT actor_id::text,investigation_id::text,rows,source,policy,scope,completion FROM lookout.query_execution WHERE id=$1::text::uuid", &[&id]
    ).await?;
    assert_eq!(
        stored.get::<_, String>(0),
        "00000000-0000-4000-8000-000000000002"
    );
    assert_eq!(
        stored.get::<_, String>(1),
        "00000000-0000-4000-8000-000000000001"
    );
    assert_eq!(stored.get::<_, Value>(2), public["rows"]);
    let source: Value = stored.get(3);
    if native_query::cold() {
        let snapshot: i64 = std::env::var("LOOKOUT_COLD_SNAPSHOT")?.parse()?;
        assert_eq!(source["iceberg_snapshot"]["snapshot_id"], snapshot);
        assert_eq!(source["iceberg_snapshot"]["source"]["format_version"], 3);
        assert_eq!(enrollments.load(std::sync::atomic::Ordering::SeqCst), 1);
        std::fs::write(
            directory.join("cold-api.json"),
            serde_json::to_vec_pretty(
                &json!({"status":status.as_u16(),"public":public,"receipt":source}),
            )?,
        )?;
    }
    let layers = source["policy"]["layers"]
        .as_array()
        .ok_or("protected policy layers")?
        .len();
    assert!(layers > 0);
    assert_eq!(
        public["guard"],
        json!({
            "version":1,"policy_language":"cedar","row_policy_layers":layers,
            "field_policy_language":"cedar",
            "field_restrictions":"checked","read_only":true,"diagnostics":"protected"
        })
    );
    use sha2::{Digest, Sha256};
    assert!(source["request"]["body_sha256"] == format!("{:x}", Sha256::digest(body.as_bytes())));
    assert!(source["request"]["owner"]["subject"] == "alice");
    assert!(stored.get::<_, Value>(4)["inputs"] == source["policy_inputs"]);
    assert_eq!(stored.get::<_, Value>(5)["from"], public["query"]["from"]);
    assert_eq!(stored.get::<_, String>(6), "confirmed");
    eprintln!("native API: exact public rows delivered and original protected receipt retained");
    Ok(())
}
