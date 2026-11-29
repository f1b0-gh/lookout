//! Seeded history tests the retained HTTP boundary independently of native
//! execution. The separate native campaign proves where execution receipts come from.
use super::native_query;
use crate::{Clock, Result};
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler};
use lookout_access::{Host, SessionGrant};
use lookout_auth::{BrowserAuth, Session};
use serde_json::{Value, json};
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
pub async fn check(
    host: &Arc<Host>,
    clock: &Arc<Clock>,
    alice: &Session,
    grant: &mut SessionGrant,
    auth: &Arc<BrowserAuth>,
    compiler: Arc<ManagedCompiler>,
    mapping: CompilerMapping,
) -> Result<()> {
    let cases = native_query::case_fixture(alice).await?;
    let mut historical = host
        .admit(alice, grant, "GET", "/api/alerts", vec![])
        .await?;
    let selected = historical.bind_data_policy(&compiler, &mapping).await?;
    let policy = lookout_query::managed_policy::ManagedQueryPolicy::new_for(
        lookout_policy_sql::managed::ManagedSqlPolicy::from_shared(selected, &mapping)?,
        &native_query::fields(),
    )?;
    let config: tokio_postgres::Config = std::env::var("LOOKOUT_TEST_DATABASE_URL")?.parse()?;
    let (client, driver) = config.connect(tokio_postgres::NoTls).await?;
    let driver = tokio::spawn(async move {
        let _ = driver.await;
    });
    let mut store = lookout_store::Store::new(client);
    let case = "00000000-0000-4000-8000-000000000001";
    let query_id = store
        .record_query(
            "00000000-0000-4000-8000-000000000002",
            case,
            &lookout_store::CompletedQuery {
                sql: "SELECT id,owner FROM logs ORDER BY id LIMIT 5".into(),
                source: json!({"fixture":"seeded historical record; no native execution"}),
                policy: json!({"inputs":policy.retained_inputs()}),
                scope: json!({"scopes":[{"host_group":"dmz","tier":"hot"}],
                "from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}),
                rows: vec![json!({"id":1,"owner":"alice"})],
                complete: true,
            },
        )
        .await?;
    let operation_id = "00000000-0000-4000-8000-000000000050";
    cases.client.execute("INSERT INTO lookout.query_attempt(id,investigation_id,actor_id,request_digest,query_id) VALUES($1::text::uuid,$2::text::uuid,'00000000-0000-4000-8000-000000000002','seeded',$3::text::uuid)", &[&operation_id,&case,&query_id]).await?;
    drop((store, policy, historical));
    driver.abort();
    let address = lookout_executor::CaseDatabase::loopback(config.clone())?.address();
    let mut changed_fields = native_query::fields();
    changed_fields
        .columns
        .insert("message".into(), "public".into());
    assert!(
        lookout_api::DataPolicy::new(
            compiler.clone(),
            CompilerMapping::from_host_document(mapping.host_document())?,
            changed_fields,
        )
        .is_err(),
        "field reclassification escaped the configured mapping binding"
    );
    let service = Arc::new(
        lookout_api::Service::new(
            auth.clone(),
            host.clone(),
            lookout_api::Database::loopback(address, config)?,
        )
        .with_data_policy(lookout_api::DataPolicy::new(
            compiler,
            mapping,
            native_query::fields(),
        )?),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(service.serve(listener, async {
        let _ = stopped.await;
    }));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(45))
        .build()?;
    let result = async {
        let recovery_url=format!("{origin}/api/cases/{case}/queries/{operation_id}");
        let recovered=signed(client.get(&recovery_url),alice).send().await?;
        assert_eq!(recovered.status(),reqwest::StatusCode::OK,"recovery requires no native source");
        let recovered:Value=serde_json::from_slice(&recovered.bytes().await?)?;
        assert_eq!(recovered["execution"]["id"],query_id);
        assert_eq!(recovered["execution"]["rows"],json!([{"id":1,"owner":"alice"}]));
        assert_eq!(recovered["delivery"],"unknown");
        assert!(recovered["execution"].get("source").is_none());
        let question=json!({"id":"00000000-0000-4000-8000-000000000060","expected_revision":0,"objective":"Was access approved?","assignee_id":"00000000-0000-4000-8000-000000000002","status":"to_verify","evidence_ids":[],"request_key":"question-http"});
        for _ in 0..2 {
            let response=signed(client.post(format!("{origin}/api/cases/{case}/questions")),alice)
                .header("origin","https://client.example").header("x-csrf-token",alice.csrf().expose())
                .header("content-type","application/json").body(question.to_string()).send().await?;
            assert_eq!(response.status(),reqwest::StatusCode::OK);
            let value:Value=serde_json::from_slice(&response.bytes().await?)?;
            assert_eq!(value["revision"],1);
        }
        let command = json!({"query_id":query_id,"request_key":"retained-only-save",
            "row_indices":[0],"label":"Observed event","note":"Approval remains unknown."});
        let url = format!("{origin}/api/cases/{case}/evidence");
        let mut saved = None;
        for _ in 0..2 {
            let response = signed(client.post(&url), alice)
                .header("origin", "https://client.example")
                .header("x-csrf-token", alice.csrf().expose())
                .header("content-type", "application/json").body(command.to_string()).send().await?;
            assert_eq!(response.status(), reqwest::StatusCode::CREATED,
                "saving retained rows still requires native execution configuration");
            let value: Value = serde_json::from_slice(&response.bytes().await?)?;
            if let Some(previous) = &saved { assert_eq!(&value, previous); }
            saved = Some(value);
        }
        let saved = saved.ok_or("saved evidence")?;
        let query = json!({"sql":"SELECT id,owner FROM logs ORDER BY id LIMIT 5",
            "from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"});
        let response = signed(client.post(format!("{origin}/api/cases/{case}/queries")), alice)
            .header("origin", "https://client.example")
            .header("x-csrf-token", alice.csrf().expose())
            .header("content-type", "application/json").body(query.to_string()).send().await?;
        assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "retained policy enabled unconfigured native execution");
        let id = saved["evidence_id"].as_str().ok_or("evidence id")?;
        let url = format!("{origin}/api/cases/{case}/evidence/{id}");
        for (subject, actor, expected) in [
            ("bob", "00000000-0000-4000-8000-000000000005", reqwest::StatusCode::OK),
            ("charlie", "00000000-0000-4000-8000-000000000006", reqwest::StatusCode::FORBIDDEN),
        ] {
            let session = crate::signin(auth, clock, subject).await?;
            let principal = session.identity().principal();
            cases.client.execute("INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES($1::text::uuid,$2,$3,$3)", &[&actor,&principal.issuer,&principal.subject]).await?;
            cases.client.execute("INSERT INTO lookout.membership(team_id,actor_id) VALUES('00000000-0000-4000-8000-000000000003',$1::text::uuid)", &[&actor]).await?;
            assert_eq!(signed(client.get(&recovery_url),&session).send().await?.status(),reqwest::StatusCode::FORBIDDEN,"another analyst cannot recover a private execution");
            let response = signed(client.get(&url), &session).send().await?;
            assert_eq!(response.status(), expected);
            if subject == "bob" {
                let value: Value = serde_json::from_slice(&response.bytes().await?)?;
                assert_eq!(value["rows"], json!([{"id":1,"owner":"alice"}]));
                assert_eq!(value["notes"][0]["body"], "Approval remains unknown.");
                assert_eq!(value["actor"]["id"], "00000000-0000-4000-8000-000000000002");
                assert!(value.get("source").is_none() && value.get("policy").is_none());
                cases.client.execute("UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid", &[&actor]).await?;
                assert_eq!(signed(client.get(&url), &session).send().await?.status(), reqwest::StatusCode::FORBIDDEN);
            }
        }
        // Current field restrictions must still govern recovery of an owned result.
        cases.client.execute("UPDATE lookout.query_execution SET sql='SELECT message FROM logs' WHERE id=$1::text::uuid", &[&query_id]).await?;
        assert_eq!(signed(client.get(&recovery_url),alice).send().await?.status(),reqwest::StatusCode::FORBIDDEN);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    }.await;
    let _ = stop.send(());
    server.await??;
    result
}

fn signed(request: reqwest::RequestBuilder, session: &Session) -> reqwest::RequestBuilder {
    request.header("host", "client.example").header(
        "cookie",
        format!("__Host-lookout_session={}", session.token().expose()),
    )
}
