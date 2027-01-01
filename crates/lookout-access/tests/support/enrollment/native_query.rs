//! Actual signed-in query against the separately qualified live native source.
use super::lab;
use crate::{Clock, Result, native};
use lo_control::{
    journal::{Authority, ManagedJournal},
    participants::Cohort,
};
use lo_pdp_sdk::{CompilerMapping, ManagedCompiler};
use lookout_access::{EnrolledLease, Host, SessionGrant};
use lookout_auth::Session;
use lookout_native::native_clickhouse::ClickHouseParticipant;
use lookout_policy_fields::FieldDefinition;
use serde_json::json;
use std::sync::Arc;

#[path = "cold_query.rs"]
mod cold_query;

pub(super) const COLD_BODY: &str = r#"{"sql":"SELECT event_id,owner FROM logs ORDER BY event_id","from":"2026-10-09T10:00:00.123456Z","to":"2026-10-09T10:00:00.123457Z"}"#;

pub(crate) fn cold() -> bool {
    std::env::var("LOOKOUT_NATIVE_PROFILE").as_deref() == Ok("pg_clickhouse_iceberg")
}

pub fn fields() -> FieldDefinition {
    let host = std::env::var("LOOKOUT_HUNT_HOST").as_deref() == Ok("1");
    let destination = std::env::var("LOOKOUT_HUNT_RANK_DESTINATION_IP").as_deref() == Ok("1");
    let rule = if destination {
        r#"permit(principal,action,resource) when {principal.subject == "alice" || principal.subject == "charlie" || (principal.subject == "bob" && resource.name != "dst_ip")};"#
    } else if host {
        r#"permit(principal,action,resource) when {principal.subject == "alice" || principal.subject == "charlie" || (principal.subject == "bob" && resource.name != "host_name")};"#
    } else if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        "permit(principal,action,resource) when {resource.classification == \"public\" || principal.subject == \"alice\" || principal.subject == \"charlie\"};"
    } else {
        "permit(principal,action,resource) when {resource.classification == \"public\"};"
    };
    let mut columns = json!({"id":"public","owner":"public","src_ip":"public","message":"sensitive","host_group":"public","tier":"public","ts":"public"});
    if cold() {
        columns.as_object_mut().unwrap().remove("id");
        columns["event_id"] = json!("public");
    }
    if destination {
        columns["dst_ip"] = json!("sensitive");
    }
    if host {
        columns["host_id"] = json!("sensitive");
        columns["host_name"] = json!("sensitive");
    }
    serde_json::from_value(json!({
        "source":rule,
        "schema":{
            "":{"actions":{},"entityTypes":{"User":{"shape":{"type":"Record","attributes":{"issuer":{"type":"String"},"subject":{"type":"String"}}}}}},
            "SOC":{"entityTypes":{"Field":{"shape":{"type":"Record","attributes":{"name":{"type":"String"},"classification":{"type":"String"}}}}},
                "actions":{"ReadField":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["Field"],"context":{"type":"Record","attributes":{}}}}}}
        },
        "columns":columns
    })).unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn admitted(
    host: &Arc<Host>,
    alice: &Session,
    grant: &mut SessionGrant,
    compiler: &ManagedCompiler,
    mapping: &CompilerMapping,
    parent: Arc<lo_control::journal::EnrolledObservation<'static>>,
    body: &[u8],
) -> Result<Arc<EnrolledLease>> {
    let mut lease = host
        .admit(
            alice,
            grant,
            "POST",
            "/api/cases/00000000-0000-4000-8000-000000000001/queries",
            body.to_vec(),
        )
        .await?;
    lease.bind_data_policy(compiler, mapping).await?;
    Ok(Arc::new(lease.enroll(parent)?))
}

// Each group gets a separately signed release for the exact next journal
// revision. It never extends or replaces an existing request's owner.
pub(super) async fn enroll_current(
    lab: &lab::Lab,
    selected: &Arc<lo_gnap_as::policy_management::DeploymentPolicy>,
    journal: &mut ManagedJournal,
) -> Result<Arc<lo_control::journal::EnrolledObservation<'static>>> {
    let revision = journal.revision()?;
    let operation = lab
        .operations
        .iter()
        .find(|operation| operation.control_revision() == Some(("release-fixture", revision)))
        .ok_or_else(|| {
            format!("No explicitly authorized enrollment for journal revision {revision}")
        })?;
    let token = lab.issue(operation).await;
    let proof_started = std::time::Instant::now();
    let endpoint = operation.endpoint();
    let token = Some(token.value.expose());
    let body = operation.body().to_vec();
    let proof = if cold() {
        // The server's PinnedClient signs its independently approved source
        // release for 300 seconds. Analyst query.execute proofs stay at 30.
        lab.proof_with_lifetime("POST", &endpoint, token, body, 300)
            .await
    } else {
        lab.proof("POST", &endpoint, token, body).await
    };
    eprintln!(
        "native query: controller proof prepared in {:?}",
        proof_started.elapsed()
    );
    let enrollment_started = std::time::Instant::now();
    let parent = lookout_native::control_plan::enroll(
        operation.clone(),
        journal,
        Authority {
            server: &lab.server,
            proof: &proof,
            clock: lab.clock.as_ref(),
            selected,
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
    eprintln!(
        "native query: enrollment took {:?}, parent budget {}s",
        enrollment_started.elapsed(),
        parent
            .not_after()
            .saturating_sub(lo_gnap_db::StoreClock::now(lab.clock.as_ref())?)
    );
    Ok(parent)
}

#[allow(clippy::too_many_arguments)]
pub async fn check(
    host: &Arc<Host>,
    clock: &Arc<Clock>,
    alice: &Session,
    compiler: &ManagedCompiler,
    mapping: &CompilerMapping,
    material: Arc<native::Fixture>,
    source: Arc<ClickHouseParticipant>,
) -> Result<()> {
    eprintln!("native query: preparing enrolled cohort");
    let required = source.requirement("remote");
    let target = source.query_target();
    let cohort = Arc::new(Cohort::new(vec![(required.clone(), source)])?);
    let lab = lab::Lab::enrolled_at(cohort, material, clock.clone(), &[0, 1, 2]).await;
    let manager = lab::manager(&lab).await;
    let revision = lab::publish(&lab, &manager, 0, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 0, Some(&revision), lab.base).await;
    let adopted = lab::publish(&lab, &manager, 1, "permit(principal,action,resource);").await;
    lab::select_at(&manager, 1, Some(&adopted), lab.base).await;
    let selected = Arc::new(manager.prepare_active("controller-a").await?);
    // Actual enforcing provider adoption must equal the selected immutable
    // artifact, including its digest; semantic equivalence is insufficient.
    lab.policy.replace(
        lo_gnap_policy::PolicySnapshot::from_document(selected.control_document()?)?,
        lo_gnap_db::StoreClock::now(lab.clock.as_ref())?,
    )?;
    let directory = std::env::temp_dir().join(format!("native-query-{}", std::process::id()));
    assert!(directory.starts_with("/tmp/lookout/"));
    std::fs::create_dir(&directory)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let mut journal = ManagedJournal::provision(&directory, "release-fixture")?;
    let cases = case_fixture(alice).await?;
    let case_database = lookout_executor::CaseDatabase::loopback(
        std::env::var("LOOKOUT_TEST_DATABASE_URL")?.parse()?,
    )?;
    // Trusted plan/capability preparation belongs to startup. In particular,
    // hash this executable before minting any short-lived controller proof.
    // Enrollment still independently constructs and checks the exact plan.
    let preflight_started = std::time::Instant::now();
    for operation in &lab.operations {
        lookout_native::control_plan::release(operation.clone())?;
    }
    eprintln!(
        "native query: controller plan preflight took {:?}",
        preflight_started.elapsed()
    );
    // Provisioning and the earlier grant tests consume wall-clock time. This
    // new query obtains its own grant before admission, like the later groups;
    // no already-admitted request receives an extended or replacement owner.
    let mut initial_grant = crate::next_grant(host, alice).await?;
    let grant = &mut initial_grant;
    let parent = enroll_current(&lab, &selected, &mut journal).await?;
    eprintln!("native query: native cohort enrolled");
    let config: tokio_postgres::Config =
        std::env::var("LOOKOUT_NATIVE_TEST_DATABASE_URL")?.parse()?;
    let mapping_copy = || CompilerMapping::from_host_document(mapping.host_document());
    let executor = lookout_executor::Executor::local(
        config.clone(),
        "team_dmz",
        target.clone(),
        mapping_copy()?,
        fields(),
    )?;
    if cold() {
        let body = COLD_BODY.as_bytes();
        let lease = admitted(host, alice, grant, compiler, mapping, parent, body).await?;
        cold_query::check(&executor, lease, body, &directory, &config, &target).await?;
        return Ok(());
    }
    let body = br#"{"sql":"SELECT id,owner FROM logs ORDER BY id LIMIT 5","from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}"#;
    let lease = admitted(host, alice, grant, compiler, mapping, parent.clone(), body).await?;
    eprintln!(
        "native query: analyst lease enrolled, original budget {:?}",
        lease
            .work_deadline()
            .saturating_duration_since(tokio::time::Instant::now())
    );
    let query_started = std::time::Instant::now();
    let result = executor
        .execute(lease.clone(), body)
        .await
        .map_err(|error| {
            format!(
                "first query after {:?}, remaining {:?}: {error}",
                query_started.elapsed(),
                lease
                    .work_deadline()
                    .saturating_duration_since(tokio::time::Instant::now())
            )
        })?;
    eprintln!(
        "native query: execution completed in {:?}, original budget remaining {:?}",
        query_started.elapsed(),
        lease
            .work_deadline()
            .saturating_duration_since(tokio::time::Instant::now())
    );
    assert_eq!(
        result.rows(),
        vec![
            json!({"id":1,"owner":"alice"}),
            json!({"id":4,"owner":"alice"}),
            json!({"id":5,"owner":"alice"})
        ]
    );
    assert_eq!(
        result.receipt()["native_target"]["target"],
        serde_json::to_value(&required.target)?
    );
    assert_eq!(result.receipt()["request"]["owner"]["subject"], "alice");
    assert_eq!(result.receipt()["completion"], "complete");
    let retention_started = std::time::Instant::now();
    let retained = result.retain(&case_database).await.map_err(|error| {
        format!(
            "retention after {:?}, remaining {:?}: {error}",
            retention_started.elapsed(),
            lease
                .work_deadline()
                .saturating_duration_since(tokio::time::Instant::now())
        )
    })?;
    eprintln!(
        "native query: retention completed in {:?}, original budget remaining {:?}",
        retention_started.elapsed(),
        lease
            .work_deadline()
            .saturating_duration_since(tokio::time::Instant::now())
    );
    let result = retained.result();
    let stored = cases.client.query_one(
        "SELECT q.actor_id::text,q.investigation_id::text,q.rows,q.source,q.policy,q.scope,q.completion \
         FROM lookout.query_execution q WHERE q.id=$1::text::uuid", &[&retained.id()]
    ).await?;
    assert_eq!(
        stored.get::<_, String>(0),
        "00000000-0000-4000-8000-000000000002"
    );
    assert_eq!(
        stored.get::<_, String>(1),
        "00000000-0000-4000-8000-000000000001"
    );
    assert_eq!(stored.get::<_, serde_json::Value>(2), json!(result.rows()));
    assert!(
        &stored.get::<_, serde_json::Value>(3) == result.receipt(),
        "Stored protected source receipt changed"
    );
    assert!(
        stored.get::<_, serde_json::Value>(4)["inputs"] == result.receipt()["policy_inputs"],
        "Stored protected policy inputs changed"
    );
    assert_eq!(
        stored.get::<_, serde_json::Value>(5)["from"],
        "2026-11-27T10:00:00Z"
    );
    assert_eq!(stored.get::<_, String>(6), "confirmed");
    // Public publish checks the borrowed guard immediately before this
    // synchronous callback. Rechecking here duplicated the full native scan
    // without staging or publishing any intervening bytes.
    lease.publish(|_| Ok(())).await?;
    std::fs::write(
        directory.join("native-query-receipt.json"),
        serde_json::to_vec_pretty(result.receipt())?,
    )?;
    eprintln!("native query: completed result and receipt verified");
    let original_deadline = lease.work_deadline();
    let mut fresh_grant = crate::next_grant(host, alice).await?;
    let parent = enroll_current(&lab, &selected, &mut journal).await?;
    let grant = &mut fresh_grant;
    assert_eq!(
        lease.work_deadline(),
        original_deadline,
        "new enrollment renewed the old query"
    );
    let changed = admitted(host, alice, grant, compiler, mapping, parent.clone(), body).await?;
    assert!(executor.execute(changed.clone(), br#"{"sql":"SELECT message FROM logs","from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}"#).await.is_err(), "changed request body executed");
    assert!(changed.is_closed());
    eprintln!("native query: altered body refused");
    let sensitive = br#"{"sql":"SELECT message FROM logs LIMIT 5","from":"2026-11-27T10:00:00Z","to":"2026-11-27T10:01:00Z"}"#;
    let forbidden = admitted(
        host,
        alice,
        grant,
        compiler,
        mapping,
        parent.clone(),
        sensitive,
    )
    .await?;
    assert!(
        executor
            .execute(forbidden.clone(), sensitive)
            .await
            .is_err(),
        "protected field was returned"
    );
    assert!(forbidden.is_closed());
    eprintln!("native query: forbidden field refused");
    let cancelled = admitted(host, alice, grant, compiler, mapping, parent.clone(), body).await?;
    drop(executor.execute(cancelled.clone(), body));
    assert!(
        cancelled.is_closed(),
        "unpolled executor cancellation reopened request"
    );
    assert!(!parent.is_closed());
    eprintln!("native query: unpolled cancellation isolated");
    let wrong =
        lookout_executor::Executor::local(config, "team_core", target, mapping_copy()?, fields())?;
    let wrong_lease = admitted(host, alice, grant, compiler, mapping, parent.clone(), body).await?;
    let error = wrong
        .execute(wrong_lease.clone(), body)
        .await
        .err()
        .ok_or("wrong native mapping accepted")?;
    assert!(
        error
            .to_string()
            .contains("Original PostgreSQL service or role changed"),
        "unexpected route refusal: {error}"
    );
    assert!(wrong_lease.is_closed());
    eprintln!("native query: wrong role refused");
    assert!(
        !parent.is_closed(),
        "request refusal closed the shared parent"
    );
    let mut final_grant = crate::next_grant(host, alice).await?;
    let parent = enroll_current(&lab, &selected, &mut journal).await?;
    let survivor = admitted(
        host,
        alice,
        &mut final_grant,
        compiler,
        mapping,
        parent,
        body,
    )
    .await?;
    eprintln!(
        "native query: survivor original budget {:?}",
        survivor
            .work_deadline()
            .saturating_duration_since(tokio::time::Instant::now())
    );
    let survivor_started = std::time::Instant::now();
    let recovered = executor
        .execute(survivor.clone(), body)
        .await
        .map_err(|error| format!("survivor after {:?}: {error}", survivor_started.elapsed()))?;
    assert_eq!(recovered.rows().len(), 3);
    drop(recovered.retain(&case_database));
    assert!(
        survivor.is_closed(),
        "unpolled retention abandoned a live request"
    );
    let count: i64 = cases
        .client
        .query_one("SELECT count(*) FROM lookout.query_execution", &[])
        .await?
        .get(0);
    assert_eq!(count, 1, "cancelled retention wrote a second result");
    eprintln!("Native enrolled query receipt: {}", directory.display());
    Ok(())
}

pub(super) struct CaseFixture {
    pub(super) client: tokio_postgres::Client,
    driver: tokio::task::JoinHandle<()>,
}
impl Drop for CaseFixture {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
pub(super) async fn case_fixture(alice: &Session) -> Result<CaseFixture> {
    let url = std::env::var("LOOKOUT_TEST_DATABASE_URL")?;
    let (mut client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let name: String = client
        .query_one("SELECT current_database()", &[])
        .await?
        .get(0);
    assert_eq!(name, "lookout_slice_test", "refusing non-fixture database");
    client
        .query_one("SELECT pg_advisory_lock(824721)", &[])
        .await?;
    client
        .batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await?;
    lookout_store::migrate(&mut client).await?;
    let owner = alice.identity().principal();
    client
        .execute(
            "INSERT INTO lookout.actor(id,issuer,subject,display_name) \
         VALUES('00000000-0000-4000-8000-000000000002',$1,$2,'Alice')",
            &[&owner.issuer, &owner.subject],
        )
        .await?;
    client.batch_execute(
        "INSERT INTO lookout.team(id,name) VALUES('00000000-0000-4000-8000-000000000003','Investigators');
         INSERT INTO lookout.membership(team_id,actor_id) VALUES('00000000-0000-4000-8000-000000000003','00000000-0000-4000-8000-000000000002');
         INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title,context) VALUES('00000000-0000-4000-8000-000000000004','00000000-0000-4000-8000-000000000003','antalya:test','native-alert','pub-1','Native investigation','LSASS process access was observed. Approval information was not supplied.');
         INSERT INTO lookout.investigation(id,team_id,alert_id,title,created_by) VALUES('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000003','00000000-0000-4000-8000-000000000004','Native query','00000000-0000-4000-8000-000000000002');"
    ).await?;
    Ok(CaseFixture { client, driver })
}
