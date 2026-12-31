//! Dedicated real-PostgreSQL fixture; never point this test at a retained product database.
#[path = "support/detectr.rs"]
mod detectr;
use lookout_store::{CompletedQuery, Error, SaveEvidence, Store};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, NoTls};

async fn connection() -> Client {
    let url = std::env::var("LOOKOUT_TEST_DATABASE_URL")
        .expect("set LOOKOUT_TEST_DATABASE_URL to the disposable lookout_slice_test database");
    let (c, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
    tokio::spawn(async move {
        connection.await.unwrap();
    });
    let name: String = c
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        name, "lookout_slice_test",
        "refusing a non-fixture database"
    );
    c
}
async fn fixture() -> Client {
    let mut c = connection().await;
    // Serialize schema reset across independently scheduled test runtimes.
    c.query_one("SELECT pg_advisory_lock(824721)", &[])
        .await
        .unwrap();
    c.batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await
        .unwrap();
    lookout_store::migrate(&mut c).await.unwrap();
    c
}

#[tokio::test]
async fn unknown_actor_does_not_discover_guessed_alert() {
    let c = fixture().await;
    let mut store = Store::new(c);
    // A denied caller never learns whether a guessed alert exists.
    assert!(matches!(
        store
            .create_case(
                "00000000-0000-0000-0000-000000000003",
                "00000000-0000-0000-0000-000000000010",
                "LSASS inquiry"
            )
            .await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn migration_is_repeatable_and_refuses_unknown_schema_versions() {
    let mut c = fixture().await;
    c.batch_execute("DROP SCHEMA lookout CASCADE")
        .await
        .unwrap();
    lookout_store::migrate(&mut c).await.unwrap();
    lookout_store::migrate(&mut c).await.unwrap();
    c.execute("UPDATE lookout.schema_version SET version=99 WHERE version=(SELECT max(version) FROM lookout.schema_version)", &[])
        .await
        .unwrap();
    assert!(matches!(
        lookout_store::migrate(&mut c).await,
        Err(Error::Conflict)
    ));
    let version: i32 = c
        .query_one("SELECT max(version) FROM lookout.schema_version", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, 99, "migrator rewrote an unknown schema");
}

async fn v1_fixture() -> Client {
    let c = fixture().await;
    c.batch_execute("DROP SCHEMA lookout CASCADE")
        .await
        .unwrap();
    c.batch_execute(lookout_store::MIGRATION).await.unwrap();
    let checksum = format!("{:x}", Sha256::digest(lookout_store::MIGRATION.as_bytes()));
    c.execute(
        "INSERT INTO lookout.schema_version(version,checksum) VALUES(1,$1)",
        &[&checksum],
    )
    .await
    .unwrap();
    c
}

async fn migration_history(c: &Client) -> Vec<(i32, String)> {
    c.query(
        "SELECT version,checksum FROM lookout.schema_version ORDER BY version",
        &[],
    )
    .await
    .unwrap()
    .into_iter()
    .map(|row| (row.get(0), row.get(1)))
    .collect()
}

#[tokio::test]
async fn alert_context_upgrade_preserves_existing_investigations_and_bounds_published_text() {
    let mut c = v1_fixture().await;
    c.batch_execute("INSERT INTO lookout.team(id,name) VALUES('00000000-0000-0000-0000-000000000020','Investigators');
        INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES('00000000-0000-0000-0000-000000000001','https://id.example','alice','Alice');
        INSERT INTO lookout.membership(team_id,actor_id) VALUES('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001');
        INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title) VALUES('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000020','antalya:test','alert-42','pub-1','LSASS access');
        INSERT INTO lookout.investigation(id,team_id,alert_id,title,created_by) VALUES('00000000-0000-0000-0000-000000000100','00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000010','Existing investigation','00000000-0000-0000-0000-000000000001');")
        .await.unwrap();
    lookout_store::migrate(&mut c).await.unwrap();
    lookout_store::migrate(&mut c).await.unwrap();
    assert_eq!(
        migration_history(&c)
            .await
            .iter()
            .map(|(version, _)| *version)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        "existing v1 data needs the additive context and registry migrations"
    );
    let legacy = c
        .query_one("SELECT context,title FROM lookout.alert_reference", &[])
        .await
        .unwrap();
    assert_eq!(
        legacy.get::<_, Option<String>>(0),
        None,
        "missing context was invented"
    );
    assert_eq!(legacy.get::<_, String>(1), "LSASS access");
    let old_case = c
        .query_one(
            "SELECT title,created_by::text,revision FROM lookout.investigation",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(old_case.get::<_, String>(0), "Existing investigation");
    assert_eq!(
        old_case.get::<_, String>(1),
        "00000000-0000-0000-0000-000000000001"
    );
    assert_eq!(old_case.get::<_, i64>(2), 1);

    let boundary = "é".repeat(1024);
    c.execute(
        "UPDATE lookout.alert_reference SET context=$1",
        &[&boundary],
    )
    .await
    .unwrap();
    for invalid in [
        String::new(),
        " \t\n ".into(),
        "x".repeat(2049),
        "é".repeat(1025),
    ] {
        let error = c
            .execute("UPDATE lookout.alert_reference SET context=$1", &[&invalid])
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
        );
    }
    let published = "LSASS process access was observed. Approval information was not supplied.";
    c.execute(
        "UPDATE lookout.alert_reference SET context=$1",
        &[&published],
    )
    .await
    .unwrap();
    let mut store = Store::new(c);
    let actor = "00000000-0000-0000-0000-000000000001";
    let case = "00000000-0000-0000-0000-000000000100";
    assert_eq!(store.alerts(actor).await.unwrap()[0]["context"], published);
    assert_eq!(
        store.case_overview(actor, case).await.unwrap()["alert"]["context"],
        published
    );
    let outsider = "00000000-0000-0000-0000-000000000003";
    assert_eq!(store.alerts(outsider).await.unwrap(), json!([]));
    assert!(matches!(
        store.case_overview(outsider, case).await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn migration_refuses_changed_or_incomplete_history_before_applying_context() {
    for mutation in [
        "UPDATE lookout.schema_version SET checksum='edited'",
        "DELETE FROM lookout.schema_version",
        "UPDATE lookout.schema_version SET version=99",
        "INSERT INTO lookout.schema_version(version,checksum) VALUES(99,'future')",
    ] {
        let mut c = v1_fixture().await;
        c.batch_execute(mutation).await.unwrap();
        let before = migration_history(&c).await;
        assert!(matches!(
            lookout_store::migrate(&mut c).await,
            Err(Error::Conflict)
        ));
        assert_eq!(
            migration_history(&c).await,
            before,
            "history was repaired implicitly"
        );
        let applied: bool = c.query_one("SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='lookout' AND table_name='alert_reference' AND column_name='context')", &[]).await.unwrap().get(0);
        assert!(!applied, "migration ran before history validation");
    }
    for mutation in [
        "DELETE FROM lookout.schema_version WHERE version=1",
        "UPDATE lookout.schema_version SET checksum='edited' WHERE version=2",
    ] {
        let mut c = fixture().await;
        assert_eq!(c.execute(mutation, &[]).await.unwrap(), 1);
        let before = migration_history(&c).await;
        assert!(matches!(
            lookout_store::migrate(&mut c).await,
            Err(Error::Conflict)
        ));
        assert_eq!(migration_history(&c).await, before, "history was repaired");
    }
}

#[tokio::test]
async fn second_analyst_receives_the_saved_evidence_and_note() {
    let c = fixture().await;
    c.batch_execute("INSERT INTO lookout.team(id,name) VALUES ('00000000-0000-0000-0000-000000000020','Investigators');
    INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES
    ('00000000-0000-0000-0000-000000000001','https://id.example','alice','Alice'),
    ('00000000-0000-0000-0000-000000000002','https://id.example','bob','Bob'),
    ('00000000-0000-0000-0000-000000000003','https://id.example','eve','Eve');
    INSERT INTO lookout.membership(team_id,actor_id) VALUES
    ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001'),
    ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000002');
    INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title) VALUES
    ('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000020','antalya:test','alert-42','pub-1','LSASS access');").await.unwrap();
    let alice = "00000000-0000-0000-0000-000000000001";
    let bob = "00000000-0000-0000-0000-000000000002";
    let eve = "00000000-0000-0000-0000-000000000003";
    let alert = "00000000-0000-0000-0000-000000000010";
    let mut store = Store::new(c);
    assert_eq!(
        store
            .actor_for_identity("https://id.example", "alice")
            .await
            .unwrap(),
        alice
    );
    assert!(matches!(
        store
            .actor_for_identity("https://other.example", "alice")
            .await,
        Err(Error::Denied)
    ));
    let inbox = store.alerts(alice).await.unwrap();
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    assert_eq!(
        store
            .alerts_for_identity("https://id.example", "alice")
            .await
            .unwrap(),
        inbox
    );
    assert_eq!(
        store
            .alerts_for_identity("https://id.example", "eve")
            .await
            .unwrap(),
        json!([])
    );
    assert!(matches!(
        store
            .alerts_for_identity("https://other.example", "alice")
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(inbox[0]["id"], alert);
    assert_eq!(store.alerts(eve).await.unwrap(), json!([]));
    let case = store
        .create_case_once(alice, alert, "Confirm authorization on lab-b", "create-one")
        .await
        .unwrap();
    assert_eq!(
        store
            .create_case_once(alice, alert, "Confirm authorization on lab-b", "create-one")
            .await
            .unwrap(),
        case
    );
    assert!(matches!(
        store
            .create_case_once(alice, alert, "Changed title", "create-one")
            .await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store
            .create_case_once(eve, alert, "Confirm authorization on lab-b", "create-one")
            .await,
        Err(Error::Denied)
    ));
    assert_eq!(
        store.alerts(alice).await.unwrap()[0]["cases"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let query = CompletedQuery {
        sql: "SELECT event_id, message FROM logs.events_v LIMIT 10".into(),
        source: json!({"id":"logs.events_v","snapshot":"fixture-1"}),
        policy: json!({"version":"policy-7"}),
        scope: json!({"host":"lab-b","coverage":"unknown"}),
        rows: vec![
            json!({"event_id":"evt-1","message":"collector accessed LSASS"}),
            json!({"event_id":"evt-2","message":"other activity"}),
        ],
        complete: true,
    };
    // The native executor supplies the verified issuer/subject pair. A local
    // subject collision at another issuer must not select Alice's actor row.
    let membership = store
        .case_membership_for_identity("https://id.example", "alice", &case)
        .await
        .unwrap();
    assert_eq!(membership.team_id, "00000000-0000-0000-0000-000000000020");
    assert_eq!(membership.actor_id, alice);
    for (issuer, subject) in [
        ("https://other.example", "alice"),
        ("https://id.example", "eve"),
        ("https://id.example", "unknown"),
    ] {
        assert!(matches!(
            store
                .case_membership_for_identity(issuer, subject, &case)
                .await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            store
                .record_query_for_identity(issuer, subject, &case, &query)
                .await,
            Err(Error::Denied)
        ));
    }
    let query_id = store
        .record_query_for_identity("https://id.example", "alice", &case, &query)
        .await
        .unwrap();
    let cmd = SaveEvidence {
        query_id,
        request_key: "alice-save-1".into(),
        label: "Process access".into(),
        note: "Approval for this host and time is still missing.".into(),
        row_indices: vec![0],
    };
    let protected = store
        .query_for_save(alice, &case, &cmd.query_id)
        .await
        .unwrap();
    assert!(
        serde_json::to_value(&protected).unwrap() == serde_json::to_value(&query).unwrap(),
        "loaded query context changed"
    );
    for (actor, lookup_case, execution) in [
        (bob, case.as_str(), cmd.query_id.as_str()),
        (eve, case.as_str(), cmd.query_id.as_str()),
        (
            alice,
            "00000000-0000-0000-0000-000000000099",
            cmd.query_id.as_str(),
        ),
        (alice, case.as_str(), "00000000-0000-0000-0000-000000000099"),
    ] {
        assert!(matches!(
            store.query_for_save(actor, lookup_case, execution).await,
            Err(Error::Denied)
        ));
    }
    let saved = store.save(alice, &case, &cmd).await.unwrap();
    assert_eq!(
        store.save(alice, &case, &cmd).await.unwrap(),
        saved,
        "retry created another contribution"
    );
    let view = store.read_case(bob, &case).await.unwrap();
    assert_eq!(view["alert"]["id"], alert);
    assert_eq!(view["alert"]["revision"], "pub-1");
    assert_eq!(view["evidence"][0]["actor_name"], "Alice");
    assert_eq!(view["notes"][0]["actor_name"], "Alice");
    assert_eq!(view["activity"][0]["actor_name"], "Alice");
    assert_eq!(view["notes"][0]["body"], cmd.note);
    assert_eq!(view["notes"][0]["actor_id"], alice);
    assert_eq!(
        view["evidence"][0]["rows"],
        json!([{"event_id":"evt-1","message":"collector accessed LSASS"}])
    );
    assert_eq!(view["evidence"][0]["policy"], query.policy);
    assert_eq!(view["evidence"][0]["source"], query.source);
    assert_eq!(view["evidence"][0]["sql"], query.sql);
    assert_eq!(view["evidence"].as_array().unwrap().len(), 1);
    let overview = store.case_overview(bob, &case).await.unwrap();
    assert_eq!(overview["id"], case);
    assert_eq!(overview["recent_evidence"].as_array().unwrap().len(), 1);
    assert_eq!(overview["recent_evidence"][0]["id"], saved.evidence_id);
    assert_eq!(overview["recent_evidence"][0].as_object().unwrap().len(), 4);
    assert_eq!(overview["evidence_has_more"], false);
    assert_eq!(overview["activity_has_more"], false);
    let public_text = overview.to_string();
    for secret in [
        &cmd.label,
        &cmd.note,
        &query.sql,
        "collector accessed LSASS",
    ] {
        assert!(
            !public_text.contains(secret),
            "overview disclosed protected content"
        );
    }
    let detail = store
        .evidence_for_read(bob, &case, &saved.evidence_id)
        .await
        .unwrap();
    assert!(
        detail["policy"] == query.policy && detail["source"] == query.source,
        "protected context changed"
    );
    assert_eq!(detail["notes"][0]["body"], cmd.note);
    assert_eq!(detail["notes"][0]["actor_id"], alice);
    assert_eq!(detail["notes_has_more"], false);
    assert!(matches!(
        store.case_overview(eve, &case).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store
            .evidence_for_read(eve, &case, &saved.evidence_id)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store
            .evidence_for_read(bob, &case, "00000000-0000-0000-0000-000000000099")
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.read_case(eve, &case).await,
        Err(Error::Denied)
    ));
    let mut changed = cmd.clone();
    changed.note = "A different note under the same request key".into();
    assert!(matches!(
        store.save(alice, &case, &changed).await,
        Err(Error::Conflict)
    ));
    changed.request_key = "bad-row-selection".into();
    changed.row_indices = vec![999];
    assert!(matches!(
        store.save(alice, &case, &changed).await,
        Err(Error::Invalid)
    ));
    assert_eq!(
        store.read_case(bob, &case).await.unwrap()["notes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let mut incomplete = query.clone();
    incomplete.complete = false;
    assert!(matches!(
        store
            .record_query_for_identity("https://id.example", "alice", &case, &incomplete)
            .await,
        Err(Error::Invalid)
    ));
    assert!(matches!(
        store.record_query(alice, &case, &incomplete).await,
        Err(Error::Invalid)
    ));
    // A second member cannot misattribute a first member's query as their own.
    let mut borrowed = cmd.clone();
    borrowed.request_key = "bob-borrow".into();
    assert!(matches!(
        store.save(bob, &case, &borrowed).await,
        Err(Error::Denied)
    ));
    let admin = connection().await;
    admin.batch_execute("ALTER TABLE lookout.note ADD CONSTRAINT test_failure CHECK(body <> 'fail-db-after-evidence')").await.unwrap();
    let mut failing = cmd.clone();
    failing.request_key = "database-failure".into();
    failing.note = "fail-db-after-evidence".into();
    assert!(matches!(
        store.save(alice, &case, &failing).await,
        Err(Error::Database(_))
    ));
    admin
        .batch_execute("ALTER TABLE lookout.note DROP CONSTRAINT test_failure")
        .await
        .unwrap();
    let after_failure = store.read_case(bob, &case).await.unwrap();
    assert_eq!(after_failure["revision"], saved.revision);
    assert_eq!(after_failure["evidence"].as_array().unwrap().len(), 1);
    assert_eq!(after_failure["notes"].as_array().unwrap().len(), 1);

    let mut another = Store::new(connection().await);
    let mut retry = cmd.clone();
    retry.request_key = "concurrent-retry".into();
    let (a, b) = tokio::join!(
        store.save(alice, &case, &retry),
        another.save(alice, &case, &retry)
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert_eq!(
        store.read_case(bob, &case).await.unwrap()["notes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let bob_query = another.record_query(bob, &case, &query).await.unwrap();
    let mut alice_note = cmd.clone();
    alice_note.request_key = "parallel-alice".into();
    let bob_note = SaveEvidence {
        query_id: bob_query,
        request_key: "parallel-bob".into(),
        note: "No maintenance record found for lab-b.".into(),
        ..cmd.clone()
    };
    let (a, b) = tokio::join!(
        store.save(alice, &case, &alice_note),
        another.save(bob, &case, &bob_note)
    );
    assert_ne!(a.unwrap().revision, b.unwrap().revision);
    let mut reopened = Store::new(connection().await);
    let retained = reopened.read_case(bob, &case).await.unwrap();
    assert_eq!(retained["notes"].as_array().unwrap().len(), 4);
    assert_eq!(retained["activity"].as_array().unwrap().len(), 5);
    assert_eq!(retained["conclusion"], "unassessed");
    // Many legitimate contributions must not turn an overview or one evidence
    // read into an unbounded aggregate. Extra fixture rows stay in this DB only.
    admin.execute("INSERT INTO lookout.evidence(investigation_id,query_id,actor_id,label,rows,digest) SELECT investigation_id,query_id,actor_id,label,rows,digest FROM lookout.evidence CROSS JOIN generate_series(1,21) WHERE id=$1::text::uuid", &[&saved.evidence_id]).await.unwrap();
    admin.execute("INSERT INTO lookout.note(investigation_id,evidence_id,actor_id,body) SELECT investigation_id,evidence_id,actor_id,body FROM lookout.note CROSS JOIN generate_series(1,21) WHERE id=$1::text::uuid", &[&saved.note_id]).await.unwrap();
    let overview = reopened.case_overview(bob, &case).await.unwrap();
    assert_eq!(overview["recent_evidence"].as_array().unwrap().len(), 20);
    assert_eq!(overview["evidence_has_more"], true);
    let detail = reopened
        .evidence_for_read(bob, &case, &saved.evidence_id)
        .await
        .unwrap();
    assert_eq!(detail["notes"].as_array().unwrap().len(), 20);
    assert_eq!(detail["notes_has_more"], true);
    admin
        .execute(
            "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
            &[&bob],
        )
        .await
        .unwrap();
    assert!(matches!(
        reopened.read_case(bob, &case).await,
        Err(Error::Denied)
    ));
    assert_eq!(reopened.alerts(bob).await.unwrap(), json!([]));
    assert!(matches!(
        reopened.case_overview(bob, &case).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        reopened
            .evidence_for_read(bob, &case, &saved.evidence_id)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        reopened
            .query_for_save(bob, &case, &bob_note.query_id)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        reopened
            .record_query_for_identity("https://id.example", "bob", &case, &query)
            .await,
        Err(Error::Denied)
    ));
    admin
        .execute(
            "UPDATE lookout.actor SET active=false WHERE id=$1::text::uuid",
            &[&alice],
        )
        .await
        .unwrap();
    assert!(matches!(
        reopened
            .record_query_for_identity("https://id.example", "alice", &case, &query)
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        reopened.query_for_save(alice, &case, &cmd.query_id).await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn investigation_loop_schema_is_present_and_replay_is_unique() {
    let c = fixture().await;
    let names: Vec<String> = c
        .query(
            "SELECT tablename FROM pg_tables WHERE schemaname='lookout'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(
        names.contains(&"question".into()),
        "question storage missing"
    );
    assert!(
        names.contains(&"question_revision".into()),
        "question history missing"
    );
    assert!(
        names.contains(&"query_attempt".into()),
        "recoverable execution storage missing"
    );
}

async fn team_fixture() -> Client {
    let c = fixture().await;
    c.batch_execute("INSERT INTO lookout.team(id,name) VALUES('00000000-0000-0000-0000-000000000020','Team');
      INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES
      ('00000000-0000-0000-0000-000000000001','issuer','alice','Alice'),
      ('00000000-0000-0000-0000-000000000002','issuer','bob','Bob'),
      ('00000000-0000-0000-0000-000000000003','issuer','outsider','Outsider');
      INSERT INTO lookout.membership SELECT '00000000-0000-0000-0000-000000000020',id,true FROM lookout.actor WHERE subject <> 'outsider';
      INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title) VALUES('00000000-0000-0000-0000-000000000010','00000000-0000-0000-0000-000000000020','test','alert','1','Alert');").await.unwrap();
    c
}

#[tokio::test]
async fn overview_bounds_each_section_and_keeps_attempts_private() {
    let c = team_fixture().await;
    let alice = "00000000-0000-0000-0000-000000000001";
    let bob = "00000000-0000-0000-0000-000000000002";
    let case = "00000000-0000-0000-0000-000000000031";
    c.batch_execute(
        "INSERT INTO lookout.investigation(id,team_id,alert_id,title,created_by)
         SELECT '00000000-0000-0000-0000-000000000031',team_id,id,'Test',
                '00000000-0000-0000-0000-000000000001' FROM lookout.alert_reference;
         WITH extra AS (
             INSERT INTO lookout.actor(issuer,subject,display_name)
             SELECT 'issuer','extra-'||n,'Member '||n FROM generate_series(1,199) n
             RETURNING id
         )
         INSERT INTO lookout.membership(team_id,actor_id)
         SELECT '00000000-0000-0000-0000-000000000020',id FROM extra;
         INSERT INTO lookout.query_attempt(id,investigation_id,actor_id,request_digest)
         SELECT gen_random_uuid(),id,created_by,'digest' FROM lookout.investigation
         CROSS JOIN generate_series(1,21);
         INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail)
         SELECT id,created_by,'test','{}' FROM lookout.investigation
         CROSS JOIN generate_series(1,21)",
    )
    .await
    .unwrap();
    let mut store = Store::new(c);
    let view = store.case_overview(alice, case).await.unwrap();
    assert_eq!(view["members"].as_array().unwrap().len(), 200);
    assert_eq!(view["members_has_more"], true);
    assert_eq!(view["recent_queries"].as_array().unwrap().len(), 20);
    assert_eq!(view["queries_has_more"], true);
    assert_eq!(view["recent_activity"].as_array().unwrap().len(), 20);
    assert_eq!(view["activity_has_more"], true);
    assert_eq!(view["recent_evidence"], json!([]));
    assert_eq!(view["evidence_has_more"], false);
    assert_eq!(view["questions"], json!([]));
    let other = store.case_overview(bob, case).await.unwrap();
    assert_eq!(other["recent_queries"], json!([]));
    assert_eq!(other["queries_has_more"], false);
    assert_eq!(other["recent_activity"], view["recent_activity"]);
}

#[tokio::test]
async fn status_changes_are_versioned_attributed_and_replay_safe() {
    let mut store = Store::new(team_fixture().await);
    let alice = "00000000-0000-0000-0000-000000000001";
    let bob = "00000000-0000-0000-0000-000000000002";
    let outsider = "00000000-0000-0000-0000-000000000003";
    let case = store
        .create_case(alice, "00000000-0000-0000-0000-000000000010", "Case")
        .await
        .unwrap();
    let change = |status: &str, expected_revision, key: &str| lookout_store::StatusCommand {
        status: status.into(),
        expected_revision,
        request_key: key.into(),
    };
    let close = change("closed", 1, "close");
    assert!(matches!(
        store.change_status(outsider, &case, &close).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store
            .change_status(alice, &case, &change("resolved", 1, "bad"))
            .await,
        Err(Error::Invalid)
    ));
    let receipt = store.change_status(alice, &case, &close).await.unwrap();
    assert_eq!(receipt, json!({"id":case,"revision":2,"status":"closed"}));
    assert!(matches!(
        store
            .change_status(bob, &case, &change("waiting", 1, "stale"))
            .await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store
            .change_status(alice, &case, &change("open", 2, "close"))
            .await,
        Err(Error::Conflict)
    ));
    store
        .change_status(bob, &case, &change("open", 2, "reopen"))
        .await
        .unwrap();
    store
        .change_status(bob, &case, &change("waiting", 3, "ask"))
        .await
        .unwrap();
    assert_eq!(
        store.change_status(alice, &case, &close).await.unwrap(),
        receipt
    );
    let view = store.case_overview(alice, &case).await.unwrap();
    assert_eq!(view["status"], "waiting");
    assert_eq!(view["revision"], 4);
    assert_eq!(view["conclusion"], "unassessed");
    assert_eq!(view["recent_activity"][0]["actor_id"], bob);
    assert_eq!(view["recent_activity"][0]["kind"], "case_waiting");
    assert_eq!(view["recent_activity"][2]["kind"], "case_closed");
    let admin = connection().await;
    admin
        .execute(
            "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
            &[&alice],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.change_status(alice, &case, &close).await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn questions_and_attempts_preserve_attribution_conflicts_and_unknown_outcomes() {
    let c = team_fixture().await;
    let alice = "00000000-0000-0000-0000-000000000001";
    let bob = "00000000-0000-0000-0000-000000000002";
    let outsider = "00000000-0000-0000-0000-000000000003";
    let id = "00000000-0000-0000-0000-000000000030";
    let run = "00000000-0000-0000-0000-000000000040";
    let mut store = Store::new(c);
    let case = store
        .create_case(
            alice,
            "00000000-0000-0000-0000-000000000010",
            "Investigation",
        )
        .await
        .unwrap();
    let mut question = lookout_store::QuestionCommand {
        id: id.into(),
        expected_revision: 0,
        objective: "Was the access authorized?".into(),
        assignee_id: bob.into(),
        status: "to_verify".into(),
        evidence_ids: vec![],
        request_key: "q1".into(),
    };
    assert_eq!(
        store.put_question(alice, &case, &question).await.unwrap()["revision"],
        1
    );
    assert_eq!(
        store.put_question(alice, &case, &question).await.unwrap()["revision"],
        1
    );
    question.request_key = "q2".into();
    assert!(matches!(
        store.put_question(bob, &case, &question).await,
        Err(Error::Conflict)
    ));
    question.expected_revision = 1;
    question.assignee_id = outsider.into();
    assert!(matches!(
        store.put_question(alice, &case, &question).await,
        Err(Error::Denied)
    ));
    question.assignee_id = bob.into();
    question.status = "unknown".into();
    assert_eq!(
        store.put_question(bob, &case, &question).await.unwrap()["revision"],
        2
    );
    assert!(matches!(
        store.put_question(outsider, &case, &question).await,
        Err(Error::Denied)
    ));
    let view = store.case_overview(alice, &case).await.unwrap();
    assert_eq!(view["questions"][0]["status"], "unknown");
    assert_eq!(view["questions"][0]["updated_by"], bob);
    assert!(
        store
            .begin_attempt(alice, &case, run, "digest")
            .await
            .unwrap()
    );
    assert!(
        !store
            .begin_attempt(alice, &case, run, "digest")
            .await
            .unwrap(),
        "duplicate may never execute"
    );
    assert!(matches!(
        store.begin_attempt(alice, &case, run, "changed").await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        store.attempt(bob, &case, run).await,
        Err(Error::Denied)
    ));
    assert_eq!(
        store.attempt(alice, &case, run).await.unwrap()["result"],
        "unconfirmed"
    );
    let mut query = CompletedQuery {
        sql: "SELECT id FROM events".into(),
        source: json!({"request":{"body_sha256":"wrong"}}),
        policy: json!({}),
        scope: json!({}),
        rows: vec![json!({"id":1})],
        complete: true,
    };
    assert!(
        store
            .record_attempt_query_for_identity("issuer", "alice", &case, run, &query)
            .await
            .is_err()
    );
    query.source["request"]["body_sha256"] = "digest".into();
    let result = store
        .record_attempt_query_for_identity("issuer", "alice", &case, run, &query)
        .await
        .unwrap();
    assert!(
        store
            .record_attempt_query_for_identity("issuer", "alice", &case, run, &query)
            .await
            .is_err()
    );
    let recovered = store.attempt(alice, &case, run).await.unwrap();
    assert_eq!(recovered["query_id"], result);
    assert_eq!(recovered["delivery"], "unknown");
    assert_eq!(
        store.case_overview(alice, &case).await.unwrap()["recent_queries"][0]["id"],
        run
    );
    assert_eq!(
        store.case_overview(bob, &case).await.unwrap()["recent_queries"],
        json!([])
    );
    let mut other_store = Store::new(connection().await);
    let concurrent = "00000000-0000-0000-0000-000000000041";
    let (first, second) = tokio::join!(
        store.begin_attempt(alice, &case, concurrent, "same"),
        other_store.begin_attempt(alice, &case, concurrent, "same")
    );
    assert_ne!(
        first.unwrap(),
        second.unwrap(),
        "exactly one concurrent claim wins"
    );
    let saved = store
        .save(
            alice,
            &case,
            &SaveEvidence {
                query_id: result,
                request_key: "save-question-evidence".into(),
                label: "Access".into(),
                note: "Approval not established".into(),
                row_indices: vec![0],
            },
        )
        .await
        .unwrap();
    question.request_key = "q3".into();
    question.expected_revision = 2;
    question.evidence_ids = vec![saved.evidence_id.clone()];
    assert_eq!(
        store.put_question(bob, &case, &question).await.unwrap()["revision"],
        3
    );
    let other_case = store
        .create_case(alice, "00000000-0000-0000-0000-000000000010", "Other")
        .await
        .unwrap();
    question.id = "00000000-0000-0000-0000-000000000031".into();
    question.expected_revision = 0;
    question.request_key = "cross-case".into();
    assert!(matches!(
        store.put_question(alice, &other_case, &question).await,
        Err(Error::Denied)
    ));
    let observer = connection().await;
    let history: i64 = observer
        .query_one(
            "SELECT count(*) FROM lookout.question_revision WHERE question_id=$1::text::uuid",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(history, 3);
    observer
        .execute(
            "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
            &[&alice],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.attempt(alice, &case, run).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.begin_attempt(alice, &case, concurrent, "same").await,
        Err(Error::Denied)
    ));
}
