use super::{connection, fixture};
use lookout_store::{Error, Store};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, error::SqlState};

const TEAM: &str = "00000000-0000-0000-0000-000000000020";
const ANALYST: &str = "00000000-0000-0000-0000-000000000001";
const OUTSIDER: &str = "00000000-0000-0000-0000-000000000002";
const FORMAT: &str = "detectr.finding-publication/1";
const OBSERVED: &str = "2026-11-29T02:15:03.123456789Z";

fn publication_id(kind: &str, pin: &str, candidate: &str) -> String {
    let bytes = serde_json::to_vec(&(FORMAT, kind, pin, candidate)).unwrap();
    format!("{:x}", Sha256::digest(bytes))
}

fn finding() -> Value {
    let receipt = "a".repeat(64);
    let candidate = "c".repeat(64);
    let id = publication_id("finding", &receipt, &candidate);
    json!({"format":FORMAT,"tenant":"acme","kind":"finding","publication_id":id,
        "candidate_id":candidate,"receipt_sha256":receipt,"source_event_id":"endpoint-23",
        "observed_at":OBSERVED,"event":{"@timestamp":OBSERVED,
            "ecspect":{"class":"detection","activity":"alert"},
            "event":{"id":id,"kind":"alert","action":"alert","category":["intrusion_detection"],
                     "dataset":"detectr.matches"},"rule":{"id":"rule.process"}}})
}

fn advice(base: &Value, index: u8) -> Value {
    let result = format!("{index:064x}");
    let id = publication_id("advice", &result, base["candidate_id"].as_str().unwrap());
    json!({"format":FORMAT,"tenant":"acme","kind":"advice","publication_id":id,
        "candidate_id":base["candidate_id"],"receipt_sha256":base["receipt_sha256"],
        "base_publication_id":base["publication_id"],"result_sha256":result,
        "profile_sha256":"d".repeat(64),"model_revision":"model-8",
        "classes":{"review":0.625,"ordinary":0.375}})
}

async fn project(c: &Client, item: &Value) -> Result<(), tokio_postgres::Error> {
    c.query_one(
        "SELECT lookout.project_detectr($1::text,$2::text,$3::text)",
        &[
            &item["tenant"].as_str(),
            &item["publication_id"].as_str(),
            &item.to_string(),
        ],
    )
    .await?;
    Ok(())
}

async fn enrollment(c: &Client) {
    c.batch_execute("INSERT INTO lookout.team (id,name) VALUES
        ('00000000-0000-0000-0000-000000000020','SOC'),
        ('00000000-0000-0000-0000-000000000021','Other');
        INSERT INTO lookout.actor (id,issuer,subject,display_name) VALUES
        ('00000000-0000-0000-0000-000000000001','local','alice','Alice'),
        ('00000000-0000-0000-0000-000000000002','local','bob','Bob');
        INSERT INTO lookout.membership (team_id,actor_id) SELECT t.id,a.id FROM lookout.team t
        JOIN lookout.actor a ON (t.name='SOC' AND a.subject='alice') OR (t.name='Other' AND a.subject='bob');
        INSERT INTO lookout.registry_tenant(tenant,team_id) SELECT 'acme',id FROM lookout.team WHERE name='SOC';").await.unwrap();
}

#[tokio::test]
async fn late_scores_join_the_original_reference_and_case_on_read() {
    let db = fixture().await;
    enrollment(&db).await;
    let peer = connection().await;
    let base = finding();
    let first = advice(&base, 0);
    assert_eq!(
        project(&db, &first).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    let (left, right) = tokio::join!(project(&db, &base), project(&peer, &base));
    left.unwrap();
    right.unwrap();
    let mut reader = Store::new(connection().await);
    let inbox = reader.alerts(ANALYST).await.unwrap();
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    let alert = &inbox[0];
    assert_eq!(alert["team_id"], TEAM);
    assert_eq!(alert["external_id"], base["candidate_id"]);
    assert_eq!(alert["detectr"]["advice"], json!([]));
    let case = reader
        .create_case(
            ANALYST,
            alert["id"].as_str().unwrap(),
            "Evaluate endpoint activity",
        )
        .await
        .unwrap();
    let before = reader.case_overview(ANALYST, &case).await.unwrap();
    for index in 0..6 {
        let child = advice(&base, index);
        let (left, right) = tokio::join!(project(&db, &child), project(&peer, &child));
        left.unwrap();
        right.unwrap();
    }
    // Replaying an older result must not promote it or count it twice.
    project(&db, &first).await.unwrap();
    let after = reader.case_overview(ANALYST, &case).await.unwrap();
    for field in ["id", "status", "revision", "conclusion", "recent_activity"] {
        assert_eq!(after[field], before[field]);
    }
    assert_eq!(after["alert"]["id"], alert["id"]);
    let projection = &after["alert"]["detectr"];
    assert_eq!(projection["advice_has_more"], true);
    assert_eq!(projection["observed_at"], OBSERVED);
    assert_eq!(projection["source_event_id"], "endpoint-23");
    assert_eq!(projection["rule_id"], "rule.process");
    assert_eq!(projection["advice"].as_array().unwrap().len(), 4);
    let recent = &projection["advice"][0];
    for field in [
        "publication_id",
        "result_sha256",
        "profile_sha256",
        "model_revision",
        "classes",
    ] {
        assert_eq!(recent[field], advice(&base, 5)[field]);
    }
    assert_eq!(
        *projection,
        reader.alerts(ANALYST).await.unwrap()[0]["detectr"]
    );
    assert_eq!(reader.alerts(OUTSIDER).await.unwrap(), json!([]));
    assert!(matches!(
        reader.case_overview(OUTSIDER, &case).await,
        Err(Error::Denied)
    ));
}

#[tokio::test]
async fn projection_refuses_unrouted_forged_and_conflicting_deliveries() {
    let db = fixture().await;
    let base = finding();
    assert_eq!(
        project(&db, &base).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    enrollment(&db).await;
    for (path, bad) in [
        ("/event/event/id", json!("e".repeat(64))),
        ("/event/event/kind", json!("event")),
        ("/event/event/category", json!(["process"])),
        ("/event/event/action", json!("observed")),
        ("/event/ecspect/class", json!("process")),
        ("/event/rule/id", json!(12)),
        ("/event/@timestamp", json!("2000-01-01")),
        ("/source_event_id", json!(null)),
    ] {
        let mut changed = base.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert_eq!(
            project(&db, &changed).await.unwrap_err().code(),
            Some(&SqlState::INVALID_PARAMETER_VALUE),
            "{path}"
        );
    }
    project(&db, &base).await.unwrap();
    let child = advice(&base, 0);
    for (path, bad) in [
        ("/classes", json!({"ordinary": 0, "review":1.01})),
        ("/classes", json!({"ordinary": true, "review":1})),
        ("/classes", json!({"ordinary": 1})),
        ("/classes", json!({"ordinary":0.1,"review":0.2})),
        ("/profile_sha256", json!(null)),
        ("/model_revision", json!(" ")),
        ("/publication_id", json!("f".repeat(64))),
        ("/result_sha256", json!("a".repeat(64))),
        ("/base_publication_id", json!("a".repeat(64))),
        ("/receipt_sha256", json!("e".repeat(64))),
        ("/candidate_id", json!("e".repeat(64))),
    ] {
        let mut changed = child.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(project(&db, &changed).await.is_err(), "{path}");
    }
    let mut foreign = child.clone();
    db.batch_execute("INSERT INTO lookout.registry_tenant(tenant,team_id) SELECT 'other',id FROM lookout.team WHERE name='Other'").await.unwrap();
    foreign["tenant"] = json!("other");
    assert_eq!(
        project(&db, &foreign).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    let mut extra = child.clone();
    extra["team_id"] = json!(TEAM);
    assert!(project(&db, &extra).await.is_err());
    project(&db, &child).await.unwrap();
    let mut changed = child.clone();
    changed["classes"]["ordinary"] = json!(0.25);
    assert_eq!(
        project(&db, &changed).await.unwrap_err().code(),
        Some(&SqlState::UNIQUE_VIOLATION)
    );
    let mut changed = base.clone();
    changed["source_event_id"] = json!("another");
    assert_eq!(
        project(&db, &changed).await.unwrap_err().code(),
        Some(&SqlState::UNIQUE_VIOLATION)
    );
    let exact = base.to_string();
    let id = base["publication_id"].as_str().unwrap();
    for (tenant, delivery_id, body, code) in [
        ("acme", id, format!("{exact} "), SqlState::UNIQUE_VIOLATION),
        (
            "other",
            id,
            exact.clone(),
            SqlState::INVALID_PARAMETER_VALUE,
        ),
        (
            "acme",
            "unbound",
            exact.clone(),
            SqlState::INVALID_PARAMETER_VALUE,
        ),
        (
            "acme",
            id,
            exact.replacen('{', "{\"kind\":\"finding\",", 1),
            SqlState::INVALID_PARAMETER_VALUE,
        ),
        (
            "acme",
            id,
            " ".repeat(8193),
            SqlState::INVALID_PARAMETER_VALUE,
        ),
    ] {
        let error = db
            .query_one(
                "SELECT lookout.project_detectr($1,$2,$3)",
                &[&tenant, &delivery_id, &body],
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some(&code));
    }
    db.batch_execute("UPDATE lookout.registry_tenant SET active=false WHERE tenant='acme'")
        .await
        .unwrap();
    assert_eq!(
        project(&db, &base).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    let public_can_execute: bool = db
        .query_one(
            "SELECT EXISTS (
        SELECT 1 FROM pg_proc p,aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) acl
        WHERE p.oid='lookout.project_detectr(text,text,text)'::regprocedure AND acl.grantee=0
        AND acl.privilege_type='EXECUTE')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!public_can_execute);
}

fn observation(base: &Value) -> Value {
    json!({
        "format": "lookout.source-observation/1", "kind": "windows.sysmon.10",
        "tenant": base["tenant"], "publication_id": base["publication_id"],
        "receipt_sha256": base["receipt_sha256"], "source_event_id": base["source_event_id"],
        "observed_at": base["observed_at"], "source_sha256": "3".repeat(64)
    })
}

async fn release(c: &Client, base: &Value, payload: &str) -> Result<(), tokio_postgres::Error> {
    c.query_one(
        "SELECT lookout.project_detectr_observation($1,$2,$3)",
        &[
            &base["tenant"].as_str(),
            &base["publication_id"].as_str(),
            &payload,
        ],
    )
    .await?;
    Ok(())
}

async fn enroll_source(c: &Client) {
    c.batch_execute(
        "INSERT INTO lookout.detectr_observation_publisher(tenant,publisher)
        VALUES ('acme',session_user)",
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn source_release_preserves_finding_and_case_and_replays_the_same_availability() {
    let db = fixture().await;
    enrollment(&db).await;
    let base = finding();
    project(&db, &base).await.unwrap();
    project(&db, &advice(&base, 0)).await.unwrap();
    let mut reader = Store::new(connection().await);
    let inbox = reader.alerts(ANALYST).await.unwrap();
    let case = reader
        .create_case(ANALYST, inbox[0]["id"].as_str().unwrap(), "Review")
        .await
        .unwrap();
    let before = reader.case_overview(ANALYST, &case).await.unwrap();
    assert!(before["alert"]["detectr"]["observation"].is_null());

    let mut doc = observation(&base);
    let native = json!({
        "caller_image": "caller.exe", "target_image": "target.exe", "granted_access": "0x1f0F",
        "event_record_id": "18446744073709551615",
        "analytic_confidence": {"value": "high", "scale": "low/medium/high"}
    });
    for (name, value) in native.as_object().unwrap() {
        doc[name] = value.clone();
    }
    let payload = doc.to_string();
    assert_eq!(
        release(&db, &base, &payload).await.unwrap_err().code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
    );
    enroll_source(&db).await;
    let peer = connection().await;
    let (first, retry) = tokio::join!(
        release(&db, &base, &payload),
        release(&peer, &base, &payload)
    );
    first.unwrap();
    retry.unwrap();
    let mut after = reader.case_overview(ANALYST, &case).await.unwrap();
    let projected = &after["alert"]["detectr"]["observation"];
    let available: String = db
        .query_one(
            "SELECT to_char(available_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
         FROM lookout.detectr_observation WHERE tenant='acme'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let mut expected = native;
    expected["kind"] = doc["kind"].clone();
    expected["source_sha256"] = doc["source_sha256"].clone();
    expected["available_at"] = json!(available);
    assert_eq!(projected, &expected);
    release(&db, &base, &payload).await.unwrap();
    assert_eq!(
        after["alert"]["detectr"],
        reader.alerts(ANALYST).await.unwrap()[0]["detectr"]
    );
    after["alert"]["detectr"]
        .as_object_mut()
        .unwrap()
        .remove("observation");
    assert_eq!(before, after);
    assert_eq!(reader.alerts(OUTSIDER).await.unwrap(), json!([]));
    assert!(matches!(
        reader.case_overview(OUTSIDER, &case).await,
        Err(Error::Denied)
    ));
    db.batch_execute("UPDATE lookout.registry_tenant SET active=false WHERE tenant='acme'")
        .await
        .unwrap();
    assert!(reader.alerts(ANALYST).await.unwrap()[0]["detectr"]["observation"].is_null());
    assert_eq!(
        release(&db, &base, &payload).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
}

#[tokio::test]
async fn source_release_validates_the_exact_occurrence_and_accepts_missing_native_fields() {
    let db = fixture().await;
    enrollment(&db).await;
    enroll_source(&db).await;
    let base = finding();
    let doc = observation(&base);
    let payload = doc.to_string();
    assert_eq!(
        release(&db, &base, &payload).await.unwrap_err().code(),
        Some(&SqlState::FOREIGN_KEY_VIOLATION)
    );
    project(&db, &base).await.unwrap();
    db.batch_execute(
        "INSERT INTO lookout.registry_tenant(tenant,team_id)
        SELECT 'other',id FROM lookout.team WHERE name='Other'",
    )
    .await
    .unwrap();
    let mut foreign = base.clone();
    foreign["tenant"] = json!("other");
    project(&db, &foreign).await.unwrap();
    assert_eq!(
        release(&db, &foreign, &observation(&foreign).to_string())
            .await
            .unwrap_err()
            .code(),
        Some(&SqlState::INSUFFICIENT_PRIVILEGE)
    );
    for malformed in [
        doc.to_string()
            .replacen('{', "{\"kind\":\"windows.sysmon.10\",", 1),
        " ".repeat(4097),
    ] {
        assert_eq!(
            release(&db, &base, &malformed).await.unwrap_err().code(),
            Some(&SqlState::INVALID_PARAMETER_VALUE)
        );
    }
    for (field, value) in [
        ("receipt_sha256", json!("f".repeat(64))),
        ("source_event_id", json!("other-id")),
        ("observed_at", json!("2026-11-29T02:15:03.123456788Z")),
    ] {
        let mut changed = doc.clone();
        changed[field] = value;
        assert_eq!(
            release(&db, &base, &changed.to_string())
                .await
                .unwrap_err()
                .code(),
            Some(&SqlState::FOREIGN_KEY_VIOLATION),
            "{field}"
        );
    }
    for (field, value) in [
        ("tenant", json!("other")),
        ("publication_id", json!("f".repeat(64))),
        ("source_sha256", json!("3".repeat(63))),
        ("kind", json!("zeek.conn")),
        ("available_at", json!(OBSERVED)),
        ("host", json!("other")),
        ("caller_image", Value::Null),
        ("target_image", json!("\r")),
        ("granted_access", json!("1010")),
        ("event_record_id", json!("18446744073709551616")),
        ("event_record_id", json!("01")),
        ("event_record_id", json!("-1")),
        ("event_record_id", json!(42)),
        ("analytic_confidence", json!({"value": "high"})),
    ] {
        let mut changed = doc.clone();
        changed[field] = value;
        assert_eq!(
            release(&db, &base, &changed.to_string())
                .await
                .unwrap_err()
                .code(),
            Some(&SqlState::INVALID_PARAMETER_VALUE),
            "{field}"
        );
    }
    release(&db, &base, &payload).await.unwrap();
    let reader = Store::new(connection().await);
    let inbox = reader.alerts(ANALYST).await.unwrap();
    let projected = inbox[0]["detectr"]["observation"].as_object().unwrap();
    assert_eq!(projected.len(), 3);
    assert_eq!(projected["kind"], doc["kind"]);
    assert_eq!(projected["source_sha256"], doc["source_sha256"]);
    assert!(projected["available_at"].is_string());
    assert_eq!(
        release(&db, &base, &format!("{payload} "))
            .await
            .unwrap_err()
            .code(),
        Some(&SqlState::UNIQUE_VIOLATION)
    );
    let foreign_inbox = reader.alerts(OUTSIDER).await.unwrap();
    assert_eq!(foreign_inbox.as_array().unwrap().len(), 1);
    assert!(foreign_inbox[0]["detectr"]["observation"].is_null());
    let public_execute: bool = db.query_one(
        "SELECT has_function_privilege('public','lookout.project_detectr_observation(text,text,text)','execute')",
        &[]).await.unwrap().get(0);
    assert!(!public_execute);
}

#[tokio::test]
async fn site_reader_requires_immutable_provenance_and_redacts_related_cases() {
    use lookout_store::site_alerts::SiteAlerts;
    let db = fixture().await;
    enrollment(&db).await;
    let mut base = finding();
    base["source_event_id"] = json!("1".repeat(64));
    project(&db, &base).await.unwrap();
    let mut other = base.clone();
    let candidate = "d".repeat(64);
    let id = publication_id(
        "finding",
        base["receipt_sha256"].as_str().unwrap(),
        &candidate,
    );
    other["candidate_id"] = json!(candidate);
    other["publication_id"] = json!(id);
    other["event"]["event"]["id"] = json!(id);
    project(&db, &other).await.unwrap();
    let mut full = Store::new(connection().await);
    let all = full.alerts(ANALYST).await.unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    let visible = all
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["detectr"]["publication_id"] == base["publication_id"])
        .unwrap();
    full.create_case(ANALYST, visible["id"].as_str().unwrap(), "Private case")
        .await
        .unwrap();
    let pin = json!({"publication_id":base["publication_id"],"source_event_id":base["source_event_id"],"receipt_sha256":base["receipt_sha256"]});
    let scope = |pins: Vec<Value>| {
        SiteAlerts::from_profile(
            &serde_json::to_vec(&json!({"tenant":"acme","site":"site-a1","publications":pins}))
                .unwrap(),
        )
    };
    assert!(matches!(
        scope(vec![pin.clone(), pin.clone()]),
        Err(Error::Invalid)
    ));
    let grant = scope(vec![pin.clone()]).unwrap();
    let local_count = "SELECT count(*) FROM lookout.actor WHERE issuer='https://id.example/realms/A' AND subject='new-subject'";
    assert_eq!(
        db.query_one(local_count, &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    let rows = Store::new(connection().await)
        .reviewed_site_alerts(&grant, "acme", "site-a1")
        .await
        .unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["id"], visible["id"]);
    assert_eq!(
        db.query_one(local_count, &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    assert!(matches!(
        Store::new(connection().await)
            .reviewed_site_alerts(&grant, "acme", "site-other")
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        Store::new(connection().await)
            .reviewed_site_alerts(&grant, "other", "site-a1")
            .await,
        Err(Error::Denied)
    ));
    let rows = Store::new(connection().await)
        .site_alerts(ANALYST, "local", "alice", &grant)
        .await
        .unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["id"], visible["id"]);
    assert_eq!(rows[0]["detectr"]["site"], "site-a1");
    assert_eq!(rows[0]["cases"], json!([]));
    assert_eq!(rows[0]["context"], json!({}));
    assert!(rows[0]["detectr"].get("advice").is_none());
    assert_eq!(
        Store::new(connection().await)
            .site_alerts(OUTSIDER, "local", "bob", &grant)
            .await
            .unwrap(),
        json!([])
    );
    assert_eq!(
        Store::new(connection().await)
            .site_alerts(ANALYST, "other-issuer", "alice", &grant)
            .await
            .unwrap(),
        json!([])
    );
    let mut mismatched = pin;
    mismatched["receipt_sha256"] = json!("2".repeat(64));
    assert_eq!(
        Store::new(connection().await)
            .site_alerts(ANALYST, "local", "alice", &scope(vec![mismatched]).unwrap())
            .await
            .unwrap(),
        json!([])
    );
    db.execute(
        "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
        &[&ANALYST],
    )
    .await
    .unwrap();
    assert_eq!(
        Store::new(connection().await)
            .site_alerts(ANALYST, "local", "alice", &grant)
            .await
            .unwrap(),
        json!([])
    );
}
