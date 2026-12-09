//! Registry integration tests use a dedicated disposable PostgreSQL database.
use lookout_store::{
    Store,
    registry::{Decision, ExceptionDecision, ExceptionRevision, RegistryError, Scope, Snapshot},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_postgres::{Client, NoTls};

#[derive(Debug)]
enum FixtureError {
    Environment(std::env::VarError),
    Database(tokio_postgres::Error),
    Migration(lookout_store::Error),
    Registry(RegistryError),
    Json(serde_json::Error),
    WrongDatabase,
    MissingRecord,
}

impl std::fmt::Display for FixtureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Registry PostgreSQL fixture failed")
    }
}

impl std::error::Error for FixtureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Migration(error) => Some(error),
            Self::Environment(error) => Some(error),
            Self::Registry(error) => Some(error),
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

impl From<tokio_postgres::Error> for FixtureError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}

impl From<lookout_store::Error> for FixtureError {
    fn from(error: lookout_store::Error) -> Self {
        Self::Migration(error)
    }
}

impl From<RegistryError> for FixtureError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

impl From<serde_json::Error> for FixtureError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

async fn connection() -> Result<Client, FixtureError> {
    let url = std::env::var("LOOKOUT_TEST_DATABASE_URL").map_err(FixtureError::Environment)?;
    let (client, connection) = tokio_postgres::connect(&url, NoTls).await?;
    tokio::spawn(connection);
    let name: String = client
        .query_one("SELECT current_database()", &[])
        .await?
        .try_get(0)?;
    if name != "lookout_slice_test" {
        return Err(FixtureError::WrongDatabase);
    }
    Ok(client)
}

async fn fixture() -> Result<Client, FixtureError> {
    let client = connection().await?;
    client
        .query_one("SELECT pg_advisory_lock(824721)", &[])
        .await?;
    client
        .batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await?;
    Ok(client)
}

#[tokio::test]
async fn v2_upgrades_to_registry_workflow_and_unknown_migration_is_refused()
-> Result<(), FixtureError> {
    let mut client = fixture().await?;
    for (version, sql) in [
        (1_i32, lookout_store::MIGRATION),
        (2, include_str!("../migrations/0002_alert_context.sql")),
    ] {
        client.batch_execute(sql).await?;
        let checksum = format!("{:x}", Sha256::digest(sql));
        client
            .execute(
                "INSERT INTO lookout.schema_version(version,checksum) VALUES($1,$2)",
                &[&version, &checksum],
            )
            .await?;
    }
    client
        .execute(
            "INSERT INTO lookout.team(name) VALUES('Existing team')",
            &[],
        )
        .await?;
    lookout_store::migrate(&mut client).await?;
    let version: i32 = client
        .query_one("SELECT max(version) FROM lookout.schema_version", &[])
        .await?
        .try_get(0)?;
    assert_eq!(version, 10);
    let teams: i64 = client
        .query_one(
            "SELECT count(*) FROM lookout.team WHERE name='Existing team'",
            &[],
        )
        .await?
        .try_get(0)?;
    assert_eq!(teams, 1);
    client
        .execute(
            "INSERT INTO lookout.schema_version(version,checksum) VALUES(99,'unknown')",
            &[],
        )
        .await?;
    assert!(matches!(
        lookout_store::migrate(&mut client).await,
        Err(lookout_store::Error::Conflict)
    ));
    Ok(())
}

const ALICE: &str = "00000000-0000-0000-0000-000000000001";
const BOB: &str = "00000000-0000-0000-0000-000000000002";
const EXTERNAL: &str = "00000000-0000-0000-0000-000000000003";
const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

async fn registry_fixture() -> Result<(Client, Store), FixtureError> {
    let mut admin = fixture().await?;
    lookout_store::migrate(&mut admin).await?;
    admin.batch_execute(
        "INSERT INTO lookout.team(id,name) VALUES
            ('00000000-0000-0000-0000-000000000020','Owner'),
            ('00000000-0000-0000-0000-000000000021','Other');
         INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES
            ('00000000-0000-0000-0000-000000000001','https://issuer.example','alice','Alice'),
            ('00000000-0000-0000-0000-000000000002','https://issuer.example','bob','Bob'),
            ('00000000-0000-0000-0000-000000000003','https://issuer.example','external','External');
         INSERT INTO lookout.membership(team_id,actor_id) VALUES
            ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001'),
            ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000002'),
            ('00000000-0000-0000-0000-000000000021','00000000-0000-0000-0000-000000000003');
         INSERT INTO lookout.registry_tenant(tenant,team_id) VALUES
            ('tenant-a','00000000-0000-0000-0000-000000000020'),
            ('tenant-b','00000000-0000-0000-0000-000000000021');
         INSERT INTO lookout.registry_scope(tenant,environment,pipeline) VALUES
            ('tenant-a','production','p1'),('tenant-a','production','p2'),('tenant-b','production','p1');
         INSERT INTO lookout.registry_manager(tenant,team_id,actor_id) VALUES
            ('tenant-a','00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001'),
            ('tenant-b','00000000-0000-0000-0000-000000000021','00000000-0000-0000-0000-000000000003');",
    ).await?;
    Ok((admin, Store::new(connection().await?)))
}

fn scope(pipeline: &str) -> Scope {
    Scope {
        tenant: "tenant-a".into(),
        environment: "production".into(),
        pipeline: pipeline.into(),
    }
}

fn revision(id: &str, from: i64, until: i64) -> ExceptionRevision {
    ExceptionRevision {
        id:id.into(), revision:1, tenant:"tenant-a".into(),
        owner:"operations".into(), ticket:"OPS-42".into(), mode:lookout_store::registry::ExceptionMode::Enforce,
        rule_commit:TEST_COMMIT.into(), rule_ids:vec!["rule-1".into()],
        filter_yaml:"title: Named tool\nfilter:\n  rules: [rule-1]\n  tool:\n    name: approved\n    site.id|cased: paris\n  condition: not tool\n".into(),
        valid_from:from,valid_until:until,reason:"Approved test fixture".into(),
    }
}

async fn qualify(
    admin: &Client,
    store: &mut Store,
    revision: &ExceptionRevision,
    expected: i64,
) -> Result<i64, FixtureError> {
    use lookout_store::registry::{ProposalTest, RegistryContext, SiteQualification};
    let body: serde_json::Value = admin.query_one(
        "SELECT body FROM lookout.registry_exception_revision WHERE tenant=$1 AND exception_id=$2 AND revision=$3",
        &[&revision.tenant, &revision.id, &revision.revision],
    ).await?.try_get(0)?;
    let qualification = SiteQualification {
        report: ProposalTest {
            tenant: revision.tenant.clone(),
            id: revision.id.clone(),
            revision: revision.revision,
            exception_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&body)?)),
            compiler_sha256: "a".repeat(64),
            config_sha256: "b".repeat(64),
            candidate_package_sha256: "d".repeat(64),
        },
        context: RegistryContext {
            compiler: "a".repeat(64),
            processing: "b".repeat(64),
            catalogue: "c".repeat(64),
        },
    };
    admin.execute("INSERT INTO lookout.registry_human_approver(tenant,actor_id) VALUES('tenant-a',$1::text::uuid) ON CONFLICT DO NOTHING", &[&ALICE]).await?;
    Ok(store
        .record_site_qualification(
            ALICE,
            &format!("qualify-{}-{}", revision.id, revision.revision),
            expected,
            &qualification,
        )
        .await?
        .generation)
}

fn decision(revision: &ExceptionRevision, decision: Decision) -> ExceptionDecision {
    ExceptionDecision {
        tenant: revision.tenant.clone(),
        id: revision.id.clone(),
        revision: revision.revision,
        decision,
    }
}

#[tokio::test]
async fn snapshot_requires_current_binding_member_actor_and_explicit_grant()
-> Result<(), FixtureError> {
    let (admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    for actor in [BOB, EXTERNAL] {
        assert!(matches!(
            store.registry_snapshot(actor, &test_scope, 300).await,
            Err(RegistryError::Denied)
        ));
    }
    assert!(matches!(
        store.registry_snapshot(ALICE, &scope("unknown"), 300).await,
        Err(RegistryError::Denied)
    ));
    let future = store
        .registry_snapshot(ALICE, &test_scope, 300)
        .await?
        .issued_at
        + 60;
    let draft = revision("future", future, future + 120);
    for actor in [BOB, EXTERNAL] {
        assert!(matches!(
            store.propose_exception(actor, "forbidden", 0, &draft).await,
            Err(RegistryError::Denied)
        ));
    }
    let proposed = store
        .propose_exception(ALICE, "same-key", 0, &draft)
        .await?;
    for table in [
        "membership",
        "actor",
        "registry_manager",
        "registry_scope",
        "registry_tenant",
    ] {
        // The fixture owns every row in these tables.
        admin
            .batch_execute(&format!("UPDATE lookout.{table} SET active=false"))
            .await?;
        assert!(matches!(
            store.registry_snapshot(ALICE, &test_scope, 300).await,
            Err(RegistryError::Denied)
        ));
        assert!(matches!(
            store.propose_exception(ALICE, "same-key", 0, &draft).await,
            Err(RegistryError::Denied)
        ));
        admin
            .batch_execute(&format!("UPDATE lookout.{table} SET active=true"))
            .await?;
    }
    assert_eq!(
        store
            .propose_exception(ALICE, "same-key", 0, &draft)
            .await?,
        proposed
    );
    Ok(())
}

#[tokio::test]
async fn exception_decisions_are_versioned_attributed_and_optimistic() -> Result<(), FixtureError> {
    let (admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    let now = store
        .registry_snapshot(ALICE, &test_scope, 300)
        .await?
        .issued_at;
    let draft = revision("future", now + 60, now + 120);
    let proposed = store.propose_exception(ALICE, "first", 0, &draft).await?;
    assert_eq!(proposed.generation, 1);
    assert!(
        store
            .registry_snapshot(ALICE, &test_scope, 300)
            .await?
            .exceptions
            .is_empty()
    );
    qualify(&admin, &mut store, &draft, 1).await?;
    let mut other = Store::new(connection().await?);
    let approve = decision(&draft, Decision::Approve);
    let unrelated = revision("unrelated", now, now + 120);
    let (a, b) = tokio::join!(
        store.decide_exception(ALICE, "approve", 2, &approve),
        other.propose_exception(ALICE, "another", 2, &unrelated),
    );
    assert!(
        matches!(
            (&a, &b),
            (Ok(_), Err(RegistryError::StaleRegistry)) | (Err(RegistryError::StaleRegistry), Ok(_))
        ),
        "expected exactly one current writer: {a:?} {b:?}"
    );
    let generation = if let Ok(receipt) = a {
        assert_eq!(
            store
                .decide_exception(ALICE, "approve", 2, &approve)
                .await?,
            receipt
        );
        receipt.generation
    } else {
        assert_eq!(b?.generation, 3);
        store
            .decide_exception(ALICE, "approve", 3, &approve)
            .await?
            .generation
    };
    let snapshot = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    assert_eq!(snapshot.exceptions, std::slice::from_ref(&draft));
    assert_eq!(snapshot.version, 1);
    assert_eq!(snapshot.generation, generation);
    assert_eq!(snapshot.valid_until - snapshot.issued_at, 300);
    assert_eq!(
        store
            .registry_snapshot(ALICE, &scope("p2"), 300)
            .await?
            .exceptions,
        snapshot.exceptions
    );
    let mut next = draft.clone();
    next.revision = 2;
    next.reason = "New revision still awaiting approval".into();
    assert!(matches!(
        store.propose_exception(ALICE, "first", 0, &next).await,
        Err(RegistryError::Conflict)
    ));
    assert_eq!(
        store
            .propose_exception(ALICE, "second", generation, &next)
            .await?
            .generation,
        generation + 1
    );
    assert_eq!(
        store
            .registry_snapshot(ALICE, &test_scope, 300)
            .await?
            .exceptions,
        std::slice::from_ref(&draft)
    );
    let revoke = decision(&draft, Decision::Revoke);
    assert_eq!(
        store
            .decide_exception(ALICE, "revoke", generation + 1, &revoke)
            .await?
            .generation,
        generation + 2
    );
    assert!(
        store
            .registry_snapshot(ALICE, &test_scope, 300)
            .await?
            .exceptions
            .is_empty()
    );
    let decided = admin.query(
        "SELECT decision,actor_id::text FROM lookout.registry_exception_decision WHERE exception_id='future' ORDER BY generation",
        &[],
    ).await?;
    let history = decided
        .iter()
        .map(|row| Ok((row.try_get::<_, String>(0)?, row.try_get::<_, String>(1)?)))
        .collect::<Result<Vec<_>, tokio_postgres::Error>>()?;
    assert_eq!(
        history,
        [
            ("approved".into(), ALICE.into()),
            ("revoked".into(), ALICE.into())
        ]
    );
    let revisions = admin.query(
        "SELECT revision,actor_id::text FROM lookout.registry_exception_revision WHERE exception_id='future' ORDER BY revision",
        &[],
    ).await?;
    let recorded = revisions
        .iter()
        .map(|row| Ok((row.try_get::<_, i64>(0)?, row.try_get::<_, String>(1)?)))
        .collect::<Result<Vec<_>, tokio_postgres::Error>>()?;
    assert_eq!(recorded, [(1, ALICE.into()), (2, ALICE.into())]);
    Ok(())
}

fn package(snapshot: &Snapshot, scope: &Scope) -> Result<Vec<u8>, FixtureError> {
    Ok(serde_json::to_vec(&json!({
        "version":1,"commit":TEST_COMMIT,"scope":scope,
        "context":{"compiler":"a".repeat(64),"processing":"b".repeat(64),"catalogue":"c".repeat(64)},
        "rules":[{"path":"rules/detect.yml","content":"title: Detection\nid: rule-1\n"}],
        "snapshot":snapshot
    }))?)
}

#[tokio::test]
async fn desired_acknowledgement_and_rollback_bind_exact_package_bytes() -> Result<(), FixtureError>
{
    let (_admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    let snapshot = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    let mut first = package(&snapshot, &test_scope)?;
    first.push(b'\n');
    let second = package(&snapshot, &test_scope)?;
    let first_id = format!("{:x}", Sha256::digest(&first));
    let second_id = format!("{:x}", Sha256::digest(&second));
    let desired = store.desire_package(ALICE, "desire-1", 0, &first).await?;
    assert_eq!(desired.generation, 1);
    assert_eq!(desired.package.package_id, first_id);
    assert_eq!(
        store.desire_package(ALICE, "desire-1", 0, &first).await?,
        desired
    );
    let status = store.registry_status(ALICE, &test_scope).await?;
    assert_eq!(status.desired, Some(desired.clone()));
    assert_eq!(status.acknowledged, None);
    assert_eq!(
        store
            .acknowledge_package(ALICE, "ack-1", 1, &test_scope, &first_id)
            .await?,
        desired
    );
    assert_eq!(
        store
            .acknowledge_package(ALICE, "ack-1", 1, &test_scope, &first_id)
            .await?,
        desired
    );
    assert!(matches!(
        store
            .desire_package(ALICE, "stale-desired", 0, &second)
            .await,
        Err(RegistryError::Conflict)
    ));
    assert!(matches!(
        store.retained_package(ALICE, &test_scope, &second_id).await,
        Err(RegistryError::Denied)
    ));
    let updated = store.desire_package(ALICE, "desire-2", 1, &second).await?;
    assert_eq!(updated.generation, 2);
    assert_eq!(updated.package.package_id, second_id);
    let status = store.registry_status(ALICE, &test_scope).await?;
    assert_eq!(status.desired, Some(updated));
    assert_eq!(status.acknowledged, Some(desired));
    assert!(matches!(
        store
            .acknowledge_package(ALICE, "ack-1", 1, &test_scope, &first_id)
            .await,
        Err(RegistryError::Conflict)
    ));
    assert_eq!(
        store
            .retained_package(ALICE, &test_scope, &first_id)
            .await?,
        first
    );
    assert!(matches!(
        store.retained_package(ALICE, &scope("p2"), &first_id).await,
        Err(RegistryError::Denied)
    ));
    let restored = store
        .restore_package(ALICE, "restore", 2, &test_scope, &first_id)
        .await?;
    assert_eq!(restored.generation, 3);
    assert_eq!(restored.package.package_id, first_id);
    let draft = revision("invalidate", snapshot.issued_at, snapshot.valid_until);
    store
        .propose_exception(ALICE, "invalidate", 0, &draft)
        .await?;
    assert!(matches!(
        store
            .desire_package(ALICE, "stale-registry", 3, &first)
            .await,
        Err(RegistryError::StaleRegistry)
    ));
    assert!(matches!(
        store
            .acknowledge_package(ALICE, "stale-ack", 3, &test_scope, &first_id)
            .await,
        Err(RegistryError::StaleRegistry)
    ));
    assert!(matches!(
        store
            .restore_package(ALICE, "stale-restore", 3, &test_scope, &first_id)
            .await,
        Err(RegistryError::StaleRegistry)
    ));
    Ok(())
}

#[tokio::test]
async fn snapshots_and_packages_expire_at_the_first_exception_boundary() -> Result<(), FixtureError>
{
    let (admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    let now = store
        .registry_snapshot(ALICE, &test_scope, 300)
        .await?
        .issued_at;
    let future = revision("boundary", now + 3, now + 6);
    store
        .propose_exception(ALICE, "propose", 0, &future)
        .await?;
    qualify(&admin, &mut store, &future, 1).await?;
    store
        .decide_exception(ALICE, "approve", 2, &decision(&future, Decision::Approve))
        .await?;
    let snapshot = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    assert_eq!(snapshot.exceptions, std::slice::from_ref(&future));
    let mut forged = snapshot.clone();
    forged.exceptions.clear();
    assert!(matches!(
        store
            .desire_package(ALICE, "forged", 0, &package(&forged, &test_scope)?)
            .await,
        Err(RegistryError::Conflict)
    ));
    let bytes = package(&snapshot, &test_scope)?;
    let desired = store.desire_package(ALICE, "first", 0, &bytes).await?;
    assert_eq!(desired.package.valid_until, future.valid_from);
    admin.query_one(
        "SELECT pg_sleep(greatest(0,$1::bigint-extract(epoch FROM clock_timestamp()))::double precision)",
        &[&future.valid_from],
    ).await?;
    let id = &desired.package.package_id;
    assert!(matches!(
        store
            .acknowledge_package(ALICE, "late", 1, &test_scope, id)
            .await,
        Err(RegistryError::Expired)
    ));
    assert!(matches!(
        store
            .restore_package(ALICE, "expired-restore", 1, &test_scope, id)
            .await,
        Err(RegistryError::Expired)
    ));
    let fresh = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    assert_eq!(fresh.exceptions, std::slice::from_ref(&future));
    let active = store
        .desire_package(ALICE, "during", 1, &package(&fresh, &test_scope)?)
        .await?;
    assert_eq!(active.package.valid_until, future.valid_until);
    admin.query_one(
        "SELECT pg_sleep(greatest(0,$1::bigint-extract(epoch FROM clock_timestamp()))::double precision)",
        &[&future.valid_until],
    ).await?;
    assert!(
        store
            .registry_snapshot(ALICE, &test_scope, 300)
            .await?
            .exceptions
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn exception_wire_requires_exact_targets_and_governance() -> Result<(), FixtureError> {
    let (admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    let now = store
        .registry_snapshot(ALICE, &test_scope, 300)
        .await?
        .issued_at;
    let draft = revision("exact", now, now + 300);
    for pattern in ["rule-*", "rule-?"] {
        let mut wildcard = draft.clone();
        wildcard.rule_ids = vec![pattern.into()];
        assert!(matches!(
            store
                .propose_exception(ALICE, "wildcard", 0, &wildcard)
                .await,
            Err(RegistryError::Invalid(_))
        ));
    }
    store
        .propose_exception(ALICE, "valid-draft", 0, &draft)
        .await?;
    qualify(&admin, &mut store, &draft, 1).await?;
    store
        .decide_exception(
            ALICE,
            "valid-approve",
            2,
            &decision(&draft, Decision::Approve),
        )
        .await?;
    let snapshot = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    let mut encoded: serde_json::Value = serde_json::from_slice(&package(&snapshot, &test_scope)?)?;
    if let Some(revision) = encoded["snapshot"]["exceptions"][0].as_object_mut() {
        assert_eq!(
            revision.remove("owner"),
            Some(serde_json::Value::String("operations".into()))
        );
    }
    assert!(matches!(
        store
            .desire_package(ALICE, "missing-owner", 0, &serde_json::to_vec(&encoded)?)
            .await,
        Err(RegistryError::Json(_))
    ));
    Ok(())
}

#[tokio::test]
async fn positional_records_cannot_be_retained_as_package_objects() -> Result<(), FixtureError> {
    let (admin, mut store) = registry_fixture().await?;
    let test_scope = scope("p1");
    let now = store
        .registry_snapshot(ALICE, &test_scope, 300)
        .await?
        .issued_at;
    let draft = revision("exact", now, now + 300);
    store
        .propose_exception(ALICE, "valid-draft", 0, &draft)
        .await?;
    qualify(&admin, &mut store, &draft, 1).await?;
    store
        .decide_exception(
            ALICE,
            "valid-approve",
            2,
            &decision(&draft, Decision::Approve),
        )
        .await?;
    let snapshot = store.registry_snapshot(ALICE, &test_scope, 300).await?;
    let valid = package(&snapshot, &test_scope)?;
    let encoded: serde_json::Value = serde_json::from_slice(&valid)?;
    let cases: &[(&str, &[&str])] = &[
        (
            "",
            &["version", "commit", "scope", "context", "rules", "snapshot"],
        ),
        ("/scope", &["tenant", "environment", "pipeline"]),
        ("/context", &["compiler", "processing", "catalogue"]),
        ("/rules/0", &["path", "content"]),
        (
            "/snapshot",
            &[
                "version",
                "tenant",
                "generation",
                "issued_at",
                "valid_until",
                "exceptions",
            ],
        ),
        (
            "/snapshot/exceptions/0",
            &[
                "id",
                "revision",
                "tenant",
                "rule_commit",
                "rule_ids",
                "filter_yaml",
                "valid_from",
                "valid_until",
                "reason",
                "owner",
                "ticket",
                "mode",
            ],
        ),
    ];
    for (path, fields) in cases {
        let mut malformed = encoded.clone();
        let record = malformed
            .pointer_mut(path)
            .ok_or(FixtureError::MissingRecord)?;
        *record = serde_json::Value::Array(fields.iter().map(|key| record[*key].clone()).collect());
        assert!(
            matches!(
                store
                    .desire_package(ALICE, "positional", 0, &serde_json::to_vec(&malformed)?)
                    .await,
                Err(RegistryError::Json(_))
            ),
            "accepted positional object at {path}"
        );
    }
    assert_eq!(
        store.registry_status(ALICE, &test_scope).await?.desired,
        None
    );
    assert_eq!(
        store
            .desire_package(ALICE, "valid", 0, &valid)
            .await?
            .generation,
        1
    );
    Ok(())
}

#[tokio::test]
async fn site_revisions_require_qualified_human_approval_and_exact_context()
-> Result<(), FixtureError> {
    use lookout_store::registry::{
        ProposalTest, RegistryContext, SiteExceptionRevision, SiteQualification,
    };
    let (admin, mut store) = registry_fixture().await?;
    let now = store
        .registry_snapshot(ALICE, &scope("p1"), 300)
        .await?
        .issued_at;
    let site = SiteExceptionRevision::from_json(&serde_json::to_vec(&json!({
        "id":"maintenance", "revision":1, "tenant":"tenant-a", "rule_commit":TEST_COMMIT,
        "rule_ids":["rule-1"], "filter_yaml":"title: Paris\nlogsource: {category: test}\nfilter: {rules: [rule-1], site: {'site.id|cased': paris}, condition: not site}\n",
        "valid_from":now-1,"valid_until":now+600,"reason":"Maintenance", "owner":"operations", "ticket":"OPS-42", "mode":"observe"
    }))?)?;
    store
        .propose_site_exception(ALICE, "site-propose", 0, &site)
        .await?;
    let command = ExceptionDecision {
        tenant: site.tenant.clone(),
        id: site.id.clone(),
        revision: 1,
        decision: Decision::Approve,
    };
    assert!(matches!(
        store
            .decide_exception(ALICE, "unqualified", 1, &command)
            .await,
        Err(RegistryError::Conflict)
    ));
    let body: serde_json::Value = admin.query_one("SELECT body FROM lookout.registry_exception_revision WHERE tenant='tenant-a' AND exception_id='maintenance' AND revision=1", &[]).await?.try_get(0)?;
    let report = SiteQualification {
        report: ProposalTest {
            tenant: site.tenant.clone(),
            id: site.id.clone(),
            revision: 1,
            exception_sha256: format!("{:x}", Sha256::digest(serde_json::to_vec(&body)?)),
            config_sha256: "a".repeat(64),
            candidate_package_sha256: "b".repeat(64),
            compiler_sha256: "c".repeat(64),
        },
        context: RegistryContext {
            compiler: "c".repeat(64),
            processing: "a".repeat(64),
            catalogue: "d".repeat(64),
        },
    };
    store
        .record_site_qualification(ALICE, "site-qualified", 1, &report)
        .await?;
    assert!(matches!(
        store.decide_exception(ALICE, "nonhuman", 2, &command).await,
        Err(RegistryError::Denied)
    ));
    admin.execute("INSERT INTO lookout.registry_human_approver(tenant,actor_id) VALUES('tenant-a',$1::text::uuid)",&[&ALICE]).await?;
    store
        .decide_exception(ALICE, "site-approved", 2, &command)
        .await?;
    let snapshot = store
        .site_registry_snapshot(ALICE, &scope("p1"), 300)
        .await?;
    assert_eq!(snapshot.version, 1);
    assert_eq!(snapshot.exceptions, vec![site]);
    let package = serde_json::to_vec(
        &json!({"version":1,"commit":TEST_COMMIT,"scope":scope("p1"),
        "context":report.context,"snapshot":snapshot,
        "rules":[{"path":"rule.yml","content":"title: Test\nid: rule-1\nlogsource: {category: test}\ndetection: {sel: {Event: login}, condition: sel}\n"}]}),
    )?;
    let deployment = store
        .desire_package(ALICE, "site-desire", 0, &package)
        .await?;
    assert_eq!(
        store
            .retained_package(ALICE, &scope("p1"), &deployment.package.package_id)
            .await?,
        package
    );
    store
        .acknowledge_package(
            ALICE,
            "site-ack",
            1,
            &scope("p1"),
            &deployment.package.package_id,
        )
        .await?;
    let mut changed: serde_json::Value = serde_json::from_slice(&package)?;
    changed["context"]["catalogue"] = "e".repeat(64).into();
    assert!(matches!(
        store
            .desire_package(ALICE, "changed-context", 1, &serde_json::to_vec(&changed)?)
            .await,
        Err(RegistryError::Conflict)
    ));

    for (outer, inner) in [(2, 2), (1, 2), (2, 1)] {
        let mut invalid: serde_json::Value = serde_json::from_slice(&package)?;
        invalid["version"] = outer.into();
        invalid["snapshot"]["version"] = inner.into();
        assert!(
            store
                .desire_package(ALICE, "invalid-version", 1, &serde_json::to_vec(&invalid)?)
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn site_analyst_proposals_preserve_disposition_evidence_and_cas() -> Result<(), FixtureError>
{
    use lookout_store::registry::{SiteAnalystProposal, SiteExceptionRevision};
    let (admin, mut store) = registry_fixture().await?;
    admin.batch_execute("INSERT INTO lookout.alert_reference(id,team_id,source,external_id,revision,title) VALUES('00000000-0000-0000-0000-000000000100','00000000-0000-0000-0000-000000000020','fixture','event','1','Test');
        INSERT INTO lookout.investigation(id,team_id,alert_id,title,created_by) VALUES('00000000-0000-0000-0000-000000000101','00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000100','Case','00000000-0000-0000-0000-000000000001');
        INSERT INTO lookout.query_execution(id,investigation_id,actor_id,sql,source,policy,scope,rows,digest,completion) VALUES('00000000-0000-0000-0000-000000000102','00000000-0000-0000-0000-000000000101','00000000-0000-0000-0000-000000000001','SELECT 1','{}','{}','{}','[1]','fixture','confirmed');
        INSERT INTO lookout.evidence(id,investigation_id,query_id,actor_id,label,rows,digest) VALUES('00000000-0000-0000-0000-000000000103','00000000-0000-0000-0000-000000000101','00000000-0000-0000-0000-000000000102','00000000-0000-0000-0000-000000000001','Finding','[1]','fixture');").await?;
    let now = store
        .registry_snapshot(ALICE, &scope("p1"), 300)
        .await?
        .issued_at;
    let exception = SiteExceptionRevision::from_json(&serde_json::to_vec(
        &json!({"id":"analyst-site","revision":1,"tenant":"tenant-a","rule_commit":TEST_COMMIT,"rule_ids":["rule-1"],"filter_yaml":"title: Site","valid_from":now,"valid_until":now+600,"reason":"Reviewed","owner":"operations","ticket":"OPS-1","mode":"observe"}),
    )?)?;
    let command = SiteAnalystProposal {
        investigation_id: "00000000-0000-0000-0000-000000000101".into(),
        expected_case_revision: 1,
        evidence_id: "00000000-0000-0000-0000-000000000103".into(),
        disposition: "benign_positive".into(),
        reason: "Approved behavior".into(),
        exception,
    };
    let receipt = store
        .propose_site_from_disposition(ALICE, "analyst-site", 0, &command)
        .await?;
    assert_eq!(receipt.generation, 1);
    assert_eq!(
        store
            .propose_site_from_disposition(ALICE, "analyst-site", 0, &command)
            .await?
            .generation,
        1
    );
    let row=admin.query_one("SELECT i.revision,p.evidence_id::text,r.body FROM lookout.investigation i JOIN lookout.registry_analyst_proposal p ON p.investigation_id=i.id JOIN lookout.registry_exception_revision r USING(tenant,exception_id) WHERE r.revision=p.revision",&[]).await?;
    assert_eq!(row.try_get::<_, i64>(0)?, 2);
    assert_eq!(row.try_get::<_, String>(1)?, command.evidence_id);
    assert_eq!(
        row.try_get::<_, serde_json::Value>(2)?,
        serde_json::to_value(&command.exception)?
    );
    let approval = ExceptionDecision {
        tenant: "tenant-a".into(),
        id: "analyst-site".into(),
        revision: 1,
        decision: Decision::Approve,
    };
    assert!(matches!(
        store
            .decide_exception(ALICE, "unqualified-site-analyst", 1, &approval)
            .await,
        Err(RegistryError::Conflict)
    ));
    Ok(())
}
