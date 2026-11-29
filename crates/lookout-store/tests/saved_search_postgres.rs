//! Real disposable PostgreSQL only; never run against a retained application database.
use lookout_store::Store;
use tokio_postgres::{Client, NoTls};

const ALICE: &str = "00000000-0000-0000-0000-000000000001";
const BOB: &str = "00000000-0000-0000-0000-000000000002";
const EVE: &str = "00000000-0000-0000-0000-000000000003";
const TEAM: &str = "00000000-0000-0000-0000-000000000020";
const OTHER: &str = "00000000-0000-0000-0000-000000000021";
const SEARCH: &str = "00000000-0000-0000-0000-000000000100";

async fn connection() -> Client {
    let url = std::env::var("LOOKOUT_TEST_DATABASE_URL")
        .expect("set LOOKOUT_TEST_DATABASE_URL to disposable lookout_slice_test");
    let (client, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let name: String = client
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        name, "lookout_slice_test",
        "refusing a non-fixture database"
    );
    client
}

async fn fixture() -> Client {
    let mut client = connection().await;
    client
        .query_one("SELECT pg_advisory_lock(824721)", &[])
        .await
        .unwrap();
    client
        .batch_execute("DROP SCHEMA IF EXISTS lookout CASCADE")
        .await
        .unwrap();
    lookout_store::migrate(&mut client).await.unwrap();
    client
        .batch_execute(
            "INSERT INTO lookout.team(id,name) VALUES
        ('00000000-0000-0000-0000-000000000020','Investigators'),
        ('00000000-0000-0000-0000-000000000021','Other');
        INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES
        ('00000000-0000-0000-0000-000000000001','test','alice','Alice'),
        ('00000000-0000-0000-0000-000000000002','test','bob','Bob'),
        ('00000000-0000-0000-0000-000000000003','test','eve','Eve');
        INSERT INTO lookout.membership(team_id,actor_id) VALUES
        ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000001'),
        ('00000000-0000-0000-0000-000000000020','00000000-0000-0000-0000-000000000002'),
        ('00000000-0000-0000-0000-000000000021','00000000-0000-0000-0000-000000000003');",
        )
        .await
        .unwrap();
    client
}

#[tokio::test]
async fn saved_search_migration_is_additive_and_repeatable() {
    let mut client = fixture().await;
    lookout_store::migrate(&mut client).await.unwrap();
    let exists: bool = client
        .query_one(
            "SELECT to_regclass('lookout.saved_search') IS NOT NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        exists,
        "saved-search migration must provide durable recipe storage"
    );
    let _store = Store::new(client);
}

use lookout_store::{
    Error,
    saved_search::{DeleteSavedSearch, SavedSearchCommand, SavedSearchVisibility},
};

fn command(visibility: SavedSearchVisibility) -> SavedSearchCommand {
    SavedSearchCommand {
        id: SEARCH.into(),
        title: "Process investigation".into(),
        sql: "SELECT process_name FROM events".into(),
        visibility,
        expected_revision: 0,
        request_key: "create".into(),
    }
}

#[tokio::test]
async fn repeated_membership_observations_on_one_connection_see_revocation() {
    let mut store = Store::new(fixture().await);
    let admin = connection().await;
    store.check_team_member(ALICE, TEAM).await.unwrap();
    admin.execute("UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid AND team_id=$2::text::uuid", &[&ALICE, &TEAM]).await.unwrap();
    assert!(matches!(
        store.check_team_member(ALICE, TEAM).await,
        Err(Error::Denied)
    ));
    admin.execute("UPDATE lookout.membership SET active=true WHERE actor_id=$1::text::uuid AND team_id=$2::text::uuid", &[&ALICE, &TEAM]).await.unwrap();
    store.check_team_member(ALICE, TEAM).await.unwrap();
    admin
        .execute(
            "UPDATE lookout.actor SET active=false WHERE id=$1::text::uuid",
            &[&ALICE],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.check_team_member(ALICE, TEAM).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.check_team_member(ALICE, OTHER).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.check_team_member("invalid", TEAM).await,
        Err(Error::Invalid)
    ));
}

#[tokio::test]
async fn private_searches_and_cross_team_ids_do_not_disclose_or_mutate() {
    let mut store = Store::new(fixture().await);
    store.check_team_member(ALICE, TEAM).await.unwrap();
    assert!(matches!(
        store.check_team_member(EVE, TEAM).await,
        Err(Error::Denied)
    ));
    let create = command(SavedSearchVisibility::Private);
    store.save_search(ALICE, TEAM, &create).await.unwrap();
    assert!(
        store
            .saved_searches(BOB, TEAM, None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    for (actor, team) in [(BOB, TEAM), (EVE, TEAM), (EVE, OTHER)] {
        assert!(matches!(
            store.saved_search(actor, team, SEARCH).await,
            Err(Error::Denied)
        ));
        let mut update = create.clone();
        update.expected_revision = 1;
        update.request_key = "overwrite".into();
        assert!(matches!(
            store.save_search(actor, team, &update).await,
            Err(Error::Denied)
        ));
        let delete = DeleteSavedSearch {
            id: SEARCH.into(),
            expected_revision: 1,
            request_key: "delete".into(),
        };
        assert!(matches!(
            store.delete_saved_search(actor, team, &delete).await,
            Err(Error::Denied)
        ));
    }
    assert!(matches!(
        store.saved_searches(EVE, TEAM, None, 10).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.save_search(EVE, TEAM, &create).await,
        Err(Error::Denied)
    ));
    let loaded = store.saved_search(ALICE, TEAM, SEARCH).await.unwrap();
    assert_eq!(loaded.sql, "SELECT process_name FROM events");
    assert_eq!(loaded.owner_id, ALICE);
    assert_eq!(loaded.team_id, TEAM);
    assert_eq!(loaded.revision, 1);
}

#[tokio::test]
async fn concurrent_team_edits_have_one_winner_and_replays_do_not_overwrite() {
    let mut first = Store::new(fixture().await);
    let create = command(SavedSearchVisibility::Team);
    let receipt = first.save_search(ALICE, TEAM, &create).await.unwrap();
    assert_eq!(
        first.save_search(ALICE, TEAM, &create).await.unwrap(),
        receipt
    );
    let mut second = Store::new(connection().await);
    let mut alice = create.clone();
    alice.expected_revision = 1;
    alice.sql = "SELECT alice FROM events".into();
    alice.request_key = "edit-alice".into();
    let mut bob = alice.clone();
    bob.sql = "SELECT bob FROM events".into();
    bob.request_key = "edit-bob".into();
    let (a, b) = tokio::join!(
        first.save_search(ALICE, TEAM, &alice),
        second.save_search(BOB, TEAM, &bob)
    );
    assert!(matches!(
        (&a, &b),
        (Ok(_), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(_))
    ));
    let loaded = first.saved_search(ALICE, TEAM, SEARCH).await.unwrap();
    assert_eq!(loaded.revision, 2);
    assert_eq!(loaded.owner_id, ALICE);
    let (winner, actor) = if a.is_ok() {
        (&alice, ALICE)
    } else {
        (&bob, BOB)
    };
    assert_eq!(loaded.sql, winner.sql);
    assert_eq!(loaded.updated_by, actor);
    assert_eq!(
        first.save_search(ALICE, TEAM, &create).await.unwrap(),
        receipt
    );
    assert_eq!(
        first
            .saved_search(ALICE, TEAM, SEARCH)
            .await
            .unwrap()
            .revision,
        2
    );
    let mut changed_payload = winner.clone();
    changed_payload.sql = "SELECT changed_payload FROM events".into();
    assert!(matches!(
        first.save_search(actor, TEAM, &changed_payload).await,
        Err(Error::Conflict)
    ));
    let mut privatize = winner.clone();
    privatize.expected_revision = 2;
    privatize.request_key = "privatize".into();
    privatize.visibility = SavedSearchVisibility::Private;
    assert!(matches!(
        first.save_search(BOB, TEAM, &privatize).await,
        Err(Error::Denied)
    ));
    first.save_search(ALICE, TEAM, &privatize).await.unwrap();
    assert!(matches!(
        first.saved_search(BOB, TEAM, SEARCH).await,
        Err(Error::Denied)
    ));
    if b.is_ok() {
        assert!(matches!(
            first.save_search(BOB, TEAM, &bob).await,
            Err(Error::Denied)
        ));
    }
    assert_eq!(
        loaded.revision, 2,
        "a loaded execution snapshot must remain unchanged"
    );
    assert_eq!(loaded.sql, winner.sql);
}

#[tokio::test]
async fn deletion_is_revision_checked_replay_safe_and_requires_current_membership() {
    let client = fixture().await;
    let admin = connection().await;
    let mut store = Store::new(client);
    let create = command(SavedSearchVisibility::Team);
    store.save_search(ALICE, TEAM, &create).await.unwrap();
    let mut delete = DeleteSavedSearch {
        id: SEARCH.into(),
        expected_revision: 2,
        request_key: "delete".into(),
    };
    assert!(matches!(
        store.delete_saved_search(BOB, TEAM, &delete).await,
        Err(Error::Conflict)
    ));
    delete.expected_revision = 1;
    let receipt = store.delete_saved_search(BOB, TEAM, &delete).await.unwrap();
    assert_eq!(receipt.revision, 1);
    assert_eq!(
        store.delete_saved_search(BOB, TEAM, &delete).await.unwrap(),
        receipt
    );
    assert!(matches!(
        store.saved_search(ALICE, TEAM, SEARCH).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.save_search(ALICE, TEAM, &create).await,
        Err(Error::Denied)
    ));
    delete.expected_revision = 2;
    assert!(matches!(
        store.delete_saved_search(BOB, TEAM, &delete).await,
        Err(Error::Conflict)
    ));
    delete.expected_revision = 1;
    admin
        .execute(
            "UPDATE lookout.membership SET active=false WHERE actor_id=$1::text::uuid",
            &[&BOB],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.delete_saved_search(BOB, TEAM, &delete).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.check_team_member(BOB, TEAM).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.saved_searches(BOB, TEAM, None, 10).await,
        Err(Error::Denied)
    ));
    let sql_retained: bool = admin
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM lookout.operation WHERE result::text LIKE '%SELECT%')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !sql_retained,
        "operation ledger must not become a saved SQL revision archive"
    );
}

#[tokio::test]
async fn list_pages_are_bounded_and_exclude_private_searches() {
    let mut store = Store::new(fixture().await);
    for (id, visibility) in [
        (
            "00000000-0000-0000-0000-000000000100",
            SavedSearchVisibility::Team,
        ),
        (
            "00000000-0000-0000-0000-000000000101",
            SavedSearchVisibility::Private,
        ),
        (
            "00000000-0000-0000-0000-000000000102",
            SavedSearchVisibility::Team,
        ),
    ] {
        let mut create = command(visibility);
        create.id = id.into();
        create.request_key = id.into();
        store.save_search(ALICE, TEAM, &create).await.unwrap();
    }
    let page = store.saved_searches(BOB, TEAM, None, 1).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, SEARCH);
    assert_eq!(page.next_after.as_deref(), Some(SEARCH));
    let next = store
        .saved_searches(BOB, TEAM, page.next_after.as_deref(), 1)
        .await
        .unwrap();
    assert_eq!(next.items[0].id, "00000000-0000-0000-0000-000000000102");
    assert!(next.next_after.is_none());
    for limit in [0, 101] {
        assert!(matches!(
            store.saved_searches(ALICE, TEAM, None, limit).await,
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        store.saved_searches(ALICE, TEAM, Some("invalid"), 1).await,
        Err(Error::Invalid)
    ));
}

#[tokio::test]
async fn invalid_text_identifiers_and_revision_never_mutate() {
    let mut store = Store::new(fixture().await);
    for field in ["title", "sql", "request_key"] {
        for invalid in [
            String::new(),
            " \n\t".into(),
            "nul\0text".into(),
            "é".repeat(32769),
        ] {
            let mut create = command(SavedSearchVisibility::Private);
            match field {
                "title" => create.title = invalid,
                "sql" => create.sql = invalid,
                _ => create.request_key = invalid,
            }
            assert!(matches!(
                store.save_search(ALICE, TEAM, &create).await,
                Err(Error::Invalid)
            ));
        }
    }
    for revision in [-1, i64::MAX] {
        let mut create = command(SavedSearchVisibility::Private);
        create.expected_revision = revision;
        assert!(matches!(
            store.save_search(ALICE, TEAM, &create).await,
            Err(Error::Invalid)
        ));
    }
    assert!(
        store
            .saved_searches(ALICE, TEAM, None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    let mut create = command(SavedSearchVisibility::Private);
    create.title = "é".repeat(128);
    create.sql = format!("SELECT '{}'", "x".repeat(32759));
    assert_eq!(create.sql.len(), 32768);
    store.save_search(ALICE, TEAM, &create).await.unwrap();
    assert!(matches!(
        store.saved_search("invalid", TEAM, SEARCH).await,
        Err(Error::Invalid)
    ));
}

#[tokio::test]
async fn deleted_ids_cannot_be_recreated_to_make_stale_revision_valid_again() {
    let mut store = Store::new(fixture().await);
    let create = command(SavedSearchVisibility::Team);
    store.save_search(ALICE, TEAM, &create).await.unwrap();
    store
        .delete_saved_search(
            ALICE,
            TEAM,
            &DeleteSavedSearch {
                id: SEARCH.into(),
                expected_revision: 1,
                request_key: "delete".into(),
            },
        )
        .await
        .unwrap();
    let mut recreate = create;
    recreate.request_key = "new-create-same-id".into();
    assert!(matches!(
        store.save_search(BOB, TEAM, &recreate).await,
        Err(Error::Conflict)
    ));
    assert!(
        store
            .saved_searches(ALICE, TEAM, None, 10)
            .await
            .unwrap()
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn successful_edit_replay_cannot_disclose_a_later_private_recipe() {
    let mut store = Store::new(fixture().await);
    let mut edit = command(SavedSearchVisibility::Team);
    store.save_search(ALICE, TEAM, &edit).await.unwrap();
    edit.expected_revision = 1;
    edit.request_key = "bob-edit".into();
    store.save_search(BOB, TEAM, &edit).await.unwrap();
    let mut private = edit.clone();
    private.expected_revision = 2;
    private.request_key = "alice-private".into();
    private.visibility = SavedSearchVisibility::Private;
    private.sql = "SELECT sensitive_literal FROM events".into();
    store.save_search(ALICE, TEAM, &private).await.unwrap();
    assert!(matches!(
        store.save_search(BOB, TEAM, &edit).await,
        Err(Error::Denied)
    ));
    let admin = connection().await;
    admin
        .execute(
            "UPDATE lookout.actor SET active=false WHERE id=$1::text::uuid",
            &[&ALICE],
        )
        .await
        .unwrap();
    assert!(matches!(
        store.saved_search(ALICE, TEAM, SEARCH).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.save_search(ALICE, TEAM, &private).await,
        Err(Error::Denied)
    ));
}
