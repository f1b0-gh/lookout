use super::*;
use crate::{native::tests::Directory, state::generate};
use lo_gnap_db::{Admission, Aes256Gcm, LedgerFixture, StoreOptions, SystemClock};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lookout_access::{Action, Error, catalogue};
use lookout_auth::{BrowserAuth, Session};
use serde_json::json;

#[path = "../../../../lookout-auth/tests/support/mod.rs"]
mod oidc;
pub(crate) fn fail(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    message.into()
}
pub(crate) fn require(condition: bool, message: &str) -> Result<()> {
    condition.then_some(()).ok_or_else(|| fail(message))
}

fn config(state: &Path, issuer: &str) -> Result<Config> {
    Ok(serde_json::from_value(json!({
        "origin":"https://client.example", "listen":"127.0.0.1:443",
        "issuer":issuer, "client_id":"enroll-demo", "state":state,
        "site":state, "certificate":state.join("cert"), "private_key":state.join("key"),
        "database":"postgresql://test@127.0.0.1:5432/lookout?sslmode=disable",
        "resource":"lookout:lab", "policy":state.join("policy.json")
    }))?)
}

fn keys(groups: &[Loaded]) -> BTreeMap<String, String> {
    groups
        .iter()
        .flat_map(|group| group.signers.iter().map(|(s, k)| (s.clone(), k.key_id())))
        .collect()
}

#[test]
fn roster_rejects_ambiguous_or_unbounded_subjects() {
    assert!(validate(&["alex".into(), "alex".into()], 2).is_err());
    assert!(validate(&[String::new()], 1).is_err());
    assert!(validate(&["a".repeat(4097)], 1).is_err());
    assert!(validate(&["a\nb".into()], 1).is_err());
    assert!(validate(&["a".into(), "b".into()], 1).is_err());
    assert!(validate(&["alice".into(), "Alice".into()], 2).is_ok());
}

async fn session(auth: &BrowserAuth, subject: &str) -> Result<Session> {
    let start = auth.begin()?;
    let callback =
        oidc::authorize(&start.authorization_url, subject, SystemClock.now()?, 300).await?;
    Ok(auth.finish(start.browser.expose(), &callback).await?)
}

#[test]
fn browser_keys_survive_reopen_and_isolate_signed_grants() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(signed()))?
}

async fn signed() -> Result<()> {
    let dir = Directory::new();
    let issuer = oidc::Issuer::start().await?;
    let mut config = config(&dir.directory("users"), &issuer.origin)?;
    config.capacity.opening_preparations = Some(1);
    config.capacity.followup_preparations = Some(2);
    let now = SystemClock.now()?;
    let material = generate(&config.origin, &config.resource, now, now + 3600)?;
    let directory = config.state.join(DIRECTORY);
    let subjects = vec![String::from("alice"), String::from("bob")];
    install(&config, &material, subjects.clone())?;
    let (index, groups) = read(&config, &material)?;
    let original = keys(&groups);
    assert_ne!(original["alice"], original["bob"]);
    assert_eq!(groups.len(), 1);
    let mut other_config = self::config(&config.state, "https://different.example")?;
    assert!(read(&other_config, &material).is_err());
    other_config.issuer = issuer.origin.clone();
    other_config.capacity.homes = Some(dir.directory("changed-layout"));
    assert!(read(&other_config, &material).is_err());
    let mut reversed = subjects;
    reversed.reverse();
    install(&config, &material, reversed)?;
    let (_, reopened) = read(&config, &material)?;
    assert_eq!(keys(&reopened), original);

    let auth = Arc::new(BrowserAuth::new(
        oidc::provider(&issuer.origin).await?,
        Arc::new(|| SystemClock.now().map_err(|_| lookout_auth::Error::Clock)),
        16,
    )?);
    let doc = serde_json::to_vec(&json!({
        "version":1,"generation":1,"expires_at":now+3600,
        "source":format!("permit(principal, action, resource) when {{ principal.issuer == {} }};",json!(issuer.origin)),
        "actions":Action::ALL.map(|a|a.name()),"catalogue":catalogue(&config.resource)
    }))?;
    let policy = SharedPolicy::new(PolicySnapshot::from_document(&doc)?, SystemClock.now()?)?;
    let store = Arc::new(
        LedgerFixture::start("lookout-browser-keys")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new(material.protection)?),
                Arc::new(SystemClock),
                StoreOptions::default(),
                Admission::default(),
                material.owner,
            )
            .await?,
    );
    let config = Arc::new(config);
    let material = Arc::new(material);
    let mut stores = Stores::new(store.clone(), &config);
    let mut admin = Admin::open(
        config.clone(),
        material.clone(),
        auth.clone(),
        policy,
        &mut stores,
    )
    .await?;
    let clients = admin.hosts.clone();
    let alice = session(&auth, "alice").await?;
    let other = session(&auth, "alice").await?;
    let bob = session(&auth, "bob").await?;
    let outsider = session(&auth, "outsider").await?;
    let first = clients.for_session(&alice)?;
    assert!(Arc::ptr_eq(&first, &clients.for_session(&other)?));
    assert!(matches!(clients.for_session(&outsider), Err(Error::Denied)));
    assert!(matches!(first.open(&bob).await, Err(Error::Denied)));
    let second = clients.for_session(&bob)?;
    assert!(!Arc::ptr_eq(&first, &second));
    let start = std::time::Instant::now();
    // The second session uses Alice's key and must be refused even with
    // a saturated preparation pool. Bob can wait for his own opening.
    let (a, duplicate, b) = tokio::join!(
        biased;
        first.open(&alice),
        first.open(&other),
        second.open(&bob),
    );
    assert!(matches!(duplicate, Err(Error::GrantInProgress { .. })));
    let mut a = a?;
    let mut b = b?;
    eprintln!(
        "Two distinct LO clients completed signed grants without a retry in {:?}",
        start.elapsed()
    );
    assert!(matches!(
        second
            .admit(&bob, &mut a, "GET", "/api/alerts", vec![])
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        first
            .admit(&other, &mut a, "GET", "/api/alerts", vec![])
            .await,
        Err(Error::Denied)
    ));
    for (host, session, grant, subject) in [
        (first, &alice, &mut a, "alice"),
        (second.clone(), &bob, &mut b, "bob"),
    ] {
        let mut lease = host
            .admit(session, grant, "GET", "/api/alerts", vec![])
            .await?;
        let evidence = lease.evidence()?;
        assert_eq!(evidence["owner"]["subject"], subject);
        assert_eq!(
            evidence["resource_authorization"]["claims"]["cnf"]["kid"],
            original[subject]
        );
        lease.publish(|| ()).await?;
        if subject == "alice" {
            for expected in ["wrong", &original[subject]] {
                let body = json!({"action":"revoke","subject":subject,"expected":expected});
                let response = operator(&config, &mut admin, &mut stores, body).await?;
                assert_eq!(response["ok"], expected != "wrong");
            }
            assert!(lease.check().is_err());
            assert!(
                lease
                    .publish(|| panic!("revoked publication"))
                    .await
                    .is_err()
            );
            assert!(clients.for_session(&alice).is_err());
            assert!(host.open(&alice).await.is_err());
            assert!(Arc::ptr_eq(&clients.for_session(&bob)?, &second));
            let (mut roster, loaded) = read(&config, &material)?;
            assert!(!keys(&loaded).contains_key(subject));
            assert!(!roster.enroll(&config, &material, vec![subject.into()])?);
            assert!(
                roster
                    .change(
                        &config,
                        &material,
                        subject.into(),
                        &original[subject],
                        false,
                        false
                    )
                    .is_err()
            );
        }
    }
    drop(admin);
    drop(clients);
    store.close().await?;
    let path = directory.join(format!("{}.json", index.find("bob").unwrap().group));
    let original = Zeroizing::new(private_read(&path)?);
    let read_group = || serde_json::from_slice::<Group>(&original);
    let mut changed = read_group()?;
    changed.references.as_mut().unwrap().swap(0, 1);
    assert!(changed.load(&material, SystemClock.now()?).is_err());
    let mut downgraded = read_group()?;
    downgraded.references = None;
    assert!(downgraded.load(&material, SystemClock.now()?).is_err());
    let mut group = read_group()?;
    group.subjects.swap(0, 1);
    fs::write(&path, serde_json::to_vec(&group)?)?;
    assert!(read(&config, &material).is_err());
    let mut group = read_group()?;
    group.events[1][10] ^= 1;
    assert!(group.load(&material, SystemClock.now()?).is_err());
    Ok(())
}

/// Dedicated database with Alice active, Bob disabled and an unrelated issuer.
/// No database writes. The fixture has its own new local authority directory.
#[test]
#[ignore = "requires the disposable PostgreSQL browser roster fixture"]
fn provision_from_postgres() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(async {
        let dir = Directory::new();
        let mut config = config(
            &dir.directory("service"),
            "http://127.0.0.1:4450/realms/lookout",
        )?;
        config.origin = "https://localhost".into();
        config.database = std::env::var("LOOKOUT_ROSTER_TEST_DATABASE_URL")?;
        config.validate()?;
        let now = SystemClock.now()?;
        let material = generate(&config.origin, &config.resource, now, now + 3600)?;
        write_new(
            &config.state.join("authority.json"),
            &serde_json::to_vec(&material)?,
        )?;
        write_new(&config.state.join("owner.lock"), b"")?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(config.state.join("gnap"))?;
        let directory = config.state.join(DIRECTORY);
        let lock = crate::lock_state(&config)?;
        assert!(provision(&config).await.is_err());
        assert!(!directory.exists());
        drop(lock);
        assert_eq!(active_subjects(&config).await?, ["alice"]);
        provision(&config).await?;
        let (_, groups) = read(&config, &material)?;
        let original = keys(&groups);
        assert_eq!(original.len(), 1);
        assert!(original.contains_key("alice"));
        provision(&config).await?;
        let (_, second) = read(&config, &material)?;
        assert_eq!(original, keys(&second));
        install(
            &config,
            &material,
            vec!["alice".to_owned(), "carol".to_owned()],
        )?;
        let (_, expanded) = read(&config, &material)?;
        let updated = keys(&expanded);
        assert_eq!(updated["alice"], original["alice"]);
        assert_ne!(updated["carol"], original["alice"]);
        let mut roster = Roster::read(&config, &material)?;
        roster.change(
            &config,
            &material,
            "alice".into(),
            &original["alice"],
            false,
            false,
        )?;
        assert!(
            roster
                .change(
                    &config,
                    &material,
                    "alice".into(),
                    &original["alice"],
                    true,
                    false
                )
                .is_err()
        );
        roster.commit(&config, &material)?;
        let renewed = keys(&read(&config, &material)?.1);
        assert_ne!(renewed["alice"], original["alice"]);
        assert_eq!(renewed["carol"], updated["carol"]);
        Ok(())
    }))?
}

#[cfg(feature = "grant-index")]
mod scale;

#[test]
fn roster_pages_survive_more_than_one_registry_of_tombstones() -> Result<()> {
    let dir = Directory::new();
    let config = config(
        &dir.directory("paged"),
        "http://127.0.0.1:4450/realms/lookout",
    )?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(config.state.join(DIRECTORY))?;
    // Only the envelope is used here. LO anchors are exercised separately.
    let material = Material {
        origin: config.origin.clone(),
        resource: config.resource.clone(),
        application_seed: [0; 32],
        jwt_seed: [0; 32],
        protection: [0; 32],
        owner: [0; 32],
        binding: Vec::new(),
        keyset: Vec::new(),
        events: Vec::new(),
        aid: [1; 32],
        head: [0; 32],
        issued: 0,
        expires: 1,
    };
    let mut roster = Roster::default();
    for i in 0..5000 {
        let subject = format!("load-{i:04}");
        roster.entries.insert(
            URL_SAFE_NO_PAD.encode(Sha256::digest(subject.as_bytes())),
            roster::Assignment {
                group: URL_SAFE_NO_PAD.encode([2; 32]),
                key: format!("key-{i}"),
                revoked: true,
            },
        );
    }
    roster.commit(&config, &material)?;
    let loaded = Roster::read(&config, &material)?;
    assert_eq!(loaded.entries.len(), 5000);
    assert_eq!(loaded.find("load-4999").unwrap().key, "key-4999");
    assert!(loaded.groups(&config, &material)?.is_empty());
    assert!(loaded.find("other").is_none());
    let file = config.state.join(DIRECTORY).join(INDEX);
    let mut index: serde_json::Value = serde_json::from_slice(&private_read(&file)?)?;
    assert!(index["groups"].as_array().unwrap().len() > 1);
    index["groups"][1] = index["groups"][0].clone();
    fs::write(file, serde_json::to_vec(&index)?)?;
    assert!(Roster::read(&config, &material).is_err());
    Ok(())
}

async fn operator(
    config: &Config,
    admin: &mut Admin,
    stores: &mut Stores,
    body: serde_json::Value,
) -> Result<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let client = async {
        let mut stream =
            tokio::net::UnixStream::connect(config.state.join("browser-admin.sock")).await?;
        stream.write_all(&serde_json::to_vec(&body)?).await?;
        stream.shutdown().await?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(serde_json::from_slice::<
            serde_json::Value,
        >(&reply)?)
    };
    let (response, served) = tokio::join!(client, async {
        let socket = admin.accept().await?;
        admin.exchange(socket, stores).await
    });
    served?;
    response
}
