//! Signed local experiments. Machine-readable aggregate results contain no
//! tokens, private keys or subject identifiers. No grant is retried.
use super::*;
use std::time::Instant;

fn policy(config: &Config) -> Result<SharedPolicy> {
    let now = SystemClock.now()?;
    let doc = serde_json::to_vec(&json!({
        "version":1,"generation":1,"expires_at":now+7200,
        "source":format!("permit(principal, action, resource) when {{ principal.issuer == {} }};",json!(config.issuer)),
        "actions":Action::ALL.map(|a|a.name()),"catalogue":catalogue(&config.resource)
    }))?;
    Ok(SharedPolicy::new(
        PolicySnapshot::from_document(&doc)?,
        now,
    )?)
}

async fn signed_session(auth: &BrowserAuth, name: &str) -> Result<Session> {
    let start = auth.begin()?;
    let callback =
        oidc::authorize(&start.authorization_url, name, SystemClock.now()?, 3600).await?;
    Ok(auth.finish(start.browser.expose(), &callback).await?)
}

#[test]
#[ignore = "real LO key generation and one six-process ledger per signed wave"]
fn signed_concurrency() -> Result<()> {
    let runtime = lookout_access::runtime_with_workers(4)?;
    runtime.block_on(runtime.spawn(load()))?
}

async fn load() -> Result<()> {
    let sizes = std::env::var("LOOKOUT_SIGNED_LOAD")
        .unwrap_or_else(|_| "1,16,128,1000".into())
        .split(',')
        .map(str::parse::<usize>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let width: usize = std::env::var("LOOKOUT_BATCH_WIDTH")
        .unwrap_or_else(|_| "4".into())
        .parse()?;
    require(
        (1..=4).contains(&width)
            && !sizes.is_empty()
            && sizes.len() <= 16
            && sizes.iter().all(|n| (1..=1000).contains(n))
            && sizes.iter().sum::<usize>() <= 4096,
        "invalid signed load",
    )?;
    let issuer = oidc::Issuer::start().await?;
    let dir = Directory::new();
    let config = config(&dir.directory("benchmark"), &issuer.origin)?;
    let now = SystemClock.now()?;
    let material = generate(&config.origin, &config.resource, now, now + 7200)?;
    let mut offset = 0;
    for size in sizes {
        let names = (offset..offset + size)
            .map(|id| format!("load-{id:04}"))
            .collect::<Vec<_>>();
        offset += size;
        let mut settings = self::config(&dir.directory(&format!("wave-{offset}")), &issuer.origin)?;
        let permits = std::env::var("LOOKOUT_LOAD_OPENINGS")
            .map_or(Ok(size.max(width)), |s| s.parse::<usize>())?;
        // An optional client window models staggered arrivals. Waiting in
        // the load generator never extends a host deadline.
        let window = std::env::var("LOOKOUT_LOAD_WINDOW")
            .ok()
            .map(|n| n.parse::<usize>())
            .transpose()?;
        require(
            window.is_none_or(|n| (1..=size).contains(&n)),
            "invalid load window",
        )?;
        let arrivals = window.map(|n| Arc::new(tokio::sync::Semaphore::new(n)));
        settings.capacity.sessions = size.max(2);
        settings.capacity.workers = 4;
        settings.capacity.openings = permits;
        settings.capacity.ready_batch = width;
        eprintln!("Preparing {size} independent LO signers");
        let start = Instant::now();
        install(&settings, &material, names.clone())?;
        let key_ms = start.elapsed().as_millis();
        let auth = Arc::new(BrowserAuth::new(
            oidc::provider(&issuer.origin).await?,
            Arc::new(|| SystemClock.now().map_err(|_| lookout_auth::Error::Clock)),
            settings.capacity.sessions,
        )?);
        let mut sessions = Vec::new();
        for name in &names {
            sessions.push(signed_session(&auth, name).await?);
        }
        let login_ms = start.elapsed().as_millis() - key_ms;
        eprintln!(
            "Prepared {size} signers in {key_ms} ms and signed OIDC sessions in {login_ms} ms"
        );
        let indexed = LedgerFixture::start("browser-load")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new(material.protection)?),
                Arc::new(SystemClock),
                StoreOptions::default(),
                Admission::default(),
                material.owner,
            )
            .await?
            .with_ledger_index(&settings.state.join("index"))
            .await?;
        let replay = Arc::new(homes::ready(indexed, width));
        let mut stores = Stores::new(replay.clone(), &settings);
        let (_, groups) = read(&settings, &material)?;
        let expected = keys(&groups);
        let users = owners(
            &settings,
            &material,
            auth.clone(),
            policy(&settings)?,
            &stores,
            groups,
        )?;
        let hosts = BrowserHosts::configured(
            lookout_access::Config {
                resource_origin: settings.origin.clone(),
                resource: settings.resource.clone(),
            },
            issuer.origin.clone(),
            users,
            permits,
            width,
        )
        .await?;
        let barrier = Arc::new(tokio::sync::Barrier::new(size + 1));
        let (release, start) = tokio::sync::watch::channel(None::<Instant>);
        let mut jobs = tokio::task::JoinSet::new();
        for session in sessions {
            let host = hosts.for_session(&session)?;
            let expected = expected[&session.identity().principal().subject].clone();
            let barrier = barrier.clone();
            let mut start = start.clone();
            let arrivals = arrivals.clone();
            jobs.spawn(async move {
                barrier.wait().await;
                start.changed().await.unwrap();
                let _arrival = match arrivals {
                    None => None,
                    Some(gate) => Some(gate.acquire_owned().await.unwrap()),
                };
                let start = if window.is_some() {
                    Instant::now()
                } else {
                    (*start.borrow()).unwrap()
                };
                let mut grant = match host.open(&session).await {
                    Ok(grant) => grant,
                    Err(e) => {
                        return (
                            None,
                            start.elapsed().as_micros(),
                            Some(format!("open/{e:?}")),
                        );
                    }
                };
                let opened = start.elapsed().as_micros();
                match host
                    .admit(&session, &mut grant, "GET", "/api/alerts", Vec::new())
                    .await
                {
                    Ok(lease) => {
                        let stop = start.elapsed().as_micros();
                        let evidence = lease.evidence().unwrap();
                        assert_eq!(
                            evidence["resource_authorization"]["claims"]["cnf"]["kid"],
                            expected
                        );
                        assert_eq!(
                            evidence["owner"]["subject"],
                            session.identity().principal().subject
                        );
                        (Some(opened), stop, None)
                    }
                    Err(e) => (
                        Some(opened),
                        start.elapsed().as_micros(),
                        Some(format!("admit/{e:?}")),
                    ),
                }
            });
        }
        let count = replay.ledger_commands()?;
        barrier.wait().await;
        let sent = Instant::now();
        release.send(Some(sent))?;
        let mut opened = Vec::new();
        let mut total = Vec::new();
        let mut errors = BTreeMap::<String, usize>::new();
        let mut all = Vec::new();
        let mut first_failure = None;
        while let Some(task) = jobs.join_next().await {
            let (time, end, error) = task?;
            if let Some(time) = time {
                opened.push(time);
            }
            all.push(end);
            if let Some(error) = error {
                first_failure.get_or_insert(all.len());
                *errors.entry(error).or_default() += 1;
            } else {
                total.push(end);
            }
        }
        let elapsed_ms = sent.elapsed().as_millis();
        let calls = replay.ledger_commands()? - count;
        let mut report = json!({"users":size,"width":width,"openings":permits,"keys_ms":key_ms,"oidc_ms":login_ms,
            "commands":calls,"grants":opened.len(),"authorized":total.len(),"errors":errors,
            "under_one_second":total.iter().filter(|v|**v<1_000_000).count()});
        if let Some(window) = window {
            report["arrivals"] = json!({"window":window,"elapsed_ms":elapsed_ms,"first_failed_completion":first_failure});
        }
        for (phase, times) in [
            ("grant_us", &mut opened),
            ("authorized_us", &mut total),
            ("all_outcomes_us", &mut all),
        ] {
            times.sort_unstable();
            let percentile = |p: usize| {
                times
                    .get((p * times.len()).div_ceil(100).saturating_sub(1))
                    .copied()
            };
            report[phase] = json!({"p50":percentile(50),"p95":percentile(95),"p99":percentile(99),"max":times.last()});
        }
        // Observe the actual registration size outside the timed interval.
        let checkpoint = format!("clients-{:x}", Sha256::digest(settings.origin.as_bytes()));
        let registry_bytes = replay
            .load_checkpoint(&checkpoint)
            .await?
            .map(|(_, data)| data.len());
        report["registry_bytes"] = json!(registry_bytes);
        if !total.is_empty() {
            assert!(registry_bytes.is_some_and(|size| size > 0));
        }
        eprintln!("SIGNED_LOAD {report}");
        assert_eq!(all.len(), size);
        if size <= 4 && permits >= size {
            assert_eq!(
                total.len(),
                size,
                "a small unsaturated signed wave must succeed"
            );
            if width == 1 {
                assert_eq!(calls, 5 * size);
            }
            assert!(
                (4 * size + 1..=5 * size).contains(&calls),
                "unexpected ledger work"
            );
        }
        drop(hosts);
        stores.close().await?;
    }
    Ok(())
}

#[test]
#[ignore = "uses one six-process cluster per signer home and a separate control ledger"]
fn signed_signer_homes() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(partitioned()))?
}

async fn partitioned() -> Result<()> {
    let issuer = oidc::Issuer::start().await?;
    let dir = Directory::new();
    let mut config = config(&dir.directory("partitioned"), &issuer.origin)?;
    let base = dir.directory("homes");
    config.capacity.homes = Some(base.clone());
    config.capacity.ready_batch = 4;
    let now = SystemClock.now()?;
    let material = generate(&config.origin, &config.resource, now, now + 3600)?;
    install(&config, &material, vec!["alice".into(), "bob".into()])?;
    let (roster, groups) = read(&config, &material)?;
    let expected = keys(&groups);
    let destinations = homes::plan(&roster)?;
    let mut clusters = Vec::new();
    let control = Arc::new(
        LedgerFixture::start("browser-control")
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
    let mut stores = Stores::new(control.clone(), &config);
    assert!(stores.ensure(&roster, &config, &material).await.is_err());
    assert!(stores.get(None).is_err());
    for home in &destinations {
        let cluster = dedicated(&config, &material, *home).await?;
        clusters.push(cluster);
    }
    stores.ensure(&roster, &config, &material).await?;
    let auth = Arc::new(BrowserAuth::new(
        oidc::provider(&issuer.origin).await?,
        Arc::new(|| SystemClock.now().map_err(|_| lookout_auth::Error::Clock)),
        8,
    )?);
    let control_before = control.ledger_commands()?;
    let users = owners(
        &config,
        &material,
        auth.clone(),
        policy(&config)?,
        &stores,
        groups,
    )?;
    let hosts = BrowserHosts::configured(
        lookout_access::Config {
            resource_origin: config.origin.clone(),
            resource: config.resource.clone(),
        },
        issuer.origin.clone(),
        users,
        16,
        4,
    )
    .await?;
    for name in ["alice", "bob"] {
        let session = signed_session(&auth, name).await?;
        let host = hosts.for_session(&session)?;
        let selected = stores.route(&expected[name])?.unwrap();
        let mut before = BTreeMap::new();
        for dest in &destinations {
            before.insert(*dest, stores.get(Some(*dest))?.ledger_commands()?);
        }
        let mut grant = host.open(&session).await?;
        let lease = host
            .admit(&session, &mut grant, "GET", "/api/alerts", Vec::new())
            .await?;
        assert_eq!(
            lease.evidence()?["resource_authorization"]["claims"]["cnf"]["kid"],
            expected[name]
        );
        for dest in &destinations {
            let calls = stores.get(Some(*dest))?.ledger_commands()? - before[dest];
            assert_eq!(calls, if selected == *dest { 5 } else { 0 });
        }
    }
    assert_eq!(control.ledger_commands()?, control_before);
    drop(hosts);
    stores.close().await?;
    drop(stores);
    drop(clusters);
    eprintln!(
        "Verified {} homes and five calls per authorization",
        destinations.len()
    );
    Ok(())
}

async fn dedicated(
    config: &Config,
    material: &Material,
    home: lo_gnap_db::SignerHome,
) -> Result<LedgerFixture> {
    let base = config.capacity.homes.as_ref().unwrap();
    let root = base.join(format!("{:04}", home.slot()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let cluster = LedgerFixture::start_home(home).await?;
    let mut endpoint = cluster.endpoint();
    let original = endpoint.credentials.clone();
    endpoint.credentials = root.join("credentials");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&endpoint.credentials)?;
    for name in ["key.der", "0.der", "1.der", "2.der", "3.der"] {
        write_new(
            &endpoint.credentials.join(name),
            &fs::read(original.join(name))?,
        )?;
    }
    let path = root.join("endpoint.json");
    endpoint.stream += 1;
    write_new(&path, &serde_json::to_vec(&endpoint)?)?;
    assert!(
        homes::provision(config, material, home.slot())
            .await
            .is_err()
    );
    endpoint.stream -= 1;
    fs::write(&path, serde_json::to_vec(&endpoint)?)?;
    homes::provision(config, material, home.slot()).await?;
    assert!(
        homes::provision(config, material, home.slot())
            .await
            .is_err()
    );

    Ok(cluster)
}

#[test]
#[ignore = "requires a read-only PostgreSQL actor fixture and disposable signer homes"]
fn live_roster_from_postgres() -> Result<()> {
    let runtime = lookout_access::runtime()?;
    runtime.block_on(runtime.spawn(live()))?
}

async fn live() -> Result<()> {
    let port = std::env::var("LOOKOUT_ROSTER_TEST_ISSUER_PORT")?.parse::<u16>()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let issuer = oidc::Issuer::start_at(listener, format!("http://127.0.0.1:{port}"), None).await?;
    let dir = Directory::new();
    let mut config = config(&dir.directory("online"), &issuer.origin)?;
    config.database = std::env::var("LOOKOUT_ROSTER_TEST_DATABASE_URL")?;
    config.capacity.homes = Some(dir.directory("homes"));
    config.capacity.ready_batch = 4;
    assert_eq!(active_subjects(&config).await?, ["alice"]);
    let config = Arc::new(config);
    let now = SystemClock.now()?;
    let material = Arc::new(generate(&config.origin, &config.resource, now, now + 3600)?);
    install(&config, &material, vec![])?;
    let control = LedgerFixture::start("online-control")
        .await?
        .into_store(
            Arc::new(Aes256Gcm::new(material.protection)?),
            Arc::new(SystemClock),
            StoreOptions::default(),
            Admission::default(),
            material.owner,
        )
        .await?;
    let mut stores = Stores::new(Arc::new(control), &config);
    let auth = Arc::new(BrowserAuth::new(
        oidc::provider(&issuer.origin).await?,
        Arc::new(|| SystemClock.now().map_err(|_| lookout_auth::Error::Clock)),
        8,
    )?);
    let session = signed_session(&auth, "alice").await?;
    let mut admin = Admin::open(
        config.clone(),
        material.clone(),
        auth.clone(),
        policy(&config)?,
        &mut stores,
    )
    .await?;
    let mut clusters = Vec::new();
    let mut key = String::new();
    for action in ["sync", "rotate", "revoke", "restore"] {
        let before = admin.hosts.for_session(&session).ok();
        let body = if action == "sync" {
            json!({"action":action})
        } else {
            json!({"action":action,"subject":"alice","expected":key})
        };
        let mut reply = operator(&config, &mut admin, &mut stores, body).await?;
        assert_eq!(reply["ok"], true);
        if let Some(ticket) = reply["result"]["ticket"].as_str() {
            assert_eq!(reply["result"]["changed"], false);
            assert_eq!(before.is_some(), admin.hosts.for_session(&session).is_ok());
            let slot = reply["result"]["needed"][0]["slot"].as_u64().unwrap();
            let home = lo_gnap_db::SignerHome::all()
                .find(|h| u64::from(h.slot()) == slot)
                .unwrap();
            assert_eq!(reply["result"]["needed"][0]["stream"], home.stream());
            clusters.push(dedicated(&config, &material, home).await?);
            let activate = json!({"action":"activate","ticket":ticket});
            reply = operator(&config, &mut admin, &mut stores, activate.clone()).await?;
            assert_eq!(
                operator(&config, &mut admin, &mut stores, activate).await?["ok"],
                false
            );
        }
        assert_eq!(reply["result"]["changed"], true);
        if let Some(before) = before {
            assert!(before.with_grant_slot(&session, |_| ()).is_err());
        }
        let status = operator(
            &config,
            &mut admin,
            &mut stores,
            json!({"action":"status","subject":"alice"}),
        )
        .await?;
        if action == "revoke" {
            assert_eq!(status["result"]["revoked"], true);
            assert!(admin.hosts.for_session(&session).is_err());
            let result =
                operator(&config, &mut admin, &mut stores, json!({"action":"sync"})).await?;
            assert_eq!(result["result"]["changed"], false);
            continue;
        }
        let updated = status["result"]["key"].as_str().unwrap();
        assert_ne!(updated, key);
        key = updated.to_owned();
        assert_eq!(keys(&read(&config, &material)?.1)["alice"], key);
        let host = admin.hosts.for_session(&session)?;
        let mut grant = host.open(&session).await?;
        let lease = host
            .admit(&session, &mut grant, "GET", "/api/alerts", Vec::new())
            .await?;
        assert_eq!(
            lease.evidence()?["resource_authorization"]["claims"]["cnf"]["kid"],
            key
        );
    }
    drop(admin);
    stores.close().await?;
    drop(stores);
    drop(clusters);
    Ok(())
}
