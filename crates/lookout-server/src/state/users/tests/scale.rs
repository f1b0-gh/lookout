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
    let workers = std::env::var("LOOKOUT_LOAD_WORKERS").map_or(Ok(4), |v| v.parse::<usize>())?;
    let runtime = lookout_access::runtime_with_workers(workers)?;
    runtime.block_on(runtime.spawn(load(workers)))?
}

fn target_us(size: usize) -> Option<u64> {
    match size {
        1 => Some(100_000),
        16 => Some(250_000),
        128 => Some(500_000),
        1000 => Some(1_000_000),
        _ => None,
    }
}

fn load_average() -> Option<f64> {
    fs::read_to_string("/proc/loadavg")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn commands(stores: &[Arc<GnapStore>]) -> Result<usize> {
    let mut total = 0;
    for store in stores {
        total += store.ledger_commands()?;
    }
    Ok(total)
}

async fn load(workers: usize) -> Result<()> {
    let preparation_limit = |name: &str| -> Result<Option<usize>> {
        match std::env::var(name) {
            Ok(value) => Ok(Some(value.parse()?)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(error) => Err(error.into()),
        }
    };
    let starting = preparation_limit("LOOKOUT_OPENING_PREPARATIONS")?;
    let resuming = preparation_limit("LOOKOUT_FOLLOWUP_PREPARATIONS")?;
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
    let profile = std::env::var("LOOKOUT_LOAD_ROSTER").unwrap_or_else(|_| "provisioned".into());
    require(
        match profile.as_str() {
            "legacy" => sizes.iter().all(|n| *n <= MAX_SLOTS),
            "mixed" => sizes.iter().all(|n| (2..=2 * MAX_SLOTS).contains(n)),
            "provisioned" => true,
            _ => false,
        },
        "invalid benchmark roster",
    )?;
    let population = std::env::var("LOOKOUT_LOAD_POPULATION")
        .ok()
        .map(|n| n.parse::<usize>())
        .transpose()?;
    require(
        population.is_none_or(|n| {
            profile == "provisioned"
                && sizes.len() == 1
                && (sizes[0]..=lookout_access::MAX_BROWSER_SIGNERS).contains(&n)
        }),
        "population requires one provisioned wave with at least one key per session",
    )?;
    let layout = std::env::var("LOOKOUT_LOAD_LAYOUT").unwrap_or_else(|_| "shared".into());
    require(
        match layout.as_str() {
            "shared" => true,
            "homes" | "cohost" => {
                population.is_none() && sizes.iter().all(|n| *n <= 16) && profile == "provisioned"
            }
            _ => false,
        },
        "dedicated ledgers require up to sixteen provisioned users",
    )?;
    let strict = match std::env::var("LOOKOUT_LOAD_VERIFY").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err("invalid signed verification mode".into()),
    };
    require(
        !strict || sizes.iter().all(|n| target_us(*n).is_some()),
        "latency target undefined for this size",
    )?;
    let mut met = true;
    let issuer = oidc::Issuer::start().await?;
    let dir = Directory::new();
    let config = config(&dir.directory("benchmark"), &issuer.origin)?;
    let now = SystemClock.now()?;
    let material = generate(&config.origin, &config.resource, now, now + 7200)?;
    let mut offset = 0;
    for size in sizes {
        let population = population.unwrap_or(size);
        let names = (offset..offset + population)
            .map(|id| format!("load-{id:04}"))
            .collect::<Vec<_>>();
        offset += population;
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
            window.is_none_or(|n| !strict && (1..=size).contains(&n)),
            "invalid load window",
        )?;
        let arrivals = window.map(|n| Arc::new(tokio::sync::Semaphore::new(n)));
        settings.capacity.sessions = size.max(2);
        settings.capacity.workers = workers;
        settings.capacity.requests = permits.max(size);
        settings.capacity.https_connections = settings.capacity.requests.max(32);
        settings.capacity.http_connections = settings.capacity.https_connections.max(64);
        if layout != "shared" {
            settings.capacity.homes = Some(dir.directory(&format!("homes-{offset}")));
        }
        settings.capacity.openings = permits;
        settings.capacity.ready_batch = width;
        settings.capacity.opening_preparations = starting;
        settings.capacity.followup_preparations = resuming;
        settings.capacity.validate()?;
        let limits = settings.capacity.grant_limits()?;
        eprintln!("Preparing {population} independent LO signers");
        let start = Instant::now();
        match profile.as_str() {
            "legacy" => roster::legacy_fixture(&settings, &material, &names)?,
            "mixed" => {
                roster::legacy_fixture(&settings, &material, &names[..size / 2])?;
                install(&settings, &material, names.clone())?;
            }
            _ => install(&settings, &material, names.clone())?,
        }
        let key_ms = start.elapsed().as_millis();
        let auth = Arc::new(BrowserAuth::new(
            oidc::provider(&issuer.origin).await?,
            Arc::new(|| SystemClock.now().map_err(|_| lookout_auth::Error::Clock)),
            settings.capacity.sessions,
        )?);
        let mut sessions = Vec::new();
        // Include the final assignment even in a one-session probe.
        for n in 1..=size {
            let at = n * population / size - 1;
            sessions.push(signed_session(&auth, &names[at]).await?);
        }
        let login_ms = start.elapsed().as_millis() - key_ms;
        eprintln!(
            "Prepared {population} signers in {key_ms} ms and signed OIDC sessions in {login_ms} ms"
        );
        let buffered = match std::env::var("LOOKOUT_LOAD_INDEX").as_deref() {
            Ok("buffered") => true,
            Ok("immediate") | Err(std::env::VarError::NotPresent) => false,
            _ => return Err("invalid signed index mode".into()),
        };
        settings.capacity.buffered_index = buffered;
        let store = LedgerFixture::start("browser-load")
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new(material.protection)?),
                Arc::new(SystemClock),
                StoreOptions::default(),
                Admission::default(),
                material.owner,
            )
            .await?;
        let directory = settings.state.join("index");
        let indexed = if buffered {
            store.with_buffered_ledger_index(&directory).await?
        } else {
            store.with_ledger_index(&directory).await?
        };
        let replay = Arc::new(homes::ready(indexed, width));
        let mut stores = Stores::new(replay.clone(), &settings);
        let (roster, groups) = read(&settings, &material)?;
        let mut clusters = Vec::new();
        let mut serving = Vec::new();
        if layout != "shared" {
            let destinations = homes::plan(&roster)?;
            let ordered: Vec<_> = destinations.iter().copied().collect();
            for chunk in ordered.chunks(if layout == "cohost" { 8 } else { 1 }) {
                if let [home] = chunk {
                    clusters.push(dedicated(&settings, &material, *home).await?);
                } else {
                    let group = LedgerFixture::start_homes(chunk).await?;
                    assert_eq!(group.len(), chunk.len());
                    for (home, cluster) in chunk.iter().zip(group) {
                        connect_home(&settings, &material, *home, &cluster).await?;
                        clusters.push(cluster);
                    }
                }
            }
            stores.ensure(&roster, &settings, &material).await?;
            for home in destinations {
                serving.push(stores.get(Some(home))?);
            }
        } else {
            serving.push(replay.clone());
        }
        let expected = keys(&groups);
        assert_eq!(expected.len(), population);
        let users = owners(
            &settings,
            &material,
            auth.clone(),
            policy(&settings)?,
            &stores,
            groups,
        )?;
        let hosts = BrowserHosts::with_limits(
            lookout_access::Config {
                resource_origin: settings.origin.clone(),
                resource: settings.resource.clone(),
            },
            issuer.origin.clone(),
            users,
            limits,
        )
        .await?;
        let barrier = Arc::new(tokio::sync::Barrier::new(size + 1));
        let (release, start) = tokio::sync::watch::channel(None::<Instant>);
        let cached = (size == 1).then(|| Arc::new(lookout_access::GrantSlot::default()));
        let cached_session = sessions.first().cloned();
        let mut jobs = tokio::task::JoinSet::new();
        for session in sessions {
            let host = hosts.for_session(&session)?;
            let expected = expected[&session.identity().principal().subject].clone();
            let barrier = barrier.clone();
            let mut start = start.clone();
            let arrivals = arrivals.clone();
            let cached = cached.clone();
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
                let grant = match host.open(&session).await {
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
                    .admit(&session, &grant, "GET", "/api/alerts", Vec::new())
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
                        if let Some(slot) = cached {
                            *slot.lock().await = Some(Arc::new(grant));
                        }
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
        let control_before = replay.ledger_commands()?;
        let count = commands(&serving)?;
        barrier.wait().await;
        let before = load_average();
        #[cfg(feature = "grant-benchmark")]
        lookout_access::phase_times::start();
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
        let after = load_average();
        let calls = commands(&serving)? - count;
        if layout != "shared" {
            assert_eq!(control_before, replay.ledger_commands()?);
        }
        let mut report = json!({"buffered_index":buffered,"roster":profile,"elapsed_ms":elapsed_ms,"users":size,"width":width,"openings":permits,"keys_ms":key_ms,"oidc_ms":login_ms,
            "opening_preparations":limits.opening_preparations(),
            "followup_preparations":limits.followup_preparations(),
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
        #[cfg(feature = "grant-benchmark")]
        {
            report["phases"] = lookout_access::phase_times::finish();
        }
        report["population"] = json!(population);
        report["layout"] = json!(layout);
        report["stores"] = json!(serving.len());
        let groups = if layout == "cohost" {
            serving.len().div_ceil(8)
        } else {
            serving.len()
        };
        report["serving_processes"] = json!(6 * groups);
        report["workers"] = json!(workers);
        report["parallelism"] = json!(std::thread::available_parallelism().ok().map(|n| n.get()));
        report["loadavg_1m"] = json!([before, after]);
        if let Some(target) = target_us(size).filter(|_| window.is_none()) {
            let passed = total.len() == size
                && report["authorized_us"]["p95"]
                    .as_u64()
                    .is_some_and(|us| us <= target);
            report["target_us"] = json!(target);
            report["passed"] = json!(passed);
            met &= passed;
        }
        // Observe the actual registration size outside the timed interval.
        let checkpoint = format!("clients-{:x}", Sha256::digest(settings.origin.as_bytes()));
        let mut registry_bytes = None::<usize>;
        for store in &serving {
            match store.load_checkpoint(&checkpoint).await {
                Ok(Some((_, data))) => *registry_bytes.get_or_insert(0) += data.len(),
                Ok(None) => {}
                Err(error) => {
                    // A timed-out submit can retire the session. Preserve the
                    // observations without certifying the registry or retrying.
                    report["failed_check"] = json!("registry");
                    report["passed"] = json!(false);
                    eprintln!("INCOMPLETE_LOAD {report}");
                    return Err(error.into());
                }
            }
        }
        report["registry_bytes"] = json!(registry_bytes);
        if profile == "provisioned" {
            assert_eq!(
                registry_bytes, None,
                "static keys must never touch the shared registry"
            );
        } else if total.len() == size {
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
                (5 * size.div_ceil(width)..=5 * size).contains(&calls),
                "unexpected ledger work"
            );
        }
        if let (Some(slot), Some(session)) = (cached, cached_session) {
            let host = hosts.for_session(&session)?;
            let n = 16;
            let barrier = Arc::new(tokio::sync::Barrier::new(n + 1));
            let mut proof_jobs = tokio::task::JoinSet::new();
            for _ in 0..n {
                let (host, slot, session, barrier) =
                    (host.clone(), slot.clone(), session.clone(), barrier.clone());
                proof_jobs.spawn(async move {
                    barrier.wait().await;
                    let lease = host
                        .admit_cached(&session, &slot, "GET", "/api/alerts", Vec::new())
                        .await
                        .unwrap();
                    let evidence = lease.evidence().unwrap();
                    assert_eq!(
                        evidence["owner"]["subject"],
                        session.identity().principal().subject
                    );
                    evidence["resource_authorization"]["claims"]["jti"].clone()
                });
            }
            let before = commands(&serving)?;
            let started = Instant::now();
            barrier.wait().await;
            let mut first = None;
            while let Some(task) = proof_jobs.join_next().await {
                let jti = task?;
                assert!(jti.is_string());
                assert_eq!(first.get_or_insert_with(|| jti.clone()), &jti);
            }
            let elapsed_us = started.elapsed().as_micros();
            let calls = commands(&serving)? - before;
            assert!((n.div_ceil(width)..=n).contains(&calls));
            eprintln!(
                "CACHED_LOAD {}",
                json!({"requests":n,"commands":calls,"elapsed_us":elapsed_us,"width":width})
            );
        }
        drop(hosts);
        drop(serving);
        stores.close().await?;
        drop(stores);
        drop(clusters);
    }
    require(!strict || met, "signed completion or latency target missed")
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
    config.capacity.buffered_index = true;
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
    let hosts = BrowserHosts::with_limits(
        lookout_access::Config {
            resource_origin: config.origin.clone(),
            resource: config.resource.clone(),
        },
        issuer.origin.clone(),
        users,
        config.capacity.grant_limits()?,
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
        let grant = host.open(&session).await?;
        let lease = host
            .admit(&session, &grant, "GET", "/api/alerts", Vec::new())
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
    let cluster = LedgerFixture::start_home(home).await?;
    connect_home(config, material, home, &cluster).await?;
    Ok(cluster)
}

async fn connect_home(
    config: &Config,
    material: &Material,
    home: lo_gnap_db::SignerHome,
    cluster: &LedgerFixture,
) -> Result<()> {
    let base = config.capacity.homes.as_ref().unwrap();
    let root = base.join(format!("{:04}", home.slot()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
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

    Ok(())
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
        let grant = host.open(&session).await?;
        let lease = host
            .admit(&session, &grant, "GET", "/api/alerts", Vec::new())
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
