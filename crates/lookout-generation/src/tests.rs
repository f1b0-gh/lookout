use super::*;
struct Current(AtomicBool);
impl Authority for Current {
    fn check(&self) -> AuthorityFuture<'_> {
        Box::pin(async move {
            if self.0.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("authority_revoked".into())
            }
        })
    }
}
pub(super) fn input() -> GenerationInput {
    GenerationInput {
        question: "count logs".into(),
        from: "2026-11-14T00:00:00Z".into(),
        to: "2026-11-15T00:00:00Z".into(),
        reference_time: "2026-11-14T12:00:00Z".into(),
        context: QueryContext::default(),
        columns: vec![Column {
            name: "timestamp".into(),
            data_type: "timestamp".into(),
            description: "Event UTC time".into(),
        }],
    }
}
fn service(delay: Duration, host: Duration, provider: Duration) -> GenerationService {
    let worker = std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER")
        .map(PathBuf::from)
        .expect("set LOOKOUT_GENERATION_TEST_WORKER to the built worker");
    GenerationService::load(
        &worker,
        &artifact_directory(),
        Provider::Simulated { delay },
        host,
        provider,
        &artifact_pin(),
        test_admission_timeout(),
    )
    .expect("real isolated component must admit")
}
fn test_admission_timeout() -> Duration {
    let millis = std::env::var("LOOKOUT_GENERATION_TEST_ADMISSION_TIMEOUT_MS")
        .map(|value| value.parse::<u64>().expect("integer test admission budget"))
        .unwrap_or(4000);
    worker_admission_timeout(millis).expect("bounded test admission budget")
}
async fn wait_for_worker_exit(service: &GenerationService) {
    // Process startup/teardown can exceed two seconds on a busy host. Wait for
    // the actual worker-owned permits, bounded by the configured lifetime plus
    // cleanup margin; this never changes the production cancellation budget.
    let permits = tokio::time::timeout(
        service.host_timeout() + Duration::from_secs(2),
        service.inner.capacity.clone().acquire_many_owned(2),
    )
    .await
    .expect("cancelled worker must finish within its bounded lifetime")
    .expect("service capacity remains open");
    drop(permits);
    assert_eq!(service.inner.capacity.available_permits(), 2);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_component_mock_provider_and_revocation() {
    let service = service(
        Duration::from_millis(150),
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    let authority = Arc::new(Current(AtomicBool::new(true)));
    let response = service.generate(input(), authority.clone()).await.unwrap();
    assert!(
        matches!(response.proposal,Proposal::Candidate{ref sql,..} if sql=="SELECT COUNT(*) AS count FROM logs")
    );
    assert_eq!(response.provider, "simulated");
    assert_eq!(response.template, TEMPLATE);
    let future = service.generate(input(), authority.clone());
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        authority.0.store(false, Ordering::Release);
    };
    let (response, ()) = tokio::join!(future, revoke);
    assert_eq!(response.unwrap_err(), "authority_revoked");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allows_reply_after_four_seconds_and_provider_deadline_expires() {
    let authority = Arc::new(Current(AtomicBool::new(true)));
    let service = service(
        Duration::from_millis(4200),
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    assert!(
        service
            .generate(input(), authority.clone())
            .await
            .unwrap()
            .elapsed_ms
            >= 4200
    );
    let service = super::tests::service(
        Duration::from_secs(1),
        Duration::from_secs(8),
        Duration::from_millis(40),
    );
    assert_eq!(
        service.generate(input(), authority).await.unwrap_err(),
        "generation_timeout"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_future_releases_capacity_only_after_worker_exit() {
    let service = service(
        Duration::from_secs(2),
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    let authority = Arc::new(Current(AtomicBool::new(true)));
    let run = tokio::spawn({
        let service = service.clone();
        let authority = authority.clone();
        async move { service.generate(input(), authority).await }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(service.inner.capacity.available_permits(), 1);
    run.abort();
    let _ = run.await;
    wait_for_worker_exit(&service).await;
}
#[tokio::test]
async fn import_is_one_shot_and_exact_input_correlated() {
    let prepared = prepare(input()).unwrap();
    let host = GenerationHost {
        prepared: prepared.clone(),
        provider: Provider::Simulated {
            delay: Duration::ZERO,
        },
        authority: Arc::new(Current(AtomicBool::new(true))),
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_secs(2),
        provider_timeout: Duration::from_secs(1),
        calls: AtomicUsize::new(0),
        error: Mutex::new(None),
    };
    let text = serde_json::to_string(&prepared).unwrap();
    let wire = serde_json::to_vec(&Payload { payload: text }).unwrap();
    assert!(host.invoke("provider", &wire).await.is_ok());
    assert_eq!(
        host.invoke("provider", &wire).await.unwrap_err(),
        "generation_import_contract"
    );
}

#[tokio::test]
async fn original_deadline_is_not_renewed_at_import() {
    let prepared = prepare(input()).unwrap();
    let host = GenerationHost {
        prepared: prepared.clone(),
        provider: Provider::Simulated {
            delay: Duration::from_millis(100),
        },
        authority: Arc::new(Current(AtomicBool::new(true))),
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_millis(25),
        provider_timeout: Duration::from_secs(1),
        calls: AtomicUsize::new(0),
        error: Mutex::new(None),
    };
    let wire = serde_json::to_vec(&Payload {
        payload: serde_json::to_string(&prepared).unwrap(),
    })
    .unwrap();
    assert_eq!(
        host.invoke("provider", &wire).await.unwrap_err(),
        "generation_timeout"
    );
}
#[test]
fn real_component_refuses_unadmitted_imports() {
    let directory = artifact_directory();
    let artifact: Artifact =
        serde_json::from_slice(&std::fs::read(directory.join("artifact.json")).unwrap()).unwrap();
    let component = std::fs::read(
        directory
            .join("components")
            .join(format!("{}.wasm", artifact.descriptor.component)),
    )
    .unwrap();
    let binding = Binding::compile(include_bytes!(
        "../../lookout-generation-component/binding.json"
    ))
    .unwrap();
    let mut descriptor = artifact.descriptor;
    descriptor.imports.clear();
    let pin = descriptor.pin().unwrap();
    assert!(
        lo_executor::typed::TypedPackage::admit(&component, descriptor, vec![binding], &pin)
            .is_err()
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capacity_stays_reserved_while_cancelled_worker_is_still_running() {
    struct Gated {
        checks: AtomicUsize,
        entered: AtomicBool,
        release: AtomicBool,
    }
    impl Authority for Gated {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async move {
                if self.checks.fetch_add(1, Ordering::AcqRel) == 1 {
                    self.entered.store(true, Ordering::Release);
                    while !self.release.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
                Ok(())
            })
        }
    }
    let service = service(
        Duration::ZERO,
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    let authority = Arc::new(Gated {
        checks: AtomicUsize::new(0),
        entered: AtomicBool::new(false),
        release: AtomicBool::new(false),
    });
    let run = tokio::spawn({
        let service = service.clone();
        let authority = authority.clone();
        async move { service.generate(input(), authority).await }
    });
    for _ in 0..200 {
        if authority.entered.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let entered = authority.entered.load(Ordering::Acquire);
    run.abort();
    let _ = run.await;
    let reserved = service.inner.capacity.available_permits();
    authority.release.store(true, Ordering::Release);
    assert!(entered, "worker must enter gated authority check");
    assert_eq!(
        reserved, 1,
        "caller cancellation cannot free a running worker slot"
    );
    wait_for_worker_exit(&service).await;
}

#[test]
fn generated_wit_matches_reviewed_binding_and_installed_artifact() {
    let directory = artifact_directory();
    let binding = Binding::compile(include_bytes!(
        "../../lookout-generation-component/binding.json"
    ))
    .unwrap();
    let wit = include_str!("../../lookout-generation-component/wit/bridge.wit");
    assert_eq!(
        wit,
        format!(
            "{}\nworld generation {{ import v-generation-propose; export v-generation-propose; }}\n",
            binding.wit()
        )
    );
    let artifact: Artifact =
        serde_json::from_slice(&std::fs::read(directory.join("artifact.json")).unwrap()).unwrap();
    assert_eq!(artifact.binding, binding.pin());
    assert_eq!(artifact.pin, artifact.descriptor.pin().unwrap());
}

#[test]
fn terminal_trace_is_metadata_only() {
    let trace = GenerationTrace {
        request_id: "gen-test".into(),
        provider: "simulated".into(),
        model: "deterministic-v1".into(),
        component: "component-pin".into(),
        catalog: "catalog-pin".into(),
        start: Instant::now(),
        state: "failed",
    };
    let record = trace.record();
    let mut keys: Vec<_> = record
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "catalog",
            "component",
            "elapsed_ms",
            "event",
            "model",
            "provider",
            "request_id",
            "state",
            "template",
            "template_sha256"
        ]
    );
    assert_eq!(record["state"], "failed");
}

pub(super) fn explicit_config() -> GenerationConfig {
    GenerationConfig {
        worker: PathBuf::from("/tmp/lookout/test/worker"),
        artifact_directory: PathBuf::from("/tmp/lookout/test/artifacts"),
        artifact_pin: "a".repeat(64),
        endpoint: "https://example.test/v1/chat/completions".into(),
        disclosure_endpoint: "https://example.test/v1/chat/completions".into(),
        model: "qualification-model".into(),
        api_key: "synthetic-key-never-disclose".into(),
        max_tokens: 512,
        reasoning_effort: None,
        codex_session: None,
        host_timeout_ms: 8000,
        provider_timeout_ms: 6000,
        worker_admission_timeout_ms: 4000,
    }
}

#[test]
fn codex_session_configuration_does_not_require_an_api_key() {
    let value = serde_json::json!({
        "worker":"/private/worker", "artifact_directory":"/private/components",
        "artifact_pin":"a".repeat(64), "model":"gpt-6.2-astra",
        "disclosure_endpoint":"https://chatgpt.com",
        "reasoning_effort":"low", "host_timeout_ms":25000, "provider_timeout_ms":20000,
        "codex_session":{"executable":"/private/codex", "home":"/private/auth",
                         "work_directory":"/private/empty"}
    });
    assert!(serde_json::from_value::<GenerationConfig>(value).is_ok());
}

#[test]
fn deployment_accepts_explicit_worker_admission_timeout() {
    let mut value = serde_json::json!({
        "worker":"/private/worker", "artifact_directory":"/private/components",
        "artifact_pin":"a".repeat(64), "model":"m",
        "endpoint":"https://example.test/v1/chat/completions",
        "disclosure_endpoint":"https://example.test/v1/chat/completions",
        "api_key":"test", "max_tokens":512,
        "host_timeout_ms":8000, "provider_timeout_ms":6000,
        "worker_admission_timeout_ms":15000
    });
    let configured: GenerationConfig = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(configured.worker_admission_timeout_ms, 15000);
    value
        .as_object_mut()
        .unwrap()
        .remove("worker_admission_timeout_ms");
    let legacy: GenerationConfig = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(legacy.worker_admission_timeout_ms, 4000);
    for invalid in [
        serde_json::Value::Null,
        serde_json::json!(-1),
        serde_json::json!(1.5),
    ] {
        value["worker_admission_timeout_ms"] = invalid;
        assert!(serde_json::from_value::<GenerationConfig>(value.clone()).is_err());
    }
}

#[test]
fn worker_admission_budget_is_bounded_before_io_and_independent_of_request_budget() {
    for invalid in [0, 30001, u64::MAX] {
        let mut config = explicit_config();
        config.worker_admission_timeout_ms = invalid;
        assert_eq!(
            GenerationService::from_config(config).err().unwrap(),
            "generation_worker_admission_timeout_configuration"
        );
    }
    for millis in [1, 4000, 15000, 30000] {
        let mut config = explicit_config();
        config.worker_admission_timeout_ms = millis;
        // Missing deployment files are reached only after configuration validation.
        assert_eq!(
            GenerationService::from_config(config).err().unwrap(),
            "generation_path_configuration"
        );
    }
}

#[test]
fn explicit_configuration_refuses_unknown_fields_and_invalid_limits_before_io() {
    let value = serde_json::json!({"worker":"/x","artifact_directory":"/y","artifact_pin":"a".repeat(64),"endpoint":"https://example.test/x","disclosure_endpoint":"https://example.test/x","model":"m","api_key":"k","max_tokens":512,"host_timeout_ms":8000,"provider_timeout_ms":6000,"browser_provider":"simulated"});
    assert!(serde_json::from_value::<GenerationConfig>(value).is_err());
    for (host, provider) in [(0, 1), (120001, 1), (8000, 0), (8000, 8000), (8000, 9000)] {
        let mut config = explicit_config();
        config.host_timeout_ms = host;
        config.provider_timeout_ms = provider;
        assert_eq!(
            GenerationService::from_config(config).err().unwrap(),
            "generation_timeout_configuration"
        );
    }
}

#[test]
fn explicit_configuration_never_reports_secret_or_endpoint() {
    let mut config = explicit_config();
    config.disclosure_endpoint = "https://other.invalid/secret".into();
    assert_eq!(
        GenerationService::from_config(config).err().unwrap(),
        "generation_disclosure_configuration"
    );
    let mut config = explicit_config();
    config.api_key = "k".repeat(8193);
    assert_eq!(
        GenerationService::from_config(config).err().unwrap(),
        "generation_provider_configuration"
    );
}

fn artifact_directory() -> PathBuf {
    std::env::var_os("LOOKOUT_GENERATION_TEST_ARTIFACT_DIRECTORY")
        .map(PathBuf::from)
        .expect("set LOOKOUT_GENERATION_TEST_ARTIFACT_DIRECTORY to the built artifacts")
}
fn artifact_pin() -> String {
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(artifact_directory().join("artifact.json")).unwrap())
            .unwrap();
    value["pin"].as_str().unwrap().into()
}

#[test]
fn explicit_configuration_admits_real_pinned_worker_without_calling_provider() {
    let mut config = explicit_config();
    config.worker = std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER")
        .unwrap()
        .into();
    config.artifact_directory = artifact_directory();
    config.artifact_pin = artifact_pin();
    config.worker_admission_timeout_ms = test_admission_timeout().as_millis() as u64;
    let service = GenerationService::from_config(config).unwrap();
    assert_eq!(service.provider_mode(), "openai-compatible");
    assert_eq!(service.host_timeout(), Duration::from_secs(8));
}

#[test]
fn explicit_configuration_rejects_pin_drift_and_symlinked_worker() {
    use std::os::unix::fs::symlink;
    let mut config = explicit_config();
    config.worker = std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER")
        .unwrap()
        .into();
    config.artifact_directory = artifact_directory();
    assert_eq!(
        GenerationService::from_config(config).err().unwrap(),
        "generation_component_configuration"
    );
    let directory = std::env::temp_dir().join(format!("generation-config-{}", std::process::id()));
    assert!(directory.starts_with("/tmp/lookout"));
    std::fs::create_dir(&directory).unwrap();
    let link = directory.join("worker");
    symlink(
        std::env::var_os("LOOKOUT_GENERATION_TEST_WORKER").unwrap(),
        &link,
    )
    .unwrap();
    let mut config = explicit_config();
    config.worker = link;
    config.artifact_directory = artifact_directory();
    config.artifact_pin = artifact_pin();
    let result = GenerationService::from_config(config);
    std::fs::remove_dir_all(&directory).unwrap();
    assert_eq!(result.err().unwrap(), "generation_path_configuration");
}

#[tokio::test]
async fn synchronous_import_validation_does_not_spend_a_second_authority_round_trip() {
    struct SlowCurrent;
    impl Authority for SlowCurrent {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                Ok(())
            })
        }
    }
    let prepared = prepare(input()).unwrap();
    let host = GenerationHost {
        prepared: prepared.clone(),
        provider: Provider::Simulated {
            delay: Duration::ZERO,
        },
        authority: Arc::new(SlowCurrent),
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: Instant::now() + Duration::from_millis(550),
        provider_timeout: Duration::from_millis(100),
        calls: AtomicUsize::new(0),
        error: Mutex::new(None),
    };
    let wire = serde_json::to_vec(&Payload {
        payload: serde_json::to_string(&prepared).unwrap(),
    })
    .unwrap();
    assert!(
        host.invoke("provider", &wire).await.is_ok(),
        "one current observation before disclosure and one after provider completion fit the original deadline"
    );
}

#[tokio::test]
async fn asynchronous_authority_is_deadline_bounded_and_rechecked_after_provider() {
    struct Pending;
    impl Authority for Pending {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(std::future::pending())
        }
    }
    struct AfterProviderRevoked(AtomicUsize);
    impl Authority for AfterProviderRevoked {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async move {
                if self.0.fetch_add(1, Ordering::AcqRel) >= 1 {
                    Err("authority_revoked".into())
                } else {
                    Ok(())
                }
            })
        }
    }
    for (authority, expected) in [
        (
            Arc::new(Pending) as Arc<dyn Authority>,
            "generation_timeout",
        ),
        (
            Arc::new(AfterProviderRevoked(AtomicUsize::new(0))) as Arc<dyn Authority>,
            "authority_revoked",
        ),
    ] {
        let prepared = prepare(input()).unwrap();
        let host = GenerationHost {
            prepared: prepared.clone(),
            provider: Provider::Simulated {
                delay: Duration::ZERO,
            },
            authority,
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: Instant::now() + Duration::from_millis(100),
            provider_timeout: Duration::from_millis(50),
            calls: AtomicUsize::new(0),
            error: Mutex::new(None),
        };
        let wire = serde_json::to_vec(&Payload {
            payload: serde_json::to_string(&prepared).unwrap(),
        })
        .unwrap();
        assert_eq!(host.invoke("provider", &wire).await.unwrap_err(), expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asynchronous_authority_waits_share_worker_admission_capacity() {
    struct Waiting {
        entered: AtomicUsize,
        changed: tokio::sync::Notify,
    }
    impl Authority for Waiting {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async move {
                self.entered.fetch_add(1, Ordering::AcqRel);
                self.changed.notify_one();
                std::future::pending().await
            })
        }
    }
    let service = service(
        Duration::ZERO,
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    let authority = Arc::new(Waiting {
        entered: AtomicUsize::new(0),
        changed: tokio::sync::Notify::new(),
    });
    let mut pending = Vec::new();
    for _ in 0..2 {
        let service = service.clone();
        let authority = authority.clone();
        pending.push(tokio::spawn(async move {
            service.generate(input(), authority).await
        }));
    }
    let reached = tokio::time::timeout(service.host_timeout(), async {
        loop {
            let changed = authority.changed.notified();
            if authority.entered.load(Ordering::Acquire) == 2 {
                break;
            }
            changed.await;
        }
    })
    .await;
    let reserved = service.inner.capacity.available_permits();
    let overflow = service
        .generate(input(), Arc::new(Current(AtomicBool::new(true))))
        .await;
    for task in pending {
        task.abort();
        let _ = task.await;
    }
    assert!(reached.is_ok(), "both admitted authority checks must begin");
    assert_eq!(
        reserved, 0,
        "asynchronous authority work must be admitted before awaiting"
    );
    assert_eq!(overflow.unwrap_err(), "generation_busy");
    assert_eq!(service.inner.capacity.available_permits(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn completed_worker_keeps_capacity_during_final_authority_check() {
    struct FinalCheck {
        checks: AtomicUsize,
        reached: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }
    impl Authority for FinalCheck {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async move {
                self.checks.fetch_add(1, Ordering::AcqRel);
                Ok(())
            })
        }
        fn final_check(&self) -> AuthorityFuture<'_> {
            Box::pin(async move {
                self.reached.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }
    let service = service(
        Duration::ZERO,
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    let authority = Arc::new(FinalCheck {
        checks: AtomicUsize::new(0),
        reached: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let run = tokio::spawn({
        let service = service.clone();
        let authority = authority.clone();
        async move { service.generate(input(), authority).await }
    });
    let reached = tokio::time::timeout(service.host_timeout(), authority.reached.notified()).await;
    let reserved = service.inner.capacity.available_permits();
    run.abort();
    let _ = run.await;
    authority.release.notify_one();
    assert!(
        reached.is_ok(),
        "completed worker must reach final authorization"
    );
    assert_eq!(
        reserved, 1,
        "final asynchronous authorization retains admission"
    );
    wait_for_worker_exit(&service).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_supervision_cannot_skip_provider_disclosure_or_final_refusal() {
    struct Phases {
        disclosure: AtomicUsize,
        final_checks: AtomicUsize,
        refuse_disclosure: bool,
    }
    impl Authority for Phases {
        fn check(&self) -> AuthorityFuture<'_> {
            Box::pin(async { Ok(()) })
        }
        fn disclosure_check(&self) -> AuthorityFuture<'_> {
            Box::pin(async {
                self.disclosure.fetch_add(1, Ordering::AcqRel);
                if self.refuse_disclosure {
                    Err("disclosure_refused".into())
                } else {
                    Ok(())
                }
            })
        }
        fn final_check(&self) -> AuthorityFuture<'_> {
            Box::pin(async {
                self.final_checks.fetch_add(1, Ordering::AcqRel);
                Err("final_refused".into())
            })
        }
    }
    let service = service(
        Duration::ZERO,
        Duration::from_secs(8),
        Duration::from_secs(6),
    );
    for refuse_disclosure in [true, false] {
        let authority = Arc::new(Phases {
            disclosure: AtomicUsize::new(0),
            final_checks: AtomicUsize::new(0),
            refuse_disclosure,
        });
        let error = service
            .generate(input(), authority.clone())
            .await
            .unwrap_err();
        assert_eq!(
            error,
            if refuse_disclosure {
                "disclosure_refused"
            } else {
                "final_refused"
            }
        );
        assert_eq!(authority.disclosure.load(Ordering::Acquire), 1);
        assert_eq!(
            authority.final_checks.load(Ordering::Acquire),
            usize::from(!refuse_disclosure)
        );
        wait_for_worker_exit(&service).await;
    }
}
