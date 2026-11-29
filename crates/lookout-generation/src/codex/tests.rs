use super::*;
use std::{
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    session: CodexSession,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        let run = std::env::var_os("LOOKOUT_RUN")
            .map(PathBuf::from)
            .expect("set owned LOOKOUT_RUN");
        assert_eq!(run.parent(), Some(std::path::Path::new("/tmp/lookout")));
        crate::owned_path(&run, true).unwrap();
        let root = run.join(format!(
            "codex-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let home = root.join("home");
        let work = root.join("work");
        std::fs::create_dir(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(&work).unwrap();
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(home.join("mode"), mode).unwrap();
        let executable = root.join("peer");
        std::fs::write(
            &executable,
            include_bytes!("../../tests/support/codex-fixture.py"),
        )
        .unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        let session = CodexSession::new(
            CodexSessionConfig {
                executable,
                home,
                work_directory: work,
            },
            "https://chatgpt.com".into(),
            "qualification-model".into(),
            Some("low".into()),
        )
        .unwrap();
        Self { root, session }
    }
    async fn started(&self) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(bytes) = std::fs::read(self.session.config.home.join("started.json"))
                    && let Ok(value) = serde_json::from_slice(&bytes)
                {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer starts")
    }
    async fn reaped(&self) {
        let permits = tokio::time::timeout(
            Duration::from_secs(10),
            self.session.capacity.clone().acquire_many_owned(2),
        )
        .await
        .unwrap()
        .unwrap();
        drop(permits);
        let started = self.started().await;
        let parent = Pid::from_raw(started["parent"].as_i64().unwrap() as i32).unwrap();
        assert_eq!(
            rustix::process::test_kill_process(parent),
            Err(rustix::io::Errno::SRCH),
            "direct child reaped before capacity is released"
        );
        if let Some(child) = started["child"].as_u64() {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    match std::fs::read_to_string(format!("/proc/{child}/stat")) {
                        Err(_) => break,
                        Ok(state)
                            if state.split(") ").nth(1).is_some_and(|s| s.starts_with('Z')) =>
                        {
                            break;
                        }
                        _ => tokio::time::sleep(Duration::from_millis(10)).await,
                    }
                }
            })
            .await
            .expect("process-group descendant terminated");
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
fn prepared() -> Prepared {
    lookout_generation_component::prepare(crate::tests::input()).unwrap()
}

#[tokio::test]
async fn codex_protocol_completes_only_a_correlated_model_answer() {
    for mode in ["good", "early-warning"] {
        let fixture = Fixture::new(mode);
        let proposal = fixture.session.generate(&prepared()).await.unwrap();
        assert!(matches!(proposal,Proposal::Candidate{sql,..} if sql=="SELECT COUNT(*) FROM logs"));
        fixture.reaped().await;
    }
}
#[tokio::test]
async fn codex_refuses_malformed_tools_rerouting_auth_and_incomplete_turns() {
    for mode in [
        "malformed",
        "oversized",
        "truncated",
        "aggregate",
        "flood",
        "api-key",
        "auth-change",
        "auth-null",
        "redirected-provider",
        "wrong-model",
        "tool-request",
        "tool-item",
        "rerouted",
        "invalid-proposal",
        "wrong-thread",
        "early-foreign",
        "pre-input-answer",
        "incomplete",
        "duplicate-answer",
    ] {
        let fixture = Fixture::new(mode);
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            fixture.session.generate(&prepared()),
        )
        .await
        .expect(mode);
        assert!(result.is_err(), "{mode}");
        fixture.reaped().await;
    }
}
#[tokio::test]
async fn unconfirmed_cleanup_retires_its_admission_slot() {
    let capacity = Arc::new(Semaphore::new(1));
    let reservation = Reservation(Some(capacity.clone().try_acquire_owned().unwrap()));
    drop(reservation);
    assert_eq!(capacity.available_permits(), 0);
}
#[test]
fn failed_group_termination_cannot_release_a_reaped_leaders_capacity() {
    for (group, reaped, released) in [
        (Ok(()), true, true),
        (Err(rustix::io::Errno::SRCH), true, true),
        (Err(rustix::io::Errno::PERM), true, false),
        (Ok(()), false, false),
    ] {
        let capacity = Arc::new(Semaphore::new(1));
        let mut reservation = Reservation(Some(capacity.clone().try_acquire_owned().unwrap()));
        assert_eq!(
            complete_cleanup(&mut reservation, group, reaped).is_ok(),
            released
        );
        drop(reservation);
        assert_eq!(capacity.available_permits(), usize::from(released));
    }
}
#[tokio::test]
async fn codex_cancellation_kills_and_reaps_the_process_group_before_reuse() {
    for mode in ["stall", "inherited-pipe"] {
        let fixture = Fixture::new(mode);
        let session = fixture.session.clone();
        let task = tokio::spawn(async move { session.generate(&prepared()).await });
        fixture.started().await;
        assert_eq!(fixture.session.capacity.available_permits(), 1);
        task.abort();
        let _ = task.await;
        fixture.reaped().await;
    }
}
#[tokio::test]
async fn codex_capacity_is_shared_and_overload_starts_no_third_child() {
    let fixture = Fixture::new("stall");
    let hold = fixture
        .session
        .capacity
        .clone()
        .acquire_many_owned(2)
        .await
        .unwrap();
    assert_eq!(
        fixture.session.generate(&prepared()).await.unwrap_err(),
        "generation_busy"
    );
    assert!(!fixture.session.config.home.join("started.json").exists());
    drop(hold);
}
#[test]
fn codex_configuration_refuses_ignored_secrets_and_nonempty_workspaces() {
    let fixture = Fixture::new("good");
    std::fs::write(
        fixture.session.config.work_directory.join("private"),
        "unrelated context",
    )
    .unwrap();
    assert!(
        CodexSession::new(
            fixture.session.config.clone(),
            "https://chatgpt.com".into(),
            "m".into(),
            None
        )
        .is_err()
    );
    let mut config = crate::tests::explicit_config();
    config.codex_session = Some(fixture.session.config.clone());
    assert_eq!(
        crate::GenerationService::from_config(config).err().unwrap(),
        "generation_provider_configuration"
    );
}
#[test]
fn codex_work_directory_must_be_representable_in_json_rpc() {
    use std::os::unix::ffi::OsStringExt;
    let fixture = Fixture::new("good");
    let invalid = fixture.root.join(std::ffi::OsString::from_vec(vec![0xff]));
    std::fs::create_dir(&invalid).unwrap();
    std::fs::set_permissions(&invalid, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut config = fixture.session.config.clone();
    config.work_directory = invalid;
    assert!(CodexSession::new(config, "https://chatgpt.com".into(), "m".into(), None).is_err());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an explicit owned deployment config and current Codex ChatGPT login"]
async fn real_codex_session_generates_a_proposal() {
    let path = PathBuf::from(
        std::env::var_os("LOOKOUT_CODEX_SESSION_TEST_CONFIG").expect("explicit config path"),
    );
    crate::owned_path(&path, false).unwrap();
    let config: crate::GenerationConfig =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(config.codex_session.is_some());
    let model = config.model.clone();
    let service = crate::GenerationService::from_config(config).unwrap();
    struct Current;
    impl crate::Authority for Current {
        fn check(&self) -> crate::AuthorityFuture<'_> {
            Box::pin(async { Ok(()) })
        }
    }
    // This exercises the real isolated LO worker, maintained WASI component and
    // actual configured model. The test authority is not native deployment proof.
    let response = service
        .generate(crate::tests::input(), Arc::new(Current))
        .await
        .unwrap();
    assert_eq!(response.provider, "codex-session");
    assert_eq!(response.model, model);
    assert!(matches!(response.proposal, Proposal::Candidate { .. }));
    assert_eq!(service.inner.capacity.available_permits(), 2);
    let crate::provider::Provider::CodexSession(session) = &service.inner.provider else {
        panic!("explicit Codex provider required");
    };
    assert_eq!(session.capacity.available_permits(), 2);
}
