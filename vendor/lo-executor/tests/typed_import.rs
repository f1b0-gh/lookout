use lo_executor::{
    digest,
    typed::{Host, HostFuture, ToolRef, TypedDescriptor, TypedPackage},
};
use lo_mcp_wit::{Binding, CallOutcome, ToolResult};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[cfg(target_os = "linux")]
#[path = "typed_import/relay.rs"]
mod relay;
#[cfg(target_os = "linux")]
#[path = "typed_import/reply.rs"]
mod reply;

fn fixture() -> (Vec<u8>, Binding, TypedDescriptor) {
    let artifact: Value =
        serde_json::from_slice(include_bytes!("fixtures/typed-import/artifact.json")).unwrap();
    let binding = Binding::compile(include_bytes!("fixtures/typed-import/binding.json")).unwrap();
    assert_eq!(artifact["binding"], binding.pin());
    let bytes = std::fs::read(format!(
        "tests/fixtures/typed-import/components/{}.wasm",
        artifact["component"].as_str().unwrap()
    ))
    .unwrap();
    let reference = ToolRef {
        binding: binding.pin().into(),
        tool: "arithmetic.add".into(),
    };
    let descriptor = TypedDescriptor {
        format: 1,
        component: digest(&bytes),
        imports: BTreeMap::from([("upstream".into(), reference.clone())]),
        exports: BTreeMap::from([("proxy".into(), reference)]),
    };
    (bytes, binding, descriptor)
}
#[derive(Default)]
struct Oracle {
    calls: Mutex<Vec<(String, ToolRef, Value)>>,
    outcome: Option<CallOutcome>,
}
impl Host for Oracle {
    fn call<'a>(&'a self, slot: &'a str, tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            let input: Value = serde_json::from_slice(input).unwrap();
            self.calls
                .lock()
                .unwrap()
                .push((slot.into(), tool.clone(), input.clone()));
            Ok(self.outcome.clone().unwrap_or_else(|| {
                CallOutcome::Complete(ToolResult {
                    content: vec!["host computed".into()],
                    structured: Some(json!(
                        input["left"].as_i64().unwrap() + input["right"].as_i64().unwrap()
                    )),
                })
            }))
        })
    }
}
fn package() -> TypedPackage {
    let (bytes, binding, descriptor) = fixture();
    TypedPackage::admit(
        &bytes,
        descriptor.clone(),
        vec![binding],
        &descriptor.pin().unwrap(),
    )
    .unwrap()
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}
#[test]
fn real_async_import_reaches_exact_installed_slot_and_preserves_outcomes() {
    let package = package();
    let rt = runtime();
    assert_eq!(
        rt.block_on(package.execute("proxy", br#"{"kind":0,"left":17,"right":25}"#))
            .unwrap_err(),
        "typed_host_required"
    );
    for outcome in [
        CallOutcome::Complete(ToolResult {
            content: vec!["host computed".into()],
            structured: Some(json!(42)),
        }),
        CallOutcome::ToolError(ToolResult {
            content: vec!["effect may have happened".into()],
            structured: Some(json!(0)),
        }),
        CallOutcome::ProtocolError {
            code: -32602,
            message: "protocol failure".into(),
        },
        CallOutcome::Trap("host trap".into()),
        CallOutcome::Cancelled,
        CallOutcome::Unknown,
        CallOutcome::UnsupportedResult,
    ] {
        let host = Arc::new(Oracle {
            outcome: Some(outcome.clone()),
            ..Default::default()
        });
        assert_eq!(
            rt.block_on(package.execute_with_host(
                "proxy",
                br#"{"kind":0,"left":17,"right":25}"#,
                host.clone()
            ))
            .unwrap(),
            outcome
        );
        let calls = host.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "upstream");
        assert_eq!(calls[0].1, fixture().2.imports["upstream"]);
        assert_eq!(calls[0].2, json!({"kind":0,"left":17,"right":25}));
    }
}
#[test]
fn invalid_values_never_reach_host_and_call_ceiling_is_enforced() {
    let package = package();
    let rt = runtime();
    let host = Arc::new(Oracle::default());
    for input in [
        br#"{"kind":0,"left":1001,"right":1}"#.as_slice(),
        br#"{"kind":0,"left":1,"right":1,"endpoint":"http://evil"}"#,
    ] {
        assert!(rt
            .block_on(package.execute_with_host("proxy", input, host.clone()))
            .is_err());
    }
    assert!(host.calls.lock().unwrap().is_empty());
    let outcome = rt
        .block_on(package.execute_with_host(
            "proxy",
            br#"{"kind":6,"left":1,"right":1}"#,
            host.clone(),
        ))
        .unwrap();
    assert!(matches!(outcome, CallOutcome::Trap(_)));
    assert_eq!(host.calls.lock().unwrap().len(), 32);
    let host = Arc::new(Oracle {
        outcome: Some(CallOutcome::Complete(ToolResult {
            content: vec![],
            structured: Some(json!(101)),
        })),
        ..Default::default()
    });
    assert!(matches!(
        rt.block_on(package.execute_with_host("proxy", br#"{"kind":0,"left":1,"right":1}"#, host))
            .unwrap(),
        CallOutcome::Trap(_)
    ));
}

struct Catalog(std::path::PathBuf);
impl Catalog {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "lo-typed-import-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let (bytes, binding, descriptor) = fixture();
        std::fs::write(path.join(format!("{}.wasm", descriptor.component)), bytes).unwrap();
        std::fs::write(
            path.join(format!("{}.binding.json", binding.pin())),
            include_bytes!("fixtures/typed-import/binding.json"),
        )
        .unwrap();
        Self(path)
    }
    fn admit(&self, executable: &std::path::Path) -> lo_executor::typed::WorkerPackage {
        let descriptor = fixture().2;
        lo_executor::typed::WorkerPackage::admit(
            executable,
            &self.0,
            descriptor.clone(),
            &descriptor.pin().unwrap(),
        )
        .unwrap()
    }
}
impl Drop for Catalog {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn confined_component_round_trip_uses_parent_host_and_rechecks_installed_files() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    let host = Oracle::default();
    assert_eq!(
        package
            .execute_with_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host)
            .unwrap(),
        CallOutcome::Complete(ToolResult {
            content: vec!["host computed".into()],
            structured: Some(json!(42))
        })
    );
    assert_eq!(host.calls.lock().unwrap().len(), 1);
    assert!(package
        .execute("proxy", br#"{"kind":0,"left":17,"right":25}"#)
        .is_err());
    assert!(package
        .execute_with_host(
            "proxy",
            br#"{"kind":0,"left":1,"right":1,"credentials":"secret"}"#,
            &host
        )
        .is_err());
    assert_eq!(host.calls.lock().unwrap().len(), 1);
    std::fs::write(
        catalog.0.join(format!("{}.wasm", fixture().2.component)),
        b"substituted",
    )
    .unwrap();
    assert!(package
        .execute_with_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host)
        .is_err());
    assert_eq!(host.calls.lock().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
fn scripted_worker(catalog: &Catalog, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = catalog.0.join("scripted-worker.py");
    let source=format!("#!/usr/bin/python3\nimport os,sys,json,struct,time\nif sys.argv[1] == 'run-typed':\n os.execv({0:?},[{0:?}]+sys.argv[1:])\ndef read():\n n=struct.unpack('!I',sys.stdin.buffer.read(4))[0]\n return json.loads(sys.stdin.buffer.read(n))\ndef send(v):\n b=json.dumps(v).encode();sys.stdout.buffer.write(struct.pack('!I',len(b))+b);sys.stdout.buffer.flush()\nread()\n{body}\n",env!("CARGO_BIN_EXE_lo-executor-worker"));
    std::fs::write(&path, source).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}
#[cfg(target_os = "linux")]
#[test]
fn malformed_frames_unknown_slots_and_replayed_calls_fail_closed() {
    for (body,expected_calls) in [
        ("send({'kind':'Call','id':1,'slot':'uninstalled','input':'{}'})",0),
        ("send({'kind':'Call','id':1,'slot':'upstream','input':'{}','endpoint':'https://evil'})",0),
        ("send({'kind':'Call','id':2,'slot':'upstream','input':'{\"kind\":0,\"left\":1,\"right\":1}'})",0),
        ("send({'kind':'Call','id':1,'slot':'upstream','input':'{\"kind\":0,\"left\":1001,\"right\":1}'})",0),
        ("sys.stdout.buffer.write(struct.pack('!I',65537));sys.stdout.buffer.flush()",0),
        ("sys.stdout.buffer.write(struct.pack('!I',50)+b'{}');sys.stdout.buffer.flush()",0),
        ("send({'kind':'Call','id':1,'slot':'upstream','input':'{\"kind\":0,\"left\":1,\"right\":1}'});read();send({'kind':'Call','id':1,'slot':'upstream','input':'{\"kind\":0,\"left\":1,\"right\":1}'})",1),
        ("send({'kind':'Finished','result':{'Ok':'{\"kind\":\"Unknown\"}'}});send({'kind':'Finished','result':{'Ok':'{\"kind\":\"Unknown\"}'}})",0),
    ] {
        let catalog=Catalog::new();let executable=scripted_worker(&catalog,body);let package=catalog.admit(&executable);let host=Oracle::default();
        assert!(package.execute_with_host("proxy",br#"{"kind":0,"left":1,"right":1}"#,&host).is_err(),"accepted {body}");
        assert_eq!(host.calls.lock().unwrap().len(),expected_calls,"wrong dispatch count for {body}");
    }
}
struct WaitingHost;
impl Host for WaitingHost {
    fn call<'a>(&'a self, _: &'a str, _: &'a ToolRef, _: &'a [u8]) -> HostFuture<'a> {
        Box::pin(std::future::pending())
    }
}

struct DelayedHost {
    oracle: Oracle,
    delay: std::time::Duration,
}
impl Host for DelayedHost {
    fn call<'a>(&'a self, slot: &'a str, tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            let outcome = self.oracle.call(slot, tool, input).await?;
            tokio::time::sleep(self.delay).await;
            Ok(outcome)
        })
    }
}

#[test]
fn trusted_host_wait_profile_allows_slow_native_admission() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    let package = package
        .with_host_timeout(std::time::Duration::from_secs(8))
        .unwrap();
    let host = DelayedHost {
        oracle: Oracle::default(),
        delay: std::time::Duration::from_millis(4200),
    };
    let outcome = package
        .execute_with_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host)
        .unwrap();
    assert!(
        matches!(outcome, CallOutcome::Complete(ToolResult { structured: Some(value), .. }) if value == json!(42))
    );
    assert_eq!(host.oracle.calls.lock().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_host_wait_profile_reaches_confined_child() {
    let root = std::path::PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("explicit delegation"),
    );
    let catalog = Catalog::new();
    let descriptor = fixture().2;
    let package = lo_executor::typed::WorkerPackage::admit_supervised(
        std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
        &catalog.0,
        descriptor.clone(),
        &descriptor.pin().unwrap(),
        &root,
    )
    .unwrap()
    .with_host_timeout(std::time::Duration::from_secs(8))
    .unwrap();
    let host = DelayedHost {
        oracle: Oracle::default(),
        delay: std::time::Duration::from_millis(4200),
    };
    let outcome = package
        .execute_with_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host)
        .unwrap();
    assert!(
        matches!(outcome, CallOutcome::Complete(ToolResult { structured: Some(value), .. }) if value == json!(42))
    );
    assert_eq!(host.oracle.calls.lock().unwrap().len(), 1);
}

#[test]
fn invalid_host_wait_profiles_are_refused() {
    use std::time::Duration;
    let catalog = Catalog::new();
    for timeout in [
        Duration::ZERO,
        Duration::from_nanos(999999),
        Duration::from_secs(121),
        Duration::MAX,
    ] {
        let package = catalog.admit(std::path::Path::new(env!(
            "CARGO_BIN_EXE_lo-executor-worker"
        )));
        assert!(
            matches!(package.with_host_timeout(timeout), Err(error) if error == "typed_host_timeout_configuration")
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_host_wait_is_cumulative_across_calls() {
    let catalog = Catalog::new();
    let executable = scripted_worker(&catalog, "send({'kind':'Call','id':1,'slot':'upstream','input':'{\"kind\":0,\"left\":1,\"right\":1}'});read();send({'kind':'Call','id':2,'slot':'upstream','input':'{\"kind\":0,\"left\":1,\"right\":1}'});read();send({'kind':'Finished','result':{'Ok':'{\"kind\":\"Unknown\"}'}})");
    let package = catalog
        .admit(&executable)
        .with_host_timeout(std::time::Duration::from_secs(1))
        .unwrap();
    let host = DelayedHost {
        oracle: Oracle::default(),
        delay: std::time::Duration::from_millis(700),
    };
    let start = std::time::Instant::now();
    assert!(package
        .execute_with_host("proxy", br#"{"kind":0,"left":1,"right":1}"#, &host)
        .is_err());
    assert_eq!(host.oracle.calls.lock().unwrap().len(), 2);
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
}

#[test]
fn waiting_host_and_incomplete_worker_obey_the_process_deadline() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    let start = std::time::Instant::now();
    assert!(package
        .execute_with_host("proxy", br#"{"kind":0,"left":1,"right":1}"#, &WaitingHost)
        .is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(7));
    #[cfg(target_os = "linux")]
    {
        let exe=scripted_worker(&catalog,"sys.stdout.buffer.write(struct.pack('!I',10)+b'{');sys.stdout.buffer.flush();time.sleep(30)");
        let package = catalog.admit(&exe);
        let start = std::time::Instant::now();
        assert!(package
            .execute_with_host(
                "proxy",
                br#"{"kind":0,"left":1,"right":1}"#,
                &Oracle::default()
            )
            .is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(7));
    }
}

struct LaunchOracle {
    request: lo_executor::launch::Request,
    oracle: Oracle,
    wait: bool,
}
impl lo_executor::launch::ImportHost for LaunchOracle {
    fn call<'a>(
        &'a self,
        request: &'a lo_executor::launch::Request,
        slot: &'a str,
        tool: &'a ToolRef,
        input: &'a [u8],
    ) -> HostFuture<'a> {
        assert_eq!(
            request, &self.request,
            "host correlation was not supplied by the consumed launch"
        );
        Box::pin(async move {
            let outcome = self.oracle.call(slot, tool, input).await?;
            if self.wait {
                std::future::pending::<()>().await;
            }
            Ok(outcome)
        })
    }
}
fn launch(
    session: &lo_executor::launch::Session,
    package: &lo_executor::typed::WorkerPackage,
) -> (lo_executor::launch::Launch, lo_executor::launch::Start) {
    let input = r#"{"kind":0,"left":17,"right":25}"#;
    let request = session
        .request(lo_executor::launch::Binding {
            task: "original-task".into(),
            invocation: "original-node-invocation".into(),
            attempt: 7,
            generation: 11,
            package: package.pin().into(),
            action: "proxy".into(),
            input_digest: digest(input.as_bytes()),
            context_digest: digest(b"retained graph, root and current revisions"),
            resource_profile: None,
            not_after: 100,
        })
        .unwrap();
    let start = lo_executor::launch::Start {
        request,
        input: input.into(),
    };
    (session.consume(start.clone(), || Ok(50)).unwrap(), start)
}
#[test]
fn host_calls_use_consumed_launch_correlation_and_do_not_make_failure_quiescent() {
    for wait in [false, true] {
        let catalog = Catalog::new();
        let package = catalog.admit(std::path::Path::new(env!(
            "CARGO_BIN_EXE_lo-executor-worker"
        )));
        let session = lo_executor::launch::Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = launch(&session, &package);
        let host = LaunchOracle {
            request: start.request.clone(),
            oracle: Oracle::default(),
            wait,
        };
        let result = launch.execute_typed_with_host(&package, &host, || Ok(51));
        assert_eq!(result.is_ok(), !wait);
        assert_eq!(host.oracle.calls.lock().unwrap().len(), 1);
        assert!(session.consume(start.clone(), || Ok(51)).is_err());
        let retired = session.retire().unwrap();
        assert_eq!(retired.is_some(), !wait);
        if let Some(retired) = retired {
            assert!(retired.covers(&start.request));
        }
    }
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_host_call_success_and_timeout_close_the_actual_scope() {
    let root = std::path::PathBuf::from(
        std::env::var_os("LO_EXECUTOR_CGROUP_ROOT").expect("explicit delegation"),
    );
    for wait in [false, true] {
        let catalog = Catalog::new();
        let descriptor = fixture().2;
        let package = lo_executor::typed::WorkerPackage::admit_supervised(
            std::path::Path::new(env!("CARGO_BIN_EXE_lo-executor-worker")),
            &catalog.0,
            descriptor.clone(),
            &descriptor.pin().unwrap(),
            &root,
        )
        .unwrap();
        let session = lo_executor::launch::Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = launch(&session, &package);
        let host = LaunchOracle {
            request: start.request.clone(),
            oracle: Oracle::default(),
            wait,
        };
        let mut snapshots = Vec::new();
        let result = launch.execute_typed_with_host_registered(
            &package,
            &host,
            || Ok(51),
            |event| {
                assert_eq!(event.request(), &start.request);
                let snapshot: Value = serde_json::from_str(event.snapshot()).unwrap();
                let path = root.join(snapshot["name"].as_str().unwrap());
                let events = std::fs::read_to_string(path.join("cgroup.events")).unwrap();
                assert!(events.lines().any(|line| line
                    == if event.closed() {
                        "populated 0"
                    } else {
                        "populated 1"
                    }));
                snapshots.push((event.snapshot().to_owned(), event.closed()));
                Ok(())
            },
        );
        assert_eq!(result.is_ok(), !wait);
        assert_eq!(host.oracle.calls.lock().unwrap().len(), 1);
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].0, snapshots[1].0);
        assert!(!snapshots[0].1 && snapshots[1].1);
        let snapshot: Value = serde_json::from_str(&snapshots[0].0).unwrap();
        assert!(!root.join(snapshot["name"].as_str().unwrap()).exists());
        assert!(session.retire().unwrap().unwrap().covers(&start.request));
        // Physical closure says nothing about whether the host's upstream effect applied.
    }
}

#[cfg(target_os = "linux")]
#[test]
fn aggregate_channel_budget_applies_even_to_individually_valid_calls() {
    let catalog = Catalog::new();
    let script="arguments=json.dumps({'kind':0,'left':1,'right':1}).ljust(8192)\nfor i in range(1,33):\n send({'kind':'Call','id':i,'slot':'upstream','input':arguments})\n read()\nsend({'kind':'Finished','result':{'Ok':'{\"kind\":\"Unknown\"}'}})";
    let exe = scripted_worker(&catalog, script);
    let package = catalog.admit(&exe);
    let host = Oracle {
        outcome: Some(CallOutcome::Complete(ToolResult {
            content: vec!["x".repeat(8000)],
            structured: Some(json!(2)),
        })),
        ..Default::default()
    };
    assert!(package
        .execute_with_host("proxy", br#"{"kind":0,"left":1,"right":1}"#, &host)
        .is_err());
    assert_eq!(
        host.calls.lock().unwrap().len(),
        32,
        "expected aggregate byte refusal after individually valid dispatches"
    );
}
#[cfg(target_os = "linux")]
#[test]
fn confined_guest_rejects_substituted_return_sequence_and_extra_reply_fields() {
    use std::io::{Read, Write};
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn read(input: &mut impl Read) -> Value {
        let mut length = [0; 4];
        input.read_exact(&mut length).unwrap();
        let length = u32::from_be_bytes(length) as usize;
        assert!(length <= 65536);
        let mut bytes = vec![0; length];
        input.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    fn write(output: &mut impl Write, value: Value) {
        let bytes = serde_json::to_vec(&value).unwrap();
        output
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        output.write_all(&bytes).unwrap();
        output.flush().unwrap();
    }
    for reply in [
        json!({"kind":"Return","id":2,"outcome":"{\"kind\":\"Unknown\"}"}),
        json!({"kind":"Return","id":1,"outcome":"{\"kind\":\"Unknown\"}","credentials":"injected"}),
    ] {
        let catalog = Catalog::new();
        let descriptor = fixture().2;
        let mut child = Child(
            std::process::Command::new(env!("CARGO_BIN_EXE_lo-executor-worker"))
                .env_clear()
                .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
                .arg("run-typed-duplex")
                .arg(&catalog.0)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut input = child.0.stdin.take().unwrap();
        let mut output = child.0.stdout.take().unwrap();
        write(
            &mut input,
            json!({"descriptor":descriptor,"approved":descriptor.pin().unwrap(),"operation":{"kind":"Execute","action":"proxy","input":"{\"kind\":0,\"left\":1,\"right\":1}"}}),
        );
        let call = read(&mut output);
        assert_eq!(call.as_object().unwrap().len(), 4);
        assert_eq!(call["kind"], "Call");
        assert_eq!(call["slot"], "upstream");
        assert_eq!(call["id"], 1);
        write(&mut input, reply);
        drop(input);
        let final_reply = read(&mut output);
        assert_eq!(final_reply["kind"], "Finished");
        let outcome =
            CallOutcome::parse(final_reply["result"]["Ok"].as_str().unwrap().as_bytes()).unwrap();
        assert!(matches!(outcome, CallOutcome::Trap(_)));
        assert_eq!(output.read(&mut [0]).unwrap(), 0);
        assert!(child.0.wait().unwrap().success());
    }
}
