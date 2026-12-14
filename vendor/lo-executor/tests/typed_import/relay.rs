//! Mechanical remote-recipient forwarding. This oracle supplies neither a
//! native HTTP release nor source authority; those require integration tests.
use super::*;
use lo_executor::{
    launch::{ImportHost, RelayImportHost, Request, Session},
    typed::ReplyEmitter,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Deliver,
    Expired,
    Missing,
    Duplicate,
    NativeRuntime,
}
struct Recipient {
    request: Request,
    oracle: Oracle,
    mode: Mode,
    observations: Mutex<Vec<Request>>,
}
impl ImportHost for Recipient {
    fn call<'a>(
        &'a self,
        request: &'a Request,
        slot: &'a str,
        tool: &'a ToolRef,
        input: &'a [u8],
    ) -> HostFuture<'a> {
        assert_eq!(request, &self.request);
        self.observations.lock().unwrap().push(request.clone());
        if self.mode == Mode::NativeRuntime
            && tokio::runtime::Handle::current().runtime_flavor()
                != tokio::runtime::RuntimeFlavor::MultiThread
        {
            return Box::pin(async {
                Err("native custody requires the host multithread runtime".into())
            });
        }
        self.oracle.call(slot, tool, input)
    }
}
impl RelayImportHost for Recipient {
    fn forward_reply(
        &self,
        request: &Request,
        slot: &str,
        tool: &ToolRef,
        input: &[u8],
        outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String> {
        assert_eq!(request, &self.request);
        self.observations.lock().unwrap().push(request.clone());
        let calls = self.oracle.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(slot, calls[0].0);
        assert_eq!(tool, &calls[0].1);
        assert_eq!(serde_json::from_slice::<Value>(input).unwrap(), calls[0].2);
        assert_eq!(
            CallOutcome::parse(reply.payload().as_bytes()).unwrap(),
            *outcome
        );
        match self.mode {
            Mode::Expired => Err("local launch expired after receiving input".into()),
            Mode::Missing => Ok(()),
            Mode::Deliver | Mode::Duplicate | Mode::NativeRuntime => {
                reply.emit()?;
                if self.mode == Mode::Duplicate {
                    assert!(reply.emit().is_err());
                }
                Ok(())
            }
        }
    }
}

#[test]
fn native_host_runtime_survives_the_blocking_confined_execution_boundary() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(async {
        tokio::task::spawn_blocking(|| {
            let catalog = Catalog::new();
            let package = catalog.admit(std::path::Path::new(env!(
                "CARGO_BIN_EXE_lo-executor-worker"
            )));
            let session = Session::new("worker", "deployment", 1).unwrap();
            let (launch, start) = super::launch(&session, &package);
            let recipient = Recipient {
                request: start.request,
                oracle: Oracle::default(),
                mode: Mode::NativeRuntime,
                observations: Mutex::new(vec![]),
            };
            launch.execute_typed_with_relay_host(&package, &recipient, || Ok(51))
        })
        .await
        .unwrap()
    });
    assert!(
        result.is_ok(),
        "native host execution lost its runtime: {result:?}"
    );
}

#[test]
fn relayed_reply_preserves_consumed_launch_and_requires_one_checked_write() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    for mode in [Mode::Deliver, Mode::Expired, Mode::Missing, Mode::Duplicate] {
        let session = Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = super::launch(&session, &package);
        let recipient = Recipient {
            request: start.request.clone(),
            oracle: Oracle::default(),
            mode,
            observations: Mutex::new(vec![]),
        };
        let result = launch.execute_typed_with_relay_host(&package, &recipient, || Ok(51));
        assert_eq!(
            result.is_ok(),
            mode == Mode::Deliver,
            "{mode:?}: {result:?}"
        );
        if let Ok(outcome) = result {
            assert_eq!(
                outcome,
                CallOutcome::Complete(ToolResult {
                    content: vec!["host computed".into()],
                    structured: Some(json!(42)),
                })
            );
        }
        assert_eq!(
            *recipient.observations.lock().unwrap(),
            vec![start.request.clone(); 2]
        );
        assert!(session.consume(start.clone(), || Ok(51)).is_err());
        assert_eq!(session.retire().unwrap().is_some(), mode == Mode::Deliver);
    }
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_relay_failure_closes_original_scope_without_restoring_launch() {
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
    .unwrap();
    for mode in [Mode::Deliver, Mode::Expired, Mode::Missing, Mode::Duplicate] {
        let session = Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = super::launch(&session, &package);
        let recipient = Recipient {
            request: start.request.clone(),
            oracle: Oracle::default(),
            mode,
            observations: Mutex::new(vec![]),
        };
        let mut events = vec![];
        let result = launch.execute_typed_with_relay_host_registered(
            &package,
            &recipient,
            || Ok(51),
            |event| {
                assert_eq!(event.request(), &start.request);
                let snapshot: Value = serde_json::from_str(event.snapshot()).unwrap();
                let path = root.join(snapshot["name"].as_str().unwrap());
                let population = std::fs::read_to_string(path.join("cgroup.events")).unwrap();
                assert!(population.lines().any(|line| line
                    == if event.closed() {
                        "populated 0"
                    } else {
                        "populated 1"
                    }));
                events.push((event.snapshot().to_owned(), event.closed()));
                Ok(())
            },
        );
        assert_eq!(
            result.is_ok(),
            mode == Mode::Deliver,
            "{mode:?}: {result:?}"
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, events[1].0);
        assert!(!events[0].1 && events[1].1);
        let snapshot: Value = serde_json::from_str(&events[0].0).unwrap();
        assert!(!root.join(snapshot["name"].as_str().unwrap()).exists());
        assert!(session.consume(start.clone(), || Ok(51)).is_err());
        // Physical closure proves local quiescence, never provider non-application.
        assert!(session.retire().unwrap().unwrap().covers(&start.request));
    }
}
