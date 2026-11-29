//! Mechanical admission oracle. Original task/source authorization is qualified
//! separately by task integration; these counters are not a task ledger.
use super::*;
use lo_executor::{
    launch::{ImportHost, ReplyImportHost, Request, Session},
    typed::{ReplyEmitter, ReplyHost},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Permit,
    Withdraw,
    Skip,
    Duplicate,
}
struct Admission {
    allowed: bool,
    checks: usize,
    charged: usize,
}
struct ReplyOracle {
    oracle: Oracle,
    mode: Mode,
    admission: Mutex<Admission>,
}
impl ReplyOracle {
    fn new(mode: Mode) -> Self {
        Self {
            oracle: Oracle::default(),
            mode,
            admission: Mutex::new(Admission {
                allowed: true,
                checks: 0,
                charged: 0,
            }),
        }
    }
    fn assert_observed(&self) {
        assert_eq!(self.oracle.calls.lock().unwrap().len(), 1);
        let admission = self.admission.lock().unwrap();
        assert_eq!(admission.checks, 1);
        assert_eq!(
            admission.charged,
            usize::from(matches!(self.mode, Mode::Permit | Mode::Duplicate))
        );
    }
}
impl Host for ReplyOracle {
    fn call<'a>(&'a self, slot: &'a str, tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            let outcome = self.oracle.call(slot, tool, input).await?;
            if self.mode == Mode::Withdraw {
                self.admission.lock().unwrap().allowed = false;
            }
            Ok(outcome)
        })
    }
}
impl ReplyHost for ReplyOracle {
    fn emit_reply(
        &self,
        slot: &str,
        tool: &ToolRef,
        input: &[u8],
        outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String> {
        let call = &self.oracle.calls.lock().unwrap()[0];
        assert_eq!(slot, call.0);
        assert_eq!(tool, &call.1);
        assert_eq!(serde_json::from_slice::<Value>(input).unwrap(), call.2);
        assert_eq!(
            CallOutcome::parse(reply.payload().as_bytes()).unwrap(),
            *outcome
        );
        let mut admission = self.admission.lock().unwrap();
        admission.checks += 1;
        if !admission.allowed {
            return Err("withdrawn".into());
        }
        if self.mode == Mode::Skip {
            return Ok(());
        }
        admission.charged += 1;
        reply.emit()?;
        if self.mode == Mode::Duplicate {
            assert!(reply.emit().is_err());
        }
        // Keep the same admission guard alive until emission is complete.
        assert_eq!(admission.charged, 1);
        Ok(())
    }
}

#[test]
fn confined_reply_requires_current_admission_and_exactly_one_emission() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    for mode in [Mode::Permit, Mode::Withdraw, Mode::Skip, Mode::Duplicate] {
        let host = ReplyOracle::new(mode);
        let result =
            package.execute_with_reply_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host);
        assert_eq!(result.is_ok(), mode == Mode::Permit, "{mode:?}: {result:?}");
        if let Ok(outcome) = result {
            assert_eq!(
                outcome,
                CallOutcome::Complete(ToolResult {
                    content: vec!["host computed".into()],
                    structured: Some(json!(42)),
                })
            );
        }
        host.assert_observed();
    }
}

struct BoundOracle {
    request: Request,
    host: ReplyOracle,
    observed: Mutex<Vec<Request>>,
}
impl ImportHost for BoundOracle {
    fn call<'a>(
        &'a self,
        request: &'a Request,
        slot: &'a str,
        tool: &'a ToolRef,
        input: &'a [u8],
    ) -> HostFuture<'a> {
        assert_eq!(request, &self.request);
        self.observed.lock().unwrap().push(request.clone());
        self.host.call(slot, tool, input)
    }
}
impl ReplyImportHost for BoundOracle {
    fn emit_reply(
        &self,
        request: &Request,
        slot: &str,
        tool: &ToolRef,
        input: &[u8],
        outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String> {
        assert_eq!(request, &self.request);
        self.observed.lock().unwrap().push(request.clone());
        self.host.emit_reply(slot, tool, input, outcome, reply)
    }
}

#[test]
fn both_callbacks_retain_consumed_launch_and_failed_delivery_stays_uncertain() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    for mode in [Mode::Permit, Mode::Withdraw, Mode::Skip, Mode::Duplicate] {
        let session = Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = launch(&session, &package);
        let host = BoundOracle {
            request: start.request.clone(),
            host: ReplyOracle::new(mode),
            observed: Mutex::new(vec![]),
        };
        let result = launch.execute_typed_with_reply_host(&package, &host, || Ok(51));
        assert_eq!(result.is_ok(), mode == Mode::Permit, "{mode:?}: {result:?}");
        host.host.assert_observed();
        assert_eq!(
            *host.observed.lock().unwrap(),
            vec![start.request.clone(); 2]
        );
        assert!(session.consume(start.clone(), || Ok(51)).is_err());
        let proof = session.retire().unwrap();
        assert_eq!(proof.is_some(), mode == Mode::Permit);
        if let Some(proof) = proof {
            assert!(proof.covers(&start.request));
        }
    }
}

#[test]
fn invalid_host_result_never_reaches_reply_admission() {
    let catalog = Catalog::new();
    let package = catalog.admit(std::path::Path::new(env!(
        "CARGO_BIN_EXE_lo-executor-worker"
    )));
    let mut host = ReplyOracle::new(Mode::Permit);
    host.oracle.outcome = Some(CallOutcome::Complete(ToolResult {
        content: vec![],
        structured: Some(json!(101)),
    }));
    assert!(package
        .execute_with_reply_host("proxy", br#"{"kind":0,"left":17,"right":25}"#, &host,)
        .is_err());
    assert_eq!(host.oracle.calls.lock().unwrap().len(), 1);
    let admission = host.admission.lock().unwrap();
    assert_eq!(admission.checks, 0);
    assert_eq!(admission.charged, 0);
}

#[test]
#[ignore = "requires explicit LO_EXECUTOR_CGROUP_ROOT delegation"]
fn qualified_reply_admission_failure_closes_scope_without_refunding_disclosure() {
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
    for mode in [Mode::Permit, Mode::Withdraw, Mode::Skip, Mode::Duplicate] {
        let session = Session::new("worker", "deployment", 1).unwrap();
        let (launch, start) = launch(&session, &package);
        let host = BoundOracle {
            request: start.request.clone(),
            host: ReplyOracle::new(mode),
            observed: Mutex::new(vec![]),
        };
        let mut snapshots = Vec::new();
        let result = launch.execute_typed_with_reply_host_registered(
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
        assert_eq!(result.is_ok(), mode == Mode::Permit, "{mode:?}: {result:?}");
        host.host.assert_observed();
        assert_eq!(
            *host.observed.lock().unwrap(),
            vec![start.request.clone(); 2]
        );
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].0, snapshots[1].0);
        assert!(!snapshots[0].1 && snapshots[1].1);
        let snapshot: Value = serde_json::from_str(&snapshots[0].0).unwrap();
        assert!(!root.join(snapshot["name"].as_str().unwrap()).exists());
        // Proven physical closure permits retirement even after a reply failure;
        // the oracle's disclosure charge survives independently of that proof.
        assert!(session.retire().unwrap().unwrap().covers(&start.request));
    }
}
