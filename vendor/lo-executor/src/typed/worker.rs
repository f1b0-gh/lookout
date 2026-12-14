//! Typed export execution and host-mediated imports through the isolation runner.
use super::{ToolRef, TypedDescriptor, TypedPackage};
use crate::worker::{transport::Transport, Execution, ScopeObserver};
use lo_mcp_wit::{binding::Tool, Binding, CallOutcome};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    descriptor: TypedDescriptor,
    approved: String,
    operation: Operation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inspection_timeout_ms: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Operation {
    Inspect,
    Execute { action: String, input: String },
}

pub struct WorkerPackage {
    transport: Transport,
    descriptor: TypedDescriptor,
    approved: String,
    bindings: BTreeMap<String, Binding>,
    host_timeout_ms: Option<u64>,
    inspection_timeout_ms: Option<u64>,
}
fn host_timeout(millis: Option<u64>) -> Result<Duration, String> {
    let millis = millis.unwrap_or(4000);
    if !(1..=120000).contains(&millis) {
        return Err("typed_host_timeout_configuration".into());
    }
    Ok(Duration::from_millis(millis))
}
fn inspection_timeout(millis: Option<u64>) -> Result<Duration, String> {
    let millis = millis.unwrap_or(4000);
    if !(1..=30000).contains(&millis) {
        return Err("typed_inspection_timeout_configuration".into());
    }
    Ok(Duration::from_millis(millis))
}
#[derive(Clone, Copy)]
enum HostMode<'a> {
    Plain(&'a dyn super::Host),
    Reply(&'a dyn super::ReplyHost),
    Relay(&'a dyn super::RelayHost),
}
impl HostMode<'_> {
    fn host(&self) -> &dyn super::Host {
        match self {
            Self::Plain(host) => *host,
            Self::Reply(host) => *host,
            Self::Relay(host) => *host,
        }
    }
}

#[cfg(target_os = "linux")]
enum HostRuntime {
    Shared(tokio::runtime::Handle),
    Local(tokio::runtime::Runtime),
}
#[cfg(target_os = "linux")]
impl HostRuntime {
    fn new() -> Result<Self, String> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return Ok(Self::Shared(handle));
            }
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map(Self::Local)
            .map_err(|_| "typed_runtime".into())
    }
    fn block_on<F: std::future::Future>(&self, future: F) -> F::Output {
        match self {
            Self::Shared(handle) => handle.block_on(future),
            Self::Local(runtime) => runtime.block_on(future),
        }
    }
}
impl WorkerPackage {
    #[cfg(target_os = "linux")]
    pub fn admit_supervised(
        executable: &Path,
        directory: &Path,
        descriptor: TypedDescriptor,
        approved: &str,
        cgroup_root: &Path,
    ) -> Result<Self, String> {
        Self::admit_inner(
            executable,
            directory,
            descriptor,
            approved,
            Some(cgroup_root.canonicalize().map_err(|e| e.to_string())?),
            None,
            None,
        )
    }
    pub fn admit(
        executable: &Path,
        directory: &Path,
        descriptor: TypedDescriptor,
        approved: &str,
    ) -> Result<Self, String> {
        Self::admit_inner(
            executable, directory, descriptor, approved, None, None, None,
        )
    }
    /// Inspect under an explicit trusted deployment budget (1ms..=30s).
    /// The default remains four seconds. This does not extend execution budgets,
    /// authority, guest fuel or memory. Nondefault budgets require a worker that
    /// understands the inspection protocol field; older workers reject it.
    pub fn admit_with_inspection_timeout(
        executable: &Path,
        directory: &Path,
        descriptor: TypedDescriptor,
        approved: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        if timeout > Duration::from_secs(30) {
            return Err("typed_inspection_timeout_configuration".into());
        }
        let millis = u64::try_from(timeout.as_millis())
            .map_err(|_| "typed_inspection_timeout_configuration")?;
        inspection_timeout(Some(millis))?;
        Self::admit_inner(
            executable,
            directory,
            descriptor,
            approved,
            None,
            None,
            (millis != 4000).then_some(millis),
        )
    }
    /// Validate controller support before inspection or execution, then apply the
    /// same immutable limits to every fresh process scope.
    #[cfg(target_os = "linux")]
    pub fn admit_profiled(
        executable: &Path,
        directory: &Path,
        descriptor: TypedDescriptor,
        approved: &str,
        cgroup_root: &Path,
        profile: impl Into<std::sync::Arc<crate::resources::Profile>>,
    ) -> Result<Self, String> {
        Self::admit_inner(
            executable,
            directory,
            descriptor,
            approved,
            Some(cgroup_root.canonicalize().map_err(|e| e.to_string())?),
            Some(profile.into()),
            None,
        )
    }
    pub fn resource_profile(&self) -> Option<&crate::resources::Profile> {
        self.transport.resource_profile()
    }
    fn admit_inner(
        executable: &Path,
        directory: &Path,
        descriptor: TypedDescriptor,
        approved: &str,
        cgroup_root: Option<PathBuf>,
        resource_profile: Option<std::sync::Arc<crate::resources::Profile>>,
        inspection_timeout_ms: Option<u64>,
    ) -> Result<Self, String> {
        if descriptor.pin()? != approved {
            return Err("typed_package_digest".into());
        }
        let directory = directory.canonicalize().map_err(|_| "typed_catalog")?;
        let bindings = read_bindings(&directory, &descriptor)?
            .into_iter()
            .map(|b| (b.pin().to_owned(), b))
            .collect();
        let package = Self {
            transport: Transport::new(executable, &directory, "run-typed", cgroup_root)?
                .with_resource_profile(resource_profile)?,
            descriptor,
            approved: approved.into(),
            bindings,
            host_timeout_ms: None,
            inspection_timeout_ms,
        };
        if package.exchange_observed(Operation::Inspect, None).result? != approved {
            return Err("typed_worker_inspection_binding".into());
        }
        Ok(package)
    }
    /// Select the trusted host's cumulative duplex wall-clock budget (1ms..=120s).
    /// Fractions below a millisecond are rounded down. The default is four seconds.
    /// All calls, framing and EOF share one absolute deadline; this never renews
    /// task authority or changes guest CPU/fuel/memory limits. Plain execution and
    /// inspection retain their existing limits. Explicit nondefault profiles need
    /// a worker that supports this private protocol field; older workers refuse it.
    pub fn with_host_timeout(mut self, timeout: Duration) -> Result<Self, String> {
        if timeout > Duration::from_secs(120) {
            return Err("typed_host_timeout_configuration".into());
        }
        let millis =
            u64::try_from(timeout.as_millis()).map_err(|_| "typed_host_timeout_configuration")?;
        host_timeout(Some(millis))?;
        self.host_timeout_ms = (millis != 4000).then_some(millis);
        Ok(self)
    }
    pub fn descriptor(&self) -> &TypedDescriptor {
        &self.descriptor
    }
    pub fn pin(&self) -> &str {
        &self.approved
    }
    fn tool(&self, reference: &ToolRef) -> Result<&Tool, String> {
        self.bindings
            .get(&reference.binding)
            .and_then(|b| b.tools().iter().find(|t| t.name() == reference.tool))
            .ok_or_else(|| "typed_tool_binding".into())
    }
    /// Execute with trusted host mediation. This low-level boundary supplies no
    /// task authorization; callers retain original reservations and uncertainty.
    pub fn execute_with_host(
        &self,
        action: &str,
        input: &[u8],
        host: &dyn super::Host,
    ) -> Result<CallOutcome, String> {
        self.validate_input(action, input)?;
        let input = std::str::from_utf8(input)
            .map_err(|_| "typed_input_contract")?
            .to_owned();
        let output = self
            .execute_host_observed(action, input, host, None)
            .result?;
        CallOutcome::parse(output.as_bytes()).map_err(|_| "typed_output_contract".into())
    }
    pub(crate) fn execute_host_observed(
        &self,
        action: &str,
        input: String,
        host: &dyn super::Host,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        self.execute_host_checked(action, input, HostMode::Plain(host), observe)
    }
    /// Execute with explicit host admission at each confined import reply.
    /// The callback supplies task authority; this transport does not grant it.
    pub fn execute_with_reply_host(
        &self,
        action: &str,
        input: &[u8],
        host: &dyn super::ReplyHost,
    ) -> Result<CallOutcome, String> {
        self.validate_input(action, input)?;
        let input = std::str::from_utf8(input)
            .map_err(|_| "typed_input_contract")?
            .to_owned();
        let output = self
            .execute_reply_host_observed(action, input, host, None)
            .result?;
        CallOutcome::parse(output.as_bytes()).map_err(|_| "typed_output_contract".into())
    }
    pub(crate) fn execute_reply_host_observed(
        &self,
        action: &str,
        input: String,
        host: &dyn super::ReplyHost,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        self.execute_host_checked(action, input, HostMode::Reply(host), observe)
    }
    pub(crate) fn execute_relay_host_observed(
        &self,
        action: &str,
        input: String,
        host: &dyn super::RelayHost,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        self.execute_host_checked(action, input, HostMode::Relay(host), observe)
    }
    fn execute_host_checked(
        &self,
        action: &str,
        input: String,
        host: HostMode<'_>,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        if let Err(error) = self.validate_input(action, input.as_bytes()) {
            return Execution {
                result: Err(error),
                quiescent: true,
            };
        }
        if observe.is_some() && !self.transport.supervised() {
            return Execution {
                result: Err("registered_worker_contract".into()),
                quiescent: true,
            };
        }
        let mut quiescent = false;
        let result = self.exchange_host(action, input, host, &mut quiescent, observe);
        Execution {
            quiescent: quiescent || result.is_ok(),
            result,
        }
    }
    #[cfg(target_os = "linux")]
    fn exchange_host(
        &self,
        action: &str,
        input: String,
        host: HostMode<'_>,
        quiescent: &mut bool,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Result<String, String> {
        let timeout = host_timeout(self.host_timeout_ms)?;
        let request = Request {
            descriptor: self.descriptor.clone(),
            approved: self.approved.clone(),
            operation: Operation::Execute {
                action: action.into(),
                input,
            },
            host_timeout_ms: self.host_timeout_ms,
            inspection_timeout_ms: None,
        };
        // A native host runs this synchronous broker in a blocking slot of its
        // live runtime. Preserve that context: custody callbacks need the host's
        // multithread scheduler and bounded workers. Do not create another pool
        // per guest. Standalone non-native hosts retain the local fallback.
        let runtime = HostRuntime::new()?;
        let output = self.transport.communicate(
            "run-typed-duplex",
            quiescent,
            observe,
            self.host_timeout_ms,
            |child| {
                super::duplex::exchange(child, &request, timeout, |slot, input, deadline, reply| {
                    let reference = self
                        .descriptor
                        .imports
                        .get(slot)
                        .ok_or("typed_import_slot")?;
                    let tool = self.tool(reference)?;
                    tool.input()
                        .validate_json(input.as_bytes())
                        .map_err(|_| "typed_host_input")?;
                    if input.len() > 8192 {
                        return Err("typed_host_input_budget".into());
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err("typed_host_deadline".into());
                    }
                    let outcome = runtime
                        .block_on(async {
                            tokio::time::timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                host.host().call(slot, reference, input.as_bytes()),
                            )
                            .await
                        })
                        .map_err(|_| "typed_host_deadline")??;
                    tool.result_to_component(&outcome)
                        .map_err(|_| "typed_host_output")?;
                    let output =
                        serde_json::to_string(&outcome).map_err(|_| "typed_host_output")?;
                    if output.len() > 8192 {
                        return Err("typed_host_output_budget".into());
                    }
                    match host {
                        HostMode::Plain(_) => reply.plain(output),
                        HostMode::Reply(host) => reply.admitted(&output, |emitter| {
                            host.emit_reply(slot, reference, input.as_bytes(), &outcome, emitter)
                        }),
                        HostMode::Relay(host) => reply.admitted(&output, |emitter| {
                            host.forward_reply(slot, reference, input.as_bytes(), &outcome, emitter)
                        }),
                    }
                })
            },
        )?;
        self.validate_output(action, &output)?;
        Ok(output)
    }
    #[cfg(not(target_os = "linux"))]
    fn exchange_host(
        &self,
        _action: &str,
        _input: String,
        _host: HostMode<'_>,
        _quiescent: &mut bool,
        _observe: Option<&mut ScopeObserver<'_>>,
    ) -> Result<String, String> {
        Err("isolation_linux_required".into())
    }
    pub fn execute(&self, action: &str, input: &[u8]) -> Result<CallOutcome, String> {
        if input.len() > 8192 {
            return Err("input_budget".into());
        }
        let input = std::str::from_utf8(input)
            .map_err(|_| "typed_input_contract")?
            .to_owned();
        let output = self.execute_observed(action, input).result?;
        CallOutcome::parse(output.as_bytes()).map_err(|_| "typed_output_contract".into())
    }
    pub(crate) fn execute_observed(&self, action: &str, input: String) -> Execution {
        self.execute_checked(action, input, None)
    }
    pub(crate) fn execute_registered(
        &self,
        action: &str,
        input: String,
        observe: &mut ScopeObserver<'_>,
    ) -> Execution {
        if !self.transport.supervised() {
            return Execution {
                result: Err("registered_worker_contract".into()),
                quiescent: true,
            };
        }
        self.execute_checked(action, input, Some(observe))
    }
    fn execute_checked(
        &self,
        action: &str,
        input: String,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        if !self.descriptor.imports.is_empty() {
            return Execution {
                result: Err("typed_host_required".into()),
                quiescent: true,
            };
        }
        if let Err(error) = self.validate_input(action, input.as_bytes()) {
            return Execution {
                result: Err(error),
                quiescent: true,
            };
        }
        self.exchange_observed(
            Operation::Execute {
                action: action.into(),
                input,
            },
            observe,
        )
    }
    fn validate_input(&self, action: &str, input: &[u8]) -> Result<(), String> {
        let tool = self.tool(
            self.descriptor
                .exports
                .get(action)
                .ok_or("unsupported_action")?,
        )?;
        tool.input()
            .validate_json(input)
            .map_err(|_| "typed_input_contract")?;
        if input.len() > 8192 {
            return Err("input_budget".into());
        }
        Ok(())
    }
    fn exchange_observed(
        &self,
        operation: Operation,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Execution {
        let mut quiescent = false;
        let result = self.exchange_inner(operation, &mut quiescent, observe);
        Execution {
            quiescent: quiescent || result.is_ok(),
            result,
        }
    }
    fn exchange_inner(
        &self,
        operation: Operation,
        quiescent: &mut bool,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Result<String, String> {
        let inspection_timeout_ms = if matches!(operation, Operation::Inspect) {
            self.inspection_timeout_ms
        } else {
            None
        };
        let request = Request {
            descriptor: self.descriptor.clone(),
            approved: self.approved.clone(),
            inspection_timeout_ms,
            operation,
            host_timeout_ms: None,
        };
        let bytes = serde_json::to_vec(&request).map_err(|_| "typed_request")?;
        if bytes.len() > 65536 {
            return Err("typed_request_budget".into());
        }
        let reply = if let Some(millis) = inspection_timeout_ms {
            self.transport.exchange_with_timeout(
                &bytes,
                quiescent,
                observe,
                inspection_timeout(Some(millis))?,
            )?
        } else {
            self.transport.exchange(&bytes, quiescent, observe)?
        };
        let result: Result<String, String> = crate::worker::decode(&reply)?;
        let output = result?;
        if output.len() > 4096 {
            return Err("output_budget".into());
        }
        if let Operation::Execute { action, .. } = &request.operation {
            self.validate_output(action, &output)?;
        }
        Ok(output)
    }
    fn validate_output(&self, action: &str, output: &str) -> Result<(), String> {
        if output.len() > 4096 {
            return Err("output_budget".into());
        }
        let tool = self.tool(
            self.descriptor
                .exports
                .get(action)
                .ok_or("unsupported_action")?,
        )?;
        let outcome = CallOutcome::parse(output.as_bytes()).map_err(|_| "typed_output_contract")?;
        tool.result_to_component(&outcome)
            .map_err(|_| "typed_output_contract")?;
        Ok(())
    }
}

fn read_bindings(directory: &Path, descriptor: &TypedDescriptor) -> Result<Vec<Binding>, String> {
    let pins: BTreeSet<_> = descriptor
        .imports
        .values()
        .chain(descriptor.exports.values())
        .map(|r| r.binding.as_str())
        .collect();
    pins.into_iter()
        .map(|pin| {
            let bytes =
                crate::package::read(&directory.join(format!("{pin}.binding.json")), 262144)?;
            let binding = Binding::compile(&bytes).map_err(|_| "typed_binding_contract")?;
            if binding.pin() != pin {
                return Err("typed_binding_digest".into());
            }
            Ok(binding)
        })
        .collect()
}

pub(crate) fn entry(outer: bool, directory: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if outer {
        crate::worker::bind_parent()?;
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "typed_request_io")?;
    let request: Request = crate::worker::decode(&bytes)?;
    let timeout = inspection_timeout(request.inspection_timeout_ms)?;
    if request.inspection_timeout_ms.is_some() && !matches!(request.operation, Operation::Inspect) {
        return Err("typed_inspection_timeout_configuration".into());
    }
    if request.descriptor.pin()? != request.approved
        || matches!(&request.operation,Operation::Execute {input,..} if input.len()>8192)
    {
        return Err("typed_request_binding".into());
    }
    if outer {
        #[cfg(target_os = "linux")]
        {
            let mut command = crate::isolation::command(directory, None)?;
            command.args(["compute-typed", "/worker/components"]);
            let output = crate::process::run_command_with_limits(command, &bytes, 65536, timeout)?;
            std::io::stdout()
                .write_all(&output)
                .map_err(|_| "typed_reply_io")?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        return Err("isolation_linux_required".into());
    }
    let result = compute(directory, request, None);
    let reply = serde_json::to_vec(&result).map_err(|_| "typed_reply")?;
    std::io::stdout()
        .write_all(&reply)
        .map_err(|_| "typed_reply_io".into())
}

pub(crate) fn duplex_entry(
    outer: bool,
    directory: &Path,
    timeout_ms: Option<u64>,
) -> Result<(), String> {
    let timeout = host_timeout(timeout_ms)?;
    if outer {
        #[cfg(target_os = "linux")]
        {
            crate::worker::bind_parent()?;
            let mut command = crate::isolation::command(directory, None)?;
            command.args(["compute-typed-duplex", "/worker/components"]);
            return crate::process::inherited(command, timeout);
        }
        #[cfg(not(target_os = "linux"))]
        return Err("isolation_linux_required".into());
    }
    let mut budget = super::duplex::Budget::default();
    let request: Request = super::duplex::read(&mut std::io::stdin(), &mut budget)?;
    if request.inspection_timeout_ms.is_some() {
        return Err("typed_inspection_timeout_configuration".into());
    }
    if request.descriptor.pin()? != request.approved
        || !matches!(&request.operation,Operation::Execute{input,..} if input.len()<=8192)
    {
        return Err("typed_request_binding".into());
    }
    let client = std::sync::Arc::new(super::duplex::Client::new(budget));
    let result = compute(directory, request, Some(client.clone()));
    client.finish(result)
}
fn compute(
    directory: &Path,
    request: Request,
    host: Option<std::sync::Arc<dyn super::Host>>,
) -> Result<String, String> {
    let timeout = host_timeout(request.host_timeout_ms)?;
    let bindings = read_bindings(directory, &request.descriptor)?;
    let component = crate::package::read(
        &directory.join(format!("{}.wasm", request.descriptor.component)),
        2 * 1024 * 1024,
    )?;
    let package = TypedPackage::admit(&component, request.descriptor, bindings, &request.approved)?;
    match request.operation {
        Operation::Inspect => Ok(request.approved),
        Operation::Execute { action, input } => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .map_err(|_| "typed_runtime")?;
            runtime
                .block_on(async {
                    match host {
                        Some(host) => {
                            package
                                .execute_with_host_timeout(&action, input.as_bytes(), host, timeout)
                                .await
                        }
                        None => package.execute(&action, input.as_bytes()).await,
                    }
                })
                .and_then(|outcome| {
                    serde_json::to_string(&outcome).map_err(|_| "typed_reply".into())
                })
        }
    }
}
