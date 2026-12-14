//! Typed component packages. Installation and execution grant no task rights.
use lo_mcp_wit::{binding::Tool, Binding, CallOutcome};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wasmtime::{
    component::{types::ComponentItem, Component, Linker, Val},
    Engine, Store, StoreLimits,
};
mod duplex;
pub(crate) mod worker;
pub use worker::WorkerPackage;
/// Host dispatch remains outside guest authority. Implementations must preserve
/// original task/provider correlation and recheck authority across waits. Futures
/// must yield during waits; dropping a future never proves provider non-application.
pub type HostFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<CallOutcome, String>> + Send + 'a>>;
pub trait Host: Send + Sync {
    fn call<'a>(&'a self, slot: &'a str, tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a>;
}

/// Confined imports with a separate synchronous admission at reply emission.
/// Implementations must recheck the original task, source and recipient and
/// charge the original disclosure ledger before emitting. `call` may wait;
/// this callback must retain admission through `reply.emit()` without waiting.
/// Returning success without emitting, or swallowing an emission failure,
/// terminates the channel. Failed emission never proves non-disclosure.
pub trait ReplyHost: Host {
    fn emit_reply(
        &self,
        slot: &str,
        tool: &ToolRef,
        input: &[u8],
        outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String>;
}

/// Forward input already released to this trusted remote recipient. The host
/// must match the authenticated response to the exact import and check its local
/// launch deadline at this write. This is distinct from `ReplyHost` source/task
/// admission: received bytes grant no transferable authority. Use the same
/// one-use nonblocking emitter; never wait, retry or defer this private write.
pub trait RelayHost: Host {
    fn forward_reply(
        &self,
        slot: &str,
        tool: &ToolRef,
        input: &[u8],
        outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String>;
}

/// One prepared response at the actual private-channel emission boundary.
/// Possession grants no authority; the host must retain current admission and
/// original disclosure charges while calling `emit`.
pub struct ReplyEmitter<'a> {
    payload: &'a str,
    write: Option<Box<dyn FnOnce() -> Result<(), String> + 'a>>,
    completed: bool,
}
impl<'a> ReplyEmitter<'a> {
    fn new(payload: &'a str, write: impl FnOnce() -> Result<(), String> + 'a) -> Self {
        Self {
            payload,
            write: Some(Box::new(write)),
            completed: false,
        }
    }
    /// Exact validated serialized outcome; the host cannot substitute its bytes.
    pub fn payload(&self) -> &str {
        self.payload
    }
    /// Attempt one nonblocking write. No retry, buffering or deferred flush.
    pub fn emit(&mut self) -> Result<(), String> {
        self.completed = false;
        let write = self.write.take().ok_or("typed_reply_already_attempted")?;
        write()?;
        self.completed = true;
        Ok(())
    }
    fn finish(self) -> Result<(), String> {
        if self.completed {
            Ok(())
        } else {
            Err("typed_reply_not_emitted".into())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRef {
    pub binding: String,
    pub tool: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedDescriptor {
    pub format: u8,
    pub component: String,
    pub imports: BTreeMap<String, ToolRef>,
    pub exports: BTreeMap<String, ToolRef>,
}
impl TypedDescriptor {
    pub fn pin(&self) -> Result<String, String> {
        if self.format != 1
            || !crate::package::valid_digest(&self.component)
            || self.exports.is_empty()
            || self.exports.len() > 32
            || self.imports.len() > 32
        {
            return Err("typed_package_contract".into());
        }
        for mapping in [&self.imports, &self.exports] {
            if mapping.values().collect::<BTreeSet<_>>().len() != mapping.len() {
                return Err("typed_package_alias".into());
            }
            for (name, reference) in mapping {
                if name.is_empty()
                    || name.len() > 128
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    || !crate::package::valid_digest(&reference.binding)
                    || lo_mcp_wit::wit::name(&reference.tool).is_err()
                {
                    return Err("typed_package_contract".into());
                }
            }
        }
        serde_json::to_vec(self)
            .map(|bytes| crate::digest(&bytes))
            .map_err(|_| "typed_package_contract".into())
    }
}
/// In-memory inspection/execution only. Untrusted deployments require the
/// isolated worker boundary; callers still own all task and provider authority.
/// Shares 32 native package slots and 16 active execution slots with `Package`.
/// These count limits do not replace OS limits during Wasmtime value lifting.
pub struct TypedPackage {
    descriptor: TypedDescriptor,
    bindings: BTreeMap<String, Binding>,
    engine: Engine,
    component: Component,
    _admission: crate::admission::Permit,
}
impl TypedPackage {
    pub fn admit(
        bytes: &[u8],
        descriptor: TypedDescriptor,
        bindings: Vec<Binding>,
        approved: &str,
    ) -> Result<Self, String> {
        if descriptor.pin()? != approved {
            return Err("typed_package_digest".into());
        }
        if bytes.len() > 2 * 1024 * 1024 {
            return Err("component_budget".into());
        }
        if crate::digest(bytes) != descriptor.component {
            return Err("component_digest".into());
        }
        if bindings.len() > 64 {
            return Err("typed_binding_budget".into());
        }
        let count = bindings.len();
        let bindings: BTreeMap<_, _> = bindings
            .into_iter()
            .map(|b| (b.pin().to_owned(), b))
            .collect();
        let expected: BTreeSet<_> = descriptor
            .imports
            .values()
            .chain(descriptor.exports.values())
            .map(|r| r.binding.as_str())
            .collect();
        if count != bindings.len()
            || bindings.keys().map(String::as_str).collect::<BTreeSet<_>>() != expected
        {
            return Err("typed_binding_set".into());
        }
        let admission = crate::admission::PACKAGES.acquire()?;
        let engine = crate::runtime::engine()?;
        let component = Component::new(&engine, bytes).map_err(|_| "component_compile")?;
        let package = Self {
            descriptor,
            bindings,
            engine,
            component,
            _admission: admission,
        };
        package.inspect()?;
        Ok(package)
    }
    pub fn descriptor(&self) -> &TypedDescriptor {
        &self.descriptor
    }
    fn tool(&self, reference: &ToolRef) -> Result<&Tool, String> {
        self.bindings
            .get(&reference.binding)
            .and_then(|b| b.tools().iter().find(|t| t.name() == reference.tool))
            .ok_or_else(|| "typed_tool_binding".into())
    }
    fn inspect(&self) -> Result<(), String> {
        let exports = self
            .descriptor
            .exports
            .values()
            .map(|r| self.tool(r))
            .collect::<Result<Vec<_>, _>>()?;
        let imports = self
            .descriptor
            .imports
            .values()
            .map(|r| self.tool(r))
            .collect::<Result<Vec<_>, _>>()?;
        let ty = self.component.component_type();
        if ty
            .exports(&self.engine)
            .map(|(name, _)| name)
            .collect::<BTreeSet<_>>()
            != exports.iter().map(|t| t.locator()).collect()
        {
            return Err("typed_export_set".into());
        }
        for tool in exports {
            let ComponentItem::ComponentInstance(interface) = ty
                .get_export(&self.engine, tool.locator())
                .ok_or("typed_export_set")?
                .ty
            else {
                return Err("typed_interface_contract".into());
            };
            tool.inspect_interface(&self.engine, &interface)
                .map_err(|_| "typed_interface_contract")?;
        }
        let mut found = BTreeSet::new();
        for (name, import) in ty.imports(&self.engine) {
            if let Some(tool) = imports.iter().find(|t| t.locator() == name) {
                let ComponentItem::ComponentInstance(interface) = import.ty else {
                    return Err("typed_interface_contract".into());
                };
                tool.inspect_interface(&self.engine, &interface)
                    .map_err(|_| "typed_interface_contract")?;
                found.insert(name);
            } else if !crate::package::TRAPPED.contains(&name) {
                return Err("unexpected_import".into());
            }
        }
        if found != imports.iter().map(|t| t.locator()).collect() {
            return Err("typed_import_set".into());
        }
        Ok(())
    }
    pub async fn execute_with_host(
        &self,
        action: &str,
        input: &[u8],
        host: std::sync::Arc<dyn Host>,
    ) -> Result<CallOutcome, String> {
        self.execute_with_host_timeout(action, input, host, std::time::Duration::from_secs(4))
            .await
    }
    pub(crate) async fn execute_with_host_timeout(
        &self,
        action: &str,
        input: &[u8],
        host: std::sync::Arc<dyn Host>,
        timeout: std::time::Duration,
    ) -> Result<CallOutcome, String> {
        tokio::time::timeout(timeout, self.execute_inner(action, input, Some(host)))
            .await
            .map_err(|_| "typed_host_deadline")?
    }
    pub async fn execute(&self, action: &str, input: &[u8]) -> Result<CallOutcome, String> {
        if !self.descriptor.imports.is_empty() {
            return Err("typed_host_required".into());
        }
        self.execute_inner(action, input, None).await
    }
    async fn execute_inner(
        &self,
        action: &str,
        input: &[u8],
        host: Option<std::sync::Arc<dyn Host>>,
    ) -> Result<CallOutcome, String> {
        // Keep the permit until the future and its native store/Val trees drop.
        // Untrusted values still require the worker's OS isolation boundary.
        let _execution = crate::admission::EXECUTIONS.acquire()?;
        let tool = self.tool(
            self.descriptor
                .exports
                .get(action)
                .ok_or("unsupported_action")?,
        )?;
        let input = tool
            .input()
            .to_component(input)
            .map_err(|_| "typed_input_contract")?;
        let mut linker = Linker::<StoreLimits>::new(&self.engine);
        if let Some(host) = host {
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            for (slot, reference) in &self.descriptor.imports {
                let tool = self.tool(reference)?.clone();
                let slot = slot.clone();
                let reference = reference.clone();
                let host = host.clone();
                let calls = calls.clone();
                linker
                    .instance(tool.locator())
                    .map_err(|_| "typed_link")?
                    .func_new_concurrent("invoke", move |_access, _ty, params, results| {
                        let tool = tool.clone();
                        let slot = slot.clone();
                        let reference = reference.clone();
                        let host = host.clone();
                        let calls = calls.clone();
                        Box::pin(async move {
                            if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                                >= duplex::CALLS
                            {
                                return Err(wasmtime::Error::msg("typed_host_call_budget"));
                            }
                            let [input] = params else {
                                return Err(wasmtime::Error::msg("typed_host_input"));
                            };
                            let [result] = results else {
                                return Err(wasmtime::Error::msg("typed_host_output"));
                            };
                            let input = tool
                                .input()
                                .from_component(input)
                                .map_err(|_| wasmtime::Error::msg("typed_host_input"))?;
                            let outcome = host
                                .call(&slot, &reference, &input)
                                .await
                                .map_err(|_| wasmtime::Error::msg("typed_host_failed"))?;
                            *result = tool
                                .result_to_component(&outcome)
                                .map_err(|_| wasmtime::Error::msg("typed_host_output"))?;
                            Ok(())
                        })
                    })
                    .map_err(|_| "typed_link")?;
            }
        }
        linker
            .define_unknown_imports_as_traps(&self.component)
            .map_err(|_| "typed_link")?;
        let mut store = Store::new(&self.engine, crate::runtime::limits());
        store.limiter(|state| state);
        store.set_fuel(5_000_000).map_err(|_| "typed_fuel")?;
        let instance = linker
            .instantiate_async(&mut store, &self.component)
            .await
            .map_err(|_| "typed_instantiate")?;
        let (_, interface) = instance
            .get_export(&mut store, None, tool.locator())
            .ok_or("typed_export_set")?;
        let (_, function) = instance
            .get_export(&mut store, Some(&interface), "invoke")
            .ok_or("typed_interface_contract")?;
        let function = instance
            .get_func(&mut store, function)
            .ok_or("typed_interface_contract")?;
        let mut results = [Val::Bool(false)];
        let params = [input];
        let result = store
            .run_concurrent(async |access| {
                function
                    .call_concurrent(access, &params, &mut results)
                    .await
            })
            .await;
        if !matches!(result, Ok(Ok(()))) {
            return Ok(CallOutcome::Trap("component_trap".into()));
        }
        let outcome = tool
            .result_from_component(&results[0])
            .map_err(|_| "typed_output_contract")?;
        if serde_json::to_vec(&outcome)
            .map_err(|_| "typed_output_contract")?
            .len()
            > 4096
        {
            return Err("output_budget".into());
        }
        Ok(outcome)
    }
}
