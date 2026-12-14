//! Bounded proposal generation through an isolated LO worker.
#![forbid(unsafe_code)]
//! No SQL execution, database credentials, or implicit disclosure authority.
mod codex;
mod provider;
mod supervision;
pub use codex::CodexSessionConfig;
use lo_executor::typed::{
    Host, HostFuture, ReplyEmitter, ReplyHost, ToolRef, TypedDescriptor, WorkerPackage,
};
use lo_mcp_wit::{Binding, CallOutcome, ToolResult};
pub use lookout_generation_component::{
    Column, GenerationInput, MAX_QUESTION_BYTES, Proposal, QueryContext, SemanticRule, SqlDialect,
    parse_proposal,
};
use lookout_generation_component::{
    FINAL_LIMIT, Payload, Prepared, TEMPLATE, TYPED_LIMIT, prepare,
};
use provider::Provider;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

/// A current-authority and catalogue check under the original request owner.
/// The future must be cancellation-safe and must not block its executor thread.
pub type AuthorityFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;
pub trait Authority: Send + Sync + 'static {
    fn check(&self) -> AuthorityFuture<'_>;
    /// Full final observation, within the original deadline and admission slot.
    /// Event-backed implementations may keep intermediate checks local.
    fn final_check(&self) -> AuthorityFuture<'_> {
        self.check()
    }
    /// Observe current authority immediately before provider disclosure.
    fn disclosure_check(&self) -> AuthorityFuture<'_> {
        self.check()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationResponse {
    pub request_id: String,
    pub provider: String,
    pub model: String,
    pub component: String,
    pub template: String,
    pub template_sha256: String,
    pub catalog: String,
    pub context_sha256: String,
    pub elapsed_ms: u64,
    pub reference_time: String,
    pub proposal: Proposal,
}
#[derive(Clone)]
pub struct GenerationService {
    inner: Arc<Service>,
}
struct Service {
    package: WorkerPackage,
    provider: Provider,
    host_timeout: Duration,
    provider_timeout: Duration,
    capacity: Arc<Semaphore>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    descriptor: TypedDescriptor,
    pin: String,
    binding: String,
}
/// Trusted deployment configuration, never accepted from a browser request.
/// Resolve private secret references in the server before construction. There is
/// deliberately no Debug or Serialize implementation exposing provider secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationConfig {
    pub worker: PathBuf,
    pub artifact_directory: PathBuf,
    pub artifact_pin: String,
    #[serde(default)]
    pub endpoint: String,
    pub disclosure_endpoint: String,
    pub model: String,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub max_tokens: u32,
    pub codex_session: Option<CodexSessionConfig>,
    pub reasoning_effort: Option<String>,
    pub host_timeout_ms: u64,
    pub provider_timeout_ms: u64,
    #[serde(default = "default_worker_admission_timeout_ms")]
    pub worker_admission_timeout_ms: u64,
}

fn default_worker_admission_timeout_ms() -> u64 {
    4000
}

fn worker_admission_timeout(millis: u64) -> Result<Duration, String> {
    if !(1..=30000).contains(&millis) {
        return Err("generation_worker_admission_timeout_configuration".into());
    }
    Ok(Duration::from_millis(millis))
}

fn validate_timeouts(host: u64, provider: u64) -> Result<(), String> {
    if !(1..=120000).contains(&host) || provider == 0 || provider >= host {
        return Err("generation_timeout_configuration".into());
    }
    Ok(())
}

/// Do not admit symlinked, relative or foreign-owned deployment material.
#[cfg(unix)]
fn owned_path(path: &Path, directory: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, std::path::Component::ParentDir))
    {
        return Err("generation_path_configuration".into());
    }
    for ancestor in path.ancestors() {
        if std::fs::symlink_metadata(ancestor)
            .map_err(|_| "generation_path_configuration")?
            .file_type()
            .is_symlink()
        {
            return Err("generation_path_configuration".into());
        }
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "generation_path_configuration")?;
    let owner = std::fs::metadata("/proc/self")
        .map_err(|_| "generation_path_configuration")?
        .uid();
    if metadata.uid() != owner
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err("generation_path_configuration".into());
    }
    Ok(())
}
#[cfg(not(unix))]
fn owned_path(_path: &Path, _directory: bool) -> Result<(), String> {
    Err("generation_platform_unsupported".into())
}

impl GenerationService {
    /// Public capability label only; never returns endpoint, model configuration or credentials.
    pub fn provider_mode(&self) -> &'static str {
        match self.inner.provider {
            #[cfg(test)]
            Provider::Simulated { .. } => "simulated",
            Provider::OpenAi { .. } => "openai-compatible",
            Provider::CodexSession(_) => "codex-session",
        }
    }
    pub fn host_timeout(&self) -> Duration {
        self.inner.host_timeout
    }
    /// Construct only from explicit operator configuration. Omit this service
    /// entirely when no provider has been configured; there is no fallback.
    pub fn from_config(config: GenerationConfig) -> Result<Self, String> {
        validate_timeouts(config.host_timeout_ms, config.provider_timeout_ms)?;
        let admission_timeout = worker_admission_timeout(config.worker_admission_timeout_ms)?;
        let host_timeout = Duration::from_millis(config.host_timeout_ms);
        let provider_timeout = Duration::from_millis(config.provider_timeout_ms);
        let provider = if let Some(session) = config.codex_session {
            if !config.endpoint.is_empty() || !config.api_key.is_empty() || config.max_tokens != 0 {
                return Err("generation_provider_configuration".into());
            }
            Provider::CodexSession(codex::CodexSession::new(
                session,
                config.disclosure_endpoint,
                config.model,
                config.reasoning_effort,
            )?)
        } else {
            Provider::native(
                config.endpoint,
                config.disclosure_endpoint,
                config.model,
                config.api_key,
                config.max_tokens,
                provider_timeout,
                config.reasoning_effort,
            )?
        };
        Self::load(
            &config.worker,
            &config.artifact_directory,
            provider,
            host_timeout,
            provider_timeout,
            &config.artifact_pin,
            admission_timeout,
        )
    }
    fn load(
        worker: &Path,
        directory: &Path,
        provider: Provider,
        host_timeout: Duration,
        provider_timeout: Duration,
        approved_pin: &str,
        admission_timeout: Duration,
    ) -> Result<Self, String> {
        if provider_timeout >= host_timeout
            || host_timeout > Duration::from_secs(120)
            || provider_timeout.is_zero()
        {
            return Err("generation_timeout_configuration".into());
        }
        if approved_pin.len() != 64
            || !approved_pin
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("generation_component_configuration".into());
        }
        owned_path(worker, false)?;
        owned_path(directory, true)?;
        let manifest = directory.join("artifact.json");
        owned_path(&manifest, false)?;
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(&manifest)
            .map_err(|_| "generation_component_configuration")?
            .take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| "generation_component_configuration")?;
        if bytes.len() > 16384 {
            return Err("generation_component_configuration".into());
        }
        let artifact: Artifact =
            serde_json::from_slice(&bytes).map_err(|_| "generation_component_configuration")?;
        if artifact.pin != approved_pin
            || artifact
                .descriptor
                .pin()
                .map_err(|_| "generation_component_configuration")?
                != approved_pin
        {
            return Err("generation_component_configuration".into());
        }
        let components = directory.join("components");
        owned_path(&components, true)?;
        owned_path(
            &components.join(format!("{}.wasm", artifact.descriptor.component)),
            false,
        )?;
        owned_path(
            &components.join(format!("{}.binding.json", artifact.binding)),
            false,
        )?;
        let binding = Binding::compile(include_bytes!(
            "../../lookout-generation-component/binding.json"
        ))
        .map_err(|_| "generation_binding_configuration")?;
        let expected = ToolRef {
            binding: binding.pin().into(),
            tool: "generation.propose".into(),
        };
        if artifact.binding != binding.pin()
            || artifact.descriptor.imports.len() != 1
            || artifact.descriptor.exports.len() != 1
            || artifact.descriptor.imports.get("provider") != Some(&expected)
            || artifact.descriptor.exports.get("generate") != Some(&expected)
        {
            return Err("generation_binding_configuration".into());
        }
        let package = WorkerPackage::admit_with_inspection_timeout(
            worker,
            &directory.join("components"),
            artifact.descriptor,
            &artifact.pin,
            admission_timeout,
        )
        .map_err(|_| "generation_worker_admission")?
        .with_host_timeout(host_timeout)
        .map_err(|_| "generation_timeout_configuration")?;
        Ok(Self {
            inner: Arc::new(Service {
                package,
                provider,
                host_timeout,
                provider_timeout,
                capacity: Arc::new(Semaphore::new(2)),
            }),
        })
    }
    pub async fn generate(
        &self,
        input: GenerationInput,
        authority: Arc<dyn Authority>,
    ) -> Result<GenerationResponse, String> {
        let start = Instant::now();
        // Admission covers asynchronous authority I/O as well as the isolated
        // worker. Shared ownership keeps it alive if the caller is cancelled.
        let permit = Arc::new(
            self.inner
                .capacity
                .clone()
                .try_acquire_owned()
                .map_err(|_| "generation_busy")?,
        );
        let input = prepare(input)?.input;
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(start + self.inner.host_timeout),
            authority.check(),
        )
        .await
        .map_err(|_| "generation_timeout")??;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let (provider, model) = self.inner.provider.identity();
        let mut trace = GenerationTrace {
            request_id: format!("gen-{time:x}-{:x}", NEXT.fetch_add(1, Ordering::Relaxed)),
            provider: provider.into(),
            model: model.into(),
            component: self.inner.package.descriptor().component.clone(),
            catalog: lo_executor::digest(
                &serde_json::to_vec(&input.columns).map_err(|_| "generation_input_contract")?,
            ),
            start,
            state: "cancelled_or_unknown",
        };
        let result = self
            .generate_request(input, authority, &trace, permit)
            .await;
        trace.state = if result.is_ok() {
            "generated"
        } else {
            "failed"
        };
        result
    }
    async fn generate_request(
        &self,
        input: GenerationInput,
        authority: Arc<dyn Authority>,
        trace: &GenerationTrace,
        permit: Arc<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<GenerationResponse, String> {
        let start = trace.start;
        let deadline = start + self.inner.host_timeout;
        let prepared = prepare(input.clone())?;
        let encoded = serde_json::to_string(&input).map_err(|_| "generation_input_contract")?;
        let wire = serde_json::to_vec(&Payload { payload: encoded })
            .map_err(|_| "generation_input_contract")?;
        if wire.len() > TYPED_LIMIT {
            return Err("generation_input_budget".into());
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let _guard = Cancellation(cancelled.clone());
        let host = Arc::new(GenerationHost {
            prepared,
            provider: self.inner.provider.clone(),
            authority: authority.clone(),
            cancelled,
            deadline,
            provider_timeout: self.inner.provider_timeout,
            calls: AtomicUsize::new(0),
            error: Mutex::new(None),
        });
        let service = self.inner.clone();
        let host_worker = host.clone();
        let worker_permit = permit.clone();
        // The blocking task retains shared admission after caller cancellation.
        // The async caller also retains it through final authority checks.
        let outcome = tokio::task::spawn_blocking(move || {
            let _permit = worker_permit;
            host_worker.check_lifetime()?;
            service
                .package
                .execute_with_reply_host("generate", &wire, host_worker.as_ref())
        })
        .await
        .map_err(|_| "generation_worker_failed")?;
        // Worker output remains private during synchronous validation. The
        // complete current-authority check below gates the public return.
        host.check_lifetime()?;
        let outcome = outcome.map_err(|_| {
            host.error
                .lock()
                .ok()
                .and_then(|v| v.clone())
                .unwrap_or_else(|| "generation_worker_failed".into())
        })?;
        if serde_json::to_vec(&outcome)
            .map_err(|_| "generation_output_contract")?
            .len()
            > FINAL_LIMIT
        {
            return Err("generation_output_budget".into());
        }
        let proposal = match outcome {
            CallOutcome::Complete(ToolResult {
                content,
                structured: Some(serde_json::Value::String(text)),
            }) if content.is_empty() => parse_proposal(text.as_bytes())?,
            _ => return Err("generation_output_contract".into()),
        };
        host.final_check().await?;
        Ok(GenerationResponse {
            request_id: trace.request_id.clone(),
            provider: trace.provider.clone(),
            model: trace.model.clone(),
            component: self.inner.package.descriptor().component.clone(),
            template: TEMPLATE.into(),
            template_sha256: lo_executor::digest(
                lookout_generation_component::SYSTEM_PROMPT.as_bytes(),
            ),
            catalog: trace.catalog.clone(),
            context_sha256: lo_executor::digest(
                &serde_json::to_vec(&input.context).map_err(|_| "generation_input_contract")?,
            ),
            reference_time: input.reference_time,
            elapsed_ms: start.elapsed().as_millis() as u64,
            proposal,
        })
    }
}
// Metadata-only local terminal trace; not a durable audit or remote-cancellation proof.
struct GenerationTrace {
    request_id: String,
    provider: String,
    model: String,
    component: String,
    catalog: String,
    start: Instant,
    state: &'static str,
}
impl GenerationTrace {
    fn record(&self) -> serde_json::Value {
        serde_json::json!({"event":"sql_generation","request_id":self.request_id,"provider":self.provider,"model":self.model,"component":self.component,"template":TEMPLATE,"template_sha256":lo_executor::digest(lookout_generation_component::SYSTEM_PROMPT.as_bytes()),"catalog":self.catalog,"elapsed_ms":self.start.elapsed().as_millis() as u64,"state":self.state})
    }
}
impl Drop for GenerationTrace {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(), "{}", self.record());
    }
}
struct Cancellation(Arc<AtomicBool>);
impl Drop for Cancellation {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
struct GenerationHost {
    prepared: Prepared,
    provider: Provider,
    authority: Arc<dyn Authority>,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
    provider_timeout: Duration,
    calls: AtomicUsize,
    error: Mutex<Option<String>>,
}
impl GenerationHost {
    fn check_lifetime(&self) -> Result<(), String> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err("generation_cancelled".into());
        }
        if Instant::now() >= self.deadline {
            return Err("generation_timeout".into());
        }
        Ok(())
    }
    async fn check(&self) -> Result<(), String> {
        self.check_with(self.authority.check()).await
    }
    async fn final_check(&self) -> Result<(), String> {
        self.check_with(self.authority.final_check()).await
    }
    async fn disclosure_check(&self) -> Result<(), String> {
        self.check_with(self.authority.disclosure_check()).await
    }
    async fn check_with(&self, check: AuthorityFuture<'_>) -> Result<(), String> {
        self.check_lifetime()?;
        tokio::time::timeout_at(tokio::time::Instant::from_std(self.deadline), check)
            .await
            .map_err(|_| "generation_timeout")??;
        self.check_lifetime()
    }
    async fn invoke(&self, slot: &str, input: &[u8]) -> Result<CallOutcome, String> {
        // Validate the private import synchronously, then observe current
        // authority immediately before the actual provider disclosure.
        self.check_lifetime()?;
        if slot != "provider"
            || input.len() > TYPED_LIMIT
            || self.calls.fetch_add(1, Ordering::AcqRel) != 0
        {
            return Err("generation_import_contract".into());
        }
        let text: Payload =
            serde_json::from_slice(input).map_err(|_| "generation_import_contract")?;
        let prepared: Prepared =
            serde_json::from_str(&text.payload).map_err(|_| "generation_import_contract")?;
        if prepared != self.prepared {
            return Err("generation_import_contract".into());
        }
        self.disclosure_check().await?;
        let operation = self.provider.generate(&prepared);
        let deadline = tokio::time::Instant::from_std(
            self.deadline.min(Instant::now() + self.provider_timeout),
        );
        // Poll provider IPC while one current-authority observation is pending.
        // A completed provider reply waits for that observation to succeed.
        let proposal = supervision::wait(
            operation,
            || self.check(),
            || self.check_lifetime(),
            deadline,
        )
        .await?;
        self.check().await?;
        let text = serde_json::to_string(&proposal).map_err(|_| "generation_output_contract")?;
        parse_proposal(text.as_bytes())?;
        let outcome = CallOutcome::Complete(ToolResult {
            content: vec![],
            structured: Some(serde_json::Value::String(text)),
        });
        if serde_json::to_vec(&outcome)
            .map_err(|_| "generation_output_contract")?
            .len()
            > FINAL_LIMIT
        {
            return Err("generation_output_budget".into());
        }
        Ok(outcome)
    }
}
impl Host for GenerationHost {
    fn call<'a>(&'a self, slot: &'a str, _tool: &'a ToolRef, input: &'a [u8]) -> HostFuture<'a> {
        Box::pin(async move {
            let result = self.invoke(slot, input).await;
            if let Err(error) = &result
                && let Ok(mut saved) = self.error.lock()
            {
                *saved = Some(error.clone());
            }
            result
        })
    }
}
impl ReplyHost for GenerationHost {
    fn emit_reply(
        &self,
        _slot: &str,
        _tool: &ToolRef,
        _input: &[u8],
        _outcome: &CallOutcome,
        reply: &mut ReplyEmitter<'_>,
    ) -> Result<(), String> {
        // This LO emission hook is synchronous. Authority was awaited after the
        // provider result and is rechecked after worker completion before return.
        self.check_lifetime()?;
        reply.emit()
    }
}
#[cfg(test)]
mod tests;
