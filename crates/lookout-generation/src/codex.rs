//! One ephemeral, tool-free Codex app-server thread per admitted generation.
//! Codex owns authentication. This adapter never reads tokens or session files.
use lookout_generation_component::{Prepared, Proposal, SYSTEM_PROMPT, parse_proposal};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, process::Stdio, sync::Arc};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{OwnedSemaphorePermit, Semaphore},
};

const FRAME_LIMIT: usize = 65536;
const WIRE_LIMIT: usize = 1048576;
const FRAME_COUNT: usize = 4096;
const CONTRACT: &str = "generation_codex_contract";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexSessionConfig {
    pub executable: PathBuf,
    pub home: PathBuf,
    pub work_directory: PathBuf,
}
#[derive(Clone)]
pub(crate) struct CodexSession {
    config: CodexSessionConfig,
    model: String,
    effort: String,
    capacity: Arc<Semaphore>,
}
impl CodexSession {
    pub(crate) fn new(
        config: CodexSessionConfig,
        disclosure: String,
        model: String,
        effort: Option<String>,
    ) -> Result<Self, String> {
        if disclosure != "https://chatgpt.com" {
            return Err("generation_disclosure_configuration".into());
        }
        let effort = effort.unwrap_or_else(|| "low".into());
        if model.is_empty()
            || model.len() > 128
            || model
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !b"-._".contains(&b))
            || !matches!(
                effort.as_str(),
                "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
            )
        {
            return Err("generation_provider_configuration".into());
        }
        if config.work_directory.to_str().is_none() {
            return Err("generation_path_configuration".into());
        }
        crate::owned_path(&config.executable, false)?;
        crate::owned_path(&config.home, true)?;
        crate::owned_path(&config.work_directory, true)?;
        use std::os::unix::fs::PermissionsExt;
        for (path, forbidden) in [(&config.executable, 0o022), (&config.home, 0o002)] {
            if std::fs::metadata(path)
                .map_err(|_| "generation_path_configuration")?
                .permissions()
                .mode()
                & forbidden
                != 0
            {
                return Err("generation_path_configuration".into());
            }
        }
        // Reuse the explicitly trusted operator-owned Codex home. Inspect only
        // file metadata if file-based login exists; Codex may use a keyring.
        let login = config.home.join("auth.json");
        match std::fs::symlink_metadata(&login) {
            Ok(metadata) => {
                crate::owned_path(&login, false)?;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err("generation_path_configuration".into());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("generation_path_configuration".into()),
        }
        if std::fs::metadata(&config.work_directory)
            .map_err(|_| "generation_path_configuration")?
            .permissions()
            .mode()
            & 0o777
            != 0o700
        {
            return Err("generation_path_configuration".into());
        }
        if std::fs::read_dir(&config.work_directory)
            .map_err(|_| "generation_path_configuration")?
            .next()
            .is_some()
        {
            return Err("generation_work_directory_not_empty".into());
        }
        Ok(Self {
            config,
            model,
            effort,
            capacity: Arc::new(Semaphore::new(2)),
        })
    }
    pub(crate) fn model(&self) -> &str {
        &self.model
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.config.executable);
        command.args([
            "app-server",
            "--stdio",
            "-c",
            "mcp_servers={}",
            "-c",
            "model_providers={}",
            "-c",
            "model_provider=\"openai\"",
            "-c",
            "web_search=\"disabled\"",
            "-c",
            "project_doc_max_bytes=0",
            "-c",
            "apps._default.enabled=false",
            "-c",
            "analytics.enabled=false",
            "--enable",
            "skip_host_skill_discovery",
        ]);
        for feature in [
            "apps",
            "plugins",
            "remote_plugin",
            "hooks",
            "shell_tool",
            "shell_snapshot",
            "skill_search",
            "multi_agent",
            "multi_agent_v2",
            "code_mode_host",
            "code_mode",
            "browser_use",
            "browser_use_external",
            "computer_use",
            "image_generation",
            "view_image",
            "memories",
            "external_agent_memory_import",
            "tool_suggest",
            "sleep_tool",
        ] {
            command.args(["--disable", feature]);
        }
        command.env_clear();
        for key in ["PATH", "HOME", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .env("CODEX_HOME", &self.config.home)
            .current_dir(&self.config.work_directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        command
    }
    pub(crate) async fn generate(&self, prepared: &Prepared) -> Result<Proposal, String> {
        // Admission precedes child creation and all IPC buffers. Cleanup owns it
        // even when the enclosing LO worker cancels this provider future.
        let permit = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| "generation_busy")?;
        let child = self
            .command()
            .spawn()
            .map_err(|_| "generation_codex_start")?;
        let group = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw)
            .filter(|pid| pid.as_raw_nonzero().get() > 1)
            .ok_or("generation_codex_start")?;
        let mut owner = Process {
            child: Some(child),
            group,
            reservation: Some(Reservation(Some(permit))),
        };
        let result = async {
            let child = owner.child.as_mut().ok_or(CONTRACT)?;
            let input = child.stdin.take().ok_or(CONTRACT)?;
            let output = child.stdout.take().ok_or(CONTRACT)?;
            let mut rpc = Rpc { input, output: BufReader::new(output), bytes: 0, frames: 0,
                state: Protocol::new(&self.model, &self.config.work_directory) };
            rpc.request(1, "initialize", json!({"clientInfo":{"name":"lookout_generation","version":"0.1"},"capabilities":{"experimentalApi":true}})).await?;
            rpc.send(json!({"method":"initialized","params":{}})).await?;
            let effective=rpc.request(2,"config/read",json!({"includeLayers":false,"cwd":self.config.work_directory})).await?;
            validate_effective_config(&effective["config"])?;
            // The supported account API returns mode only to this adapter; no
            // access/refresh tokens are requested, extracted or forwarded.
            let account = rpc.request(3, "account/read", json!({"refreshToken":false})).await?;
            if account.pointer("/account/type").and_then(Value::as_str) != Some("chatgpt") {
                return Err("generation_codex_authentication".into());
            }
            rpc.state.authenticated = true;
            let thread = rpc.request(4, "thread/start", json!({"model":self.model,"modelProvider":"openai","ephemeral":true,
                "environments":[],"runtimeWorkspaceRoots":[],"dynamicTools":[],"selectedCapabilityRoots":[],
                "approvalPolicy":"never","sandbox":"read-only","baseInstructions":SYSTEM_PROMPT,"developerInstructions":"",
                "cwd":self.config.work_directory,"config":{"project_doc_max_bytes":0},"allowProviderModelFallback":false})).await?;
            rpc.state.thread_response(&thread)?;
            let thread_id = rpc.state.thread.clone().ok_or(CONTRACT)?;
            rpc.state.turn_requested = true;
            let turn = rpc.request(5, "turn/start", json!({"threadId":thread_id,"model":self.model,"effort":self.effort,"environments":[],
                "input":[{"type":"text","text":serde_json::to_string(prepared).map_err(|_| CONTRACT)?}]})).await?;
            rpc.state.set_turn(turn.get("turn").ok_or(CONTRACT)?)?;
            while !rpc.state.completed { rpc.notification().await?; }
            let text = rpc.state.answer.as_deref().ok_or(CONTRACT)?;
            parse_proposal(text.as_bytes())
        }.await;
        let cleanup = owner.finish().await;
        match result {
            Err(error) => Err(error),
            Ok(proposal) => {
                cleanup?;
                Ok(proposal)
            }
        }
    }
}

fn validate_effective_config(config: &Value) -> Result<(), String> {
    if !config.is_object()
        || config["model_provider"] != "openai"
        || (!config["chatgpt_base_url"].is_null()
            && !matches!(
                config["chatgpt_base_url"].as_str(),
                Some("https://chatgpt.com/backend-api" | "https://chatgpt.com/backend-api/")
            ))
    {
        return Err("generation_codex_configuration".into());
    }
    for key in ["model_providers", "mcp_servers"] {
        if config.get(key).is_some_and(|value| {
            !value.is_null() && value.as_object().is_none_or(|map| !map.is_empty())
        }) {
            return Err("generation_codex_configuration".into());
        }
    }
    Ok(())
}

// If runtime shutdown cancels reaping, retire capacity instead of admitting a
// replacement while the process's exit is unconfirmed.
struct Reservation(Option<OwnedSemaphorePermit>);
impl Reservation {
    fn release(&mut self) {
        drop(self.0.take());
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(permit) = self.0.take() {
            permit.forget();
        }
    }
}
fn complete_cleanup(
    reservation: &mut Reservation,
    group: rustix::io::Result<()>,
    reaped: bool,
) -> Result<(), String> {
    if reaped && matches!(group, Ok(()) | Err(rustix::io::Errno::SRCH)) {
        reservation.release();
        Ok(())
    } else {
        Err("generation_codex_cleanup".into())
    }
}
fn trace_cleanup_failure() {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr().lock(),
        "generation_codex_cleanup: capacity retired"
    );
}
struct Process {
    child: Option<Child>,
    group: Pid,
    reservation: Option<Reservation>,
}
impl Process {
    async fn finish(&mut self) -> Result<(), String> {
        let group = kill_process_group(self.group, Signal::KILL);
        let reaped = match &mut self.child {
            Some(child) => child.wait().await.is_ok(),
            None => true,
        };
        // Do not signal this process-group identifier again after wait has
        // completed: the leader's PID may be reused. Failed cleanup retires
        // capacity even when the direct child exited successfully.
        self.child = None;
        if let Some(mut reservation) = self.reservation.take() {
            let result = complete_cleanup(&mut reservation, group, reaped);
            if result.is_err() {
                trace_cleanup_failure();
            }
            return result;
        }
        Err("generation_codex_cleanup".into())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let group = kill_process_group(self.group, Signal::KILL);
        let reservation = self.reservation.take();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let reaped = child.wait().await.is_ok();
                if let Some(mut reservation) = reservation
                    && complete_cleanup(&mut reservation, group, reaped).is_err()
                {
                    trace_cleanup_failure();
                }
            });
        } else {
            trace_cleanup_failure();
        }
        // Without a live runtime, Child's kill-on-drop still applies and the
        // reservation retires its capacity rather than claiming a completed reap.
    }
}

struct Rpc {
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    bytes: usize,
    frames: usize,
    state: Protocol,
}
impl Rpc {
    async fn send(&mut self, value: Value) -> Result<(), String> {
        let mut bytes = serde_json::to_vec(&value).map_err(|_| CONTRACT)?;
        if bytes.len() >= FRAME_LIMIT {
            return Err("generation_codex_budget".into());
        }
        bytes.push(b'\n');
        self.input
            .write_all(&bytes)
            .await
            .map_err(|_| "generation_codex_transport".into())
    }
    async fn read(&mut self) -> Result<Value, String> {
        let mut bytes = Vec::new();
        let n = (&mut self.output)
            .take((FRAME_LIMIT + 1) as u64)
            .read_until(b'\n', &mut bytes)
            .await
            .map_err(|_| "generation_codex_transport")?;
        self.bytes = self.bytes.saturating_add(n);
        self.frames += 1;
        if n > FRAME_LIMIT || self.bytes > WIRE_LIMIT || self.frames > FRAME_COUNT {
            return Err("generation_codex_budget".into());
        }
        if n == 0 || bytes.last() != Some(&b'\n') {
            return Err("generation_codex_transport".into());
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| CONTRACT)?;
        if !value.is_object()
            || value.get("error").is_some()
            || (value.get("id").is_some() && value.get("method").is_some())
        {
            return Err(CONTRACT.into());
        }
        Ok(value)
    }
    async fn request(&mut self, id: u64, method: &str, params: Value) -> Result<Value, String> {
        self.send(json!({"id":id,"method":method,"params":params}))
            .await?;
        loop {
            let value = self.read().await?;
            if value.get("id").is_some() {
                if value["id"].as_u64() != Some(id) {
                    return Err(CONTRACT.into());
                }
                return value.get("result").cloned().ok_or_else(|| CONTRACT.into());
            }
            self.state.notification(&value)?;
        }
    }
    async fn notification(&mut self) -> Result<(), String> {
        let value = self.read().await?;
        if value.get("id").is_some() {
            return Err(CONTRACT.into());
        }
        self.state.notification(&value)
    }
}

struct Protocol {
    model: String,
    cwd: PathBuf,
    thread: Option<String>,
    pending_thread: Option<String>,
    turn: Option<String>,
    answer: Option<String>,
    completed: bool,
    authenticated: bool,
    turn_requested: bool,
}
fn identifier(value: &Value) -> Result<&str, String> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .ok_or_else(|| CONTRACT.into())
}
impl Protocol {
    fn new(model: &str, cwd: &std::path::Path) -> Self {
        Self {
            model: model.into(),
            cwd: cwd.into(),
            thread: None,
            pending_thread: None,
            turn: None,
            answer: None,
            completed: false,
            authenticated: false,
            turn_requested: false,
        }
    }
    fn set_thread(&mut self, thread: &Value) -> Result<(), String> {
        let id = identifier(&thread["id"])?;
        if self.thread.as_deref().is_some_and(|old| old != id)
            || self.pending_thread.as_deref().is_some_and(|old| old != id)
            || thread["ephemeral"] != true
            || thread["modelProvider"] != "openai"
            || thread["turns"]
                .as_array()
                .is_none_or(|turns| !turns.is_empty())
        {
            return Err(CONTRACT.into());
        }
        self.thread = Some(id.into());
        self.pending_thread = None;
        Ok(())
    }
    fn thread_response(&mut self, response: &Value) -> Result<(), String> {
        self.settings(response, "sandbox")?;
        self.set_thread(&response["thread"])
    }
    fn settings(&self, value: &Value, sandbox: &str) -> Result<(), String> {
        if value["model"] != self.model
            || value["modelProvider"] != "openai"
            || value["approvalPolicy"] != "never"
            || value[sandbox]["type"] != "readOnly"
            || value["cwd"].as_str() != self.cwd.to_str()
        {
            return Err(CONTRACT.into());
        }
        for key in ["environments", "runtimeWorkspaceRoots"] {
            if value
                .get(key)
                .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|v| !v.is_empty()))
            {
                return Err(CONTRACT.into());
            }
        }
        Ok(())
    }
    fn set_turn(&mut self, turn: &Value) -> Result<(), String> {
        let id = identifier(&turn["id"])?;
        if self.turn.as_deref().is_some_and(|old| old != id) {
            return Err(CONTRACT.into());
        }
        self.turn = Some(id.into());
        Ok(())
    }
    fn notification(&mut self, value: &Value) -> Result<(), String> {
        let method = value["method"].as_str().ok_or(CONTRACT)?;
        let p = value
            .get("params")
            .filter(|p| p.is_object())
            .ok_or(CONTRACT)?;
        if (method.starts_with("item/") || method.starts_with("turn/")) && !self.turn_requested {
            return Err(CONTRACT.into());
        }
        if (method.starts_with("item/")
            || method.starts_with("turn/")
            || method == "thread/settings/updated")
            && p.get("threadId").is_none()
        {
            return Err(CONTRACT.into());
        }
        if method.starts_with("item/") && p.get("turnId").is_none() {
            return Err(CONTRACT.into());
        }
        if let Some(thread) = p.get("threadId") {
            let id = identifier(thread)?;
            match self.thread.as_deref() {
                Some(current) if current == id => {}
                None if matches!(
                    method,
                    "warning" | "thread/status/changed" | "thread/settings/updated"
                ) =>
                {
                    // Setup notifications can precede both the RPC response and
                    // thread/started. Remember one bounded candidate identity;
                    // set_thread must confirm it before any input is sent.
                    if self.pending_thread.as_deref().is_some_and(|old| old != id) {
                        return Err(CONTRACT.into());
                    }
                    self.pending_thread = Some(id.into());
                }
                _ => return Err(CONTRACT.into()),
            }
        }
        if let Some(turn) = p.get("turnId") {
            let id = identifier(turn)?;
            if self.turn.as_deref().is_some_and(|old| old != id) {
                return Err(CONTRACT.into());
            }
            self.turn = Some(id.into());
        }
        match method {
            "thread/started" => self.set_thread(&p["thread"]),
            "thread/settings/updated" => self.settings(&p["threadSettings"], "sandboxPolicy"),
            "turn/started" => self.set_turn(&p["turn"]),
            "item/started" | "item/completed" => {
                let item = &p["item"];
                match item["type"].as_str() {
                    Some("userMessage" | "reasoning") => Ok(()),
                    Some("agentMessage") => {
                        if !item["phase"].is_null()
                            && !matches!(
                                item["phase"].as_str(),
                                Some("commentary" | "partial_answer" | "final_answer")
                            )
                        {
                            return Err(CONTRACT.into());
                        }
                        if method == "item/completed"
                            && matches!(item["phase"].as_str(), None | Some("final_answer"))
                        {
                            let text = item["text"].as_str().ok_or(CONTRACT)?;
                            if self.answer.is_some() || text.len() > 16384 {
                                return Err(CONTRACT.into());
                            }
                            self.answer = Some(text.into());
                        }
                        Ok(())
                    }
                    _ => Err(CONTRACT.into()),
                }
            }
            "turn/completed" => {
                self.set_turn(&p["turn"])?;
                if self.completed
                    || p["turn"]["status"] != "completed"
                    || !p["turn"]["error"].is_null()
                    || self.answer.is_none()
                {
                    return Err(CONTRACT.into());
                }
                self.completed = true;
                Ok(())
            }
            "account/updated" => {
                // A plan-only update carries no authMode. An explicit null is
                // logout; any other mode must not replace this managed login.
                if self.authenticated
                    && p.get("authMode")
                        .is_some_and(|mode| mode.as_str() != Some("chatgpt"))
                {
                    return Err("generation_codex_authentication".into());
                }
                Ok(())
            }
            "remoteControl/status/changed"
            | "warning"
            | "thread/status/changed"
            | "account/rateLimits/updated"
            | "thread/tokenUsage/updated"
            | "item/agentMessage/delta"
            | "item/reasoning/summaryTextDelta"
            | "item/reasoning/summaryPartAdded"
            | "item/reasoning/textDelta"
            | "turn/moderationMetadata" => Ok(()),
            _ => Err(CONTRACT.into()),
        }
    }
}

#[cfg(test)]
mod tests;
