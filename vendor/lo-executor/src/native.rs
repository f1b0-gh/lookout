//! Trusted, preinstalled native computation with retained process supervision.
//! Installation is not task authority or a filesystem/network sandbox.
use crate::{admission, supervisor::Supervisor, worker::Execution};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub format: u8,
    pub executable: String,
    pub actions: BTreeMap<String, Vec<String>>,
}
impl Descriptor {
    pub fn pin(&self) -> Result<String, String> {
        if self.format != 1
            || !crate::package::valid_digest(&self.executable)
            || self.actions.is_empty()
            || self.actions.len() > 32
            || self.actions.iter().any(|(action, args)| {
                action.is_empty()
                    || action.len() > 128
                    || !action
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    || args.len() > 16
                    || args
                        .iter()
                        .any(|arg| arg.len() > 1024 || arg.contains('\0'))
            })
        {
            return Err("native_descriptor_contract".into());
        }
        let bytes = serde_json::to_vec(self).map_err(|_| "native_descriptor_encoding")?;
        if bytes.len() > 65536 {
            return Err("native_descriptor_budget".into());
        }
        Ok(crate::digest(&bytes))
    }
}

#[derive(Clone)]
pub struct WorkerPackage {
    executable: PathBuf,
    helper: PathBuf,
    root: PathBuf,
    descriptor: Descriptor,
    approved: String,
    retain_closed_scope: bool,
    diagnostics:
        Option<std::sync::Arc<std::sync::Mutex<crate::native_journal::diagnostics::Capture>>>,
}
impl WorkerPackage {
    /// Paths and their dynamic dependencies must remain host-controlled and
    /// immutable. Hash checking is not protection against a privileged replacer.
    pub fn admit(
        executable: &Path,
        helper: &Path,
        cgroup_root: &Path,
        descriptor: Descriptor,
        approved: &str,
    ) -> Result<Self, String> {
        if descriptor.pin()? != approved {
            return Err("native_package_digest".into());
        }
        let executable = executable_path(executable)?;
        if executable_digest(&executable)? != descriptor.executable {
            return Err("native_executable_digest".into());
        }
        let helper = executable_path(helper)?;
        let root = cgroup_root
            .canonicalize()
            .map_err(|_| "native_cgroup_root")?;
        // Validate a real delegated cgroup without launching application code.
        drop(Supervisor::new(&root)?);
        Ok(Self {
            executable,
            helper,
            root,
            descriptor,
            approved: approved.into(),
            retain_closed_scope: false,
            diagnostics: None,
        })
    }
    /// Only the durable native journal owns deferred cleanup. Its caller must
    /// retain the returned outcome before removing the confirmed closed scope.
    pub(crate) fn retain_closed_scope(
        &self,
        capture: std::sync::Arc<std::sync::Mutex<crate::native_journal::diagnostics::Capture>>,
    ) -> Self {
        let mut package = self.clone();
        package.retain_closed_scope = true;
        package.diagnostics = Some(capture);
        package
    }
    pub fn pin(&self) -> &str {
        &self.approved
    }
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    pub(crate) fn execute_registered(
        &self,
        action: &str,
        input: String,
        observe: &mut crate::worker::ScopeObserver<'_>,
        observer_delivered: &std::cell::Cell<bool>,
    ) -> Execution {
        let mut quiescent = true;
        let result =
            self.execute_inner(action, &input, observe, observer_delivered, &mut quiescent);
        Execution { result, quiescent }
    }
    fn execute_inner(
        &self,
        action: &str,
        input: &str,
        observe: &mut crate::worker::ScopeObserver<'_>,
        observer_delivered: &std::cell::Cell<bool>,
        quiescent: &mut bool,
    ) -> Result<String, String> {
        let arguments = self
            .descriptor
            .actions
            .get(action)
            .ok_or("native_action_contract")?;
        if input.len() > 8192 {
            return Err("native_input_budget".into());
        }
        if executable_digest(&self.executable)? != self.descriptor.executable {
            return Err("native_executable_digest".into());
        }
        let permit = admission::WORKERS.acquire()?;
        let mut scope = OwnedScope {
            supervisor: Supervisor::new(&self.root)?,
            permit: Some(permit),
            closed: false,
        };
        scope.supervisor.capture_stderr(self.diagnostics.is_some());
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        *quiescent = false;
        let mut registered = false;
        let result = (|| {
            let mut prepared = scope.supervisor.prepare(
                &self.helper,
                &self.executable,
                &arguments,
                Duration::from_secs(2),
            )?;
            let registration = prepared.retain()?;
            observe(registration.snapshot(), false)?;
            registered = true;
            let child = prepared.release()?;
            if let Some(capture) = &self.diagnostics {
                let mut capture = capture.lock().map_err(|_| "native_diagnostics_poisoned")?;
                crate::process::exchange_captured(child, input.as_bytes(), 8192, &mut capture)
            } else {
                crate::process::exchange(child, input.as_bytes(), 8192)
            }
        })();
        let proof = scope.supervisor.terminate(Duration::from_secs(2))?;
        scope.closed = true;
        if registered {
            observe(proof.snapshot().ok_or("native_registration_missing")?, true)?;
            // Physical closure alone cannot replace the required durable receipt.
            *quiescent = true;
            if !self.retain_closed_scope {
                scope.supervisor.remove_closed()?;
            }
        } else if !observer_delivered.get() {
            // The private launch wrapper refused before calling persistence.
            // No snapshot escaped; remove this unpublished, terminated scope.
            *quiescent = true;
            if proof.snapshot().is_some() {
                scope.supervisor.remove_closed()?;
            }
        }
        // Ambiguous registration/closure writes retain both scope and session
        // uncertainty until recovery through the original retained authority.
        let bytes = result?;
        if bytes.len() > 4096 {
            return Err("native_output_budget".into());
        }
        lo_parser::json::parse_json_with_limits(
            &bytes,
            lo_parser::json::JsonLimits {
                max_bytes: 4096,
                max_values: 4096,
                max_string_bytes: 4096,
                max_depth: 32,
                allow_null: true,
            },
        )
        .map_err(|_| "native_output_contract")?;
        String::from_utf8(bytes).map_err(|_| "native_output_encoding".into())
    }
}

// Retain the worker charge on unconfirmed closure, including unwinding through
// a caller's persistence callback. Drop cleanup never fabricates a scope event.
struct OwnedScope {
    supervisor: Supervisor,
    permit: Option<admission::Permit>,
    closed: bool,
}
impl Drop for OwnedScope {
    fn drop(&mut self) {
        if !self.closed && self.supervisor.terminate(Duration::from_secs(2)).is_err() {
            if let Some(permit) = self.permit.take() {
                permit.retire();
            }
        }
    }
}
fn executable_path(path: &Path) -> Result<PathBuf, String> {
    let path = path.canonicalize().map_err(|_| "native_executable_path")?;
    let metadata = path.metadata().map_err(|_| "native_executable_metadata")?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err("native_executable_file".into());
    }
    Ok(path)
}
fn executable_digest(path: &Path) -> Result<String, String> {
    const LIMIT: u64 = 256 * 1024 * 1024;
    let mut source = std::fs::File::open(path).map_err(|_| "native_executable_open")?;
    let metadata = source
        .metadata()
        .map_err(|_| "native_executable_metadata")?;
    if !metadata.is_file() || metadata.len() > LIMIT || metadata.permissions().mode() & 0o111 == 0 {
        return Err("native_executable_budget".into());
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 16384];
    let mut total = 0u64;
    loop {
        let count = source
            .read(&mut buffer)
            .map_err(|_| "native_executable_read")?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > LIMIT {
            return Err("native_executable_budget".into());
        }
        hash.update(&buffer[..count]);
    }
    Ok(hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}
