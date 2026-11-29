//! Shared process launch/closure mechanics for pure and typed worker protocols.
use super::ScopeObserver;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) struct Transport {
    executable: PathBuf,
    directory: PathBuf,
    mode: &'static str,
    component_profile: Option<crate::ComponentProfile>,
    cgroup_root: Option<PathBuf>,
    resource_profile: Option<std::sync::Arc<crate::resources::Profile>>,
}
impl Transport {
    pub(crate) fn new(
        executable: &Path,
        directory: &Path,
        mode: &'static str,
        cgroup_root: Option<PathBuf>,
    ) -> Result<Self, String> {
        Ok(Self {
            executable: executable.canonicalize().map_err(|e| e.to_string())?,
            directory: directory.canonicalize().map_err(|e| e.to_string())?,
            mode,
            component_profile: None,
            cgroup_root,
            resource_profile: None,
        })
    }
    pub(crate) fn with_component_profile(mut self, profile: crate::ComponentProfile) -> Self {
        self.component_profile = Some(profile);
        self
    }
    pub(crate) fn supervised(&self) -> bool {
        self.cgroup_root.is_some()
    }
    pub(crate) fn resource_profile(&self) -> Option<&crate::resources::Profile> {
        self.resource_profile.as_deref()
    }
    pub(crate) fn with_resource_profile(
        mut self,
        profile: Option<std::sync::Arc<crate::resources::Profile>>,
    ) -> Result<Self, String> {
        if let Some(profile) = &profile {
            let root = self
                .cgroup_root
                .as_ref()
                .ok_or("resource_profile_requires_supervision")?;
            #[cfg(target_os = "linux")]
            {
                let mut probe = crate::supervisor::Supervisor::new(root)?;
                probe.apply_limits(&profile.limits()?)?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = root;
                return Err("resource_profile_requires_linux".into());
            }
        }
        self.resource_profile = profile;
        Ok(self)
    }
    pub(crate) fn exchange(
        &self,
        bytes: &[u8],
        quiescent: &mut bool,
        observe: Option<&mut ScopeObserver<'_>>,
    ) -> Result<Vec<u8>, String> {
        let profile = self.component_profile.unwrap_or_default();
        if bytes.len() > profile.wire_bytes() {
            return Err("worker_request_budget".into());
        }
        let deadline = std::time::Instant::now() + profile.timeout();
        self.communicate(self.mode, quiescent, observe, None, |child| {
            if self.component_profile.is_some() {
                crate::process::exchange_until(child, bytes, profile.wire_bytes(), deadline)
            } else {
                crate::process::exchange(child, bytes, profile.wire_bytes())
            }
        })
    }
    pub(crate) fn exchange_with_timeout(
        &self,
        bytes: &[u8],
        quiescent: &mut bool,
        observe: Option<&mut ScopeObserver<'_>>,
        timeout: std::time::Duration,
    ) -> Result<Vec<u8>, String> {
        if bytes.len() > 65536 {
            return Err("worker_request_budget".into());
        }
        if timeout.is_zero() || timeout > std::time::Duration::from_secs(30) {
            return Err("typed_inspection_timeout_configuration".into());
        }
        let deadline = std::time::Instant::now() + timeout;
        self.communicate(self.mode, quiescent, observe, None, |child| {
            crate::process::exchange_until(child, bytes, 65536, deadline)
        })
    }
    pub(crate) fn communicate<T>(
        &self,
        mode: &str,
        quiescent: &mut bool,
        mut observe: Option<&mut ScopeObserver<'_>>,
        host_timeout_ms: Option<u64>,
        exchange: impl FnOnce(&mut std::process::Child) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut command = Command::new(&self.executable);
        let mut arguments = vec![mode.into(), self.directory.as_os_str().to_owned()];
        if let Some(profile) = self.component_profile {
            arguments.push(profile.name().into());
        }
        if let Some(timeout) = host_timeout_ms {
            arguments.push(timeout.to_string().into());
        }
        command
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .args(&arguments);
        if let Some(root) = &self.cgroup_root {
            #[cfg(target_os = "linux")]
            {
                let worker = crate::admission::WORKERS.acquire()?;
                let mut supervisor = crate::supervisor::Supervisor::new(root)?;
                if let Some(profile) = &self.resource_profile {
                    supervisor.apply_limits(&profile.limits()?)?;
                }
                let mut registered = false;
                let result = (|| {
                    let mut prepared = supervisor.prepare(
                        &self.executable,
                        &self.executable,
                        &arguments,
                        std::time::Duration::from_secs(2),
                    )?;
                    if let Some(observer) = observe.as_deref_mut() {
                        let registration = prepared.retain()?;
                        observer(registration.snapshot(), false)?;
                        registered = true;
                    }
                    let child = prepared.release()?;
                    exchange(child)
                })();
                let proof = match supervisor.terminate(std::time::Duration::from_secs(2)) {
                    Ok(proof) => proof,
                    Err(error) => {
                        worker.retire();
                        return Err(error);
                    }
                };
                *quiescent = true;
                if registered {
                    let observer = observe.ok_or("supervisor_observer_missing")?;
                    observer(
                        proof.snapshot().ok_or("supervisor_registration_missing")?,
                        true,
                    )?;
                    supervisor.remove_closed()?;
                }
                result
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = root;
                Err("supervision_linux_required".into())
            }
        } else {
            crate::process::run_with(command, exchange)
        }
    }
}
