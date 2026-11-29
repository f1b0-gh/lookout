//! Local isolated worker protocol. The trusted caller owns admission and effects.
use crate::{package, ComponentProfile, Descriptor, Package};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
};
pub(crate) mod transport;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default, skip_serializing_if = "ComponentProfile::is_standard")]
    component_profile: ComponentProfile,
    descriptor: Descriptor,
    approved: String,
    operation: Operation,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Operation {
    Inspect,
    Execute { action: String, input: String },
}

/// Host-installed worker and immutable package selection. Neither configuration
/// nor a successful computation supplies task authority or effect evidence.
pub struct WorkerPackage {
    transport: transport::Transport,
    descriptor: Descriptor,
    approved: String,
    component_profile: ComponentProfile,
}
impl WorkerPackage {
    pub fn admit(
        executable: &Path,
        directory: &Path,
        descriptor: Descriptor,
        approved: &str,
    ) -> Result<Self, String> {
        Self::admit_with_component_profile(
            executable,
            directory,
            descriptor,
            approved,
            ComponentProfile::StandardV1,
        )
    }
    /// Bind a finite component resource profile before inspection and retain it
    /// for every later execution. This does not supply task authority.
    pub fn admit_with_component_profile(
        executable: &Path,
        directory: &Path,
        descriptor: Descriptor,
        approved: &str,
        component_profile: ComponentProfile,
    ) -> Result<Self, String> {
        Self::admit_inner(
            executable,
            directory,
            descriptor,
            approved,
            None,
            None,
            component_profile,
        )
    }
    pub fn component_profile(&self) -> ComponentProfile {
        self.component_profile
    }
    /// Optional local cgroup-v2 profile. The root is a provisioned delegated
    /// directory; every inspection/execution owns a fresh single-use leaf.
    #[cfg(target_os = "linux")]
    pub fn admit_supervised(
        executable: &Path,
        directory: &Path,
        descriptor: Descriptor,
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
            ComponentProfile::StandardV1,
        )
    }
    /// Validate controller support before inspection or execution, then apply the
    /// same immutable limits to every fresh process scope.
    #[cfg(target_os = "linux")]
    pub fn admit_profiled(
        executable: &Path,
        directory: &Path,
        descriptor: Descriptor,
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
            ComponentProfile::StandardV1,
        )
    }
    pub fn resource_profile(&self) -> Option<&crate::resources::Profile> {
        self.transport.resource_profile()
    }
    fn admit_inner(
        executable: &Path,
        directory: &Path,
        descriptor: Descriptor,
        approved: &str,
        cgroup_root: Option<PathBuf>,
        resource_profile: Option<std::sync::Arc<crate::resources::Profile>>,
        component_profile: ComponentProfile,
    ) -> Result<Self, String> {
        if descriptor.pin()? != approved {
            return Err("package_digest".into());
        }
        let package = Self {
            transport: transport::Transport::new(executable, directory, "run", cgroup_root)?
                .with_component_profile(component_profile)
                .with_resource_profile(resource_profile)?,
            descriptor,
            approved: approved.into(),
            component_profile,
        };
        if package.exchange(Operation::Inspect).result? != approved {
            return Err("worker_inspection_binding".into());
        }
        Ok(package)
    }
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
    pub fn pin(&self) -> &str {
        &self.approved
    }
    /// Synchronous bridge for the existing task manager. The outer process
    /// deadline covers worker startup, compilation, execution and IPC.
    /// Supervised helper readiness also has a two-second cap. Cleanup waits
    /// remain independent of the exchange deadline.
    pub fn execute(&self, action: &str, input: String) -> Result<String, String> {
        self.execute_observed(action, input).result
    }
    pub(crate) fn execute_observed(&self, action: &str, input: String) -> Execution {
        if input.len() > self.component_profile.input_bytes()
            || !self.descriptor.actions.contains_key(action)
        {
            return Execution {
                result: Err("worker_call_contract".into()),
                quiescent: true,
            };
        }
        self.exchange(Operation::Execute {
            action: action.into(),
            input,
        })
    }
    pub(crate) fn execute_registered(
        &self,
        action: &str,
        input: String,
        observe: &mut dyn FnMut(&str, bool) -> Result<(), String>,
    ) -> Execution {
        if !self.transport.supervised()
            || input.len() > self.component_profile.input_bytes()
            || !self.descriptor.actions.contains_key(action)
        {
            return Execution {
                result: Err("registered_worker_contract".into()),
                quiescent: true,
            };
        }
        self.exchange_observed(
            Operation::Execute {
                action: action.into(),
                input,
            },
            Some(observe),
        )
    }
    fn exchange(&self, operation: Operation) -> Execution {
        self.exchange_observed(operation, None)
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
        let request = Request {
            component_profile: self.component_profile,
            descriptor: self.descriptor.clone(),
            approved: self.approved.clone(),
            operation,
        };
        let bytes = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        let reply = self.transport.exchange(&bytes, quiescent, observe)?;
        decode_reply(&reply, self.component_profile)
    }
}

pub(crate) type ScopeObserver<'a> = dyn FnMut(&str, bool) -> Result<(), String> + 'a;

pub(crate) struct Execution {
    pub(crate) result: Result<String, String>,
    pub(crate) quiescent: bool,
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    decode_with_limits(bytes, ComponentProfile::StandardV1.wire_bytes(), 8192)
}

fn decode_with_limits<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    wire_bytes: usize,
    string_bytes: usize,
) -> Result<T, String> {
    let value = lo_parser::json::parse_json_with_limits(
        bytes,
        lo_parser::json::JsonLimits {
            max_bytes: wire_bytes,
            max_values: 4096,
            max_string_bytes: string_bytes,
            max_depth: 32,
            allow_null: true,
        },
    )
    .map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

fn decode_request(bytes: &[u8], profile: ComponentProfile) -> Result<Request, String> {
    let request: Request = decode_with_limits(bytes, profile.wire_bytes(), profile.input_bytes())?;
    if request.component_profile != profile
        || request.descriptor.pin()? != request.approved
        || matches!(&request.operation, Operation::Execute { input, .. } if input.len() > profile.input_bytes())
    {
        return Err("worker_request_binding".into());
    }
    Ok(request)
}

fn decode_reply(bytes: &[u8], profile: ComponentProfile) -> Result<String, String> {
    let result: Result<String, String> = decode_with_limits(
        bytes,
        profile.wire_bytes(),
        profile.output_bytes().max(8192),
    )?;
    if result
        .as_ref()
        .map_or_else(|error| error.len(), |output| output.len())
        > profile.output_bytes()
    {
        return Err("output_budget".into());
    }
    result
}

/// Arm before reading any IPC, then close the parent-exit race. This is a local
/// cleanup mechanism, never a task retirement receipt. The synchronous spawning
/// thread remains alive through `run_command`; Linux also signals if that thread
/// exits. The confined child already has bubblewrap's --die-with-parent link.
#[cfg(target_os = "linux")]
pub(crate) fn bind_parent() -> Result<(), String> {
    use rustix::process::{getppid, set_parent_process_death_signal, Pid, Signal};
    let expected = std::env::var("LO_EXECUTOR_PARENT")
        .ok()
        .and_then(|value| value.parse::<i32>().ok())
        .filter(|pid| *pid > 1)
        .and_then(Pid::from_raw)
        .ok_or("worker_parent_binding")?;
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|_| "worker_parent_signal")?;
    if getppid() != Some(expected) {
        return Err("worker_parent_changed".into());
    }
    Ok(())
}

/// Entry point for `lo-executor-worker`; this is a local private IPC interface.
pub fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().collect();
    #[cfg(target_os = "linux")]
    if args.len() == 5 && (args[1] == "sandbox-control" || args[1] == "sandbox-observe") {
        return crate::broker::sandbox::entry(
            args[1].to_str().ok_or("sandbox_mode")?,
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        );
    }

    #[cfg(target_os = "linux")]
    if args.len() == 6 && (args[1] == "broker-upload" || args[1] == "sandbox-upload") {
        return crate::broker::upload_entry(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
            args[5].to_str().ok_or("broker_upload_binding")?,
        );
    }
    #[cfg(target_os = "linux")]
    if args.len() == 5 && (args[1] == "broker" || args[1] == "sandbox-execute") {
        return crate::broker::entry(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        );
    }
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|arg| arg == "supervised" || arg == "supervised-gated")
    {
        bind_parent()?;
        return crate::supervisor::entry();
    }
    let duplex = args.get(1).is_some_and(|mode| mode == "run-typed-duplex");
    let component_mode = args
        .get(1)
        .is_some_and(|mode| mode == "run" || mode == "compute" || mode == "compute-external");
    if args.len() != 3 && !((duplex || component_mode) && args.len() == 4) {
        return Err("usage: lo-executor-worker run DIRECTORY [COMPONENT_PROFILE]".into());
    }
    if args[1] == "run-typed-duplex" || args[1] == "compute-typed-duplex" {
        return crate::typed::worker::duplex_entry(
            args[1] == "run-typed-duplex",
            Path::new(&args[2]),
            args.get(3)
                .map(|value| {
                    value
                        .to_str()
                        .and_then(|value| value.parse::<u64>().ok())
                        .ok_or("typed_host_timeout_configuration")
                })
                .transpose()?,
        );
    }
    if args[1] == "run-typed" || args[1] == "compute-typed" {
        return crate::typed::worker::entry(args[1] == "run-typed", Path::new(&args[2]));
    }
    #[cfg(target_os = "linux")]
    if args[1] == "run" {
        bind_parent()?;
    }
    let component_profile = args
        .get(3)
        .map(|name| ComponentProfile::from_name(name.to_str().ok_or("component_profile_unknown")?))
        .transpose()?
        .unwrap_or_default();
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(component_profile.wire_bytes() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let request = decode_request(&bytes, component_profile)?;
    let directory = Path::new(&args[2]);
    if args[1] == "run" {
        #[cfg(target_os = "linux")]
        {
            let mut command = crate::isolation::command_with_component_profile(
                directory,
                None,
                component_profile,
            )?;
            command.args(["compute", "/worker/components", component_profile.name()]);
            let output = crate::process::run_command_with_limits(
                command,
                &bytes,
                component_profile.wire_bytes(),
                component_profile.timeout(),
            )?;
            use std::io::Write;
            std::io::stdout()
                .write_all(&output)
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        return Err("isolation_linux_required".into());
    }
    let profile = if args[1] == "compute" {
        crate::runtime::Profile::Local
    } else if args[1] == "compute-external" {
        crate::runtime::Profile::OuterSandbox
    } else {
        return Err("unknown_worker_command".into());
    };
    let component = package::read(
        &directory.join(format!("{}.wasm", request.descriptor.component)),
        component_profile.component_bytes() as u64,
    )?;
    let package = Package::admit_with_component_profile(
        &component,
        request.descriptor,
        &request.approved,
        profile,
        component_profile,
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    let result = match request.operation {
        Operation::Inspect => Ok(request.approved),
        Operation::Execute { action, input } => runtime.block_on(package.execute(&action, input)),
    };
    println!(
        "{}",
        serde_json::to_string(&result).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(profile: ComponentProfile, size: usize) -> Vec<u8> {
        let descriptor = Descriptor {
            format: 1,
            component: "0".repeat(64),
            actions: [("analyze".into(), "analyze".into())].into(),
        };
        serde_json::to_vec(&Request {
            component_profile: profile,
            approved: descriptor.pin().unwrap(),
            descriptor,
            operation: Operation::Execute {
                action: "analyze".into(),
                input: "\0".repeat(size),
            },
        })
        .unwrap()
    }

    #[test]
    fn missing_profile_retains_standard_and_request_cannot_raise_selected_limits() {
        let standard = ComponentProfile::StandardV1;
        let analysis = ComponentProfile::BoundedAnalysisV1;
        let legacy = request(standard, 0);
        let value: serde_json::Value = serde_json::from_slice(&legacy).unwrap();
        assert!(value.get("component_profile").is_none());
        assert!(decode_request(&legacy, standard).is_ok());
        assert!(decode_request(&legacy, analysis).is_err());
        assert!(decode_request(&request(analysis, 0), standard).is_err());
        let mut unknown = value;
        unknown["component_profile"] = "unlimited".into();
        assert!(decode_request(&serde_json::to_vec(&unknown).unwrap(), analysis).is_err());
        assert!(ComponentProfile::from_name("unlimited").is_err());
    }

    #[test]
    fn request_limits_count_decoded_escaped_strings_and_complete_wire() {
        for (profile, input, wire) in [
            (ComponentProfile::StandardV1, 8192, 65_536),
            (ComponentProfile::BoundedAnalysisV1, 65_536, 1_048_576),
        ] {
            let mut bytes = request(profile, input);
            assert!(bytes.len() > input * 6);
            assert!(decode_request(&bytes, profile).is_ok());
            assert!(decode_request(&request(profile, input + 1), profile).is_err());
            bytes.resize(wire, b' ');
            assert!(decode_request(&bytes, profile).is_ok());
            bytes.push(b' ');
            assert!(decode_request(&bytes, profile).is_err());
        }
        assert!(decode_request(
            &request(ComponentProfile::BoundedAnalysisV1, 8193),
            ComponentProfile::BoundedAnalysisV1
        )
        .is_ok());
    }

    #[test]
    fn replies_have_separate_raw_and_escaped_wire_limits_including_errors() {
        for (profile, output, wire) in [
            (ComponentProfile::StandardV1, 4096, 65_536),
            (ComponentProfile::BoundedAnalysisV1, 131_072, 1_048_576),
        ] {
            for error in [false, true] {
                let payload = "\0".repeat(output);
                let expected: Result<String, String> =
                    if error { Err(payload) } else { Ok(payload) };
                let mut bytes = serde_json::to_vec(&expected).unwrap();
                assert!(bytes.len() > output * 6);
                assert_eq!(decode_reply(&bytes, profile), expected);
                bytes.resize(wire, b' ');
                assert_eq!(decode_reply(&bytes, profile), expected);
                bytes.push(b' ');
                assert!(decode_reply(&bytes, profile).is_err());
                let oversized: Result<String, String> = if error {
                    Err("x".repeat(output + 1))
                } else {
                    Ok("x".repeat(output + 1))
                };
                let bytes = serde_json::to_vec(&oversized).unwrap();
                assert_ne!(decode_reply(&bytes, profile), oversized);
            }
        }
        let reply = serde_json::to_vec(&Ok::<_, String>("x".repeat(4097))).unwrap();
        assert!(decode_reply(&reply, ComponentProfile::StandardV1).is_err());
        assert_eq!(
            decode_reply(&reply, ComponentProfile::BoundedAnalysisV1)
                .unwrap()
                .len(),
            4097
        );
    }
}
