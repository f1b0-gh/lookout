use super::{request_digest, Envelope, Installed, Operation, Record, Reply, Uploaded};
use crate::retained_files::Directory;
use crate::{launch, package::valid_digest, runtime::Profile, Descriptor, Package};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(test)]
mod tests;

/// Fixed trusted roots. Provision separate hard limits for retained control and
/// artifacts; the broker does not turn filesystem observations into quotas.
pub struct Broker {
    control: Directory,
    artifacts: Directory,
    incoming: Directory,
}
impl Broker {
    pub fn open(control: &Path, artifacts: &Path, incoming: &Path) -> Result<Self, String> {
        let broker = Self {
            control: Directory::open(control)?,
            artifacts: Directory::open(artifacts)?,
            incoming: Directory::open(incoming)?,
        };
        let ids = [
            broker.control.identity()?,
            broker.artifacts.identity()?,
            broker.incoming.identity()?,
        ];
        if ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
            return Err("broker_storage_scopes".into());
        }
        Ok(broker)
    }
    pub fn apply(&self, envelope: Envelope) -> Result<Reply, String> {
        if envelope.format != 1 {
            return Err("broker_format".into());
        }
        match envelope.operation {
            Operation::Initialize { token } => self.lifecycle(token, false),
            Operation::Seal { token } => self.lifecycle(token, true),
            Operation::Stage {
                descriptor,
                approved,
            } => self.stage(descriptor, approved).map(Reply::Package),
            Operation::Inspect { pin } => self
                .installed(&pin)
                .map(|(installed, _)| Reply::Package(installed)),
            Operation::Execute { start } => self.execute(start).map(|record| Reply::Execution {
                record: Box::new(record),
            }),
            Operation::Observe {
                request,
                request_digest,
            } => self
                .observe(&request, &request_digest)
                .map(|record| Reply::Execution {
                    record: Box::new(record),
                }),
        }
    }
    /// Store exact bounded bytes once under their content digest. The host must
    /// separately admit transport and Stage. Existing partial files are retained
    /// and refused; retry never repairs, truncates or replaces an original entry.
    pub fn upload(&self, component: &str, bytes: &[u8]) -> Result<Uploaded, String> {
        if !valid_digest(component)
            || bytes.is_empty()
            || bytes.len() > 2 * 1024 * 1024
            || crate::digest(bytes) != component
        {
            return Err("broker_upload_binding".into());
        }
        let _guard = self.mutation_guard()?;
        self.incoming
            .write_new(&format!("{component}.wasm"), bytes)?;
        Ok(Uploaded {
            component: component.into(),
            bytes: bytes.len() as u64,
        })
    }
    fn lifecycle(&self, token: String, seal: bool) -> Result<Reply, String> {
        if !valid_digest(&token) {
            return Err("broker_lifecycle_token".into());
        }
        let _guard = self.control.lock(true)?;
        let lifecycle = match self.control.optional_child(".lifecycle")? {
            Some(directory) => directory,
            None if seal => return Err("broker_uninitialized".into()),
            None => {
                if !self.control.is_empty()? {
                    return Err("broker_initialization_nonempty".into());
                }
                // A crash after creating the parent leaves a sealed generation.
                // Initialization must never recreate a missing open marker.
                let directory = self.control.create(".lifecycle")?;
                directory.create("open")?;
                directory
            }
        };
        let accepting = lifecycle.optional_child("open")?.is_some();
        if seal && accepting {
            // Removal allocates neither blocks nor inodes, including at ENOSPC.
            lifecycle.remove_directory("open")?;
        }
        // Repeated calls also complete any interrupted durability acknowledgement.
        lifecycle.sync()?;
        self.control.sync()?;
        Ok(Reply::Lifecycle {
            token,
            accepting: accepting && !seal,
        })
    }
    fn mutation_guard(&self) -> Result<Directory, String> {
        let guard = self.control.lock(false)?;
        let lifecycle = self
            .control
            .optional_child(".lifecycle")?
            .ok_or("broker_uninitialized")?;
        if lifecycle.optional_child("open")?.is_none() {
            return Err("broker_sealed".into());
        }
        Ok(guard)
    }
    fn installed(&self, pin: &str) -> Result<(Installed, Package), String> {
        if !valid_digest(pin) {
            return Err("package_digest".into());
        }
        let directory = self.artifacts.child(pin)?;
        let descriptor: Descriptor =
            crate::worker::decode(&directory.read("descriptor.json", 16384)?)?;
        let bytes = directory.read("component.wasm", 2 * 1024 * 1024)?;
        let package =
            Package::admit_with_profile(&bytes, descriptor.clone(), pin, Profile::OuterSandbox)?;
        Ok((
            Installed {
                pin: pin.into(),
                descriptor,
            },
            package,
        ))
    }
    fn stage(&self, descriptor: Descriptor, approved: String) -> Result<Installed, String> {
        let _guard = self.mutation_guard()?;
        if descriptor.pin()? != approved {
            return Err("package_digest".into());
        }
        let bytes = self
            .incoming
            .read(&format!("{}.wasm", descriptor.component), 2 * 1024 * 1024)?;
        let _package = Package::admit_with_profile(
            &bytes,
            descriptor.clone(),
            &approved,
            Profile::OuterSandbox,
        )?;
        if let Ok((installed, _)) = self.installed(&approved) {
            return Ok(installed);
        }
        let (name, directory) = self.artifacts.temporary()?;
        let result = (|| {
            directory.write_new("component.wasm", &bytes)?;
            directory.write_new(
                "descriptor.json",
                &serde_json::to_vec(&descriptor).map_err(|e| e.to_string())?,
            )?;
            self.artifacts.publish(&name, &approved)
        })();
        // A concurrent identical stage is fine, but only a fully verified package
        // can turn a publication error into success. Never overwrite an entry.
        self.artifacts.remove_temporary(&name, &directory);
        result.or_else(|error| self.installed(&approved).map(|_| ()).map_err(|_| error))?;
        self.artifacts.sync()?;
        Ok(Installed {
            pin: approved,
            descriptor,
        })
    }
    fn execute(&self, start: launch::Start) -> Result<Record, String> {
        let _guard = self.mutation_guard()?;
        validate(&start.request)?;
        if start.input.len() > 8192
            || crate::digest(start.input.as_bytes()) != start.request.binding.input_digest
        {
            return Err("broker_input_binding".into());
        }
        fresh(&start.request)?;
        let (_, package) = self.installed(&start.request.binding.package)?;
        if !package
            .descriptor()
            .actions
            .contains_key(&start.request.binding.action)
        {
            return Err("unsupported_action".into());
        }
        let digest = request_digest(&start)?;
        let record = Record::Uncertain {
            request: start.request.clone(),
            request_digest: digest.clone(),
        };
        let directory = self.control.create(&key(&start.request)?)?;
        directory.write_new(
            "dispatch.json",
            &serde_json::to_vec(&record).map_err(|e| e.to_string())?,
        )?;
        // Compilation or disk I/O can cross the deadline. The durable barrier
        // stays occupied even when this second check refuses execution.
        fresh(&start.request)?;
        // Unit-test fault injection is absent from the production worker.
        #[cfg(test)]
        tests::after_dispatch();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|e| e.to_string())?;
        let result = runtime.block_on(package.execute(&start.request.binding.action, start.input));
        let record = Record::Completed {
            request: start.request,
            request_digest: digest,
            result,
        };
        directory.write_new(
            "result.partial",
            &serde_json::to_vec(&record).map_err(|e| e.to_string())?,
        )?;
        directory.publish("result.partial", "result.json")?;
        Ok(record)
    }
    fn observe(&self, request: &launch::Request, digest: &str) -> Result<Record, String> {
        validate(request)?;
        if !valid_digest(digest) {
            return Err("broker_request_digest".into());
        }
        let directory = self.control.child(&key(request)?)?;
        let retained: Record = crate::worker::decode(&directory.read("dispatch.json", 16384)?)?;
        if retained
            != (Record::Uncertain {
                request: request.clone(),
                request_digest: digest.into(),
            })
        {
            return Err("broker_observation_binding".into());
        }
        // Missing/partial/unreadable completion never authorizes another dispatch.
        match directory.read("result.json", 16384) {
            Ok(bytes) => {
                let completed: Record = crate::worker::decode(&bytes)?;
                if !matches!(&completed, Record::Completed { request: stored, request_digest, .. } if stored == request && request_digest == digest)
                {
                    return Err("broker_result_binding".into());
                }
                Ok(completed)
            }
            Err(_) => Ok(retained),
        }
    }
}
fn validate(request: &launch::Request) -> Result<(), String> {
    let label = |v: &str| !v.is_empty() && v.len() <= 256 && !v.chars().any(char::is_control);
    if !label(&request.worker)
        || !label(&request.deployment)
        || !valid_digest(&request.incarnation)
        || request.sequence == 0
        || !request.binding.valid()
    {
        return Err("broker_request_binding".into());
    }
    // Native cgroup profiles cannot be silently claimed by this external entry.
    if request.binding.resource_profile.is_some() {
        return Err("broker_resource_profile_unsupported".into());
    }
    Ok(())
}
fn key(request: &launch::Request) -> Result<String, String> {
    serde_json::to_vec(&(
        &request.worker,
        &request.deployment,
        &request.incarnation,
        request.sequence,
    ))
    .map(|bytes| crate::digest(&bytes))
    .map_err(|e| e.to_string())
}
fn fresh(request: &launch::Request) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "broker_clock")?;
    let upper = launch::time_upper_bound(now, Duration::ZERO).map_err(|_| "broker_clock")?;
    if upper >= request.binding.not_after {
        return Err("broker_expired".into());
    }
    Ok(())
}
