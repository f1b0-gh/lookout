//! Host-retained containment identity. These bytes are not task authority.
use super::*;
use serde::{Deserialize, Serialize};

/// Validate trusted local provisioning without creating or signalling a group.
pub fn configured_root(root: &Path) -> Result<PathBuf> {
    let path = root.canonicalize().map_err(|e| e.to_string())?;
    let root = directory(&path)?;
    if text(&mut control(&root, "cgroup.type", OFlags::RDONLY)?)? != "domain\n" {
        return Err("supervisor_requires_domain_cgroup".into());
    }
    Ok(path)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    boot: String,
    root: (u64, u64),
    group: (u64, u64),
    name: String,
}
fn boot() -> Result<String> {
    let mut file = File::open("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
    let value = text(&mut file)?;
    let value = value.trim_end_matches('\n');
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Err("supervisor_boot_identity".into());
    }
    Ok(value.into())
}
impl Snapshot {
    fn decode(value: &str) -> Result<Self> {
        if value.len() > 512 {
            return Err("supervisor_snapshot_budget".into());
        }
        let snapshot: Self = serde_json::from_str(value).map_err(|e| e.to_string())?;
        if snapshot.version != 1
            || snapshot.boot != boot()?
            || !snapshot
                .name
                .strip_prefix("lo-executor-")
                .is_some_and(crate::package::valid_digest)
            || snapshot.root.1 == 0
            || snapshot.group.1 == 0
        {
            return Err("supervisor_snapshot_identity".into());
        }
        // One canonical representation binds closure evidence to the retained
        // bytes; alternate encodings must not produce interchangeable receipts.
        if serde_json::to_string(&snapshot).map_err(|e| e.to_string())? != value {
            return Err("supervisor_snapshot_encoding".into());
        }
        Ok(snapshot)
    }
    fn locate(&self, root: &Path) -> Result<(PathBuf, File, Option<File>)> {
        let path = configured_root(root)?;
        let root = directory(&path)?;
        if identity(&root)? != self.root {
            return Err("supervisor_root_replaced".into());
        }
        let group = match fs::openat(&root, &self.name, DIRECTORY, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok((path, root, None)),
            Err(error) => return Err(error.to_string()),
        };
        if identity(&group)? != self.group {
            return Err("supervisor_group_replaced".into());
        }
        if text(&mut control(&group, "cgroup.type", OFlags::RDONLY)?)? != "domain\n" {
            return Err("supervisor_requires_domain_cgroup".into());
        }
        Ok((path, root, Some(group)))
    }
}

/// Constructed only after the trusted one-use helper reports joined readiness.
/// Persist snapshot() in the original authenticated assignment before release.
/// Copying these bytes grants no task authority and never restores a launch.
pub struct Registration {
    snapshot: String,
}
impl Registration {
    pub fn snapshot(&self) -> &str {
        &self.snapshot
    }
}
impl Prepared<'_> {
    pub fn retain(&mut self) -> Result<Registration> {
        let owner = self.owner.as_mut().ok_or("supervisor_gate_consumed")?;
        if owner.retained.is_some() {
            return Err("supervisor_already_registered".into());
        }
        let snapshot = serde_json::to_string(&Snapshot {
            version: 1,
            boot: boot()?,
            root: identity(&owner.root)?,
            group: owner.identity,
            name: owner.name.clone(),
        })
        .map_err(|e| e.to_string())?;
        Snapshot::decode(&snapshot)?;
        owner.retained = Some(snapshot.clone());
        Ok(Registration { snapshot })
    }
}

/// Termination-only recovery of an authenticated original assignment snapshot.
/// The host must authenticate the journal before calling open. Never accept a
/// worker-provided snapshot or treat successful parsing as authority. The root
/// is trusted host configuration, and launchers must not migrate or admit other
/// processes. Boot changes and absent/replaced groups produce no evidence.
pub struct Recovery {
    scope: Supervisor,
}
impl Recovery {
    /// Read-only identity check for a live host observation. This cannot mint
    /// termination evidence and never acquires an object that kills on drop.
    pub fn validate_snapshot(root: &Path, snapshot: &str) -> Result<()> {
        let (_, _, group) = Snapshot::decode(snapshot)?.locate(root)?;
        group.ok_or("supervisor_group_absent")?;
        Ok(())
    }
    /// Independently inspect a trusted controller's closure observation. This
    /// never signals work or supplies a transferable termination receipt. The
    /// controller must already have closed launch admission and reaped its
    /// helper; an empty group alone cannot establish those facts.
    pub fn validate_closed_snapshot(root: &Path, snapshot: &str) -> Result<()> {
        let record = Snapshot::decode(snapshot)?;
        let (_, _, group) = record.locate(root)?;
        let group = group.ok_or("supervisor_group_absent")?;
        let values = text(&mut control(&group, "cgroup.events", OFlags::RDONLY)?)?;
        let populated: Vec<_> = values
            .lines()
            .filter_map(|line| line.strip_prefix("populated "))
            .collect();
        match populated.as_slice() {
            ["0"] => {}
            ["1"] => return Err("supervisor_group_populated".into()),
            _ => return Err("supervisor_population_unknown".into()),
        }
        // Recheck the named identity after reading the opened group's events.
        record.locate(root)?.2.ok_or("supervisor_group_absent")?;
        Ok(())
    }
    pub fn open(root: &Path, snapshot: &str) -> Result<Self> {
        Self::open_inner(root, snapshot)?.ok_or_else(|| "supervisor_group_absent".into())
    }
    fn open_inner(root: &Path, snapshot: &str) -> Result<Option<Self>> {
        let record = Snapshot::decode(snapshot)?;
        let (path, root, group) = record.locate(root)?;
        let Some(group) = group else { return Ok(None) };
        let kill = control(&group, "cgroup.kill", OFlags::WRONLY)?;
        let events = control(&group, "cgroup.events", OFlags::RDONLY)?;
        Ok(Some(Self {
            scope: Supervisor {
                root,
                group,
                kill,
                events,
                path: path.join(&record.name),
                name: record.name,
                identity: record.group,
                child: None,
                started: true,
                closed: true,
                terminated: false,
                removed: false,
                retained: Some(snapshot.into()),
                resource_failed: true,
                capture_stderr: false,
            },
        }))
    }
    pub fn terminate(&mut self, timeout: Duration) -> Result<Terminated> {
        self.scope.terminate(timeout)
    }
    /// Call only after the original task journal durably records closure.
    pub fn remove_closed(&mut self) -> Result<()> {
        self.scope.remove_closed()
    }
    /// Cleanup after authenticated durable closure, including a retry after
    /// unlink. Absence is accepted only here; no termination proof is returned.
    pub fn cleanup_closed(root: &Path, snapshot: &str, timeout: Duration) -> Result<()> {
        if let Some(mut scope) = Self::open_inner(root, snapshot)? {
            scope.terminate(timeout)?;
            scope.remove_closed()?;
        }
        Ok(())
    }
}
