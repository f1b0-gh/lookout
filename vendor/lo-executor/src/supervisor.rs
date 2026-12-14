//! Local cgroup-v2 containment for one trusted launcher and its descendants.
//! Recovery is termination-only and requires an authenticated retained identity.
mod recovery;
pub use recovery::{configured_root, Recovery, Registration};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    ffi::OsString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, String>;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn directory(path: &Path) -> Result<File> {
    let file = File::from(fs::open(path, DIRECTORY, Mode::empty()).map_err(|e| e.to_string())?);
    if fs::fstatfs(&file).map_err(|e| e.to_string())?.f_type != 0x6367_7270 {
        return Err("supervisor_requires_cgroup_v2".into());
    }
    Ok(file)
}
fn control(group: &File, name: &str, flags: OFlags) -> Result<File> {
    fs::openat(
        group,
        name,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| e.to_string())
}
fn text(file: &mut File) -> Result<String> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut text = String::new();
    file.take(4097)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 4096 {
        return Err("supervisor_control_budget".into());
    }
    Ok(text)
}
fn kill(file: &mut File) -> Result<()> {
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    file.write_all(b"1").map_err(|e| e.to_string())
}
fn identity(directory: &File) -> Result<(u64, u64)> {
    let stat = fs::fstat(directory).map_err(|e| e.to_string())?;
    Ok((stat.st_dev, stat.st_ino))
}

/// Owns exactly one freshly created cgroup leaf and at most one launcher.
/// The supplied root is trusted host provisioning; it must be a delegated v2
/// domain. Controllers and the root's process membership are never changed.
/// Trusted launchers must not migrate out or admit unrelated processes.
pub struct Supervisor {
    root: File,
    group: File,
    kill: File,
    events: File,
    path: PathBuf,
    name: String,
    identity: (u64, u64),
    child: Option<Child>,
    started: bool,
    closed: bool,
    terminated: bool,
    removed: bool,
    retained: Option<String>,
    resource_failed: bool,
    capture_stderr: bool,
}
impl Supervisor {
    pub(crate) fn capture_stderr(&mut self, enabled: bool) {
        self.capture_stderr = enabled;
    }
    pub fn new(root: &Path) -> Result<Self> {
        let path = root.canonicalize().map_err(|e| e.to_string())?;
        let root = directory(&path)?;
        let mut entropy = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut entropy))
            .map_err(|e| e.to_string())?;
        let name = format!("lo-executor-{}", crate::digest(&entropy));
        fs::mkdirat(&root, &name, Mode::RUSR | Mode::WUSR | Mode::XUSR)
            .map_err(|e| e.to_string())?;
        let prepared = (|| {
            let group = File::from(
                fs::openat(&root, &name, DIRECTORY, Mode::empty()).map_err(|e| e.to_string())?,
            );
            if text(&mut control(&group, "cgroup.type", OFlags::RDONLY)?)? != "domain\n" {
                return Err("supervisor_requires_domain_cgroup".into());
            }
            let kill = control(&group, "cgroup.kill", OFlags::WRONLY)?;
            let events = control(&group, "cgroup.events", OFlags::RDONLY)?;
            let id = identity(&group)?;
            Ok((group, kill, events, id))
        })();
        let (group, kill, events, identity) = match prepared {
            Ok(values) => values,
            Err(error) => {
                let _ = fs::unlinkat(&root, &name, AtFlags::REMOVEDIR);
                return Err(error);
            }
        };
        Ok(Self {
            root,
            group,
            kill,
            events,
            path: path.join(&name),
            name,
            identity,
            child: None,
            started: false,
            closed: false,
            terminated: false,
            removed: false,
            retained: None,
            resource_failed: false,
            capture_stderr: false,
        })
    }
    pub fn id(&self) -> &str {
        &self.name
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Configure the fresh leaf before admitting any process. A partial failure
    /// permanently prevents launch in this leaf; callers must provision support
    /// and create a new scope. This does not enable controllers on an ancestor.
    pub fn apply_limits(&mut self, limits: &crate::resources::Limits) -> Result<()> {
        if self.started || self.closed || self.resource_failed {
            return Err("supervisor_limits_require_fresh_scope".into());
        }
        self.resource_failed = true;
        limits.validate()?;
        for (name, value) in [
            (
                "cpu.max",
                format!("{} {}", limits.cpu_quota_us, limits.cpu_period_us),
            ),
            ("memory.max", limits.memory_bytes.to_string()),
            ("memory.swap.max", "0".into()),
        ]
        .into_iter()
        .chain(limits.tasks.map(|tasks| ("pids.max", tasks.to_string())))
        {
            control(&self.group, name, OFlags::WRONLY)?
                .write_all(value.as_bytes())
                .map_err(|e| e.to_string())?;
            if text(&mut control(&self.group, name, OFlags::RDONLY)?)?.trim() != value {
                return Err("supervisor_limit_readback_mismatch".into());
            }
        }
        if let Some(io) = &limits.io {
            if !Path::new("/sys/dev/block")
                .join(io.device.to_string())
                .exists()
            {
                return Err("supervisor_io_device_missing".into());
            }
            control(&self.group, "io.max", OFlags::WRONLY)?
                .write_all(io.setting().as_bytes())
                .map_err(|e| e.to_string())?;
            io.verify(&text(&mut control(&self.group, "io.max", OFlags::RDONLY)?)?)?;
        }
        self.resource_failed = false;
        Ok(())
    }

    pub fn io_usage(&self, device: crate::resources::Device) -> Result<crate::resources::IoUsage> {
        crate::resources::IoUsage::parse(
            &text(&mut control(&self.group, "io.stat", OFlags::RDONLY)?)?,
            device,
        )
    }

    pub fn resource_usage(&self) -> Result<crate::resources::Usage> {
        let stat = |name: &str, field: &str| -> Result<u64> {
            let contents = text(&mut control(&self.group, name, OFlags::RDONLY)?)?;
            contents
                .lines()
                .find_map(|line| {
                    line.split_once(' ')
                        .filter(|(key, _)| *key == field)
                        .map(|(_, value)| value.parse::<u64>())
                })
                .ok_or("supervisor_usage_field_missing")?
                .map_err(|_| "supervisor_usage_invalid".into())
        };
        Ok(crate::resources::Usage {
            cpu_usage_us: stat("cpu.stat", "usage_usec")?,
            cpu_throttled_periods: stat("cpu.stat", "nr_throttled")?,
            memory_current_bytes: text(&mut control(
                &self.group,
                "memory.current",
                OFlags::RDONLY,
            )?)?
            .trim()
            .parse()
            .map_err(|_| "supervisor_usage_invalid")?,
            memory_oom_kills: stat("memory.events", "oom_kill")?,
        })
    }

    /// A single-threaded trusted helper joins the exact group before exec. Until
    /// that join it cannot fork; termination also reaps it before accepting an
    /// empty group, so an early kill cannot leave a late join/launch behind.
    /// Paths and arguments are host installation inputs, never guest routing.
    pub fn spawn(
        &mut self,
        helper: &Path,
        executable: &Path,
        arguments: &[OsString],
    ) -> Result<&mut Child> {
        self.spawn_inner(helper, executable, arguments, false)
    }

    /// Join the owned group and wait for readiness without executing the target.
    /// The trusted caller may retain an assignment binding before consuming the
    /// returned gate. Dropping it cancels the helper and closes this scope.
    /// Readiness is bounded independently from execution; this is not durable
    /// registration or recovery evidence. Only the configured helper is trusted
    /// to obey the private handshake.
    pub fn prepare(
        &mut self,
        helper: &Path,
        executable: &Path,
        arguments: &[OsString],
        timeout: Duration,
    ) -> Result<Prepared<'_>> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err("supervisor_startup_bound".into());
        }
        if self.closed || self.started || self.resource_failed {
            return Err("supervisor_launch_closed".into());
        }
        let result = self
            .spawn_inner(helper, executable, arguments, true)
            .and_then(|child| ready(child, timeout).map(|()| child.id()));
        match result {
            Ok(pid) => Ok(Prepared {
                owner: Some(self),
                pid,
            }),
            Err(error) => {
                let _ = self.terminate(Duration::from_secs(2));
                Err(error)
            }
        }
    }

    fn spawn_inner(
        &mut self,
        helper: &Path,
        executable: &Path,
        arguments: &[OsString],
        gated: bool,
    ) -> Result<&mut Child> {
        if self.closed || self.started || self.resource_failed {
            return Err("supervisor_launch_closed".into());
        }
        self.started = true;
        let executable = executable.canonicalize().map_err(|e| e.to_string())?;
        let child = Command::new(helper)
            .env_clear()
            .env("LO_EXECUTOR_PARENT", std::process::id().to_string())
            .arg(if gated {
                "supervised-gated"
            } else {
                "supervised"
            })
            .arg(&self.path)
            .arg(self.identity.0.to_string())
            .arg(self.identity.1.to_string())
            .arg(executable)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if self.capture_stderr {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .spawn()
            .map_err(|e| e.to_string())?;
        self.child = Some(child);
        self.child
            .as_mut()
            .ok_or_else(|| "supervisor_child_missing".into())
    }

    /// Close launch admission permanently, kill the owned launcher and group,
    /// reap the launcher, kill again to cover a join during teardown, and require
    /// populated=0 for this exact leaf. Ordinary scopes are then removed;
    /// registered scopes remain until durable closure. Timeout/errors return no
    /// evidence. Retrying cleanup never reopens launch admission.
    pub fn terminate(&mut self, timeout: Duration) -> Result<Terminated> {
        if timeout.is_zero() || timeout > Duration::from_secs(30) {
            return Err("supervisor_termination_bound".into());
        }
        self.closed = true;
        if self.terminated {
            return Ok(Terminated {
                id: self.name.clone(),
                snapshot: self.retained.clone(),
            });
        }
        let deadline = Instant::now() + timeout;
        if let Some(child) = &mut self.child {
            let _ = child.kill();
        }
        // Even if the group disappeared, reap our owned child. A failed control
        // write must withhold evidence, not abandon a waitable helper zombie.
        let initial_kill = kill(&mut self.kill);
        if let Some(child) = &mut self.child {
            while child.try_wait().map_err(|e| e.to_string())?.is_none() {
                if Instant::now() >= deadline {
                    return Err("supervisor_termination_timeout".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let final_kill = kill(&mut self.kill);
        initial_kill?;
        final_kill?;
        loop {
            let values = text(&mut self.events)?;
            let values: Vec<_> = values
                .lines()
                .filter_map(|line| line.strip_prefix("populated "))
                .collect();
            match values.as_slice() {
                ["0"] => break,
                ["1"] => {}
                _ => return Err("supervisor_population_unknown".into()),
            }
            if Instant::now() >= deadline {
                return Err("supervisor_termination_timeout".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let named = File::from(
            fs::openat(&self.root, &self.name, DIRECTORY, Mode::empty())
                .map_err(|e| e.to_string())?,
        );
        if identity(&named)? != identity(&self.group)? {
            return Err("supervisor_group_replaced".into());
        }
        if self.retained.is_none() {
            self.remove_group()?;
        }
        self.terminated = true;
        Ok(Terminated {
            id: self.name.clone(),
            snapshot: self.retained.clone(),
        })
    }

    /// Remove a retained empty group only after its original authenticated task
    /// journal has durably recorded closure. Failure leaves it recoverable.
    pub fn remove_closed(&mut self) -> Result<()> {
        if !self.terminated {
            return Err("supervisor_not_terminated".into());
        }
        if !self.removed {
            self.remove_group()?;
        }
        Ok(())
    }
    fn remove_group(&mut self) -> Result<()> {
        let named = File::from(
            fs::openat(&self.root, &self.name, DIRECTORY, Mode::empty())
                .map_err(|e| e.to_string())?,
        );
        if identity(&named)? != self.identity {
            return Err("supervisor_group_replaced".into());
        }
        fs::unlinkat(&self.root, &self.name, AtFlags::REMOVEDIR).map_err(|e| e.to_string())?;
        self.removed = true;
        Ok(())
    }
}

/// A live, non-serializable startup gate. The helper has joined its group but
/// cannot execute the target until this handle is consumed. This is not task
/// authority: durable registration and current admission remain the caller's
/// responsibility, and a PID alone is never a recoverable process identity.
pub struct Prepared<'a> {
    owner: Option<&'a mut Supervisor>,
    pid: u32,
}
impl<'a> Prepared<'a> {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn release(mut self) -> Result<&'a mut Child> {
        let owner = self.owner.take().ok_or("supervisor_gate_consumed")?;
        let result = owner
            .child
            .as_mut()
            .and_then(|child| child.stdin.as_mut())
            .ok_or_else(|| "supervisor_stdin_missing".to_string())
            .and_then(|input| input.write_all(b"G").map_err(|e| e.to_string()));
        if let Err(error) = result {
            let _ = owner.terminate(Duration::from_secs(2));
            return Err(error);
        }
        owner
            .child
            .as_mut()
            .ok_or_else(|| "supervisor_child_missing".into())
    }
}
impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let _ = owner.terminate(Duration::from_secs(2));
        }
    }
}

fn ready(child: &mut Child, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let output = child.stdout.as_mut().ok_or("supervisor_stdout_missing")?;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("supervisor_startup_timeout".into());
        }
        let mut fds = [PollFd::new(&*output, PollFlags::IN)];
        match poll(
            &mut fds,
            Some(&Timespec::try_from(remaining).map_err(|e| e.to_string())?),
        ) {
            Err(rustix::io::Errno::INTR) | Ok(0) => continue,
            Err(error) => return Err(error.to_string()),
            Ok(_) => {}
        }
        let mut byte = [0];
        match rustix::io::read(&*output, &mut byte) {
            Ok(1) if byte == *b"R" => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            _ => return Err("supervisor_readiness_refused".into()),
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        // Best effort only. A failed cleanup must never manufacture evidence.
        let _ = self.terminate(Duration::from_secs(2));
    }
}

/// Local evidence for this owned group only. It is not a task retirement proof,
/// a remote certificate, or a serializable receipt. Registered groups can be
/// re-observed only through Recovery and their authenticated retained identity.
pub struct Terminated {
    id: String,
    snapshot: Option<String>,
}
impl Terminated {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn snapshot(&self) -> Option<&str> {
        self.snapshot.as_deref()
    }
}

pub(crate) fn entry() -> Result<()> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() < 6 {
        return Err("supervisor_helper_arguments".into());
    }
    let expected = |n: usize| {
        args[n]
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| "supervisor_helper_identity".to_string())
    };
    let group = directory(Path::new(&args[2]))?;
    if identity(&group)? != (expected(3)?, expected(4)?) {
        return Err("supervisor_helper_group_replaced".into());
    }
    // 0 moves only this process. No input has been read and no descendant has
    // been spawned. All later forks inherit membership before guest execution.
    control(&group, "cgroup.procs", OFlags::WRONLY)?
        .write_all(b"0")
        .map_err(|e| e.to_string())?;
    if args[1] == "supervised-gated" {
        std::io::stdout()
            .write_all(b"R")
            .and_then(|()| std::io::stdout().flush())
            .map_err(|e| e.to_string())?;
        // Use an unbuffered, single-byte read. Stdin's buffered reader could
        // consume application input sent together with the release byte and
        // lose it across exec. EOF or any other byte never executes the target.
        let mut byte = [0];
        loop {
            match rustix::io::read(std::io::stdin(), &mut byte) {
                Ok(1) if byte == *b"G" => break,
                Err(rustix::io::Errno::INTR) => continue,
                _ => return Err("supervisor_release_refused".into()),
            }
        }
    }
    let parent = std::env::var("LO_EXECUTOR_PARENT").map_err(|_| "worker_parent_binding")?;
    let error = Command::new(&args[5])
        .args(&args[6..])
        .env_clear()
        .env("LO_EXECUTOR_PARENT", parent)
        .exec();
    Err(error.to_string())
}
