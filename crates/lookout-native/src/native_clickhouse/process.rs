//! Rust-only local Linux/Docker process identity. An observation grants no read
//! authority. The local host, Docker executable and socket are trusted inputs.
use lo_control::cas::Error;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    io::Read,
    net::IpAddr,
    os::unix::fs::FileTypeExt,
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::Instant};

mod cgroup;
mod configuration;
mod engine;
mod services;
pub use services::{IcebergServices, Kind as ServiceKind, ServiceIdentity, ServiceSpec};
#[cfg(test)]
mod tests;

const INSPECT: &str = r#"{"id":{{json .Id}},"hostname":{{json .Config.Hostname}},"image":{{json .Image}},"started_at":{{json .State.StartedAt}},"pid":{{json .State.Pid}},"running":{{json .State.Running}},"paused":{{json .State.Paused}},"restarting":{{json .State.Restarting}},"networks":{{json .NetworkSettings.Networks}}}"#;

#[derive(Clone)]
pub struct LocalDocker {
    executable: PathBuf,
    socket: PathBuf,
    service_root: Option<PathBuf>,
    engine: Option<engine::Engine>,
}
impl LocalDocker {
    /// Explicit local socket: Docker environment/context cannot select a remote
    /// daemon while kernel identity is being read from this host's /proc.
    pub fn new(executable: PathBuf, socket: PathBuf) -> Result<Self, Error> {
        for path in [&executable, &socket] {
            if !path.is_absolute() || path.components().any(|p| matches!(p, Component::ParentDir)) {
                return Err("Explicit absolute local Docker paths required".into());
            }
        }
        let executable = executable.canonicalize()?;
        let socket = socket.canonicalize()?;
        if !executable.is_file() || !socket.metadata()?.file_type().is_socket() {
            return Err("Local Docker executable and Unix socket required".into());
        }
        Ok(Self {
            executable,
            socket,
            service_root: None,
            engine: None,
        })
    }

    /// Read process identity, topology and service configuration through the bounded local Engine API.
    pub fn with_engine_metadata(mut self) -> Result<Self, Error> {
        self.engine = Some(engine::Engine::new(&self.socket)?);
        Ok(self)
    }

    /// Trusted configuration root for the separately qualified local Iceberg profile.
    pub fn with_service_root(mut self, root: PathBuf) -> Result<Self, Error> {
        configuration::validate_root(&root)?;
        self.service_root = Some(root);
        Ok(self)
    }

    async fn command(&self, args: &[&str], deadline: Instant) -> Result<String, Error> {
        let mut child = Command::new(&self.executable)
            .arg("--host")
            .arg(format!("unix://{}", self.socket.display()))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdout = child.stdout.take().ok_or("Docker stdout missing")?;
        let stderr = child.stderr.take().ok_or("Docker stderr missing")?;
        async fn read(
            stream: impl tokio::io::AsyncRead + Unpin,
            limit: u64,
        ) -> std::io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            stream.take(limit + 1).read_to_end(&mut bytes).await?;
            if bytes.len() as u64 > limit {
                return Err(std::io::Error::other("Docker observation exceeds budget"));
            }
            Ok(bytes)
        }
        let result = tokio::time::timeout_at(deadline, async {
            tokio::try_join!(read(stdout, 65536), read(stderr, 4096), child.wait())
        })
        .await;
        match result {
            Ok(Ok((out, _, status))) if status.success() => Ok(String::from_utf8(out)?),
            _ => {
                // Includes overflow, timeout and nonzero exit. Do not expose daemon
                // diagnostics or environment values through the public error.
                let _ = child.kill().await;
                Err("Local Docker observation failed or exceeded its deadline".into())
            }
        }
    }

    async fn inspect(
        &self,
        container: &str,
        engine: ProcessEngine,
        deadline: Instant,
    ) -> Result<(Inspection, Option<configuration::ServiceConfiguration>), Error> {
        let service = match engine {
            ProcessEngine::Rustfs | ProcessEngine::IceCatalog | ProcessEngine::StorageProxy => {
                Some((
                    engine,
                    self.service_root
                        .as_deref()
                        .ok_or("Explicit owned service configuration root required")?,
                ))
            }
            _ => None,
        };
        if let Some(api) = &self.engine {
            return api.inspect(container, service, deadline).await;
        }
        let value: Inspection = serde_json::from_str(
            &self
                .command(
                    &[
                        "inspect",
                        "--type",
                        "container",
                        "--format",
                        INSPECT,
                        container,
                    ],
                    deadline,
                )
                .await?,
        )?;
        value.validate()?;
        let configuration = if let Some((engine, root)) = service {
            let format = r#"{"Config":{{json .Config}},"Path":{{json .Path}},"Args":{{json .Args}},"Mounts":{{json .Mounts}}}"#;
            let bytes = self
                .command(
                    &[
                        "inspect",
                        "--type",
                        "container",
                        "--format",
                        format,
                        container,
                    ],
                    deadline,
                )
                .await?;
            let metadata =
                serde_json::from_str(&bytes).map_err(|_| "Service metadata encoding is invalid")?;
            Some(configuration::inspect(metadata, engine, root)?)
        } else {
            None
        };
        Ok((value, configuration))
    }
    async fn topology(
        &self,
        container: &str,
        engine: ProcessEngine,
        deadline: Instant,
    ) -> Result<Topology, Error> {
        if let Some(api) = &self.engine {
            return api.topology(container, engine, deadline).await;
        }
        select(
            &self
                .command(&["top", container, "-eo", "pid,ppid,comm"], deadline)
                .await?,
            engine,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessEngine {
    Antalya,
    #[serde(rename = "clickhouse")]
    ClickHouse,
    Postgres,
    Rustfs,
    IceCatalog,
    StorageProxy,
}
impl ProcessEngine {
    fn comm(self) -> &'static str {
        match self {
            Self::Antalya | Self::ClickHouse => "clickhouse-serv",
            Self::Postgres => "postgres",
            Self::Rustfs => "rustfs",
            Self::IceCatalog => "java",
            Self::StorageProxy => "python",
        }
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Inspection {
    id: String,
    hostname: String,
    image: String,
    started_at: String,
    pid: u32,
    running: bool,
    paused: bool,
    restarting: bool,
    networks: BTreeMap<String, Network>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct Network {
    #[serde(rename = "IPAddress")]
    address: String,
    #[serde(rename = "GlobalIPv6Address")]
    ipv6: String,
}
fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Inspection {
    fn addresses(&self) -> Result<Vec<IpAddr>, Error> {
        let values: BTreeSet<IpAddr> = self
            .networks
            .values()
            .flat_map(|n| [&n.address, &n.ipv6])
            .filter(|a| !a.is_empty())
            .map(|a| a.parse())
            .collect::<Result<_, _>>()?;
        if values.is_empty() || values.len() > 16 {
            return Err("Bounded native network identity required".into());
        }
        Ok(values.into_iter().collect())
    }
    fn validate(&self) -> Result<(), Error> {
        if !hash(&self.id)
            || !self.image.strip_prefix("sha256:").is_some_and(hash)
            || self.hostname.is_empty()
            || self.hostname.len() > 255
            || self.hostname.chars().any(char::is_control)
            || chrono::DateTime::parse_from_rfc3339(&self.started_at).is_err()
            || self.pid == 0
            || !self.running
            || self.paused
            || self.restarting
            || self.networks.len() > 16
        {
            return Err("Running native container identity required".into());
        }
        self.addresses()?;
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Topology {
    pid: u32,
    parent: u32,
    name: String,
}
fn select(top: &str, engine: ProcessEngine) -> Result<Topology, Error> {
    if top.len() > 65536 {
        return Err("Process topology exceeds budget".into());
    }
    let mut lines = top.lines();
    if lines
        .next()
        .is_none_or(|h| h.split_whitespace().collect::<Vec<_>>() != ["PID", "PPID", "COMMAND"])
    {
        return Err("Process topology header required".into());
    }
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() != 3 {
            return Err("Process topology columns differ".into());
        }
        let pid: u32 = parts[0].parse()?;
        let parent = parts[1].parse()?;
        if pid == 0 || !seen.insert(pid) {
            return Err("Unique positive process identity required".into());
        }
        if parts[2] == engine.comm() {
            rows.push(Topology {
                pid,
                parent,
                name: parts[2].into(),
            });
        }
    }
    if engine == ProcessEngine::Postgres {
        let candidates: BTreeSet<_> = rows.iter().map(|r| r.pid).collect();
        rows.retain(|r| !candidates.contains(&r.parent));
    }
    if rows.len() != 1 {
        return Err("Exactly one native server process required".into());
    }
    Ok(rows.remove(0))
}

#[derive(Clone, PartialEq, Eq, Serialize)]
struct KernelProcess {
    host_pid: u32,
    namespace_pid: u32,
    start_ticks: u64,
}
fn parse_process(stat: &str, status: &str, top: &Topology) -> Result<KernelProcess, Error> {
    let prefix = format!("{} ({}) ", top.pid, top.name);
    let fields: Vec<_> = stat
        .strip_prefix(&prefix)
        .ok_or("Process stat identity differs")?
        .split_whitespace()
        .collect();
    if fields.len() < 20
        || matches!(fields[0], "Z" | "X" | "x")
        || fields[1].parse::<u32>()? != top.parent
    {
        return Err("Live native process with original parent required".into());
    }
    let start_ticks: u64 = fields[19].parse()?;
    let namespaces: Vec<_> = status
        .lines()
        .filter_map(|s| s.strip_prefix("NSpid:"))
        .collect();
    if start_ticks == 0 || namespaces.len() != 1 {
        return Err("Native process start and namespace identity required".into());
    }
    let ids: Vec<u32> = namespaces[0]
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    if ids.first() != Some(&top.pid) || ids.contains(&0) {
        return Err("Native process namespace differs".into());
    }
    Ok(KernelProcess {
        host_pid: top.pid,
        namespace_pid: *ids.last().ok_or("Missing namespace identity")?,
        start_ticks,
    })
}
fn bounded(path: &Path) -> Result<String, Error> {
    let mut value = String::new();
    std::fs::File::open(path)?
        .take(8193)
        .read_to_string(&mut value)?;
    if value.len() > 8192 {
        return Err("Kernel observation exceeds budget".into());
    }
    Ok(value)
}
fn process(top: &Topology) -> Result<KernelProcess, Error> {
    let root = PathBuf::from(format!("/proc/{}", top.pid));
    parse_process(
        &bounded(&root.join("stat"))?,
        &bounded(&root.join("status"))?,
        top,
    )
}
fn boot_id() -> Result<String, Error> {
    let value = bounded(Path::new("/proc/sys/kernel/random/boot_id"))?
        .trim()
        .to_owned();
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return Err("Kernel boot identity required".into());
    }
    Ok(value)
}

/// Historical metadata only; no deserializer can construct a live owner.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ProcessIdentity {
    version: u8,
    container: String,
    engine: ProcessEngine,
    address: IpAddr,
    id: String,
    hostname: String,
    image: String,
    addresses: Vec<IpAddr>,
    identity: Native,
    #[serde(skip_serializing_if = "Option::is_none")]
    configuration: Option<configuration::ServiceConfiguration>,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct Native {
    id: String,
    started_at: String,
    process: Process,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct Process {
    version: u8,
    host_boot_id: String,
    engine: ProcessEngine,
    #[serde(flatten)]
    kernel: KernelProcess,
}
async fn capture(
    host: &LocalDocker,
    container: &str,
    engine: ProcessEngine,
    address: IpAddr,
    original: Option<&ProcessObserver>,
) -> Result<(ProcessIdentity, Option<Arc<cgroup::Group>>), Error> {
    let deadline = Instant::now() + crate::observation_timeout(Duration::from_secs(3));
    let before = host.inspect(container, engine, deadline).await?;
    let addresses = before.0.addresses()?;
    if !addresses.contains(&address) {
        return Err("Native route is not a current container address".into());
    }
    let boot = boot_id()?;
    let scope = match original {
        Some(owner) => owner.scope.clone(),
        None if host.engine.is_some() && host.service_root.is_some() => {
            cgroup::Group::open(&before.0)?.map(Arc::new)
        }
        None => None,
    };
    let topology = || async {
        if let Some(group) = &scope {
            let snapshot = group.snapshot(&before.0, deadline)?;
            Ok::<_, Error>((snapshot.select(engine)?, Some(snapshot)))
        } else {
            Ok((host.topology(container, engine, deadline).await?, None))
        }
    };
    let (top, members) = topology().await?;
    let kernel = process(&top)?;
    let (second, closing_members) = topology().await?;
    if second != top
        || closing_members != members
        || process(&second)? != kernel
        || host.inspect(container, engine, deadline).await? != before
        || boot_id()? != boot
    {
        return Err("Native identity changed during observation".into());
    }
    if let Some(group) = &scope {
        group.verify(&before.0)?;
    }
    if Instant::now() >= deadline {
        return Err("Native topology expired before handoff".into());
    }
    let (before, configuration) = before;
    Ok((
        ProcessIdentity {
            version: 1,
            container: container.into(),
            engine,
            address,
            id: before.id.clone(),
            hostname: before.hostname,
            image: before.image,
            addresses,
            configuration,
            identity: Native {
                id: before.id,
                started_at: before.started_at,
                process: Process {
                    version: 1,
                    host_boot_id: boot,
                    engine,
                    kernel,
                },
            },
        },
        scope,
    ))
}

#[derive(Clone)]
pub struct ProcessObserver {
    scope: Option<Arc<cgroup::Group>>,
    host: LocalDocker,
    original: ProcessIdentity,
    failed: Arc<AtomicBool>,
}
struct Attempt {
    failed: Arc<AtomicBool>,
    completed: bool,
}
impl Attempt {
    fn complete(mut self) {
        self.completed = true;
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.completed {
            self.failed.store(true, Ordering::SeqCst);
        }
    }
}
fn route_address(
    options: &std::collections::BTreeMap<String, String>,
    wildcard: bool,
) -> Option<IpAddr> {
    if wildcard {
        let url = reqwest::Url::parse(options.get("url")?).ok()?;
        url.host_str()?.trim_matches(['[', ']']).parse().ok()
    } else {
        options.get("host")?.parse().ok()
    }
}
impl ProcessObserver {
    pub(super) fn matches(&self, observation: &super::Observation) -> bool {
        matches!(
            self.original.engine,
            ProcessEngine::Antalya | ProcessEngine::ClickHouse
        ) && observation.hostname == self.original.hostname
            && route_address(
                &observation.route.server_options,
                observation.route.wildcard.is_some(),
            ) == Some(self.original.address)
    }

    pub async fn connect(
        host: LocalDocker,
        container: &str,
        engine: ProcessEngine,
        address: IpAddr,
    ) -> Result<Self, Error> {
        if container.is_empty()
            || container.len() > 128
            || !container.as_bytes()[0].is_ascii_alphanumeric()
            || !container
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !match address {
                IpAddr::V4(a) => a.is_private() || a.is_loopback(),
                IpAddr::V6(a) => a.is_unique_local() || a.is_loopback(),
            }
        {
            return Err("Explicit local native container and private address required".into());
        }
        let (original, scope) = capture(&host, container, engine, address, None).await?;
        Ok(Self {
            scope,
            host,
            original,
            failed: Arc::new(AtomicBool::new(false)),
        })
    }
    pub fn identity(&self) -> &ProcessIdentity {
        &self.original
    }
    /// Failure or cancellation permanently closes this owner and all aliases.
    /// Construct the attempt before returning the future, including unpolled drop.
    pub fn current(&self) -> impl Future<Output = Result<ProcessIdentity, Error>> + '_ {
        let attempt = Attempt {
            failed: self.failed.clone(),
            completed: false,
        };
        async move {
            if self.failed.load(Ordering::SeqCst) {
                return Err("Original process observation is closed".into());
            }
            let p = &self.original;
            let (fresh, _) =
                capture(&self.host, &p.container, p.engine, p.address, Some(self)).await?;
            if fresh != *p || self.failed.load(Ordering::SeqCst) {
                return Err("Original native process changed or observation closed".into());
            }
            attempt.complete();
            Ok(fresh)
        }
    }
}
