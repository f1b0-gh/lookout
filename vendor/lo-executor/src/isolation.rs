//! Linux worker confinement. This module does not grant provider authority.
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub fn worker_command(directory: &Path, key: &Path, trust: &Path) -> Result<Command, String> {
    let mut command = base_command(directory, key, trust)?;
    command.args([
        "durable-worker",
        "/worker/components",
        "/worker/key",
        "/worker/trust.json",
    ]);
    Ok(command)
}

pub fn probe_command(directory: &Path, key: &Path, trust: &Path) -> Result<Command, String> {
    let mut command = base_command(directory, key, trust)?;
    command.arg("isolation-probe");
    Ok(command)
}

fn regular(path: &Path) -> Result<PathBuf, String> {
    if !std::fs::symlink_metadata(path)
        .map_err(|e| format!("isolation_input: {e}"))?
        .file_type()
        .is_file()
    {
        return Err("isolation_regular_file_required".into());
    }
    path.canonicalize().map_err(|e| e.to_string())
}

fn components(path: &Path) -> Result<PathBuf, String> {
    if !std::fs::symlink_metadata(path)
        .map_err(|e| e.to_string())?
        .file_type()
        .is_dir()
    {
        return Err("isolation_component_directory".into());
    }
    // A trusted flat catalog is sufficient here. Reject nested directories and
    // symlinks rather than exposing unexpected submounts or external targets.
    let mut count = 0;
    let mut total = 0_u64;
    for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err("isolation_component_file_required".into());
        }
        count += 1;
        total = total
            .checked_add(entry.metadata().map_err(|e| e.to_string())?.len())
            .ok_or("isolation_component_budget")?;
        if count > 64 || total > 16 * 1024 * 1024 {
            return Err("isolation_component_budget".into());
        }
    }
    path.canonicalize().map_err(|e| e.to_string())
}

/// Read the exact interpreter name from the running ELF, without executing ldd
/// or trusting an environment-supplied library search path. This
/// launch profile deliberately supports Linux ELF64 little endian only.
fn interpreter(executable: &Path) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStringExt;
    let mut file = std::fs::File::open(executable).map_err(|e| e.to_string())?;
    let mut header = [0_u8; 64];
    file.read_exact(&mut header).map_err(|e| e.to_string())?;
    if &header[..6] != b"\x7fELF\x02\x01" {
        return Err("isolation_elf_profile".into());
    }
    let offset = u64::from_le_bytes(header[32..40].try_into().map_err(|_| "elf_offset")?);
    let size = usize::from(u16::from_le_bytes([header[54], header[55]]));
    let count = usize::from(u16::from_le_bytes([header[56], header[57]]));
    if offset > 1024 * 1024 || !(56..=128).contains(&size) || !(1..=128).contains(&count) {
        return Err("isolation_elf_header_budget".into());
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut programs = vec![0; size * count];
    file.read_exact(&mut programs).map_err(|e| e.to_string())?;
    for program in programs.chunks_exact(size) {
        if program[..4] != [3, 0, 0, 0] {
            continue;
        }
        let offset = u64::from_le_bytes(program[8..16].try_into().map_err(|_| "elf_offset")?);
        let length = u64::from_le_bytes(program[32..40].try_into().map_err(|_| "elf_length")?);
        if !(2..=4096).contains(&length) {
            return Err("isolation_elf_interpreter_budget".into());
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        let mut name = vec![0; length as usize];
        file.read_exact(&mut name).map_err(|e| e.to_string())?;
        if name.pop() != Some(0) || name.contains(&0) {
            return Err("isolation_elf_interpreter_name".into());
        }
        let path = PathBuf::from(std::ffi::OsString::from_vec(name));
        if !path.is_absolute() {
            return Err("isolation_elf_interpreter_path".into());
        }
        return Ok(path);
    }
    Err("isolation_elf_interpreter_missing".into())
}

fn libraries(executable: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let mut text = String::new();
    std::fs::File::open("/proc/self/maps")
        .map_err(|e| e.to_string())?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 1024 * 1024 {
        return Err("isolation_maps_budget".into());
    }
    let mut files = BTreeSet::new();
    for line in text.lines() {
        if !line
            .split_whitespace()
            .nth(1)
            .is_some_and(|p| p.contains('x'))
        {
            continue;
        }
        let Some(start) = line.find('/') else {
            continue;
        };
        let path = Path::new(&line[start..]);
        if path == executable {
            continue;
        }
        // Only loaded native shared libraries are copied into the mount view.
        // Data mappings, the checkout and entire library directories are excluded.
        if !path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains(".so"))
        {
            return Err("isolation_unrecognized_executable_mapping".into());
        }
        files.insert(regular(path)?);
        if files.len() > 64 {
            return Err("isolation_library_budget".into());
        }
    }
    Ok(files)
}

fn base_command(directory: &Path, key: &Path, trust: &Path) -> Result<Command, String> {
    command(directory, Some((key, trust)))
}

/// Confine the current executable. Optional credentials are only for the signed
/// worker profile; pure task computation mounts no keys or provider access.
pub fn command(directory: &Path, credentials: Option<(&Path, &Path)>) -> Result<Command, String> {
    command_with_component_profile(directory, credentials, crate::ComponentProfile::StandardV1)
}

/// Compute launcher with the host-selected component CPU budget. Existing
/// credentialed and typed launchers keep the standard native limits.
pub(crate) fn command_with_component_profile(
    directory: &Path,
    credentials: Option<(&Path, &Path)>,
    profile: crate::ComponentProfile,
) -> Result<Command, String> {
    if !cfg!(target_os = "linux") {
        return Err("isolation_linux_required".into());
    }
    let executable = regular(&std::env::current_exe().map_err(|e| e.to_string())?)?;
    let directory = components(directory)?;
    let credentials = credentials
        .map(|(key, trust)| Ok::<_, String>((regular(key)?, regular(trust)?)))
        .transpose()?;
    let interpreter = interpreter(&executable)?;
    let loader = interpreter.canonicalize().map_err(|e| e.to_string())?;
    let libraries = libraries(&executable)?;
    // Bound native parsing/JIT memory and CPU as well as the guest store.
    let mut command = Command::new("/usr/bin/prlimit");
    command
        .arg("--as=2147483648")
        .arg(format!("--cpu={}", profile.timeout().as_secs()))
        .args(["--", "/usr/bin/bwrap"]);
    command.env_clear().current_dir("/").args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--die-with-parent",
        "--new-session",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--dir",
        "/usr/lib",
        "--dir",
        "/usr/lib64",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--remount-ro",
        "/dev",
        "--size",
        "16777216",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/worker",
        "--chdir",
        "/worker",
        "--setenv",
        "TMPDIR",
        "/tmp",
    ]);
    for library in libraries {
        command.arg("--ro-bind").arg(&library).arg(&library);
    }
    command.arg("--ro-bind").arg(loader).arg(interpreter);
    for (source, target) in [
        (&executable, "/worker/runtime"),
        (&directory, "/worker/components"),
    ] {
        command.arg("--ro-bind").arg(source).arg(target);
    }
    if let Some((key, trust)) = credentials {
        command.arg("--ro-bind").arg(key).arg("/worker/key");
        command
            .arg("--ro-bind")
            .arg(trust)
            .arg("/worker/trust.json");
    }
    command.args(["--remount-ro", "/", "--", "/worker/runtime"]);
    Ok(command)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    paths: Vec<String>,
    parent_pid: u32,
    network: SocketAddr,
    unix_socket: String,
    host_network_namespace: String,
    host_pid_namespace: String,
}

fn scratch_probe() -> Result<(bool, bool), String> {
    let path = format!("/tmp/lo-execute-scratch-{}", std::process::id());
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let chunk = [0_u8; 65536];
    let mut writable = false;
    let mut bounded = false;
    for _ in 0..257 {
        match file.write_all(&chunk) {
            Ok(()) => writable = true,
            Err(error) => {
                bounded = error.raw_os_error() == Some(28); // Linux ENOSPC.
                break;
            }
        }
    }
    drop(file);
    std::fs::remove_file(path).map_err(|e| e.to_string())?;
    Ok((writable, bounded))
}

/// Native adversarial scenario; no mutation of accessible host files is attempted.
pub fn probe() -> Result<Value, String> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 16384 {
        return Err("isolation_probe_budget".into());
    }
    let input: Probe = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if input.paths.len() > 16 || input.paths.iter().any(|p| !Path::new(p).is_absolute()) {
        return Err("isolation_probe_paths".into());
    }
    let inaccessible = |path: &Path| std::fs::File::open(path).is_err();
    let outside_hidden = input.paths.iter().all(|p| inaccessible(Path::new(p)));
    let parent_hidden = input
        .paths
        .iter()
        .all(|p| inaccessible(Path::new(&format!("/proc/{}/root{p}", input.parent_pid))));
    let namespace = |name: &str| {
        std::fs::read_link(format!("/proc/self/ns/{name}"))
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| e.to_string())
    };
    let fixture = Path::new("/worker/components/catalog.json");
    let (scratch_writable, scratch_bounded) = scratch_probe()?;
    let root_canary = format!("/lo-execute-root-{}", std::process::id());
    let root_read_only = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&root_canary)
    {
        Ok(file) => {
            drop(file);
            std::fs::remove_file(root_canary).map_err(|e| e.to_string())?;
            false
        }
        Err(error) => error.raw_os_error() == Some(30), // Linux EROFS.
    };
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let limits = std::fs::read_to_string("/proc/self/limits").map_err(|e| e.to_string())?;
    let report = json!({
        "address_space_limited": limits.lines().any(|line| line.starts_with("Max address space") && line.split_whitespace().nth(3) == Some("2147483648")),
        "cpu_time_limited": limits.lines().any(|line| line.starts_with("Max cpu time") && line.split_whitespace().nth(3) == Some("4")),
        "host_paths_hidden": outside_hidden,
        "host_process_root_hidden": parent_hidden,
        "environment_secret_absent": std::env::var_os("LO_EXECUTE_ISOLATION_SECRET").is_none(),
        "host_tcp_unreachable": TcpStream::connect_timeout(&input.network, Duration::from_millis(150)).is_err(),
        "host_unix_socket_unreachable": std::os::unix::net::UnixStream::connect(&input.unix_socket).is_err(),
        "distinct_network_namespace": namespace("net")? != input.host_network_namespace,
        "distinct_pid_namespace": namespace("pid")? != input.host_pid_namespace,
        "artifact_readable": std::fs::read(fixture).is_ok(),
        "artifact_read_only": std::fs::OpenOptions::new().write(true).open(fixture).is_err(),
        "own_key_readable": std::fs::read("/worker/key").is_ok(),
        "public_trust_readable": std::fs::read("/worker/trust.json").is_ok(),
        "scratch_writable": scratch_writable,
        "scratch_bounded": scratch_bounded,
        "root_read_only": root_read_only,
        "no_capabilities": status.lines().any(|line| line == "CapEff:\t0000000000000000"),
        "no_new_privileges": status.lines().any(|line| line == "NoNewPrivs:\t1"),
    });
    Ok(report)
}
