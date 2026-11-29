//! Hash-only observation of the original closed SQLCoord service profile.
//! Raw credentials/configuration remain local and never enter historical evidence.
use super::ProcessEngine;
use lo_control::cas::Error;
use serde::Serialize;
use serde_json::Value;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, PartialEq, Eq, Serialize)]
pub(super) struct ServiceConfiguration {
    docker_sha256: String,
    files: Vec<FileHash>,
    pub(super) upstream: Option<SocketAddr>,
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct FileHash {
    path: PathBuf,
    sha256: String,
}

fn current_uid() -> Result<u32, Error> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")?.uid())
}
pub(super) fn validate_root(root: &Path) -> Result<(), Error> {
    use std::os::unix::fs::MetadataExt;
    if !root.is_absolute()
        || root
            .components()
            .any(|p| matches!(p, std::path::Component::ParentDir))
        || root.canonicalize()? != root
        || !root.is_dir()
        || root.metadata()?.uid() != current_uid()?
    {
        return Err("Canonical owned service configuration root required".into());
    }
    Ok(())
}
fn hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
fn signature(m: &std::fs::Metadata) -> (u64, u64, u32, u32, u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (
        m.dev(),
        m.ino(),
        m.mode(),
        m.uid(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn read_file(path: &Path, root: &Path) -> Result<Vec<u8>, Error> {
    use std::{
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if !path.starts_with(root) || path.canonicalize()? != path {
        return Err("Original owned configuration path required".into());
    }
    let uid = current_uid()?;
    for ancestor in path.ancestors().take_while(|p| p.starts_with(root)) {
        if ancestor.metadata()?.uid() != uid {
            return Err("Owned configuration ancestry required".into());
        }
    }
    // No-follow and nonblocking prevent an exchanged symlink/FIFO from changing
    // the observation target or trapping the host. The FD and name are rechecked.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let before = file.metadata()?;
    if !before.is_file() || before.len() > 65536 {
        return Err("Bounded regular configuration file required".into());
    }
    let mut body = Vec::new();
    (&file).take(65537).read_to_end(&mut body)?;
    if body.len() > 65536
        || signature(&file.metadata()?) != signature(&before)
        || signature(&path.metadata()?) != signature(&before)
        || path.canonicalize()? != path
    {
        return Err("Service configuration changed during observation".into());
    }
    Ok(body)
}
fn upstream(value: &str) -> Result<SocketAddr, Error> {
    let ip: std::net::Ipv4Addr = value
        .parse()
        .map_err(|_| "Numeric private storage upstream required")?;
    if !(ip.is_private() || ip.is_loopback()) || ip.is_unspecified() || ip.is_multicast() {
        return Err("Numeric private storage upstream required".into());
    }
    Ok(SocketAddr::new(ip.into(), 9000))
}
fn scalar(line: &str, prefix: &str) -> bool {
    line.strip_prefix(prefix).is_some_and(|v| {
        !v.is_empty()
            && v.len() <= 1024
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-/+.=".contains(&b))
    })
}
fn catalog_upstream(body: &[u8]) -> Result<SocketAddr, Error> {
    let text = std::str::from_utf8(body).map_err(|_| "UTF-8 catalog configuration required")?;
    let lines: Vec<_> = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    // Preserve the qualified layout; credentials are explicit host values, never
    // fixture defaults. Restricted plain scalars exclude YAML aliases/overrides.
    if lines.len() != 10
        || lines[0] != "uri: jdbc:sqlite:file:/tmp/catalog.sqlite?journal_mode=WAL&synchronous=OFF"
        || lines[1] != "warehouse: s3://warehouse"
        || lines[2] != "s3:"
        || lines[4] != "  pathStyleAccess: true"
        || !scalar(lines[5], "  accessKeyID: ")
        || !scalar(lines[6], "  secretAccessKey: ")
        || !scalar(lines[7], "  region: ")
        || lines[8] != "bearerTokens:"
        || !scalar(lines[9], "  - value: ")
    {
        return Err("Closed catalog configuration profile required".into());
    }
    upstream(
        lines[3]
            .strip_prefix("  endpoint: http://")
            .and_then(|s| s.strip_suffix(":9000"))
            .ok_or("One numeric catalog storage endpoint required")?,
    )
}
fn canonicalize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for value in map.values_mut() {
                canonicalize(value);
            }
            map.sort_keys();
        }
        Value::Array(array) => {
            for value in array {
                canonicalize(value);
            }
        }
        _ => {}
    }
}
pub(super) fn inspect(
    mut metadata: Value,
    engine: ProcessEngine,
    root: &Path,
) -> Result<ServiceConfiguration, Error> {
    validate_root(root)?;
    if !matches!(
        engine,
        ProcessEngine::Rustfs | ProcessEngine::IceCatalog | ProcessEngine::StorageProxy
    ) {
        return Err("Storage service configuration required".into());
    }
    let object = metadata
        .as_object()
        .ok_or("Service metadata object required")?;
    if object.len() != 4
        || !object.contains_key("Path")
        || !object.contains_key("Args")
        || !metadata["Config"].is_object()
        || !metadata["Mounts"].is_array()
    {
        return Err("Bounded service configuration required".into());
    }
    canonicalize(&mut metadata);
    let bytes = serde_json::to_vec(&metadata).map_err(|_| "Service metadata encoding failed")?;
    if bytes.len() > 65536 {
        return Err("Service configuration exceeds budget".into());
    }
    let mut result = ServiceConfiguration {
        docker_sha256: hash(&bytes),
        files: vec![],
        upstream: None,
    };
    if engine == ProcessEngine::Rustfs {
        return Ok(result);
    }
    let mounts = metadata["Mounts"]
        .as_array()
        .ok_or("Service mounts missing")?;
    let destination = if engine == ProcessEngine::IceCatalog {
        "/etc/ice/ice-rest-catalog.yaml"
    } else {
        "/proxy.py"
    };
    if mounts.len() != 1
        || mounts[0]["Type"] != "bind"
        || mounts[0]["Destination"] != destination
        || mounts[0]["RW"] != false
    {
        return Err("Exact readonly service configuration mount required".into());
    }
    let path = PathBuf::from(
        mounts[0]["Source"]
            .as_str()
            .ok_or("Service configuration source missing")?,
    );
    let body = read_file(&path, root)?;
    result.files.push(FileHash {
        path,
        sha256: hash(&body),
    });
    result.upstream = Some(if engine == ProcessEngine::IceCatalog {
        catalog_upstream(&body)?
    } else {
        let env = metadata["Config"]["Env"]
            .as_array()
            .ok_or("Service environment required")?;
        let mut endpoints = vec![];
        for entry in env {
            let entry = entry
                .as_str()
                .ok_or("Service environment entries required")?;
            if let Some(value) = entry.strip_prefix("FIXTURE_PROXY_UPSTREAM=") {
                endpoints.push(value);
            }
        }
        if endpoints.len() != 1 {
            return Err("One proxy storage upstream required".into());
        }
        upstream(endpoints[0])?
    });
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    pub(super) const CATALOG: &str = "uri: jdbc:sqlite:file:/tmp/catalog.sqlite?journal_mode=WAL&synchronous=OFF\nwarehouse: s3://warehouse\ns3:\n  endpoint: http://172.18.0.2:9000\n  pathStyleAccess: true\n  accessKeyID: socprobe\n  secretAccessKey: socprobe-secret\n  region: us-east-1\nbearerTokens:\n  - value: probe-token\n";
    #[test]
    fn service_configuration_binds_readonly_file_and_exact_upstream() {
        let root = std::env::temp_dir().join(format!("service-config-{}", std::process::id()));
        assert!(root.starts_with("/tmp/lookout/"));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = root.join("catalog.yaml");
        std::fs::write(&file, CATALOG).unwrap();
        let metadata = json!({"Config":{"Env":["SECRET=must-not-escape"]},"Path":"java","Args":[],"Mounts":[{"Type":"bind","Source":file,"Destination":"/etc/ice/ice-rest-catalog.yaml","RW":false}]});
        let first = inspect(metadata.clone(), ProcessEngine::IceCatalog, &root).unwrap();
        assert_eq!(first.upstream.unwrap().to_string(), "172.18.0.2:9000");
        let serialized = serde_json::to_string(&first).unwrap();
        for secret in ["must-not-escape", "socprobe-secret", "probe-token"] {
            assert!(!serialized.contains(secret));
        }
        let mut writable = metadata.clone();
        writable["Mounts"][0]["RW"] = true.into();
        assert!(inspect(writable, ProcessEngine::IceCatalog, &root).is_err());
        std::fs::write(&file, CATALOG.replace("s3:\n", "other:\n")).unwrap();
        assert!(inspect(metadata.clone(), ProcessEngine::IceCatalog, &root).is_err());
        std::fs::write(
            &file,
            format!("{CATALOG}  endpoint: http://172.18.0.9:9000\n"),
        )
        .unwrap();
        assert!(inspect(metadata.clone(), ProcessEngine::IceCatalog, &root).is_err());
        std::fs::write(&file, CATALOG.replace("172.18.0.2", "172.18.0.3")).unwrap();
        let changed = inspect(metadata.clone(), ProcessEngine::IceCatalog, &root).unwrap();
        assert!(changed != first);
        std::fs::write(
            &file,
            CATALOG.replace("socprobe-secret", "independent-secret"),
        )
        .unwrap();
        let independent = inspect(metadata.clone(), ProcessEngine::IceCatalog, &root).unwrap();
        assert!(
            independent != first,
            "explicit credentials must affect the retained hash"
        );
        let mut outside = metadata.clone();
        outside["Mounts"][0]["Source"] = root
            .parent()
            .unwrap()
            .join("outside-profile")
            .to_string_lossy()
            .into_owned()
            .into();
        assert!(inspect(outside, ProcessEngine::IceCatalog, &root).is_err());
        let link = root.join("link.yaml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let mut linked = metadata.clone();
        linked["Mounts"][0]["Source"] = link.to_string_lossy().into_owned().into();
        assert!(inspect(linked, ProcessEngine::IceCatalog, &root).is_err());
        std::fs::write(&file, vec![b'x'; 65537]).unwrap();
        assert!(inspect(metadata, ProcessEngine::IceCatalog, &root).is_err());
        let storage = inspect(
            json!({"Config":{},"Path":"rustfs","Args":[],"Mounts":[]}),
            ProcessEngine::Rustfs,
            &root,
        )
        .unwrap();
        assert!(storage.files.is_empty() && storage.upstream.is_none());
    }
}
