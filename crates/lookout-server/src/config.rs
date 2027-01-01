mod capacity;
use crate::Result;
pub use capacity::Capacity;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub const MAX_FILE: usize = 262144;
#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Loopback,
    PrivateNetwork,
}

#[derive(Deserialize, Serialize)]
#[serde(try_from = "RawConfig")]
pub struct Config {
    #[serde(skip)]
    pub capacity: Capacity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_file: Option<PathBuf>,
    pub access: Access,
    pub origin: String,
    pub listen: SocketAddr,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_ca_file: Option<PathBuf>,
    pub client_id: String,
    pub state: PathBuf,
    pub site: PathBuf,
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    pub database: String,
    pub resource: String,
    pub policy: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_alerts_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_alerts_staging_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_events_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hunts_file: Option<PathBuf>,
}
// Only deployment input carries a secret reference. Runtime consumers retain the
// existing resolved, typed configuration and never evaluate Nickel themselves.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default, deserialize_with = "present")]
    capacity_file: Option<PathBuf>,
    #[serde(default)]
    access: Access,
    origin: String,
    listen: SocketAddr,
    issuer: String,
    #[serde(default, deserialize_with = "present")]
    issuer_ca_file: Option<PathBuf>,
    client_id: String,
    state: PathBuf,
    site: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
    #[serde(default, deserialize_with = "present")]
    database: Option<String>,
    #[serde(default, deserialize_with = "present")]
    database_file: Option<PathBuf>,
    resource: String,
    policy: PathBuf,
    #[serde(default, deserialize_with = "present")]
    generation_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    site_alerts_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    site_alerts_staging_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    source_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    security_events_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "present")]
    hunts_file: Option<PathBuf>,
}
// A present null is invalid, rather than another spelling of an omitted input.
fn present<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
impl TryFrom<RawConfig> for Config {
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn try_from(raw: RawConfig) -> std::result::Result<Self, Self::Error> {
        let database = match (raw.database, raw.database_file) {
            (Some(database), None) => database,
            (None, Some(path)) => {
                // Neither a path nor secret bytes belong in configuration errors.
                let bytes = private_read(&path)?;
                let value = String::from_utf8(bytes)?;
                value.trim_end_matches(['\r', '\n']).to_owned()
            }
            _ => return Err(invalid().into()),
        };
        if database.trim().is_empty() || database.len() > MAX_FILE {
            return Err(invalid().into());
        }
        Ok(Self {
            access: raw.access,
            capacity: Capacity::load(raw.capacity_file.as_deref())?,
            capacity_file: raw.capacity_file,
            origin: raw.origin,
            listen: raw.listen,
            issuer: raw.issuer,
            issuer_ca_file: raw.issuer_ca_file,
            client_id: raw.client_id,
            state: raw.state,
            site: raw.site,
            certificate: raw.certificate,
            private_key: raw.private_key,
            database,
            resource: raw.resource,
            policy: raw.policy,
            generation_file: raw.generation_file,
            site_alerts_file: raw.site_alerts_file,
            site_alerts_staging_file: raw.site_alerts_staging_file,
            source_file: raw.source_file,
            security_events_file: raw.security_events_file,
            hunts_file: raw.hunts_file,
        })
    }
}
fn invalid() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "invalid local deployment configuration",
    )
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        self.capacity.validate()?;
        let origin = url::Url::parse(&self.origin)?;
        let endpoint = match self.access {
            Access::Loopback => {
                self.listen.ip().is_loopback()
                    && matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
            }
            Access::PrivateNetwork => {
                matches!(self.listen.ip(), std::net::IpAddr::V4(ip) if ip.is_private())
                    && network_name(&origin)
                    && network_name(&url::Url::parse(&self.issuer)?)
            }
        };
        if !endpoint
            || self.listen.port() == 0
            || origin.scheme() != "https"
            || origin.origin().ascii_serialization() != self.origin
            || origin.port_or_known_default() != Some(self.listen.port())
            || self
                .issuer_ca_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute())
            || self.resource.is_empty()
            || self.resource.len() > 512
            || self.resource.chars().any(char::is_control)
            || self
                .generation_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute())
            || self
                .hunts_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || self.source_file.is_none())
            || self
                .site_alerts_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute())
            || self
                .site_alerts_staging_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || self.site_alerts_file.is_some())
            || self.source_file.as_ref().is_some_and(|p| !p.is_absolute())
            || self
                .security_events_file
                .as_ref()
                .is_some_and(|p| !p.is_absolute())
            || [
                &self.state,
                &self.site,
                &self.certificate,
                &self.private_key,
                &self.policy,
            ]
            .iter()
            .any(|p| !p.is_absolute())
        {
            return Err(invalid().into());
        }
        self.oidc()?;
        let pg: tokio_postgres::Config = self.database.parse()?;
        // The driver otherwise lets hostaddr override the validated host.
        if !pg.get_hostaddrs().is_empty() {
            return Err(invalid().into());
        }
        lookout_executor::CaseDatabase::loopback(pg)?;
        Ok(())
    }
    pub fn oidc(&self) -> Result<lookout_auth::OidcConfig> {
        let transport = match self.access {
            Access::Loopback => lookout_auth::Transport::LoopbackHttp,
            Access::PrivateNetwork => lookout_auth::Transport::Https,
        };
        let provider = lookout_auth::OidcConfig::public_client(
            &self.issuer,
            &self.client_id,
            &self.origin,
            transport,
        )?
        .with_scopes("openid profile")?;
        match &self.issuer_ca_file {
            Some(path) => Ok(provider.with_ca_pem(&private_read(path)?)?),
            None => Ok(provider),
        }
    }
}
fn network_name(url: &url::Url) -> bool {
    url.scheme() == "https"
        && url.domain().is_some_and(|name| {
            name.contains('.')
                && !name.ends_with(".localhost")
                && !name.ends_with('.')
                && rustls::pki_types::DnsName::try_from(name).is_ok()
        })
}
fn owned(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    if !path.is_absolute()
        || path.canonicalize()? != path
        || metadata.uid() != std::fs::metadata("/proc/self")?.uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "requires a canonical private owned path",
        )
        .into());
    }
    Ok(())
}
pub fn private_directory(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    owned(path, &meta)?;
    if !meta.is_dir() {
        return Err(invalid().into());
    }
    Ok(())
}
pub fn private_read(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path)?;
    owned(path, &meta)?;
    if !meta.is_file() || meta.len() > MAX_FILE as u64 {
        return Err(invalid().into());
    }
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take((MAX_FILE + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_FILE {
        return Err(invalid().into());
    }
    Ok(bytes)
}
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_FILE {
        return Err(invalid().into());
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Config {
        serde_json::from_value(serde_json::json!({
            "origin":"https://localhost:4349", "listen":"127.0.0.1:4349",
            "issuer":"http://127.0.0.1:4350/realms/lookout", "client_id":"lookout",
            "state":"/tmp/lookout/local/state", "site":"/tmp/lookout/local/site",
            "certificate":"/tmp/lookout/local/cert.pem", "private_key":"/tmp/lookout/local/key.pem",
            "database":"postgresql://app@127.0.0.1:5432/lookout?sslmode=disable",
            "resource":"lookout:local", "policy":"/tmp/lookout/local/policy.json"
        }))
        .unwrap()
    }
    #[test]
    fn shared_host_requires_explicit_private_binding_and_https_issuer() {
        let mut c = config();
        c.listen = "10.40.1.5:4349".parse().unwrap();
        c.origin = "https://lookout.team.example:4349".into();
        c.issuer = "https://identity.team.example/realms/lookout".into();
        assert!(c.validate().is_err());
        c.access = Access::PrivateNetwork;
        c.validate().unwrap();
        assert_eq!(
            c.oidc().unwrap().callback_uri(),
            "https://lookout.team.example:4349/auth/callback"
        );
        for listen in [
            "127.0.0.1:4349",
            "0.0.0.0:4349",
            "8.8.8.8:4349",
            "[::]:4349",
            "10.40.1.5:4351",
        ] {
            c.listen = listen.parse().unwrap();
            assert!(c.validate().is_err());
        }
        c.listen = "10.40.1.5:4349".parse().unwrap();
        for issuer in [
            "http://127.0.0.1/realm",
            "http://identity.team.example",
            "https://localhost",
            "https://bad.localhost",
        ] {
            c.issuer = issuer.into();
            assert!(c.validate().is_err());
        }
    }

    #[test]
    fn refuses_public_listeners_and_mismatched_origins() {
        let mut c = config();
        assert!(c.validate().is_ok());
        c.listen = "0.0.0.0:4349".parse().unwrap();
        assert!(c.validate().is_err());
        c = config();
        c.origin = "http://localhost:4349".into();
        assert!(c.validate().is_err());
        c = config();
        c.origin = "https://localhost:4351".into();
        assert!(c.validate().is_err());
        c = config();
        c.issuer = "http://example.com/realm".into();
        assert!(c.validate().is_err());
    }
    #[test]
    fn generation_configuration_is_an_optional_private_file_reference() {
        for field in ["generation_file", "source_file", "security_events_file"] {
            let mut value = serde_json::to_value(config()).unwrap();
            value[field] = "/tmp/lookout/local/optional.json".into();
            assert!(
                serde_json::from_value::<Config>(value.clone())
                    .unwrap()
                    .validate()
                    .is_ok()
            );
            value[field] = "relative.json".into();
            assert!(
                serde_json::from_value::<Config>(value)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }
    #[test]
    fn hostaddr_cannot_override_the_validated_loopback_endpoint() {
        let mut c = config();
        c.database = "host=127.0.0.1 hostaddr=192.0.2.1 port=5432 dbname=lookout user=app".into();
        assert!(c.validate().is_err());
    }
    #[test]
    fn database_reference_resolves_private_secret_and_refuses_ambiguous_inputs() {
        let root = PathBuf::from(std::env::var("LOOKOUT_RUN").unwrap());
        let dir = root.join(format!("database-secret-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let secret = dir.join("database");
        let database = "postgresql://app@127.0.0.1:5432/lookout?sslmode=disable";
        write_new(&secret, format!("{database}\n").as_bytes()).unwrap();
        let mut value = serde_json::to_value(config()).unwrap();
        value.as_object_mut().unwrap().remove("database");
        value["database_file"] = secret.to_str().unwrap().into();
        let loaded = serde_json::from_value::<Config>(value.clone());
        assert!(loaded.is_ok(), "private database reference must resolve");
        let loaded = loaded.unwrap();
        assert_eq!(loaded.database, database);
        assert!(loaded.validate().is_ok());
        let mut ambiguous = value.clone();
        ambiguous["database"] = database.into();
        assert!(serde_json::from_value::<Config>(ambiguous).is_err());
        let mut absent = value.clone();
        absent.as_object_mut().unwrap().remove("database_file");
        assert!(serde_json::from_value::<Config>(absent).is_err());
        let mut null = value.clone();
        null["database"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Config>(null).is_err());
        std::fs::write(&secret, b"host=127.0.0.1 hostaddr=192.0.2.1 user=app").unwrap();
        assert!(
            serde_json::from_value::<Config>(value.clone())
                .unwrap()
                .validate()
                .is_err()
        );
        let link = dir.join("link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let mut linked = value.clone();
        linked["database_file"] = link.to_str().unwrap().into();
        assert!(serde_json::from_value::<Config>(linked).is_err());
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        for invalid_secret in [vec![0xff], b"\n".to_vec(), vec![b'x'; MAX_FILE + 1]] {
            std::fs::write(&secret, invalid_secret).unwrap();
            assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        }
        std::fs::write(&secret, b"credential-marker\xff").unwrap();
        let error = serde_json::from_value::<Config>(value)
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("credential-marker"));
        assert!(!error.contains(secret.to_str().unwrap()));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn unknown_configuration_is_rejected() {
        let mut v = serde_json::to_value(config()).unwrap();
        v["disable_auth"] = true.into();
        assert!(serde_json::from_value::<Config>(v).is_err());
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn refuses_symlink_world_readable_and_oversized_configuration() {
        let root = std::path::PathBuf::from(std::env::var("LOOKOUT_RUN").unwrap());
        let dir = root.join(format!("server-file-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("config");
        write_new(&file, b"{}").unwrap();
        assert!(private_read(&file).is_ok());
        assert!(write_new(&file, b"replacement").is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(private_read(&link).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_read(&file).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&file, vec![0; MAX_FILE + 1]).unwrap();
        assert!(private_read(&file).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
