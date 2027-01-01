//! Offline enrollment of the host's application keys. Only the private roster
//! associates an OIDC subject with a signing seed. No request can enroll a key.
use super::{Material, NativeError, anchored_keys, application_binding, seed};
use crate::{
    Result,
    config::{Config, private_directory, private_read, write_new},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use lo_appkey::{KeySet, MAX_SLOTS};
use lo_gnap_client::SoftwareSigner;
use lo_gnap_db::{GnapStore, StoreClock};
use lo_kernel::{Sn, event::decode_event};
use lookout_access::{BrowserHosts, Owners};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::DirBuilderExt,
    path::Path,
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

const DIRECTORY: &str = "browser-keys";
const INDEX: &str = "index.json";

// The deployment role only reads the already provisioned actor roster. The
// runtime still checks policy, active actor and team membership independently.
pub(super) async fn active_subjects(config: &Config) -> Result<Vec<String>> {
    let mut pg: tokio_postgres::Config = config.database.parse()?;
    pg.connect_timeout(Duration::from_secs(10));
    pg.options("-c statement_timeout=6000 -c search_path=pg_catalog");
    let (client, connection) = pg.connect(tokio_postgres::NoTls).await?;
    let driver = tokio::spawn(connection);
    let result = client
        .query(
            "SELECT CASE WHEN octet_length(subject) BETWEEN 1 AND 4096 THEN subject END
         FROM lookout.actor WHERE active AND issuer = $1 ORDER BY id LIMIT $2",
            &[
                &config.issuer,
                &(lookout_access::MAX_BROWSER_SIGNERS as i64 + 1),
            ],
        )
        .await;
    drop(client);
    driver.await??;
    let subjects = result?
        .into_iter()
        .map(|r| r.try_get(0))
        .collect::<std::result::Result<Vec<String>, _>>()?;
    validate(&subjects, lookout_access::MAX_BROWSER_SIGNERS)?;
    Ok(subjects)
}

fn validate(subjects: &[String], limit: usize) -> Result<()> {
    if subjects.len() > limit
        || subjects
            .iter()
            .any(|s| s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control))
        || subjects.iter().collect::<BTreeSet<_>>().len() != subjects.len()
    {
        return Err("invalid or oversized browser signing roster".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u8,
    issuer: String,
    authority: [u8; 32],
    groups: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    issued: u64,
    subjects: Vec<String>,
    seeds: Vec<[u8; 32]>,
    events: [Vec<u8>; 2],
}

struct Loaded {
    keyset: KeySet,
    events: [Vec<u8>; 2],
    checkpoint: lo_sig_appkey::TrustedCheckpoint,
    signers: Vec<(String, SoftwareSigner)>,
}

impl Group {
    fn create(material: &Material, subjects: &[String]) -> Result<Self> {
        validate(subjects, MAX_SLOTS)?;
        let issued = lo_gnap_db::SystemClock.now()?;
        if issued < material.issued || issued >= material.expires {
            return Err("browser authority expired or clock moved backwards".into());
        }
        let seeds = subjects
            .iter()
            .map(|_| seed())
            .collect::<Result<Vec<_>>>()?;
        let (_, events) = anchored_keys(&material.origin, issued, material.expires, &seeds)?;
        Ok(Self {
            issued,
            subjects: subjects.to_vec(),
            seeds,
            events,
        })
    }

    fn load(self, material: &Material, now: u64) -> Result<Loaded> {
        validate(&self.subjects, MAX_SLOTS)?;
        if self.subjects.is_empty()
            || self.subjects.len() != self.seeds.len()
            || self.issued < material.issued
            || self.issued > now
            || now >= material.expires
        {
            return Err("invalid browser application key group".into());
        }
        let inception = decode_event(&self.events[0]).map_err(NativeError::Decode)?;
        let aid = inception.inception_aid().ok_or(NativeError::NotInception)?;
        let mut keyset = KeySet::new(aid);
        let mut signers = Vec::new();
        let seeds = Zeroizing::new(self.seeds);
        for (subject, seed) in self.subjects.into_iter().zip(seeds.iter()) {
            let binding =
                application_binding(&material.origin, aid, self.issued, material.expires, seed)?;
            let signer = SoftwareSigner::from_seed(seed, &binding.encode())?;
            keyset.grant(binding)?;
            signers.push((subject, signer));
        }
        // Check the whole retained set here. GNAP verifies the LO evidence
        // and exact binding again on every signed request.
        let anchor = decode_event(&self.events[1]).map_err(NativeError::Decode)?;
        let events = self.events.each_ref().map(Vec::as_slice);
        if keyset.visit_bindings_lo_at(aid, &events, (Sn(1), anchor.said()), |_, _| {})
            != lo_appkey::Decision::Accept
        {
            return Err("browser application key anchor mismatch".into());
        }
        let checkpoint = lo_sig_appkey::TrustedCheckpoint {
            aid,
            head: (Sn(1), anchor.said()),
            observed_at: self.issued,
            valid_until: material.expires,
        };
        Ok(Loaded {
            keyset,
            events: self.events,
            checkpoint,
            signers,
        })
    }
}

fn read(directory: &Path, issuer: &str, material: &Material) -> Result<(Index, Vec<Loaded>)> {
    private_directory(directory)?;
    let index: Index = serde_json::from_slice(&private_read(&directory.join(INDEX))?)?;
    if index.version != 1 || index.issuer != issuer || index.authority != material.aid {
        return Err("browser signing roster does not match this authority and issuer".into());
    }
    let now = lo_gnap_db::SystemClock.now()?;
    let mut groups = Vec::new();
    let mut subjects = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for digest in &index.groups {
        if digest.len() != 43
            || !digest
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err("invalid browser key file reference".into());
        }
        let bytes = Zeroizing::new(private_read(&directory.join(format!("{digest}.json")))?);
        if URL_SAFE_NO_PAD.encode(Sha256::digest(bytes.as_slice())) != *digest {
            return Err("changed browser key file".into());
        }
        let group: Group = serde_json::from_slice(&bytes)?;
        let loaded = group.load(material, now)?;
        for (subject, signer) in &loaded.signers {
            if !subjects.insert(subject.clone())
                || subjects.len() > lookout_access::MAX_BROWSER_SIGNERS
                || !keys.insert(signer.binding().public_key().to_vec())
            {
                return Err("invalid or duplicate browser signer".into());
            }
        }
        groups.push(loaded);
    }
    Ok((index, groups))
}

pub(super) fn install(config: &Config, material: &Material, subjects: Vec<String>) -> Result<()> {
    let directory = config.state.join(DIRECTORY);
    validate(&subjects, lookout_access::MAX_BROWSER_SIGNERS)?;
    let existing = directory.try_exists()?;
    let (mut index, previous) = if existing {
        read(&directory, &config.issuer, material)?
    } else {
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        (
            Index {
                version: 1,
                issuer: config.issuer.clone(),
                authority: material.aid,
                groups: Vec::new(),
            },
            Vec::new(),
        )
    };
    let known = previous
        .into_iter()
        .flat_map(|group| group.signers.into_iter().map(|(subject, _)| subject))
        .collect::<BTreeSet<_>>();
    let new = subjects
        .into_iter()
        .filter(|s| !known.contains(s))
        .collect::<Vec<_>>();
    if existing && new.is_empty() {
        return Ok(());
    }
    if known.len() + new.len() > lookout_access::MAX_BROWSER_SIGNERS {
        return Err("browser signing roster is full".into());
    }
    for chunk in new.chunks(MAX_SLOTS) {
        let group = Group::create(material, chunk)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&group)?);
        group.load(material, lo_gnap_db::SystemClock.now()?)?;
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(bytes.as_slice()));
        write_new(&directory.join(format!("{digest}.json")), &bytes)?;
        index.groups.push(digest);
    }
    // A reader sees an entire set or the previous set. Never rewrite a
    // previously pinned key file, even when adding another user.
    let pending = directory.join("index.pending");
    write_new(&pending, &serde_json::to_vec(&index)?)?;
    let dir = File::open(&directory)?;
    dir.sync_all()?;
    fs::rename(pending, directory.join(INDEX))?;
    dir.sync_all()?;
    File::open(&config.state)?.sync_all()?;
    Ok(())
}

pub(crate) async fn provision(config: &Config) -> Result<()> {
    let _lock = crate::lock_state(config)?;
    let material = Material::load(config)?;
    let subjects = active_subjects(config).await?;
    install(config, &material, subjects)
}

pub(crate) fn hosts(
    config: &Config,
    material: &Material,
    auth: Arc<lookout_auth::BrowserAuth>,
    policy: lo_gnap_policy::SharedPolicy,
    replay: Arc<GnapStore>,
) -> Result<BrowserHosts> {
    let directory = config.state.join(DIRECTORY);
    if !directory.try_exists()? {
        return Err("missing browser signing roster; restore it or run provision-users for a legacy installation".into());
    }
    let (_, groups) = read(&directory, &config.issuer, material)?;
    let mut users = BTreeMap::new();
    let clock = Arc::new(lo_gnap_db::SystemClock);
    for group in groups {
        let keys = group.signers.iter().map(|(_, s)| s.key_id()).collect();
        let server = Arc::new(
            lo_gnap_as::Server::new(
                lo_gnap_as::ServerConfig {
                    origin: config.origin.clone(),
                    grant_lifetime: 120,
                    token_lifetime: 60,
                    management_lifetime: 120,
                },
                replay.clone(),
                policy.clone(),
                material.issuer(&config.origin)?,
                clock.clone(),
            )?
            .with_immediate_redirect_client_keys(keys)?,
        );
        for (subject, signer) in group.signers {
            users.insert(
                subject,
                Owners {
                    server: server.clone(),
                    auth: auth.clone(),
                    policy: policy.clone(),
                    signer,
                    keyset: group.keyset.clone(),
                    events: group.events.to_vec(),
                    checkpoint: group.checkpoint.clone(),
                    replay: replay.clone(),
                    clock: clock.clone(),
                },
            );
        }
    }
    Ok(BrowserHosts::assigned(
        lookout_access::Config {
            resource_origin: config.origin.clone(),
            resource: config.resource.clone(),
        },
        config.issuer.clone(),
        users,
    )?)
}

#[cfg(test)]
pub(crate) mod tests;
