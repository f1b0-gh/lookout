//! Operator enrollment of the host's application keys. Only the private roster
//! associates an OIDC subject with a signing seed. No browser can enroll a key.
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
use lookout_access::{BrowserHosts, Owners, SigningEvidence};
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

mod roster;
use roster::Roster;
mod homes;
pub(crate) use homes::Stores;
#[cfg(feature = "grant-index")]
pub(crate) use homes::ready;
mod admin;
pub(crate) use admin::{Admin, command};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    issued: u64,
    subjects: Vec<String>,
    seeds: Vec<[u8; 32]>,
    // Missing only in groups issued before operational registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    references: Option<Vec<[u8; 32]>>,
    events: [Vec<u8>; 2],
}

struct Loaded {
    keyset: KeySet,
    events: SigningEvidence,
    registrations: Option<BTreeMap<String, [u8; 32]>>,
    checkpoint: lo_sig_appkey::TrustedCheckpoint,
    signers: Vec<(String, SoftwareSigner)>,
}

pub(super) struct Registrations<'a> {
    subjects: &'a [String],
    references: &'a [[u8; 32]],
}
impl Registrations<'_> {
    // Bind the mapping before publishing the root. The keyset sorts its
    // slots, so include each ID explicitly in original assignment order.
    pub(super) fn manifest(&self, keyset: &KeySet, ids: &[[u8; 32]]) -> Result<lo_did::Manifest> {
        if self.subjects.len() != ids.len()
            || self.references.len() != ids.len()
            || self.references.contains(&[0; 32])
            || self.references.iter().collect::<BTreeSet<_>>().len() != ids.len()
        {
            return Err("invalid browser client references".into());
        }
        let mut digest = Sha256::new();
        digest.update(b"lookout/browser-registrations/v1");
        for ((subject, key), reference) in self.subjects.iter().zip(ids).zip(self.references) {
            digest.update(u64::try_from(subject.len())?.to_be_bytes());
            digest.update(subject.as_bytes());
            digest.update(key);
            digest.update(reference);
        }
        let document = lo_did::Document::default().with_operational_keys(keyset.commitment())?;
        Ok(lo_did::Manifest::new(document, digest.finalize().into()))
    }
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
        let references = subjects
            .iter()
            .map(|_| seed())
            .collect::<Result<Vec<_>>>()?;
        let (_, events) = anchored_keys(
            &material.origin,
            issued,
            material.expires,
            &seeds,
            Some(Registrations {
                subjects,
                references: &references,
            }),
        )?;
        Ok(Self {
            issued,
            subjects: subjects.to_vec(),
            seeds,
            references: Some(references),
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
        let mut ids = Vec::with_capacity(seeds.len());
        for (subject, seed) in self.subjects.iter().zip(seeds.iter()) {
            let binding =
                application_binding(&material.origin, aid, self.issued, material.expires, seed)?;
            let signer = SoftwareSigner::from_seed(seed, &binding.encode())?;
            ids.push(binding.id());
            keyset.grant(binding)?;
            signers.push((subject.clone(), signer));
        }
        let anchor = decode_event(&self.events[1]).map_err(NativeError::Decode)?;
        let head = (Sn(1), anchor.said());
        let (events, registrations) = match self.references {
            None => {
                let events = self.events.each_ref().map(Vec::as_slice);
                if keyset.visit_bindings_lo_at(aid, &events, head, |_, _| {})
                    != lo_appkey::Decision::Accept
                {
                    return Err("browser application key anchor mismatch".into());
                }
                (self.events.to_vec().into(), None)
            }
            Some(references) => {
                let manifest = Registrations {
                    subjects: &self.subjects,
                    references: &references,
                }
                .manifest(&keyset, &ids)?
                .encode();
                let mut resolver = lo_did::Resolver::new(
                    lo_did::Did::from_aid(aid),
                    lo_did::Limits {
                        max_events: 2,
                        max_bytes: 262144,
                    },
                );
                for (event, manifest) in [
                    (&self.events[0], None),
                    (&self.events[1], Some(manifest.as_slice())),
                ] {
                    if resolver.ingest(lo_did::Entry { event, manifest })?
                        != lo_did::Update::Appended
                    {
                        return Err("incomplete browser application authority".into());
                    }
                }
                if resolver.head()
                    != Some(lo_did::Version {
                        sn: head.0,
                        said: head.1,
                    })
                {
                    return Err("browser application authority head mismatch".into());
                }
                (
                    SigningEvidence::Operational(Arc::new(resolver)),
                    Some(self.subjects.into_iter().zip(references).collect()),
                )
            }
        };
        let checkpoint = lo_sig_appkey::TrustedCheckpoint {
            aid,
            head,
            observed_at: self.issued,
            valid_until: material.expires,
        };
        Ok(Loaded {
            keyset,
            events,
            registrations,
            checkpoint,
            signers,
        })
    }
}

pub(super) fn install(config: &Config, material: &Material, subjects: Vec<String>) -> Result<()> {
    let directory = config.state.join(DIRECTORY);
    let existing = directory.try_exists()?;
    let mut roster = if existing {
        let roster = Roster::read(config, material)?;
        roster.groups(config, material)?;
        roster
    } else {
        fs::DirBuilder::new().mode(0o700).create(&directory)?;
        Roster::default()
    };
    if roster.enroll(config, material, subjects)? || !existing {
        roster.commit(config, material)?;
    }
    Ok(())
}

pub(crate) async fn provision(config: &Config) -> Result<()> {
    let _lock = crate::lock_state(config)?;
    let material = Material::load(config)?;
    let subjects = active_subjects(config).await?;
    install(config, &material, subjects)
}

fn owners(
    config: &Config,
    material: &Material,
    auth: Arc<lookout_auth::BrowserAuth>,
    policy: lo_gnap_policy::SharedPolicy,
    stores: &Stores,
    groups: Vec<Loaded>,
) -> Result<BTreeMap<String, Owners>> {
    let mut users = BTreeMap::new();
    let clock = Arc::new(lo_gnap_db::SystemClock);
    for group in groups {
        let mut per_store = BTreeMap::new();
        for (subject, signer) in group.signers {
            let slot = stores.route(&signer.key_id())?;
            per_store
                .entry(slot)
                .or_insert_with(Vec::new)
                .push((subject, signer));
        }
        let keyset = Arc::new(group.keyset);
        let events = group.events;
        let checkpoint = Arc::new(group.checkpoint);
        for (slot, signers) in per_store {
            let replay = stores.get(slot)?;
            let keys = signers.iter().map(|(_, s)| s.key_id()).collect();
            let server = lo_gnap_as::Server::new(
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
            .with_immediate_redirect_client_keys(keys)?;
            let server = if let Some(registrations) = &group.registrations {
                let clients = signers
                    .iter()
                    .map(|(subject, signer)| {
                        let reference = registrations
                            .get(subject)
                            .ok_or("missing client registration")?;
                        Ok((signer.binding(), *reference))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let domain = format!("hsig-lo-http-v1:{}", material.origin);
                server.with_provisioned_appkeys(domain.as_bytes(), clients)?
            } else {
                server
            };
            let server = Arc::new(server);
            for (subject, signer) in signers {
                users.insert(
                    subject,
                    Owners {
                        server: server.clone(),
                        auth: auth.clone(),
                        policy: policy.clone(),
                        signer,
                        keyset: keyset.clone(),
                        events: events.clone(),
                        checkpoint: checkpoint.clone(),
                        replay: replay.clone(),
                        clock: clock.clone(),
                    },
                );
            }
        }
    }
    Ok(users)
}

#[cfg(test)]
fn read(config: &Config, material: &Material) -> Result<(Roster, Vec<Loaded>)> {
    let roster = Roster::read(config, material)?;
    let groups = roster.groups(config, material)?;
    Ok((roster, groups))
}

#[cfg(test)]
pub(crate) mod tests;
