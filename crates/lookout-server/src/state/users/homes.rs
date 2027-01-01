//! The canonical signed key ID selects exactly one GNAP home. No cross-home
//! retry or automatic provisioning on recovery, capacity or unknown outcomes.
use super::*;
use lo_gnap_db::SignerHome;
#[cfg(feature = "grant-index")]
use lo_gnap_db::{Admission, Aes256Gcm, LedgerSettings, StoreOptions, SystemClock};

pub(crate) struct Stores {
    base: Arc<GnapStore>,
    partitioned: bool,
    open: BTreeMap<SignerHome, Arc<GnapStore>>,
}

impl Stores {
    pub(crate) fn new(base: Arc<GnapStore>, config: &Config) -> Self {
        Self {
            base,
            partitioned: config.capacity.homes.is_some(),
            open: BTreeMap::new(),
        }
    }

    pub(super) fn route(&self, key: &str) -> Result<Option<SignerHome>> {
        if self.partitioned {
            Ok(Some(SignerHome::for_key(key)?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn get(&self, slot: Option<SignerHome>) -> Result<Arc<GnapStore>> {
        let store = match slot {
            None if !self.partitioned => &self.base,
            Some(home) if self.partitioned => {
                self.open.get(&home).ok_or("missing browser signer home")?
            }
            _ => return Err("wrong browser signer layout".into()),
        };
        if store.signer_home() != slot {
            return Err("wrong browser signer destination".into());
        }
        Ok(store.clone())
    }

    pub(super) fn missing(&self, roster: &Roster) -> Result<Vec<SignerHome>> {
        if !self.partitioned {
            return Ok(Vec::new());
        }
        Ok(plan(roster)?
            .into_iter()
            .filter(|h| !self.open.contains_key(h))
            .collect())
    }

    pub(super) async fn ensure(
        &mut self,
        roster: &Roster,
        config: &Config,
        _material: &Material,
    ) -> Result<()> {
        let missing = self.missing(roster)?;
        if self.open.len() + missing.len() > config.capacity.open_homes {
            return Err("browser home capacity exceeded".into());
        }
        #[cfg(not(feature = "grant-index"))]
        if !missing.is_empty() {
            return Err("signer homes require grant-index".into());
        }
        #[cfg(feature = "grant-index")]
        for home in missing {
            let (root, settings) = route(config, home)?;
            let secret = Zeroizing::new(private_read(&root.join("identity.json"))?);
            let identity: Identity = serde_json::from_slice(&secret)?;
            identity.check(_material, home, &settings)?;
            let indexed = lo_gnap_db::IndexedHome {
                home,
                settings,
                identity: identity.owner,
                directory: super::super::index_directory(&root)?,
            };
            let protector = Arc::new(Aes256Gcm::new(identity.protection)?);
            let store = if config.capacity.buffered_index {
                indexed
                    .open_buffered(
                        protector,
                        Arc::new(SystemClock),
                        options(config),
                        Admission::default(),
                    )
                    .await?
            } else {
                indexed
                    .open(
                        protector,
                        Arc::new(SystemClock),
                        options(config),
                        Admission::default(),
                    )
                    .await?
            };
            self.open
                .insert(home, Arc::new(ready(store, config.capacity.ready_batch)));
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> Result<()> {
        let mut failure = None;
        for store in self.open.values().chain([&self.base]) {
            if let Err(e) = store.close().await {
                failure = Some(e);
            }
        }
        if let Some(e) = failure {
            return Err(e.into());
        }
        Ok(())
    }
}

pub(super) fn plan(roster: &Roster) -> Result<BTreeSet<SignerHome>> {
    roster
        .entries
        .values()
        .filter(|entry| !entry.revoked)
        .map(|entry| Ok(SignerHome::for_key(&entry.key)?))
        .collect()
}

#[cfg(feature = "grant-index")]
pub(crate) fn ready(store: GnapStore, width: usize) -> GnapStore {
    if width > 1 {
        store.with_ready_grants(lo_gnap_as::merge_client_registrations)
    } else {
        store
    }
}

#[cfg(feature = "grant-index")]
fn options(config: &Config) -> StoreOptions {
    StoreOptions {
        max_records: config.capacity.records,
    }
}

#[cfg(feature = "grant-index")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    authority: [u8; 32],
    slot: u16,
    owner: [u8; 32],
    protection: [u8; 32],
    endpoint: [u8; 32],
}
#[cfg(feature = "grant-index")]
impl Identity {
    fn check(
        &self,
        material: &Material,
        home: SignerHome,
        endpoint: &LedgerSettings,
    ) -> Result<()> {
        let hash: [u8; 32] = Sha256::digest(serde_json::to_vec(endpoint)?).into();
        if self.slot != home.slot() || self.authority != material.aid || self.endpoint != hash {
            return Err("browser signer home binding changed".into());
        }
        Ok(())
    }
}

#[cfg(feature = "grant-index")]
fn route(config: &Config, home: SignerHome) -> Result<(std::path::PathBuf, LedgerSettings)> {
    let base = config
        .capacity
        .homes
        .as_deref()
        .ok_or("missing browser home directory")?;
    private_directory(base)?;
    let root = base.join(format!("{:04}", home.slot()));
    private_directory(&root)?;
    let settings: LedgerSettings =
        serde_json::from_slice(&private_read(&root.join("endpoint.json"))?)?;
    if settings.stream != home.stream()
        || settings.credentials != root.join("credentials")
        || settings.brokers.iter().enumerate().any(|(i, a)| {
            a.ip().is_unspecified() || a.port() == 0 || settings.brokers[..i].contains(a)
        })
    {
        return Err("invalid browser signer home endpoint".into());
    }
    private_directory(&settings.credentials)?;
    Ok((root, settings))
}

/// The explicit operator command is the only formatting path. Keep a pending
/// identity on error. Recovery of an uncertain creation requires inspection.
#[cfg(feature = "grant-index")]
pub(super) async fn provision(config: &Config, material: &Material, slot: u16) -> Result<()> {
    let home = SignerHome::all()
        .find(|h| h.slot() == slot)
        .ok_or("invalid browser signer slot")?;
    let (root, settings) = route(config, home)?;
    let path = root.join("identity.json");
    if path.try_exists()? || root.join("index").try_exists()? {
        return Err("browser home must be new".into());
    }
    let identity = Identity {
        authority: material.aid,
        slot,
        owner: seed()?,
        protection: seed()?,
        endpoint: Sha256::digest(serde_json::to_vec(&settings)?).into(),
    };
    let pending = root.join("identity.pending");
    write_new(&pending, &Zeroizing::new(serde_json::to_vec(&identity)?))?;
    let dir = File::open(&root)?;
    dir.sync_all()?;
    let store = GnapStore::provision_ledger(
        &home.namespace(),
        settings,
        Arc::new(Aes256Gcm::new(identity.protection)?),
        Arc::new(SystemClock),
        options(config),
        Admission::default(),
        identity.owner,
    )
    .await?;
    store.close().await?;
    fs::rename(pending, path)?;
    dir.sync_all()?;
    Ok(())
}
