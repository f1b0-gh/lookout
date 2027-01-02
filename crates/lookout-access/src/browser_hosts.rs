//! The global map is only used to select a host. Existing leases hold their
//! own retirement fence. Key turnover must acquire it before acknowledging.
use super::{Config, Error, GrantLimits, Host, Owners, Result};
use lo_gnap_core::Principal;
use lookout_auth::Session;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock},
};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct BrowserHosts(Directory);
#[derive(Clone)]
enum Directory {
    Single(Arc<Host>),
    Assigned(Arc<Assigned>),
}
struct Assigned {
    config: Config,
    issuer: String,
    openings: Arc<Semaphore>,
    limits: GrantLimits,
    state: RwLock<State>,
}
#[derive(Default)]
struct State {
    hosts: BTreeMap<String, Arc<Host>>,
    proof_seconds: Option<u64>,
    keys: BTreeSet<[u8; 32]>,
    gates: BTreeMap<usize, Arc<super::batch::Gate>>,
}
impl From<Arc<Host>> for BrowserHosts {
    fn from(host: Arc<Host>) -> Self {
        Self(Directory::Single(host))
    }
}

impl BrowserHosts {
    pub fn assigned(
        config: Config,
        issuer: String,
        users: BTreeMap<String, Owners>,
    ) -> Result<Self> {
        let limits = GrantLimits::new(super::MAX_OPENINGS, 1, None, None)?;
        let registry = Self::empty(config, issuer, limits)?;
        registry.update(users, None)?;
        Ok(registry)
    }
    pub async fn configured(
        config: Config,
        issuer: String,
        users: BTreeMap<String, Owners>,
        openings: usize,
        width: usize,
    ) -> Result<Self> {
        let limits = GrantLimits::new(openings, width, None, None)?;
        Self::with_limits(config, issuer, users, limits).await
    }

    pub async fn with_limits(
        config: Config,
        issuer: String,
        users: BTreeMap<String, Owners>,
        limits: GrantLimits,
    ) -> Result<Self> {
        let registry = Self::empty(config, issuer, limits)?;
        registry.prepare_stores(&users).await?;
        registry.update(users, None)?;
        Ok(registry)
    }
    fn empty(config: Config, issuer: String, limits: GrantLimits) -> Result<Self> {
        if issuer.is_empty() {
            return Err(Error::Invalid);
        }
        let registry = Self(Directory::Assigned(Arc::new(Assigned {
            config,
            issuer,
            openings: Arc::new(Semaphore::new(limits.openings)),
            limits,
            state: RwLock::new(State::default()),
        })));
        Ok(registry)
    }

    /// Called once per newly opened store before exposing its first hosts.
    /// Missing preparation only disables grouping. No queue-size hint grants
    /// authority or replaces the actual parent comparison.
    pub async fn prepare_stores(&self, users: &BTreeMap<String, Owners>) -> Result<()> {
        #[cfg(not(feature = "grant-index"))]
        let _ = users;
        #[cfg(feature = "grant-index")]
        if let Directory::Assigned(directory) = &self.0
            && directory.limits.width > 1
        {
            let Assigned { limits, state, .. } = directory.as_ref();
            let mut seen = BTreeSet::new();
            for owners in users.values() {
                let id = Arc::as_ptr(&owners.replay).addr();
                // A provisioned group never allocates a dynamic client.
                if owners.server.has_provisioned_appkeys()
                    || !seen.insert(id)
                    || state
                        .read()
                        .map_err(|_| Error::Unavailable)?
                        .gates
                        .contains_key(&id)
                {
                    continue;
                }
                // Mirror the pinned authorization server's origin-scoped
                // name. Read once before service, never in the grant path.
                let origin = owners.server.origin();
                let checkpoint = format!("clients-{:x}", Sha256::digest(origin.as_bytes()));
                let size = owners
                    .replay
                    .load_checkpoint(&checkpoint)
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .map_or(0, |(_, bytes)| bytes.len());
                let gate = super::batch::Gate::sized(*limits, size);
                state
                    .write()
                    .map_err(|_| Error::Unavailable)?
                    .gates
                    .entry(id)
                    .or_insert_with(|| Arc::new(gate));
            }
        }
        Ok(())
    }

    /// Only the sole operator may supply new or rotated keys. Reuse unchanged hosts
    /// so adding one analyst does not invalidate another analyst's grant.
    pub fn update(&self, users: BTreeMap<String, Owners>, retire: Option<&str>) -> Result<()> {
        let Directory::Assigned(directory) = &self.0 else {
            return Err(Error::Invalid);
        };
        let Assigned {
            config,
            issuer,
            openings,
            limits,
            state,
        } = directory.as_ref();
        if users.len() > super::MAX_BROWSER_SIGNERS {
            return Err(Error::Invalid);
        }
        // Operator updates are serialized with each other. Read-side selection
        // does no crypto and never visits the other assignments.
        let mut state = state.write().map_err(|_| Error::Unavailable)?;
        if let Some(subject) = retire
            && (users.contains_key(subject) || !state.hosts.contains_key(subject))
        {
            return Err(Error::Invalid);
        }
        let additions = users
            .keys()
            .filter(|name| !state.hosts.contains_key(*name))
            .count();
        if state.hosts.len() + additions
            > super::MAX_BROWSER_SIGNERS + usize::from(retire.is_some())
        {
            return Err(Error::Invalid);
        }
        let mut changed = BTreeMap::new();
        let mut keys = BTreeSet::<[u8; 32]>::new();
        let mut gates = BTreeMap::new();
        for (subject, owners) in users {
            let key = Sha256::digest(owners.signer.binding().public_key()).into();
            if subject.is_empty() || !keys.insert(key) {
                return Err(Error::Invalid);
            }
            if let Some(old) = state.hosts.get(&subject)
                && old.owners.signer.key_id() == owners.signer.key_id()
                && Arc::ptr_eq(&owners.replay, &old.owners.replay)
            {
                continue;
            }
            if state.keys.contains(&key) {
                return Err(Error::Invalid);
            }
            let principal = Principal {
                issuer: issuer.clone(),
                subject: subject.clone(),
            };
            let id = Arc::as_ptr(&owners.replay).addr();
            let gate = gates
                .entry(id)
                .or_insert_with(|| {
                    state
                        .gates
                        .get(&id)
                        .cloned()
                        .unwrap_or_else(|| Arc::new(super::batch::Gate::new(*limits)))
                })
                .clone();
            let host = Host::build(
                config.clone(),
                owners,
                Some(principal),
                openings.clone(),
                gate,
            )?;
            if let Some(seconds) = state.proof_seconds {
                host.enable_hunts(seconds)?;
            }
            changed.insert(subject, host);
        }
        for name in changed.keys().map(String::as_str).chain(retire) {
            if let Some(old) = state.hosts.remove(name) {
                *old.active.write().map_err(|_| Error::Unavailable)? = false;
                let key: [u8; 32] = Sha256::digest(old.owners.signer.binding().public_key()).into();
                state.keys.remove(&key);
            }
        }
        state.hosts.extend(changed);
        state.keys.extend(keys);
        state.gates.extend(gates);
        Ok(())
    }

    pub fn for_session(&self, session: &Session) -> Result<Arc<Host>> {
        let principal = session.identity().principal();
        match &self.0 {
            Directory::Single(host) => Ok(host.clone()),
            Directory::Assigned(directory) if directory.issuer == principal.issuer => directory
                .state
                .read()
                .map_err(|_| Error::Unavailable)?
                .hosts
                .get(&principal.subject)
                .cloned()
                .ok_or(Error::Denied),
            Directory::Assigned(_) => Err(Error::Denied),
        }
    }

    pub fn enable_hunts(&self, seconds: u64) -> Result<()> {
        if !(1..=120).contains(&seconds) {
            return Err(Error::Invalid);
        }
        match &self.0 {
            Directory::Single(host) => host.enable_hunts(seconds),
            Directory::Assigned(directory) => {
                let mut current = directory.state.write().map_err(|_| Error::Unavailable)?;
                for host in current.hosts.values() {
                    host.enable_hunts(seconds)?;
                }
                current.proof_seconds = Some(seconds);
                Ok(())
            }
        }
    }
}
