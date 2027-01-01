//! A host belongs to a verified OIDC principal for its entire lifetime.
//! Selection never takes a key identifier or account name from the request.
use super::{Config, Error, Host, Owners, Result};
use lo_gnap_core::Principal;
use lookout_auth::Session;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::sync::Semaphore;

pub struct BrowserHosts(Directory);

enum Directory {
    Single(Arc<Host>),
    Assigned {
        issuer: String,
        hosts: BTreeMap<String, Arc<Host>>,
    },
}

impl From<Arc<Host>> for BrowserHosts {
    fn from(host: Arc<Host>) -> Self {
        Self(Directory::Single(host))
    }
}

impl BrowserHosts {
    /// All signers use the same host-wide bound on grant preparation.
    pub fn assigned(
        config: Config,
        issuer: String,
        users: BTreeMap<String, Owners>,
    ) -> Result<Self> {
        if issuer.is_empty() || users.len() > super::MAX_BROWSER_SIGNERS {
            return Err(Error::Invalid);
        }
        let openings = Arc::new(Semaphore::new(super::MAX_OPENINGS));
        let mut keys = BTreeSet::new();
        let mut hosts = BTreeMap::new();
        for (subject, owners) in users {
            if subject.is_empty() || !keys.insert(owners.signer.binding().public_key().to_vec()) {
                return Err(Error::Invalid);
            }
            let principal = Principal {
                issuer: issuer.clone(),
                subject: subject.clone(),
            };
            let host = Host::build(config.clone(), owners, Some(principal), openings.clone())?;
            hosts.insert(subject, host);
        }
        Ok(Self(Directory::Assigned { issuer, hosts }))
    }

    pub fn for_session(&self, session: &Session) -> Result<&Arc<Host>> {
        let principal = session.identity().principal();
        match &self.0 {
            Directory::Single(host) => Ok(host),
            Directory::Assigned { issuer, hosts } if *issuer == principal.issuer => {
                hosts.get(&principal.subject).ok_or(Error::Denied)
            }
            Directory::Assigned { .. } => Err(Error::Denied),
        }
    }

    pub fn enable_hunts(&self, proof_seconds: u64) -> Result<()> {
        match &self.0 {
            Directory::Single(host) => host.enable_hunts(proof_seconds),
            Directory::Assigned { hosts, .. } => hosts
                .values()
                .try_for_each(|h| h.enable_hunts(proof_seconds)),
        }
    }
}
