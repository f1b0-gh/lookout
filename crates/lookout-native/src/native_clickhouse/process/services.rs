//! Closed local-fixture service owners. Configuration specs cannot deserialize a
//! live owner: connect observes every actual process, then rechecks the group.
use super::{LocalDocker, ProcessEngine, ProcessIdentity, ProcessObserver};
use lo_control::cas::Error;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Rustfs,
    IceCatalog,
    StorageProxy,
}
impl Kind {
    fn process_engine(self) -> ProcessEngine {
        match self {
            Self::Rustfs => ProcessEngine::Rustfs,
            Self::IceCatalog => ProcessEngine::IceCatalog,
            Self::StorageProxy => ProcessEngine::StorageProxy,
        }
    }
    fn port(self) -> u16 {
        match self {
            Self::Rustfs => 9000,
            Self::IceCatalog => 5000,
            Self::StorageProxy => 8080,
        }
    }
}

/// Trusted host configuration only, never serialized authority.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub kind: Kind,
    pub container: String,
    pub address: IpAddr,
}

/// Historical identities only; no Deserialize or authority conversion.
#[derive(Clone, Serialize)]
pub struct ServiceIdentity {
    rustfs: ProcessIdentity,
    catalog: ProcessIdentity,
    proxy: ProcessIdentity,
}

#[derive(Clone)]
pub struct IcebergServices {
    storage: ProcessObserver,
    catalog: ProcessObserver,
    proxy: ProcessObserver,
    identity: ServiceIdentity,
    failed: Arc<AtomicBool>,
}
impl IcebergServices {
    pub fn validate_specifications(specs: &[ServiceSpec]) -> Result<(), Error> {
        let mut kinds = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        if specs.len() != 3 {
            return Err("Exactly three Iceberg host services required".into());
        }
        for spec in specs {
            let private =
                matches!(spec.address, IpAddr::V4(ip) if ip.is_private() || ip.is_loopback());
            if !private
                || !kinds.insert(spec.kind)
                || !names.insert(&spec.container)
                || !addresses.insert(spec.address)
            {
                return Err("Distinct closed Iceberg host service profile required".into());
            }
        }
        Ok(())
    }

    pub async fn connect(
        host: LocalDocker,
        mut specs: Vec<ServiceSpec>,
        deadline: Instant,
    ) -> Result<Self, Error> {
        Self::validate_specifications(&specs)?;
        specs.sort_by_key(|spec| spec.kind);
        let mut specs = specs.into_iter();
        let storage = specs.next().ok_or("Missing storage service")?;
        let catalog = specs.next().ok_or("Missing catalog service")?;
        let proxy = specs.next().ok_or("Missing proxy service")?;
        let bound = deadline.min(Instant::now() + Duration::from_secs(3));
        if Instant::now() >= bound {
            return Err("Iceberg service bootstrap expired".into());
        }
        let connect = |spec: ServiceSpec| {
            let host = host.clone();
            async move {
                ProcessObserver::connect(
                    host.clone(),
                    &spec.container,
                    spec.kind.process_engine(),
                    spec.address,
                )
                .await
            }
        };
        tokio::time::timeout_at(bound, async {
            let (storage, catalog, proxy) =
                tokio::try_join!(connect(storage), connect(catalog), connect(proxy))?;
            let upstream = Some(SocketAddr::new(
                storage.original.address,
                Kind::Rustfs.port(),
            ));
            if catalog
                .original
                .configuration
                .as_ref()
                .ok_or("Catalog configuration missing")?
                .upstream
                != upstream
                || proxy
                    .original
                    .configuration
                    .as_ref()
                    .ok_or("Proxy configuration missing")?
                    .upstream
                    != upstream
            {
                return Err::<_, Error>("Catalog and proxy must use the observed RustFS".into());
            }
            let identity = ServiceIdentity {
                rustfs: storage.original.clone(),
                catalog: catalog.original.clone(),
                proxy: proxy.original.clone(),
            };
            let owner = Self {
                storage,
                catalog,
                proxy,
                identity,
                failed: Arc::new(AtomicBool::new(false)),
            };
            owner.current(bound).await?;
            Ok(owner)
        })
        .await?
    }
    pub fn identity(&self) -> &ServiceIdentity {
        &self.identity
    }
    pub fn catalog_endpoint(&self) -> SocketAddr {
        SocketAddr::new(self.catalog.original.address, Kind::IceCatalog.port())
    }
    pub fn storage_endpoint(&self) -> SocketAddr {
        SocketAddr::new(self.proxy.original.address, Kind::StorageProxy.port())
    }
    /// Every read is fresh. Failure or cancellation closes this original group,
    /// including clones; identical later metadata cannot reopen it.
    pub fn current(
        &self,
        deadline: Instant,
    ) -> impl std::future::Future<Output = Result<(), Error>> + '_ {
        let attempt = super::Attempt {
            failed: self.failed.clone(),
            completed: false,
        };
        async move {
            if self.failed.load(Ordering::Acquire) {
                return Err("Iceberg host service group is closed".into());
            }
            let bound = deadline.min(Instant::now() + Duration::from_secs(3));
            let result = tokio::time::timeout_at(bound, async {
                tokio::try_join!(
                    self.storage.current(),
                    self.catalog.current(),
                    self.proxy.current()
                )?;
                Ok::<_, Error>(())
            })
            .await
            .map_err(Error::from)
            .and_then(|value| value);
            if result.is_err() || Instant::now() >= bound || self.failed.load(Ordering::Acquire) {
                #[cfg(test)]
                if std::env::var_os("SOC_AUTHORIZED_NATIVE_WORK").is_some() {
                    eprintln!(
                        "native service group refused: cause={:?}, expired={}, closed={}",
                        result.as_ref().err().map(|e| e.to_string()),
                        Instant::now() >= bound,
                        self.failed.load(Ordering::Acquire)
                    );
                }
                self.failed.store(true, Ordering::Release);
                return Err("Original Iceberg service observation failed or expired".into());
            }
            if result.is_ok() {
                attempt.complete();
            }
            result
        }
    }
}
