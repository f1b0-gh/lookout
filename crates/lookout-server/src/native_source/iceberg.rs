//! Operator-provisioned process custody for the supported catalog and storage graph.
use super::{PinnedFile, ch, directory, native_postgres};
use lo_control::cas::Error;
use lookout_native::iceberg_catalog::CatalogConfiguration;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    service_root: PathBuf,
    services: [ch::ServiceSpec; 3],
    catalog_bearer: PinnedFile,
}

impl Config {
    pub(super) fn validate(&self) -> Result<(), Error> {
        if !self.service_root.is_absolute() || !self.catalog_bearer.path.is_absolute() {
            return Err("Iceberg custody requires absolute operator paths".into());
        }
        ch::IcebergServices::validate_specifications(&self.services)
    }

    pub(super) fn in_run(&self, run: &Path) -> bool {
        self.service_root.starts_with(run) && self.catalog_bearer.path.starts_with(run)
    }

    pub(super) async fn connect(
        &self,
        docker: ch::LocalDocker,
    ) -> Result<(ch::LocalDocker, Custody), Error> {
        let root = self.service_root.clone();
        let credential = self.catalog_bearer.clone();
        let (host, bytes) = tokio::task::spawn_blocking(move || {
            directory(&root)?;
            Ok::<_, Error>((docker.with_service_root(root)?, credential.read(4098)?))
        })
        .await??;
        let services =
            ch::IcebergServices::connect(host.clone(), self.services.to_vec(), deadline()).await?;
        let bearer = std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']);
        let catalog = CatalogConfiguration::local_fixture(services.catalog_endpoint(), bearer)?;
        Ok((host, Custody { services, catalog }))
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(3)
}

pub(super) struct Custody {
    services: ch::IcebergServices,
    catalog: CatalogConfiguration,
}
impl Custody {
    pub(super) async fn observe(
        self,
        tx: &tokio_postgres::Transaction<'_>,
        postgres: &native_postgres::Observation,
        remote: &ch::Observation,
    ) -> Result<ch::IcebergSource, Error> {
        let reader = self.catalog.connect()?;
        let graph = ch::observe_iceberg_graph(
            tx,
            postgres,
            remote,
            &reader,
            self.services.storage_endpoint(),
            deadline(),
        )
        .await?;
        ch::IcebergSource::new(graph, self.services, self.catalog)
    }
}
