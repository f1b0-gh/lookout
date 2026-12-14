//! Live demo owners are separate from serialized source observations. No data
//! here grants permission; the original journal and request guards enclose use.
use super::{
    IcebergGraphObservation, IcebergServices, Observation, PolicyTarget, TableObservation,
};
use crate::iceberg_catalog::{CatalogConfiguration, CatalogReader, SnapshotObserver, SnapshotPin};
use lo_control::cas::Error;
use serde::Serialize;
use tokio::time::Instant;

/// Original service custody, observed graph and trusted catalog configuration.
/// Construction checks their routes; each use must freshly observe all of them.
#[derive(Clone)]
pub struct IcebergSource {
    pub(super) graph: IcebergGraphObservation,
    pub(super) services: IcebergServices,
    configuration: CatalogConfiguration,
}
impl IcebergSource {
    pub fn new(
        graph: IcebergGraphObservation,
        services: IcebergServices,
        configuration: CatalogConfiguration,
    ) -> Result<Self, Error> {
        if graph.endpoint != configuration.endpoint()
            || graph.endpoint != services.catalog_endpoint()
            || graph.storage != services.storage_endpoint()
        {
            return Err("Iceberg graph and original service routes differ".into());
        }
        Ok(Self {
            graph,
            services,
            configuration,
        })
    }
}

/// Native source observed through the restricted PostgreSQL transaction.
#[derive(Clone)]
pub enum Source {
    Table(Box<TableObservation>),
    Iceberg(Box<IcebergSource>),
}

/// Historical evidence only. Preserve the existing ordinary table document.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub(super) enum SourceEvidence {
    Table(Box<TableObservation>),
    Iceberg(Box<IcebergGraphObservation>),
}
impl Source {
    pub(super) fn origin(&self) -> &Observation {
        match self {
            Self::Table(table) => &table.origin,
            Self::Iceberg(source) => &source.graph.origin,
        }
    }
    pub(super) fn evidence(&self) -> SourceEvidence {
        match self {
            Self::Table(table) => SourceEvidence::Table(table.clone()),
            Self::Iceberg(source) => SourceEvidence::Iceberg(Box::new(source.graph.clone())),
        }
    }
    pub(super) fn services(&self) -> Option<&IcebergServices> {
        match self {
            Self::Table(_) => None,
            Self::Iceberg(source) => Some(&source.services),
        }
    }
    pub(super) fn graph(&self) -> Option<&IcebergGraphObservation> {
        match self {
            Self::Table(_) => None,
            Self::Iceberg(source) => Some(&source.graph),
        }
    }
    pub(super) fn table(&self) -> Option<&TableObservation> {
        match self {
            Self::Table(table) => Some(table),
            Self::Iceberg(_) => None,
        }
    }
    pub(super) fn verify_policy_target(&self, target: PolicyTarget) -> Result<(), Error> {
        match self {
            Self::Table(table) => Ok(table.verify_policy_target(target)?),
            Self::Iceberg(_) if target == PolicyTarget::IcebergCold => Ok(()),
            _ => Err("Native policy target differs from the retained source graph".into()),
        }
    }
}

pub(super) struct RuntimeSource {
    pub(super) source: Source,
    reader: Option<CatalogReader>,
    pub(super) pin: Option<SnapshotPin>,
    pub(super) schema: Option<crate::native_policy_schema::QualifiedSchema>,
}
impl RuntimeSource {
    /// Call on the owning worker/query runtime; do not transfer an HTTP pool.
    pub(super) fn connect(source: Source) -> Result<Self, Error> {
        let reader = match &source {
            Source::Table(_) => None,
            Source::Iceberg(source) => Some(source.configuration.connect()?),
        };
        Ok(Self {
            source,
            reader,
            pin: None,
            schema: None,
        })
    }
    pub(super) fn expected_filters(&self) -> &serde_json::Value {
        self.schema
            .as_ref()
            .and_then(|schema| schema.filters())
            .unwrap_or(&self.source.origin().additional_filters)
    }
    pub(super) async fn select_snapshot(
        &mut self,
        retained: Option<&SnapshotPin>,
        deadline: Instant,
    ) -> Result<Option<SnapshotObserver>, Error> {
        if self.pin.is_some() {
            return Err("Original query snapshot is already selected".into());
        }
        match (&self.source, &self.reader) {
            (Source::Table(_), None) if retained.is_none() => Ok(None),
            (Source::Iceberg(source), Some(reader)) => {
                let timing = crate::guard_metrics::Measurement::start("catalog_selection");
                let selected = match retained {
                    Some(pin) => source.graph.resume_snapshot(reader, pin, deadline).await,
                    None => source.graph.select_snapshot(reader, None, deadline).await,
                };
                timing.finish(selected.is_ok());
                let pin = selected?;
                let observer =
                    SnapshotObserver::connect(reader.configuration(), pin.clone(), deadline)?;
                self.pin = Some(pin);
                Ok(Some(observer))
            }
            _ => Err("Native source transport configuration is incomplete".into()),
        }
    }
    pub(super) async fn verify_catalog(&self, deadline: Instant) -> Result<(), Error> {
        match (&self.source, &self.reader) {
            (Source::Table(_), None) => Ok(()),
            (Source::Iceberg(source), Some(reader)) => {
                let current = reader.observe(deadline).await?;
                if current.identity() != &source.graph.catalog {
                    return Err(
                        "Original Iceberg catalog identity or interpretation changed".into(),
                    );
                }
                if let Some(pin) = &self.pin {
                    current.verify(pin)?;
                }
                Ok(())
            }
            _ => Err("Native source transport configuration is incomplete".into()),
        }
    }
}
