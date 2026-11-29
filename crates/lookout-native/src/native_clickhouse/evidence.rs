//! Native interpretation remains SOC-owned; LO consumes the resulting bound
//! target and original terminal digest through its existing journal contract.
use super::{
    AdoptionObservation, ExpectedAdoption, IcebergSource, Observation, ProcessIdentity,
    ProcessObserver, ServiceIdentity, TableObservation,
    source::{RuntimeSource, Source, SourceEvidence},
};
use crate::native_postgres;
use lo_control::{Operation, cas::Error};
use lo_pdp_sdk::{ExecutionTarget, TargetGeneration};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;

#[derive(Clone, Serialize)]
pub struct NativeEvidence {
    adoption: AdoptionObservation,
    table: SourceEvidence,
    process: ProcessIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    services: Option<ServiceIdentity>,
}
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn hex(bytes: &[u8]) -> String {
    digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
impl Observation {
    fn service_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        // Backend PID is deliberately excluded: a separately authenticated
        // metadata connection observes the same PostgreSQL service/role/route.
        let base = serde_json::to_vec(&(
            "soc-http-fdw-service-v1",
            self.postgres.incarnation(),
            self.postgres.reader_roles(),
            &self.route,
            &self.server_uuid,
            &self.hostname,
            &self.native_version,
            &self.native_user,
            &self.native_database,
            self.readonly,
            &self.additional_filters,
        ))?;
        match &self.wildcard {
            Some(profile) => serde_json::to_vec(&("lookout-wildcard-service-v1", base, profile)),
            None => Ok(base),
        }
    }
}
impl NativeEvidence {
    pub(super) fn admitted_hot_group(&self) -> Option<&'static str> {
        let adoption = self.adoption.expected().ok()?;
        if !matches!(self.table, SourceEvidence::Table(_)) {
            return None;
        }
        match adoption.select_filter {
            "(host_group = 'dmz') AND (tier = 'hot')" => Some("dmz"),
            "(host_group = 'data') AND (tier = 'hot')" => Some("data"),
            _ => None,
        }
    }

    pub(super) async fn refresh(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        source: &RuntimeSource,
        process: &ProcessObserver,
    ) -> Result<Self, Error> {
        observe_source(
            tx,
            pg,
            self.adoption.native(),
            &self.adoption.expected()?,
            source,
            process,
        )
        .await
    }
    pub fn terminal_digest(&self, operation: &Operation) -> Result<[u8; 32], Error> {
        if let Some(services) = &self.services {
            return Ok(digest(&serde_json::to_vec(&(
                "soc-http-fdw-iceberg-native-terminal-v1",
                operation.id(),
                self.adoption.terminal_bytes(operation)?,
                self.adoption.native().service_bytes()?,
                &self.process,
                services,
                self.profile_digest()?,
            ))?));
        }
        Ok(digest(&serde_json::to_vec(&(
            "soc-http-fdw-native-terminal-v1",
            operation.id(),
            self.adoption.terminal_bytes(operation)?,
            self.adoption.native().service_bytes()?,
            &self.process,
            self.profile_digest()?,
        ))?))
    }
    pub(super) fn profile_digest(&self) -> Result<[u8; 32], Error> {
        let bytes = match &self.table {
            SourceEvidence::Table(table) => serde_json::to_vec(&(
                "soc-http-fdw-mergetree-policy-v1",
                table.profile(),
                self.adoption.policy_bytes()?,
            ))?,
            SourceEvidence::Iceberg(graph) => serde_json::to_vec(&(
                "soc-http-fdw-iceberg-policy-v1",
                graph.digest()?,
                self.adoption.policy_bytes()?,
            ))?,
        };
        Ok(digest(&bytes))
    }
    pub(super) fn target(&self, operation: &Operation) -> Result<ExecutionTarget, Error> {
        let native = self.adoption.native();
        let observed = |source: &str, bytes: Vec<u8>| TargetGeneration::Observed {
            source: source.to_owned(),
            value: hex(&bytes),
        };
        Ok(ExecutionTarget {
            endpoint: operation.target().to_owned(),
            controller_generation: operation.generation(),
            native_incarnation: if let Some(services) = &self.services {
                observed(
                    "clickhouse:host-process-iceberg-http-fdw-v1",
                    serde_json::to_vec(&(native.service_bytes()?, &self.process, services))?,
                )
            } else {
                observed(
                    "clickhouse:host-process-http-fdw-v1",
                    serde_json::to_vec(&(native.service_bytes()?, &self.process))?,
                )
            },
            account_mapping: observed(
                "clickhouse:fdw-account-v1",
                serde_json::to_vec(&(
                    native.postgres.reader_roles(),
                    &native.route,
                    &native.native_user,
                ))?,
            ),
            semantic_profile: observed(
                if self.services.is_some() {
                    "clickhouse:iceberg-cold-policy-v1"
                } else {
                    "clickhouse:mergetree-single-policy-v1"
                },
                self.profile_digest()?.to_vec(),
            ),
        })
    }
}

/// Call under original authority. Physical process, route, table and policy are
/// read and rechecked; external administrators still require host mediation.
pub async fn observe_evidence(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
    table: &TableObservation,
    process: &ProcessObserver,
) -> Result<NativeEvidence, Error> {
    let source = RuntimeSource::connect(Source::Table(Box::new(table.clone())))?;
    observe_source(tx, pg, original, expected, &source, process).await
}

/// Cold counterpart; historical result only, with fresh original service and
/// native/catalog observations. The managed journal separately authorizes use.
pub async fn observe_iceberg_evidence(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    expected: &ExpectedAdoption<'_>,
    source: &IcebergSource,
    process: &ProcessObserver,
) -> Result<NativeEvidence, Error> {
    let runtime = RuntimeSource::connect(Source::Iceberg(Box::new(source.clone())))?;
    observe_source(tx, pg, runtime.source.origin(), expected, &runtime, process).await
}

pub(super) async fn observe_source(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    original: &Observation,
    expected: &ExpectedAdoption<'_>,
    source: &RuntimeSource,
    process: &ProcessObserver,
) -> Result<NativeEvidence, Error> {
    let deadline =
        tokio::time::Instant::now() + crate::observation_timeout(std::time::Duration::from_secs(3));
    tokio::time::timeout_at(deadline, async {
        #[cfg(test)]
        let mut trace = super::diagnostics::Trace::new("source-observation");
        #[cfg(test)]
        let mut profile = Profile::new();
        let services_current = || async {
            if let Some(services) = source.source.services() {
                services.current(deadline).await?;
            }
            Ok::<_, Error>(())
        };
        #[cfg(test)]
        trace.stage("preflight");
        // These are independent source prerequisites. All must complete and
        // validate before the first native query; no observation is reused.
        // join! avoids dropping an unrelated healthy observer on a local refusal.
        let (before, services, route) = tokio::join!(
            process.current(),
            services_current(),
            super::bundle::preflight(tx, pg, original, expected, source),
        );
        let before = before?;
        services?;
        let route = route?;
        #[cfg(test)]
        profile.mark("preflight");
        if !process.matches(original)
            || source.source.origin().service_bytes()? != original.service_bytes()?
        {
            return Err::<_, Error>(
                "FDW observation is not the host-observed native process endpoint".into(),
            );
        }
        #[cfg(test)]
        trace.stage("metadata-bundle");
        let adoption =
            super::bundle::read(tx, pg, original, expected, source, &route, deadline).await?;
        #[cfg(test)]
        profile.mark("native_pair");
        #[cfg(test)]
        trace.stage("postflight");
        // All closing checks start after the second native snapshot. The
        // original outer deadline encloses both groups and the sequential pair.
        let (after, services, closing) = tokio::join!(
            process.current(),
            services_current(),
            super::bundle::postflight(tx, pg, &route, source, deadline),
        );
        let after = after?;
        services?;
        closing?;
        if before != after {
            return Err("Native process changed during evidence observation".into());
        }
        // A future can become Ready after a synchronous caller has consumed
        // the remaining budget. Keep the original deadline strict at handoff.
        if tokio::time::Instant::now() >= deadline {
            return Err("Native source observation expired before evidence handoff".into());
        }
        #[cfg(test)]
        {
            profile.mark("postflight");
            profile.emit();
        }
        #[cfg(test)]
        trace.complete();
        Ok(NativeEvidence {
            adoption,
            table: source.source.evidence(),
            process: before,
            services: source
                .source
                .services()
                .map(|services| services.identity().clone()),
        })
    })
    .await?
}

// Diagnostic measurements only: every production observation still runs.
#[cfg(test)]
struct Profile {
    last: std::time::Instant,
    steps: Vec<(&'static str, u128)>,
}
#[cfg(test)]
impl Profile {
    fn new() -> Self {
        Self {
            last: std::time::Instant::now(),
            steps: Vec::new(),
        }
    }
    fn mark(&mut self, label: &'static str) {
        let now = std::time::Instant::now();
        self.steps
            .push((label, now.duration_since(self.last).as_micros()));
        self.last = now;
    }
    fn emit(self) {
        if std::env::var_os("SOC_AUTHORIZED_NATIVE_WORK").is_some() {
            eprintln!(
                "native observation steps: {}",
                serde_json::to_string(&self.steps).unwrap()
            );
        }
    }
}
