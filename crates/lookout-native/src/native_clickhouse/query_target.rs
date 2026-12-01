//! SOC request-transaction binding, separate from live LO read authority.
use super::source::{RuntimeSource, Source};
use super::{NativeEvidence, ProcessObserver};
use crate::{iceberg_catalog::SnapshotObserver, native_postgres};
use lo_control::{Operation, cas::Error, journal::AuthorityEvidence};
use lo_pdp_sdk::{ExecutionTarget, TargetGeneration};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_postgres::{Transaction, types::Type};

/// A remote member may never silently take the legacy unbound fixture path.
/// Missing host binding, an ordinary PG relation, and unmatched enrollment all
/// refuse. With no remote member/binding the caller can qualify its PG profile.
pub async fn prepare_query_target(
    tx: &Transaction<'_>,
    pg: &native_postgres::Observation,
    authority: &AuthorityEvidence,
    binding: Option<&QueryTarget>,
    foreign: bool,
    retained: Option<&crate::iceberg_catalog::SnapshotPin>,
    deadline: Instant,
) -> Result<Option<PreparedQueryTarget>, Error> {
    let evidence: Value = serde_json::from_slice(&authority.document()?)?;
    let members = evidence["participants"]
        .as_array()
        .ok_or("Query binding requires an enrolled cohort")?;
    let mut remote = false;
    for member in members {
        let target: ExecutionTarget = serde_json::from_value(member["state"]["target"].clone())?;
        remote |= matches!(&target.native_incarnation, TargetGeneration::Observed { source, .. } if source.starts_with("clickhouse:"));
    }
    if !remote && binding.is_none() {
        if retained.is_some() {
            return Err("Retained Iceberg navigation requires its original remote source".into());
        }
        return Ok(None);
    }
    if !foreign || !remote {
        return Err("Native remote binding requires its enrolled foreign-table route".into());
    }
    Ok(Some(
        binding
            .ok_or("Enrolled remote source lacks a trusted query-target binding")?
            .prepare(tx, pg, authority, retained, deadline)
            .await?,
    ))
}

/// Constructed only by a participant with matching original journal/native
/// evidence. Historical descriptor; each use must run under current read guards.
/// Cold enrollment alone does not qualify a request. prepare installs and checks
/// a private request pin; the legacy verify method still refuses cold sources.
#[derive(Clone)]
pub struct QueryTarget {
    original: NativeEvidence,
    source: Source,
    process: ProcessObserver,
    operation: Operation,
    target: ExecutionTarget,
    terminal: [u8; 32],
}
impl QueryTarget {
    pub(super) fn new(
        original: NativeEvidence,
        source: Source,
        process: ProcessObserver,
        operation: Operation,
    ) -> Result<Self, Error> {
        let target = original.target(&operation)?;
        let terminal = original.terminal_digest(&operation)?;
        Ok(Self {
            original,
            source,
            process,
            operation,
            target,
            terminal,
        })
    }

    /// Verify the actual restricted query transaction against the enrolled
    /// participant, including its PostgreSQL service, FDW mapping, native table,
    /// policy and physical process. The caller must check live authority around
    /// polling this work; an AuthorityEvidence document is historical linkage.
    pub async fn verify(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        authority: &AuthorityEvidence,
    ) -> Result<Value, Error> {
        if self.source.graph().is_some() {
            return Err(
                "Iceberg request requires an installed and verified private snapshot pin".into(),
            );
        }
        let descriptor = self.descriptor(authority)?;
        let source = RuntimeSource::connect(self.source.clone())?;
        self.verify_source(tx, pg, &source).await?;
        Ok(descriptor)
    }

    fn descriptor(&self, authority: &AuthorityEvidence) -> Result<Value, Error> {
        let evidence: Value = serde_json::from_slice(&authority.document()?)?;
        let members = evidence["participants"]
            .as_array()
            .ok_or("Query binding requires an enrolled cohort")?;
        let mut participant = None;
        for member in members {
            let target: ExecutionTarget =
                serde_json::from_value(member["state"]["target"].clone())?;
            if !matches!(&target.native_incarnation, TargetGeneration::Observed { source, .. } if source.starts_with("clickhouse:"))
            {
                continue;
            }
            if participant.is_some() || target != self.target {
                return Err("Ambiguous or different enrolled native query target".into());
            }
            participant = Some(
                member["required"]["id"]
                    .as_str()
                    .ok_or("Native participant ID missing")?,
            );
        }
        let id = participant.ok_or("Retained native query target is not enrolled")?;
        Ok(
            json!({"version":1,"participant":id,"target":self.target,"schema":"logs","table":"events_ice_v"}),
        )
    }

    async fn verify_source(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        source: &RuntimeSource,
    ) -> Result<(), Error> {
        let actual = self.original.refresh(tx, pg, source, &self.process).await?;
        if actual.target(&self.operation)? != self.target
            || actual.terminal_digest(&self.operation)? != self.terminal
        {
            return Err("Query connection differs from original native adoption".into());
        }
        Ok(())
    }

    /// Select and install a private snapshot before planning. Only the trusted
    /// catalog contributes the integer setting; analyst SQL cannot choose it.
    /// The caller must install the returned observer in its original QueryLease
    /// and use QueryProof for this fixed observation; later work retains LO guards.
    pub(super) async fn prepare(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        authority: &AuthorityEvidence,
        retained: Option<&crate::iceberg_catalog::SnapshotPin>,
        deadline: Instant,
    ) -> Result<PreparedQueryTarget, Error> {
        tokio::time::timeout_at(deadline, async {
            #[cfg(test)]
            let mut trace = super::diagnostics::Trace::new("query-prepare");
            let descriptor = self.descriptor(authority)?;
            let mut source = RuntimeSource::connect(self.source.clone())?;
            #[cfg(test)]
            trace.stage("snapshot-selection");
            let snapshot = source.select_snapshot(retained, deadline).await?;
            let prepared = PreparedQueryTarget { original:self.clone(), source, snapshot, descriptor, postgres:pg.clone(), deadline };
            if let Some(snapshot) = &prepared.snapshot {
                #[cfg(test)]
                trace.stage("snapshot-setting");
                let setting = format!("iceberg_snapshot_id {}", snapshot.pin().snapshot_id());
                tx.query_typed_one(
                    "SELECT pg_catalog.set_config('pg_clickhouse.session_settings',pg_catalog.concat_ws(', ',NULLIF(pg_catalog.current_setting('pg_clickhouse.session_settings',true),''),$1::text),true)",
                    &[(&setting, Type::TEXT)],
                ).await?;
            }
            #[cfg(test)]
            trace.stage("query-verification");
            prepared.verify(tx, pg).await?;
            #[cfg(test)]
            trace.complete();
            Ok(prepared)
        }).await?
    }
}

/// Request-local prepared connection. Its descriptor is historical; this object
/// cannot authorize SQL or replace the original request's independently held LO
/// authority. The catalog runtime stays on the request's owning async runtime.
pub struct PreparedQueryTarget {
    original: QueryTarget,
    source: RuntimeSource,
    snapshot: Option<SnapshotObserver>,
    descriptor: Value,
    postgres: native_postgres::Observation,
    deadline: Instant,
}
impl PreparedQueryTarget {
    /// The host can compare a source-scoped hunt to the single exact current
    /// native row policy after the normal target qualification and verification.
    pub fn hunt_table_identity(&self) -> Option<(&str, &str)> {
        match &self.source.source {
            Source::Table(table) if table.origin.wildcard.is_none() => {
                Some((&table.origin.server_uuid, table.profile().0))
            }
            _ => None,
        }
    }
    pub fn admitted_hot_group(&self) -> Option<&'static str> {
        self.original.original.admitted_hot_group()
    }
    pub fn wildcard_scan_rows(&self) -> Option<u64> {
        self.source
            .source
            .origin()
            .wildcard
            .as_ref()
            .map(crate::native_wildcard::Profile::scan_rows)
    }

    pub async fn qualify_schema(
        &mut self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        columns: &std::collections::BTreeMap<String, bool>,
    ) -> Result<Value, Error> {
        self.qualify_schema_with_nullable(tx, pg, columns, &[])
            .await
    }

    pub async fn qualify_schema_with_nullable(
        &mut self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
        columns: &std::collections::BTreeMap<String, bool>,
        nullable_only: &[&str],
    ) -> Result<Value, Error> {
        if nullable_only
            .iter()
            .any(|name| columns.get(*name) != Some(&false))
            || (!nullable_only.is_empty() && self.hunt_table_identity().is_none())
        {
            return Err("Nullable hunt fields require the enrolled pg_clickhouse table".into());
        }
        if self.source.schema.is_some() {
            return Err("Original query schema is already qualified".into());
        }
        if pg != &self.postgres {
            return Err("Original prepared query connection changed".into());
        }
        pg.verify_current(tx).await?;
        let schema = if let Some(profile) = &self.source.source.origin().wildcard {
            profile.qualify(columns)?;
            crate::native_policy_schema::QualifiedSchema {
                evidence: json!({
                    "source":"native wildcard metadata through the original data bearer mapping",
                    "principal":pg.request_role(),"required_columns":columns,
                    "profile":profile,"execution_setting":"additional_table_filters",
                    "execution_filters":profile.filters(),"setting_verified_before_admission":true,
                    "boundary":"Fixed native user type guards execute in the actual scan; original source authority remains independently required"
                }),
            }
        } else {
            crate::native_policy_schema::qualify_contract(
                tx,
                pg.request_role(),
                columns,
                true,
                false,
                nullable_only,
            )
            .await?
        };
        let evidence = schema.evidence().clone();
        self.source.schema = Some(schema);
        self.verify(tx, pg).await?;
        Ok(evidence)
    }
    /// Read the single admitted table under this request's qualified native
    /// schema, route and current role. No caller-supplied SQL reaches the FDW.
    pub async fn hunt_rank_content(
        &self,
        tx: &Transaction<'_>,
        fields: &[String],
        capture: bool,
        scope: &[u8; 32],
    ) -> Result<Option<super::HuntRankSnapshot>, Error> {
        let Some(shape) = super::rank::projection(fields) else {
            return Ok(None);
        };
        let Some(group) = self.admitted_hot_group() else {
            return Ok(None);
        };
        if self.hunt_table_identity().is_none() || self.source.schema.is_none() {
            return Ok(None);
        }
        super::rank::observe(
            tx,
            self.source.source.origin(),
            group,
            shape,
            capture,
            scope,
        )
        .await
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    pub fn binding(&self) -> &Value {
        &self.descriptor
    }
    pub fn snapshot(&self) -> Option<SnapshotObserver> {
        self.snapshot.clone()
    }
    pub async fn verify(
        &self,
        tx: &Transaction<'_>,
        pg: &native_postgres::Observation,
    ) -> Result<(), Error> {
        let result = tokio::time::timeout_at(self.deadline, async {
            if pg != &self.postgres {
                return Err("Original prepared query connection changed".into());
            }
            if let Some(snapshot) = &self.snapshot {
                snapshot.current(self.deadline)?;
            }
            self.original.verify_source(tx, pg, &self.source).await?;
            if Instant::now() >= self.deadline {
                return Err("Prepared query verification expired".into());
            }
            Ok(())
        })
        .await
        .map_err(|error| -> Error { error.into() })
        .and_then(|result| result);
        if result.is_err()
            && let Some(snapshot) = &self.snapshot
        {
            snapshot.close();
        }
        result
    }
}
