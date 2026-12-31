//! Authenticated, bounded PostgreSQL-extension execution. No raw database client
//! or internal metadata callback is exposed to application callers.
mod catalogue;
mod diagnostics;
pub use catalogue::{Catalogue, CatalogueColumn};
pub use lookout_native::native_clickhouse::HuntRankSnapshot;
mod retention;
mod socket;
use chrono::{DateTime, Utc};
pub use diagnostics::ExecutionFailure;
use lo_pdp_sdk::CompilerMapping;
use lookout_access::EnrolledLease;
use lookout_native::{
    native_clickhouse::{PreparedQueryTarget, QueryTarget},
    native_postgres,
};
use lookout_policy_fields::FieldDefinition;
use lookout_policy_sql::managed::ManagedSqlPolicy;
use lookout_query::managed_policy::ManagedQueryPolicy;
use lookout_sql::{ColumnAccess, Engine, Scope};
pub use retention::{CaseDatabase, Retained};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::SystemTime,
};
use tokio::{net::TcpStream, task::JoinHandle};
use tokio_postgres::{
    Client, Transaction,
    types::{ToSql, Type},
};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

// The SQL compiler admits at most 201 rows. Reserve the last slot as lookahead,
// so an exact 200-row answer can be distinguished from a partial result.
const RESULT_ROWS: usize = 200;
fn limit_result<T>(
    records: &[T],
    decode: impl Fn(&T) -> Result<Value>,
) -> Result<(Vec<Value>, bool)> {
    if records.len() > RESULT_ROWS + 1 {
        return Err("Query exceeded its admitted result limit".into());
    }
    let mut rows = records.iter().map(decode).collect::<Result<Vec<_>>>()?;
    if serde_json::to_vec(&rows)?.len() > 2 * 1024 * 1024 {
        return Err("Query result exceeds retention budget".into());
    }
    rows.truncate(RESULT_ROWS);
    Ok((rows, records.len() > RESULT_ROWS))
}

#[derive(Clone, Copy, Default)]
pub struct HuntProjection<'a> {
    pub fields: &'a [String],
    pub destination_ip_filter: bool,
}

impl HuntProjection<'_> {
    fn native_select_list(self) -> Result<String> {
        let mut columns = std::collections::BTreeSet::from(["id", "ts", "host_group", "tier"]);
        for field in self.fields {
            match field.as_str() {
                "dst_ip" if self.destination_ip_filter => (),
                "id" | "ts" | "host_group" | "tier" | "owner" | "src_ip" | "message"
                | "host_id" | "host_name" => (),
                _ => return Err("Unsupported native hunt column".into()),
            }
            columns.insert(field);
        }
        Ok(columns.into_iter().collect::<Vec<_>>().join(", "))
    }

    fn nullable_fields(self) -> impl Iterator<Item = &'static str> {
        ["dst_ip", "host_id", "host_name"]
            .into_iter()
            .filter(move |name| {
                (*name != "dst_ip" || self.destination_ip_filter)
                    && self.fields.iter().any(|field| field == name)
            })
    }
}

pub struct Executor {
    config: tokio_postgres::Config,
    address: SocketAddr,
    role: String,
    target: QueryTarget,
    mapping: CompilerMapping,
    fields: FieldDefinition,
}
/// Backend-private result and provenance. This record contains protected policy
/// inputs. Public delivery needs the same lease and an appropriate projection;
/// retaining it does not grant another analyst access under a later policy.
pub struct Completed {
    rows: Vec<Value>,
    receipt: Value,
    lease: Arc<EnrolledLease>,
}
impl Completed {
    /// Trusted host attribution resolved under this request's actor/team. This
    /// is not deserialized from the request and conveys no additional authority.
    pub fn attribute(mut self, origin: QueryOrigin) -> Self {
        self.receipt["origin"] = origin.0;
        self
    }
    /// Protected backend inspection. Public output still needs this request's
    /// original authority; this accessor does not authorize another consumer.
    pub fn rows(&self) -> &[Value] {
        &self.rows
    }
    /// Protected provenance, including policy inputs; never a public response.
    pub fn receipt(&self) -> &Value {
        &self.receipt
    }
}
/// Only the service resolves these references. Browser IDs are hints, never
/// evidence that a model or a saved search produced the submitted SQL.
pub struct QueryOrigin(Value);
impl QueryOrigin {
    pub fn manual(unavailable_reference: bool) -> Self {
        Self(json!({"kind":"manual", "reference_unavailable":unavailable_reference}))
    }
    pub fn saved_search(search: &lookout_store::saved_search::SavedSearch) -> Self {
        Self(
            json!({"kind":"saved_search", "id":search.id, "revision":search.revision,
            "sql_sha256":format!("{:x}", Sha256::digest(search.sql.as_bytes()))}),
        )
    }
    pub fn generated(verified_metadata: Value) -> Self {
        Self(json!({"kind":"generation", "verified":verified_metadata}))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub operation_id: Option<String>,
    pub proposal_id: Option<String>,
    pub search_id: Option<String>,
    pub search_revision: Option<i64>,
    pub sql: String,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}
impl Input {
    pub fn parse(body: &[u8]) -> Result<Self> {
        if body.len() > 65536 {
            return Err("Query request exceeds its input limit".into());
        }
        let input: Self = serde_json::from_slice(body)?;
        if input
            .operation_id
            .as_ref()
            .is_some_and(|id| !lookout_store::canonical_id(id))
            || input
                .proposal_id
                .as_deref()
                .is_some_and(|id| !lookout_store::canonical_id(id))
            || input
                .search_id
                .as_deref()
                .is_some_and(|id| !lookout_store::canonical_id(id))
            || input.search_id.is_some() != input.search_revision.is_some()
            || input.search_revision.is_some_and(|revision| revision <= 0)
            || input.search_id.is_some() && input.proposal_id.is_some()
            || input.sql.len() > 32768
            || input.to <= input.from
            || input.to - input.from > chrono::Duration::days(31)
        {
            return Err(
                "Query requires bounded SQL and an increasing window of at most 31 days".into(),
            );
        }
        if !input.from.timestamp_subsec_nanos().is_multiple_of(1000)
            || !input.to.timestamp_subsec_nanos().is_multiple_of(1000)
        {
            return Err("PostgreSQL TIMESTAMPTZ requires microsecond-aligned bounds".into());
        }
        lookout_sql::validate(&input.sql, Engine::PostgresWildcard)?;
        Ok(input)
    }
}
struct Attempt {
    lease: Arc<EnrolledLease>,
    complete: bool,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.complete {
            self.lease.close();
        }
    }
}
struct Driver(JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Connection {
    client: Client,
    _driver: Driver,
}
struct Prepared<'a> {
    tx: Transaction<'a>,
    pg: native_postgres::Observation,
    target: PreparedQueryTarget,
    columns: ColumnAccess,
    non_null: BTreeSet<String>,
    scopes: Vec<Scope>,
    schema: Value,
    catalogue_columns: Vec<CatalogueColumn>,
    catalogue_inventory: [u8; 32],
}
impl Executor {
    /// Prepare the configured field and row checks using an original current
    /// selection. No native execution/enrollment is needed to inspect retained
    /// data; this preparation does not itself authorize persistence or output.
    pub fn policy_for(
        &self,
        selection: Arc<lo_pdp_sdk::PreparedCompilation>,
    ) -> Result<ManagedQueryPolicy> {
        Ok(ManagedQueryPolicy::new_for(
            ManagedSqlPolicy::from_shared(selection, &self.mapping)?,
            &self.fields,
        )?)
    }

    /// Syntax and input budgets only; this grants no execution authority.
    /// Execution independently binds the exact original body and current policy.
    pub fn operation_id(body: &[u8]) -> Result<Option<String>> {
        Input::parse(body).map(|input| input.operation_id)
    }
    pub fn validate_request(body: &[u8]) -> Result<()> {
        Input::parse(body).map(|_| ())
    }
    /// Trusted provisioning, never request fields. The NoTls profile is confined
    /// to one explicit numeric loopback endpoint and the restricted SOC login.
    pub fn local(
        mut config: tokio_postgres::Config,
        role: &str,
        target: QueryTarget,
        mapping: CompilerMapping,
        fields: FieldDefinition,
    ) -> Result<Self> {
        let [tokio_postgres::config::Host::Tcp(host)] = config.get_hosts() else {
            return Err("One numeric loopback PostgreSQL endpoint required".into());
        };
        let ip: IpAddr = host.parse()?;
        let ports = config.get_ports();
        let port = ports.first().copied().unwrap_or(5432);
        if !ip.is_loopback()
            || port == 0
            || ports.len() > 1
            || config.get_user() != Some("soc_api")
            || role.is_empty()
            || role.len() > 63
            || role.chars().any(char::is_control)
        {
            return Err("Restricted loopback PostgreSQL source configuration required".into());
        }
        config.ssl_mode(tokio_postgres::config::SslMode::Disable);
        config.options("-c statement_timeout=15000 -c lock_timeout=2000");
        Ok(Self {
            config,
            address: SocketAddr::new(ip, port),
            role: role.into(),
            target,
            mapping,
            fields,
        })
    }
    /// Only the exact admitted request body may execute. The cancellation owner
    /// exists before this future is polled. Failure closes this request, never
    /// reuses an unbound connection or silently retries under changed authority.
    pub fn execute<'a>(
        &'a self,
        lease: Arc<EnrolledLease>,
        body: &'a [u8],
    ) -> impl Future<Output = Result<Completed>> + Send + 'a {
        let mut attempt = Attempt {
            lease,
            complete: false,
        };
        async move {
            let mut trace = diagnostics::Trace::new();
            let result = tokio::time::timeout_at(
                attempt.lease.work_deadline(),
                self.run(attempt.lease.clone(), body, &mut trace),
            )
            .await;
            let result = match result {
                Ok(result) => result,
                Err(error) => Err(error.into()),
            }
            .map_err(|error| trace.failure(error))?;
            attempt.complete = true;
            drop(attempt);
            Ok(result)
        }
    }
    async fn run(
        &self,
        lease: Arc<EnrolledLease>,
        body: &[u8],
        trace: &mut diagnostics::Trace,
    ) -> Result<Completed> {
        let request = lease.request_evidence();
        if body.len() > 65536
            || request["action"] != "query.execute"
            || request["method"] != "POST"
            || request["body_sha256"] != format!("{:x}", Sha256::digest(body))
        {
            return Err("Query bytes differ from the original admitted request".into());
        }
        self.run_input(lease, Input::parse(body)?, trace, HuntProjection::default())
            .await
    }

    /// Read a bounded set of publisher-confirmed hot IDs through the same
    /// qualified, governed native execution and terminal verification as SQL.
    /// Callers cannot supply SQL or a physical source through this operation.
    pub async fn hunt_rows(
        &self,
        lease: Arc<EnrolledLease>,
        ids: &[i64],
        fields: &[String],
        from: i64,
        to: i64,
    ) -> Result<Vec<Value>> {
        let projection = HuntProjection {
            fields,
            ..Default::default()
        };
        self.hunt_rows_with_projection(lease, ids, projection, from, to)
            .await
    }

    pub async fn hunt_rows_with_projection(
        &self,
        lease: Arc<EnrolledLease>,
        ids: &[i64],
        projection: HuntProjection<'_>,
        from: i64,
        to: i64,
    ) -> Result<Vec<Value>> {
        let request = lease.request_evidence();
        if request["method"] != "POST"
            || !matches!(
                request["action"].as_str(),
                Some("hunt.read" | "hunt.release" | "hunt.create")
            )
            || !(1..=100).contains(&ids.len())
        {
            return Err("Original bounded hunt operation required".into());
        }
        let column_list = projection.native_select_list()?;
        // A flat IN list keeps the remote predicate within the proof budget.
        // Sorting by timestamp too keeps the LIMIT remote for a single fixed ID.
        let id_list = ids
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let input = Input {
            operation_id: None,
            proposal_id: None,
            search_id: None,
            search_revision: None,
            sql: format!(
                "SELECT {column_list} FROM logs WHERE id IN ({id_list}) ORDER BY id, ts LIMIT {}",
                ids.len() + 1
            ),
            from: DateTime::from_timestamp_micros(from).ok_or("Invalid hunt start")?,
            to: DateTime::from_timestamp_micros(to).ok_or("Invalid hunt end")?,
        };
        let mut attempt = Attempt {
            lease,
            complete: false,
        };
        let mut trace = diagnostics::Trace::new();
        let result = tokio::time::timeout_at(
            attempt.lease.work_deadline(),
            self.run_input(attempt.lease.clone(), input, &mut trace, projection),
        )
        .await??;
        attempt.complete = true;
        Ok(result.rows)
    }
    async fn run_input(
        &self,
        lease: Arc<EnrolledLease>,
        input: Input,
        trace: &mut diagnostics::Trace,
        hunt_projection: HuntProjection<'_>,
    ) -> Result<Completed> {
        let policy = self.policy_for(lease.data_selection()?)?;
        trace.phase("initial-authority");
        let authority = lease
            .authority_evidence()
            .await
            .map_err(|error| format!("Native query initial authority: {error}"))?;
        // Closed metadata phase: all SQL below is host-owned. No caller closure,
        // analyst statement or result publication can enter this interval.
        let phase = Arc::new(AtomicU8::new(socket::PREPARATION));
        trace.phase("connect");
        let stream = TcpStream::connect(self.address).await?;
        let stream = socket::Socket::new(stream, lease.clone(), phase.clone())?;
        let (client, connection) = self
            .config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await?;
        let mut connection = Connection {
            client,
            _driver: Driver(tokio::spawn(async move {
                let _ = connection.await;
            })),
        };
        let (rows, truncated, statement, native_target, postgres, schema, scopes, plan, remote) = {
            trace.phase("prepare");
            let prepared = self
                .prepare(
                    &mut connection.client,
                    &authority,
                    &policy,
                    &lease,
                    hunt_projection,
                )
                .await?;
            trace.phase("prepared-authority");
            lease
                .publish(|_| Ok(()))
                .await
                .map_err(|error| format!("Native query prepared authority: {error}"))?;
            trace.phase("compile");
            let compiled = match prepared.target.wildcard_scan_rows() {
                Some(_) => policy.compile_for_wildcard(
                    &input.sql,
                    &prepared.scopes,
                    Engine::Postgres,
                    &prepared.columns,
                    &prepared.non_null,
                )?,
                None => policy.compile(
                    &input.sql,
                    &prepared.scopes,
                    Engine::Postgres,
                    &prepared.columns,
                )?,
            };
            // Reject unsupported or forbidden SQL before starting guarded native
            // work. Pure admission failure must not abandon an in-flight source
            // observation merely because the driver was doing an idle flush.
            phase.store(socket::ANALYST, Ordering::Release);
            // Only terminal, fixed metadata may follow analyst execution.
            let statement = format!(
                "SELECT row_to_json(result) FROM ({}) AS result",
                compiled.query.sql
            );
            let from: SystemTime = input.from.into();
            let to: SystemTime = input.to.into();
            let params = [
                (&from as &(dyn ToSql + Sync), Type::TIMESTAMPTZ),
                (&to as &(dyn ToSql + Sync), Type::TIMESTAMPTZ),
            ];
            trace.phase("explain");
            let plan: Value = prepared
                .tx
                .query_typed_one(
                    &format!("EXPLAIN (VERBOSE,FORMAT JSON) {statement}"),
                    &params,
                )
                .await?
                .try_get(0)?;
            trace.phase("plan-validation");
            let from_text = input.from.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
            let to_text = input.to.format("%Y-%m-%d %H:%M:%S%.6f").to_string();
            let remote = match prepared.target.wildcard_scan_rows() {
                Some(cap) => policy.validate_wildcard_execution_plan(
                    &plan,
                    &prepared.scopes,
                    &from_text,
                    &to_text,
                    &prepared.non_null,
                    cap,
                )?,
                None => policy.validate_execution_plan(
                    &plan,
                    true,
                    &prepared.scopes,
                    &from_text,
                    &to_text,
                    &prepared.non_null,
                )?,
            };
            trace.phase("execute");
            let records = prepared
                .tx
                .query_typed(&statement, &params)
                .await
                .map_err(|error| format!("Native query execution failed: {error}"))?;
            trace.phase("rows");
            let (rows, truncated) = limit_result(&records, |row| Ok(row.try_get(0)?))?;
            trace.phase("executed-authority");
            lease
                .publish(|_| Ok(()))
                .await
                .map_err(|error| format!("Native query executed authority: {error}"))?;
            // No analyst statements or callbacks follow this transition. Final
            // metadata observes the same transaction under fresh checks before
            // and after the closed phase, as in SQLCoord's QueryProof.
            phase.store(socket::FINAL_METADATA, Ordering::Release);
            // Complete the transport transition, confirming no staged analyst
            // write remains, before starting the native observer's I/O bound.
            // This fixed empty protocol request reads or changes no data and
            // remains inside the original request's monotonic work deadline.
            trace.phase("metadata-transition");
            prepared.tx.batch_execute("").await.map_err(|error| {
                format!("Native query final metadata transition failed: {error}")
            })?;
            trace.phase("target-verification");
            prepared
                .target
                .verify(&prepared.tx, &prepared.pg)
                .await
                .map_err(|error| {
                    format!("Native query final target verification failed: {error}")
                })?;
            let native_target = prepared.target.binding().clone();
            let postgres = serde_json::to_value(&prepared.pg)?;
            let Prepared {
                tx,
                schema,
                scopes,
                target,
                pg,
                columns,
                non_null,
                ..
            } = prepared;
            trace.phase("rollback");
            tx.rollback()
                .await
                .map_err(|error| format!("Native query transaction teardown failed: {error}"))?;
            drop((target, pg, columns, non_null));
            (
                rows,
                truncated,
                statement,
                native_target,
                postgres,
                schema,
                scopes,
                plan,
                remote,
            )
        };
        drop(connection);
        // Retain the original captured witness; it already identifies the exact
        // enrolled sources used by this transaction. Fresh closing publication
        // rechecks those same owners without recapturing an equivalent document.
        trace.phase("closing-authority");
        lease
            .publish(|_| Ok(()))
            .await
            .map_err(|error| format!("Native query closing authority: {error}"))?;
        trace.phase("receipt");
        let mut receipt = json!({"version":1,"completion":"complete","truncated":truncated,"request":lease.request_evidence(),"operation_id":input.operation_id,
            "sql":input.sql,"executed_sql":statement,"from":input.from,"to":input.to,
            "native_target":native_target,"postgres":postgres,"schema":schema,
            "scopes":scopes,"plan":plan,"remote_sql":remote,
            "policy":policy.explanation(),"policy_inputs":policy.retained_inputs(),
            "authority":serde_json::to_value(authority)?,"authority_phase":"before_query",
            "completion_checks":{"native_target":"verified","original_authority":"checked"},"rows":rows.len(),
            "limits":{"rows":RESULT_ROWS + 1,"returned_rows":RESULT_ROWS,"bytes":2*1024*1024}});
        if let Some(pin) = lease.snapshot_pin() {
            receipt["iceberg_snapshot"] = serde_json::to_value(pin)?;
        }
        // This is a private staged result, not publication. The closing check
        // freshly verified the original owners after terminal metadata; storage
        // and public delivery must use the same lease at their own point of use.
        Ok(Completed {
            rows,
            receipt,
            lease,
        })
    }
    async fn prepare<'a>(
        &self,
        client: &'a mut Client,
        authority: &lo_control::journal::AuthorityEvidence,
        policy: &ManagedQueryPolicy,
        lease: &EnrolledLease,
        hunt_projection: HuntProjection<'_>,
    ) -> Result<Prepared<'a>> {
        let tx = client.transaction().await?;
        let role = self.role.replace('"', "\"\"");
        tx.batch_execute(&format!(
            "SET TRANSACTION READ ONLY; SET LOCAL search_path=pg_catalog; \
             SET LOCAL standard_conforming_strings=on; SET LOCAL row_security=on; \
             SET LOCAL plan_cache_mode=force_custom_plan; \
             SET LOCAL idle_in_transaction_session_timeout='20s'; \
             SET LOCAL ROLE \"{role}\"; SET LOCAL statement_timeout='15s'; \
             SET LOCAL TIME ZONE 'UTC'"
        ))
        .await?;
        let pg = native_postgres::observe(&tx, "soc_api", &self.role).await?;
        let kind: String = tx.query_typed_one(
            "SELECT relkind::text FROM pg_catalog.pg_class WHERE oid='logs.events_ice_v'::regclass", &[]
        ).await?.try_get(0)?;
        let mut target = lookout_native::native_clickhouse::prepare_query_target(
            &tx,
            &pg,
            authority,
            Some(&self.target),
            kind == "f",
            lease.snapshot_pin(),
            lease.work_deadline(),
        )
        .await?
        .ok_or("Native query requires its enrolled target")?;
        if let Some(snapshot) = target.snapshot() {
            lease.bind_snapshot(snapshot)?;
        }
        let (fields, catalogue_inventory) = catalogue::inventory(&tx).await?;
        if fields.is_empty() || fields.iter().any(|field| !field.get::<_, bool>(2)) {
            return Err("Native query requires its foreign logical schema".into());
        }
        let columns = ColumnAccess {
            available: fields.iter().map(|f| f.get::<_, String>(0)).collect(),
            allowed: fields
                .iter()
                .filter(|f| f.get::<_, bool>(1))
                .map(|f| f.get::<_, String>(0))
                .collect(),
        };
        let catalogue_columns = fields
            .iter()
            .map(|f| CatalogueColumn {
                name: f.get(0),
                data_type: f.get(3),
            })
            .collect();
        policy.check_field_inventory(&columns.available)?;
        let requirements = policy.requirements();
        requirements.columns(&columns)?;
        for condition in &requirements.rows {
            if !fields
                .iter()
                .any(|f| f.get::<_, String>(0) == condition.field().column() && f.get::<_, bool>(6))
            {
                return Err(
                    "Policy attributes require native text with deterministic collation".into(),
                );
            }
        }
        let mut contract: BTreeMap<String, bool> = policy
            .required_fields()
            .iter()
            .map(|field| {
                let required = field.required
                    || fields
                        .iter()
                        .any(|f| f.get::<_, String>(0) == field.column && f.get::<_, bool>(4));
                (field.column.clone(), required)
            })
            .collect();
        let mut nullable_hunt_fields = Vec::new();
        for name in hunt_projection.nullable_fields() {
            if columns.allowed.iter().any(|field| field == name)
                && !requirements
                    .forbidden_columns
                    .iter()
                    .any(|field| field == name)
            {
                if fields
                    .iter()
                    .any(|field| field.get::<_, String>(0) == name && field.get::<_, bool>(4))
                    || contract.get(name) == Some(&true)
                {
                    return Err(
                        "Optional hunt metadata requires a nullable foreign text column".into(),
                    );
                }
                contract.insert(name.to_owned(), false);
                nullable_hunt_fields.push(name);
            }
        }
        for column in contract.keys() {
            if !fields.iter().any(|f| {
                f.get::<_, String>(0) == *column && f.get::<_, bool>(1) && f.get::<_, bool>(6)
            }) {
                return Err("Compiled policy requires mapped attributes with qualified text type and access".into());
            }
        }
        let non_null = contract
            .iter()
            // Wildcard's fixed native type guards establish String (not
            // Nullable(String)) for every mapped attribute, including attributes
            // optional in the policy schema. Foreign declarations alone do not.
            .filter(|(_, required)| **required || target.wildcard_scan_rows().is_some())
            .map(|(column, _)| column.clone())
            .collect();
        let schema = target
            .qualify_schema_with_nullable(&tx, &pg, &contract, &nullable_hunt_fields)
            .await?;
        let scopes = catalogue::current_scopes(&tx).await?;
        Ok(Prepared {
            tx,
            pg,
            target,
            columns,
            non_null,
            scopes,
            schema,
            catalogue_columns,
            catalogue_inventory,
        })
    }
}

#[cfg(test)]
mod recovery_input_tests {
    use super::*;
    #[test]
    fn only_a_real_extra_row_marks_the_result_truncated() {
        for count in [0, 1, 199, 200, 201] {
            let records: Vec<usize> = (0..count).collect();
            let (rows, truncated) = limit_result(&records, |id| Ok(json!(id))).unwrap();
            assert_eq!(truncated, count == 201);
            assert_eq!(rows.len(), count.min(200));
            assert!(rows.iter().enumerate().all(|(index, row)| *row == index));
        }
        assert!(limit_result(&[0; 202], |id| Ok(json!(id))).is_err());
        assert!(limit_result(&[0], |_| Ok(json!("x".repeat(2 * 1024 * 1024)))).is_err());
    }
    #[test]
    fn operation_id_is_canonical_and_cannot_supply_results() {
        let mut body = json!({"sql":"SELECT id FROM logs","from":"2026-11-01T00:00:00Z","to":"2026-11-02T00:00:00Z","operation_id":"00000000-0000-4000-8000-000000000001"});
        Executor::validate_request(body.to_string().as_bytes()).unwrap();
        body["operation_id"] = "bad".into();
        assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
        body["operation_id"] = "00000000-0000-4000-8000-000000000001".into();
        body["rows"] = json!([]);
        assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
    }
    #[test]
    fn postgres_query_refuses_bounds_that_its_timestamptz_wire_would_round() {
        let start = "2026-10-09T10:00:00.123456789Z";
        let end = "2026-10-09T10:00:00.123456790Z";
        for (from, to) in [
            (start, end),
            ("2026-10-09T10:00:00.123456Z", end),
            (start, "2026-10-09T10:00:00.123457Z"),
        ] {
            let body = json!({"sql":"SELECT id FROM logs","from":from,"to":to});
            assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
        }
        let body = json!({"sql":"SELECT id FROM logs","from":"2026-10-09T10:00:00.123456000Z",
                         "to":"2026-10-09T10:00:00.123457000Z"});
        Executor::validate_request(body.to_string().as_bytes()).unwrap();
    }
    #[test]
    fn origin_references_are_bounded_and_cannot_supply_an_attribution() {
        let mut body = json!({"sql":"SELECT id FROM logs","from":"2026-11-01T00:00:00Z","to":"2026-11-02T00:00:00Z","search_id":"00000000-0000-4000-8000-000000000001"});
        assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
        body["search_revision"] = 1.into();
        Executor::validate_request(body.to_string().as_bytes()).unwrap();
        body["proposal_id"] = "00000000-0000-4000-8000-000000000002".into();
        assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
        body.as_object_mut().unwrap().remove("proposal_id");
        body["origin"] = json!({"kind":"generation"});
        assert!(Executor::validate_request(body.to_string().as_bytes()).is_err());
    }
}

#[cfg(test)]
mod hunt_projection_tests {
    use super::HuntProjection;

    #[test]
    fn only_enrolled_destination_filters_require_a_nullable_destination() {
        let fields = ["host_name", "dst_ip", "src_ip"].map(str::to_owned);
        let mut projection = HuntProjection {
            fields: &fields,
            ..Default::default()
        };
        assert_eq!(
            projection.nullable_fields().collect::<Vec<_>>(),
            ["host_name"]
        );
        assert!(projection.native_select_list().is_err());
        projection.destination_ip_filter = true;
        assert_eq!(
            projection.nullable_fields().collect::<Vec<_>>(),
            ["dst_ip", "host_name"]
        );
        assert_eq!(
            projection.native_select_list().unwrap(),
            "dst_ip, host_group, host_name, id, src_ip, tier, ts"
        );
    }
}
