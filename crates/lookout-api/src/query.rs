//! Host-provisioned native queries. No browser field constructs an enrollment.
use crate::{DataPolicy, NativeDelivery, Reply, ReplyLease, access_error, unavailable};
use lo_control::journal::EnrolledObservation;
use lookout_access::Lease;
use lookout_executor::{CaseDatabase, Executor};
use std::{future::Future, pin::Pin, sync::Arc};

pub type EnrollmentFuture<'a> = Pin<
    Box<
        dyn Future<Output = lookout_executor::Result<Arc<EnrolledObservation<'static>>>>
            + Send
            + 'a,
    >,
>;

/// The host supplies actual current signed controller authority and its original
/// journal/cohort owners. Historical receipts cannot implement that authority.
/// No analyst SQL, target, principal or caller-selected policy reaches this hook.
pub trait SourceEnrollment: Send + Sync {
    fn enroll(&self) -> EnrollmentFuture<'_>;
}

#[derive(Clone)]
pub struct QuerySource {
    executor: Arc<Executor>,
    enrollment: Arc<dyn SourceEnrollment>,
}
impl QuerySource {
    pub fn new(executor: Arc<Executor>, enrollment: Arc<dyn SourceEnrollment>) -> Self {
        Self {
            executor,
            enrollment,
        }
    }
    pub(crate) async fn catalogue_lease(
        &self,
        policy: &DataPolicy,
        mut lease: Lease,
        projection: lookout_executor::HuntProjection<'_>,
    ) -> Result<
        (
            Arc<lookout_access::EnrolledLease>,
            lookout_executor::Catalogue,
        ),
        Reply,
    > {
        let started = std::time::Instant::now();
        policy.bind(&mut lease).await.inspect_err(|_| {
            trace_preflight("catalogue_policy_refused", started, None);
        })?;
        trace_preflight("catalogue_policy_bound", started, None);
        let parent = self.enrollment.enroll().await.map_err(|e| {
            trace_preflight("catalogue_parent_refused", started, None);
            failed(e, false)
        })?;
        trace_preflight("catalogue_parent_enrolled", started, None);
        let lease = Arc::new(lease.enroll(parent).map_err(|e| {
            trace_preflight("catalogue_child_refused", started, None);
            access_error(e)
        })?);
        trace("catalogue_child_bound", started, &lease, None);
        let catalogue = self
            .executor
            .catalogue_for_hunt_projection(lease.clone(), projection)
            .await
            .map_err(|e| {
                trace(
                    "catalogue_inventory_refused",
                    started,
                    &lease,
                    Some(e.as_ref()),
                );
                failed(e, false)
            })?;
        Ok((lease, catalogue))
    }
    pub(crate) async fn hunt_rows(
        &self,
        lease: Arc<lookout_access::EnrolledLease>,
        ids: &[i64],
        projection: lookout_executor::HuntProjection<'_>,
        from: i64,
        to: i64,
    ) -> Result<Vec<serde_json::Value>, Reply> {
        self.executor
            .hunt_rows_with_projection(lease, ids, projection, from, to)
            .await
            .map_err(|e| failed(e, false))
    }
    pub(crate) async fn hunt_rank_snapshot(
        &self,
        lease: Arc<lookout_access::EnrolledLease>,
        expected: &lookout_executor::Catalogue,
        projection: lookout_executor::HuntProjection<'_>,
    ) -> Result<Option<lookout_executor::HuntRankSnapshot>, Reply> {
        self.executor
            .hunt_rank_snapshot(lease, expected, projection)
            .await
            .map_err(|e| failed(e, false))
    }
    pub(crate) async fn hunt_rank_checkpoint(
        &self,
        lease: Arc<lookout_access::EnrolledLease>,
        expected: &lookout_executor::Catalogue,
        projection: lookout_executor::HuntProjection<'_>,
    ) -> Result<Option<String>, Reply> {
        self.executor
            .hunt_rank_checkpoint(lease, expected, projection)
            .await
            .map_err(|e| failed(e, false))
    }
    pub(crate) async fn revalidate_catalogue(
        &self,
        expected: &lookout_executor::Catalogue,
        lease: Arc<lookout_access::EnrolledLease>,
    ) -> Result<(), Reply> {
        self.executor
            .revalidate_catalogue(expected, lease)
            .await
            .map_err(|e| failed(e, false))
    }
    pub(crate) async fn execute(
        &self,
        policy: &DataPolicy,
        mut lease: Lease,
        body: &[u8],
        database: &CaseDatabase,
        origin: lookout_executor::QueryOrigin,
    ) -> Result<Reply, Reply> {
        let started = std::time::Instant::now();
        trace_preflight("policy_bind_start", started, None);
        policy.bind(&mut lease).await.inspect_err(|_| {
            trace_preflight("policy_bind_refused", started, None);
        })?;
        trace_preflight("policy_bind_complete", started, None);
        trace_preflight("enrollment_start", started, None);
        let parent = self.enrollment.enroll().await.map_err(|e| {
            trace_preflight("enrollment_refused", started, None);
            failed(e, false)
        })?;
        trace_preflight("enrollment_complete", started, None);
        let delivery = NativeDelivery(Arc::new(lease.enroll(parent).map_err(|e| {
            trace_preflight("child_enrollment_refused", started, None);
            access_error(e)
        })?));
        trace("enrolled", started, &delivery.0, None);
        let completed = self
            .executor
            .execute(delivery.0.clone(), body)
            .await
            .map_err(|e| {
                trace("execution_failed", started, &delivery.0, Some(e.as_ref()));
                failed(e, false)
            })?;
        trace("executed", started, &delivery.0, None);
        let retained = completed
            .attribute(origin)
            .retain(database)
            .await
            .map_err(|e| {
                trace("retention_failed", started, &delivery.0, Some(e.as_ref()));
                failed(e, true)
            })?;
        trace("retained", started, &delivery.0, None);
        let result = retained.result();
        let receipt = result.receipt();
        // The protected source/policy receipt is retained, never serialized into
        // the public response. Original request authority still guards delivery.
        let mut public = serde_json::json!({
            "id":retained.id(), "rows":result.rows(), "completion":"complete", "truncated":receipt["truncated"],
            "origin":public_origin(&receipt["origin"]),
            "query":{"sql":receipt["sql"],"from":receipt["from"],"to":receipt["to"]}
        });
        if let Some(guard) = completed_guard(receipt) {
            public["guard"] = serde_json::json!(guard);
        }
        Ok(Reply {
            status: http::StatusCode::OK,
            body: public.to_string().into_bytes(),
            lease: Some(ReplyLease::Native(delivery)),
            headers: None,
            _cause: None,
        })
    }
}

#[derive(serde::Serialize)]
struct GuardSummary {
    version: u8,
    policy_language: &'static str,
    row_policy_layers: usize,
    field_policy_language: &'static str,
    field_restrictions: &'static str,
    read_only: bool,
    diagnostics: &'static str,
}

// Only used on the original, freshly executed and retained result. This
// projects facts from that receipt, without issuing a new policy decision.
fn completed_guard(receipt: &serde_json::Value) -> Option<GuardSummary> {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    let policy = &receipt["policy"];
    let retained = &receipt["policy_inputs"];
    let checks = &receipt["completion_checks"];
    if receipt["version"] != 1
        || receipt["completion"] != "complete"
        || checks["native_target"] != "verified"
        || checks["original_authority"] != "checked"
        || receipt["postgres"]["transaction_read_only"] != true
        || receipt["postgres"]["row_security"] != true
        || policy["source"] != "LO protected complete configured business selection"
        || policy["field_policy"]["source"] != "actual lo-pdp concrete Field decisions"
        || policy["field_binding_digest"].as_str()? != retained["field_policy_digest"].as_str()?
    {
        return None;
    }
    let catalogue = retained["field_policy"]["columns"].as_object()?;
    // Legacy field definitions omitted the language and always used Cedar.
    // A Dogwood claim needs both the protected definition and actual evaluator
    // receipt to agree; it never changes the row compiler's language.
    let language = |value: &serde_json::Value| match value.get("language") {
        None => Some("cedar"),
        Some(value) if value == "cedar" => Some("cedar"),
        Some(value) if value == "dogwood" => Some("dogwood"),
        _ => None,
    };
    let field_policy_language = language(&retained["field_policy"])?;
    if language(&policy["field_policy"])? != field_policy_language {
        return None;
    }
    let decisions = policy["field_policy"]["decisions"].as_array()?;
    let mut columns = BTreeSet::new();
    if decisions.is_empty() || decisions.len() != catalogue.len() {
        return None;
    }
    for decision in decisions {
        let column = decision["column"].as_str()?;
        if !catalogue.contains_key(column)
            || !columns.insert(column)
            || !matches!(decision["decision"].as_str(), Some("Allow" | "Deny"))
        {
            return None;
        }
    }
    let layers = policy["layers"].as_array()?;
    let originals = retained["row_scope"]["layers"].as_array()?;
    if layers.is_empty() || layers.len() != originals.len() {
        return None;
    }
    let mut ids = BTreeSet::new();
    for (layer, original) in layers.iter().zip(originals) {
        let id = layer["policy_id"].as_str()?;
        let revision = &original["policy_revision"];
        let digest = revision["digest"].as_str()?;
        if id.is_empty()
            || !ids.insert(id)
            || original["policy_id"] != id
            || layer["policy_revision"]["digest"] != digest
            || layer["policy_revision"]["revision"].as_u64()? != revision["revision"].as_u64()?
            || layer["schema_totality"]["version"] != 1
        {
            return None;
        }
        let bytes: Vec<u8> = revision["document"]
            .as_array()?
            .iter()
            .map(|n| u8::try_from(n.as_u64()?).ok())
            .collect::<Option<_>>()?;
        if format!("{:x}", Sha256::digest(&bytes)) != digest {
            return None;
        }
        let doc: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        if doc["version"] != 1 || doc["policy"]["kind"] != "cedar" {
            return None;
        }
    }
    Some(GuardSummary {
        version: 1,
        policy_language: "cedar",
        row_policy_layers: layers.len(),
        field_policy_language,
        field_restrictions: "checked",
        read_only: true,
        diagnostics: "protected",
    })
}

/// Deliberately small public explanation; full model/catalogue/source context
/// remains in the protected execution receipt and is never blindly copied.
pub(crate) fn public_origin(origin: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    match origin["kind"].as_str() {
        Some("saved_search") => json!({"kind":"saved_search"}),
        Some("generation") => {
            json!({"kind":"generation","edited":origin["verified"]["edited"].as_bool().unwrap_or(false)})
        }
        Some("manual") => {
            json!({"kind":"manual","reference_unavailable":origin["reference_unavailable"].as_bool().unwrap_or(false)})
        }
        _ => json!({"kind":"unrecorded"}),
    }
}

#[cfg(test)]
mod origin_tests {
    use super::*;
    use serde_json::json;
    fn completed_receipt(language: &str) -> serde_json::Value {
        use sha2::{Digest, Sha256};
        let bytes = serde_json::to_vec(
            &json!({"version":1,"policy":{"kind":language,"source":"private program"}}),
        )
        .unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let revision = json!({"revision":0,"digest":digest});
        let mut original = revision.clone();
        original["document"] = json!(bytes);
        json!({"version":1,"completion":"complete","completion_checks":{"native_target":"verified","original_authority":"checked"},
            "postgres":{"transaction_read_only":true,"row_security":true,"database":"private db"},
            "policy":{"source":"LO protected complete configured business selection","field_binding_digest":"a".repeat(64),
                "field_policy":{"source":"actual lo-pdp concrete Field decisions","decisions":[{"column":"private field","decision":"Deny"}]},
                "layers":[{"policy_id":"private id","policy_revision":revision,"schema_totality":{"version":1}}]},
            "policy_inputs":{"field_policy_digest":"a".repeat(64),"field_policy":{"columns":{"private field":"sensitive"}},
                "row_scope":{"layers":[{"policy_id":"private id","policy_revision":original}]}},
            "guard":{"private":"untrusted"},"executed_sql":"private SQL"})
    }
    #[test]
    fn completed_guard_only_projects_bounded_public_facts() {
        let receipt = completed_receipt("cedar");
        assert_eq!(
            json!(completed_guard(&receipt)),
            json!({"version":1,"policy_language":"cedar","row_policy_layers":1,"field_policy_language":"cedar","field_restrictions":"checked","read_only":true,"diagnostics":"protected"})
        );
        assert!(completed_guard(&completed_receipt("dogwood")).is_none());
        for pointer in [
            "/completion",
            "/completion_checks/original_authority",
            "/completion_checks/native_target",
            "/postgres/transaction_read_only",
            "/postgres/row_security",
            "/policy/source",
            "/policy/field_binding_digest",
            "/policy/field_policy/decisions/0/decision",
            "/policy/field_policy/decisions/0/column",
            "/policy/layers/0/policy_id",
            "/policy/layers/0/schema_totality",
            "/policy_inputs/row_scope/layers/0/policy_revision/document",
        ] {
            let mut malformed = receipt.clone();
            *malformed.pointer_mut(pointer).unwrap() = serde_json::Value::Null;
            assert!(completed_guard(&malformed).is_none(), "{pointer}");
        }
        let mut changed = receipt;
        changed["policy_inputs"]["row_scope"]["layers"][0]["policy_revision"]["document"][0] =
            json!(32);
        assert!(completed_guard(&changed).is_none());
        assert!(
            completed_guard(&json!({"guard":{"policy_language":"cedar","read_only":true}}))
                .is_none()
        );
    }

    #[test]
    fn dogwood_field_summary_requires_matching_protected_language() {
        let mut receipt = completed_receipt("cedar");
        receipt["policy"]["field_policy"]["language"] = json!("dogwood");
        assert!(completed_guard(&receipt).is_none());
        receipt["policy_inputs"]["field_policy"]["language"] = json!("dogwood");
        let summary = json!(completed_guard(&receipt));
        assert_eq!(summary["policy_language"], "cedar");
        assert_eq!(summary["field_policy_language"], "dogwood");
        for invalid in [json!(null), json!("other"), json!(42)] {
            receipt["policy_inputs"]["field_policy"]["language"] = invalid;
            assert!(completed_guard(&receipt).is_none());
        }
    }

    #[test]
    fn origin_projection_never_discloses_model_inputs_or_private_receipts() {
        assert_eq!(
            public_origin(
                &json!({"kind":"generation","verified":{"edited":true,"question":"private","endpoint":"private"}})
            ),
            json!({"kind":"generation","edited":true})
        );
        assert_eq!(
            public_origin(&json!({"kind":"saved_search","id":"private","sql":"private"})),
            json!({"kind":"saved_search"})
        );
        assert_eq!(public_origin(&json!(null)), json!({"kind":"unrecorded"}));
    }
}

pub(crate) fn failed(cause: lookout_executor::Error, mutation: bool) -> Reply {
    let mut reply = unavailable(mutation);
    // Retain the typed cause privately; public error bodies must not contain
    // native metadata, policy inputs, credentials or database error details.
    reply._cause = Some(cause);
    reply
}

pub(crate) fn case(path: &str) -> Option<&str> {
    path.strip_prefix("/api/cases/")?
        .strip_suffix("/queries")
        .filter(|id| crate::uuid(id))
}

// Diagnostic timings contain no request, receipt, SQL, principal or error text.
pub(crate) fn trace_preflight(
    phase: &'static str,
    started: std::time::Instant,
    lease_owners: Option<usize>,
) {
    if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
        eprintln!(
            "native API: phase={phase} elapsed={:?} lease_owners={lease_owners:?}",
            started.elapsed(),
        );
    }
}

pub(crate) fn trace_delivery(
    started: std::time::Instant,
    lease: &lookout_access::EnrolledLease,
    result: &std::io::Result<()>,
) {
    if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
        eprintln!(
            "native API: phase=delivery elapsed={:?} remaining={:?} io_error_kind={:?}",
            started.elapsed(),
            lease
                .work_deadline()
                .saturating_duration_since(tokio::time::Instant::now()),
            result.as_ref().err().map(std::io::Error::kind),
        );
    }
}

pub(crate) fn trace(
    phase: &str,
    started: std::time::Instant,
    lease: &lookout_access::EnrolledLease,
    cause: Option<&(dyn std::error::Error + Send + Sync + 'static)>,
) {
    if std::env::var_os("LOOKOUT_QUERY_TIMINGS").is_some() {
        let execution = cause.and_then(|e| e.downcast_ref::<lookout_executor::ExecutionFailure>());
        let deadline_error = cause.is_some_and(|e| e.is::<tokio::time::error::Elapsed>())
            || execution
                .and_then(std::error::Error::source)
                .is_some_and(|e| e.is::<tokio::time::error::Elapsed>());
        eprintln!(
            "native API: phase={phase} elapsed={:?} remaining={:?} deadline_error={} execution_phase={:?} phase_elapsed={:?} execution_elapsed={:?}",
            started.elapsed(),
            lease
                .work_deadline()
                .saturating_duration_since(tokio::time::Instant::now()),
            deadline_error,
            execution.map(|e| e.phase()),
            execution.map(|e| e.phase_elapsed()),
            execution.map(|e| e.total_elapsed()),
        );
    }
}
