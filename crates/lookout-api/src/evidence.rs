//! Select an existing confirmed execution; the browser supplies no replacement
//! rows, policy, actor or source receipt. Current authority guards the save.
use crate::{Reply, ReplyLease, Service, content_type, error, storage_error, unavailable};
use http::{Request, StatusCode};
use lookout_auth::Session;
use lookout_policy_sql::coverage::Coverage;
use lookout_store::SaveEvidence;
use serde::Deserialize;
use serde_json::json;

pub(crate) fn case(path: &str) -> Option<&str> {
    path.strip_prefix("/api/cases/")?
        .strip_suffix("/evidence")
        .filter(|id| crate::uuid(id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    query_id: String,
    request_key: String,
    label: String,
    note: String,
    row_indices: Vec<usize>,
}
impl Input {
    fn parse(body: &[u8]) -> Result<SaveEvidence, Reply> {
        if body.len() > 65536 {
            return Err(error(400, "invalid_request"));
        }
        let input: Self =
            serde_json::from_slice(body).map_err(|_| error(400, "invalid_request"))?;
        if !crate::uuid(&input.query_id)
            || [&input.request_key, &input.label, &input.note]
                .iter()
                .any(|s| s.trim().is_empty())
            || input.request_key.len() > 128
            || input.label.len() > 256
            || input.note.len() > 8192
            || input.row_indices.is_empty()
            || input.row_indices.len() > 500
            || input.row_indices.iter().any(|index| *index >= 500)
            || input
                .row_indices
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != input.row_indices.len()
        {
            return Err(error(400, "invalid_request"));
        }
        Ok(SaveEvidence {
            query_id: input.query_id,
            request_key: input.request_key,
            label: input.label,
            note: input.note,
            row_indices: input.row_indices,
        })
    }
}

impl Service {
    pub(crate) async fn save_evidence(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        case: &str,
    ) -> Result<Reply, Reply> {
        content_type(request)?;
        let command = Input::parse(request.body())?;
        let lease = self.authorize(session, request).await?;
        let configured = self
            .data_policy
            .as_ref()
            .ok_or_else(|| unavailable(false))?;
        let (policy, deadline) = configured.prepare(&lease).await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        let query = connection
            .store
            .query_for_save(&actor, case, &command.query_id)
            .await
            .map_err(|e| storage_error(e, false))?;
        check_retained(
            &policy,
            &query.policy["inputs"],
            &query.sql,
            &query.scope,
            deadline,
        )
        .await?;
        // Store rechecks ownership and membership in the same transaction as
        // evidence+note+revision+idempotency. Bound guarded writes retain the
        // current original selection through COMMIT; no implicit retry.
        let saved = connection
            .store
            .save(&actor, case, &command)
            .await
            .map_err(|e| storage_error(e, true))?;
        connection.close().await.map_err(|_| unavailable(true))?;
        Ok(Reply {
            status: StatusCode::CREATED,
            body: json!(saved).to_string().into_bytes(),
            lease: Some(ReplyLease::Request(lease)),
            headers: None,
            _cause: None,
        })
    }
}

pub(crate) async fn check_retained(
    policy: &lookout_query::managed_policy::ManagedQueryPolicy,
    inputs: &serde_json::Value,
    sql: &str,
    scope: &serde_json::Value,
    deadline: tokio::time::Instant,
) -> Result<(), Reply> {
    let scopes: Vec<lookout_sql::Scope> =
        serde_json::from_value(scope["scopes"].clone()).map_err(|_| unavailable(false))?;
    let coverage = policy
        .retained_access(inputs, sql, &scopes, deadline)
        .await
        .map_err(|cause| {
            let mut reply = if matches!(
                &cause,
                lookout_query::managed_policy::RetainedError::Query(_)
            ) {
                error(403, "denied")
            } else {
                unavailable(false)
            };
            reply._cause = Some(Box::new(cause));
            reply
        })?;
    match coverage {
        Coverage::Covered { .. } => Ok(()),
        Coverage::NotCovered => Err(error(403, "denied")),
        Coverage::Unknown => Err(unavailable(false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_accepts_only_an_existing_query_and_bounded_unique_selection() {
        let command = json!({
            "query_id":"00000000-0000-4000-8000-000000000001",
            "request_key":"save-1", "label":"Rows", "note":"Investigate origin", "row_indices":[0,2]
        });
        assert!(Input::parse(command.to_string().as_bytes()).is_ok());
        for field in ["actor_id", "rows", "source", "policy", "sql"] {
            let mut forged = command.clone();
            forged[field] = json!("forged");
            assert!(Input::parse(forged.to_string().as_bytes()).is_err());
        }
        for indices in [json!([]), json!([0, 0]), json!([-1]), json!([500])] {
            let mut invalid = command.clone();
            invalid["row_indices"] = indices;
            assert!(Input::parse(invalid.to_string().as_bytes()).is_err());
        }
        for (field, value) in [
            ("query_id", "not-an-id".to_owned()),
            ("note", " ".to_owned()),
            ("note", "x".repeat(8193)),
            ("request_key", "x".repeat(129)),
        ] {
            let mut invalid = command.clone();
            invalid[field] = value.into();
            assert!(Input::parse(invalid.to_string().as_bytes()).is_err());
        }
        assert!(Input::parse(&vec![b' '; 65537]).is_err());
    }
}
