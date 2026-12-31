//! A case overview contains references; evidence content needs an independent
//! current data-policy decision before its explicit public projection is built.
use crate::{Reply, ReplyLease, Service, storage_error, unavailable};
use http::{Request, StatusCode};
use lookout_auth::Session;
use serde_json::{Value, json};

pub(crate) struct Read<'a> {
    case: &'a str,
    evidence: Option<&'a str>,
}
pub(crate) fn route(path: &str) -> Option<Read<'_>> {
    let tail = path.strip_prefix("/api/cases/")?;
    let (case, evidence) = match tail.split_once("/evidence/") {
        Some((case, evidence)) if crate::uuid(evidence) => (case, Some(evidence)),
        None => (tail, None),
        _ => return None,
    };
    crate::uuid(case).then_some(Read { case, evidence })
}

impl Service {
    pub(crate) async fn case_read(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        target: Read<'_>,
    ) -> Result<Reply, Reply> {
        let lease = self.authorize(session, request).await?;
        let current = if target.evidence.is_some() {
            Some(
                self.data_policy
                    .as_ref()
                    .ok_or_else(|| unavailable(false))?
                    .prepare(&lease)
                    .await?,
            )
        } else {
            None
        };
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        let body = match target.evidence {
            None => connection
                .store
                .case_overview(&actor, target.case)
                .await
                .map_err(|e| storage_error(e, false))?,
            Some(id) => {
                let (policy, deadline) = current.as_ref().ok_or_else(|| unavailable(false))?;
                let protected = connection
                    .store
                    .evidence_for_read(&actor, target.case, id)
                    .await
                    .map_err(|e| storage_error(e, false))?;
                let sql = protected["sql"]
                    .as_str()
                    .ok_or_else(|| unavailable(false))?;
                crate::evidence::check_retained(
                    policy,
                    &protected["policy"]["inputs"],
                    sql,
                    &protected["scope"],
                    *deadline,
                )
                .await?;
                // Window metadata is about the time column even when the
                // analyst's projection omits it. Never expose native scopes.
                let show_window = !policy
                    .requirements()
                    .forbidden_columns
                    .iter()
                    .any(|name| name == "ts");
                public_evidence(&protected, show_window)?
            }
        };
        connection.close().await?;
        Ok(Reply {
            status: StatusCode::OK,
            body: body.to_string().into_bytes(),
            lease: Some(ReplyLease::Request(lease)),
            headers: None,
            _cause: None,
        })
    }
}

fn public_evidence(record: &Value, show_window: bool) -> Result<Value, Reply> {
    let notes = record["notes"]
        .as_array()
        .ok_or_else(|| unavailable(false))?
        .iter()
        .map(|note| {
            json!({
                "id":note["id"], "body":note["body"], "recorded_at":note["recorded_at"],
                "actor":{"id":note["actor_id"], "name":note["actor_name"]}
            })
        })
        .collect::<Vec<_>>();
    let mut query = json!({"id":record["query_id"], "sql":record["sql"]});
    if let Some(truncated) = record["source"]["truncated"].as_bool() {
        query["truncated"] = truncated.into();
    }
    if show_window {
        for key in ["from", "to"] {
            query[key] = record["scope"][key]
                .as_str()
                .ok_or_else(|| unavailable(false))?
                .into();
        }
    } else {
        query["window_availability"] = "restricted".into();
    }
    Ok(json!({
        "id":record["id"], "label":record["label"], "rows":record["rows"],
        "actor":{"id":record["actor_id"], "name":record["actor_name"]},
        "recorded_at":record["recorded_at"], "query":query,
        "notes":notes, "notes_has_more":record["notes_has_more"], "availability":"available"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_never_copies_protected_receipts_or_restricted_window() {
        let record = json!({
            "id":"evidence", "label":"Observation", "rows":[{"owner":"alice"}],
            "actor_id":"author", "actor_name":"Alice", "recorded_at":"recorded",
            "query_id":"query", "sql":"SELECT owner FROM logs", "notes_has_more":false,
            "scope":{"from":"start", "to":"end", "scopes":["private-native-scope"]},
            "source":{"secret":"protected-source","truncated":true}, "policy":{"secret":"protected-policy"},
            "future_private_field":"must-not-copy",
            "notes":[{"id":"note", "body":"Investigate origin", "actor_id":"author", "actor_name":"Alice", "recorded_at":"recorded", "private":"must-not-copy"}]
        });
        let allowed = public_evidence(&record, true).ok().unwrap();
        assert_eq!(allowed["query"]["truncated"], true);
        assert_eq!(allowed.as_object().unwrap().len(), 9);
        assert_eq!(allowed["query"]["from"], "start");
        assert_eq!(allowed["notes"][0]["actor"], allowed["actor"]);
        for secret in [
            "protected-source",
            "protected-policy",
            "private-native-scope",
            "must-not-copy",
        ] {
            assert!(!allowed.to_string().contains(secret));
        }
        let hidden = public_evidence(&record, false).ok().unwrap();
        assert_eq!(hidden["query"]["window_availability"], "restricted");
        assert!(hidden["query"].get("from").is_none() && hidden["query"].get("to").is_none());
        let mut broken = record;
        broken["scope"] = Value::Null;
        assert!(public_evidence(&broken, true).is_err());
    }

    #[test]
    fn only_canonical_case_and_evidence_targets_are_routed() {
        let id = "00000000-0000-4000-8000-000000000001";
        assert!(route(&format!("/api/cases/{id}")).is_some());
        assert!(route(&format!("/api/cases/{id}/evidence/{id}")).is_some());
        for suffix in [
            "/",
            "/queries",
            "/evidence",
            "/evidence/not-an-id",
            "/evidence/00000000-0000-4000-8000-000000000001/",
            "?page=2",
        ] {
            assert!(route(&format!("/api/cases/{id}{suffix}")).is_none());
        }
    }
}
