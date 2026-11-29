//! Case work and recoverable reads. Recovery never obtains source enrollment.
use crate::{Reply, ReplyLease, Service, content_type, error, storage_error, unavailable};
use http::{Request, StatusCode};
use lookout_auth::Session;
use lookout_store::QuestionCommand;
use serde_json::json;

pub(crate) fn question_case(path: &str) -> Option<&str> {
    path.strip_prefix("/api/cases/")?
        .strip_suffix("/questions")
        .filter(|id| crate::uuid(id))
}
pub(crate) fn recovery(path: &str) -> Option<(&str, &str)> {
    let (case, id) = path.strip_prefix("/api/cases/")?.split_once("/queries/")?;
    (crate::uuid(case) && crate::uuid(id)).then_some((case, id))
}
impl Service {
    pub(crate) async fn put_question(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        case: &str,
    ) -> Result<Reply, Reply> {
        content_type(request)?;
        if request.body().len() > 65536 {
            return Err(error(400, "invalid_request"));
        }
        let command: QuestionCommand =
            serde_json::from_slice(request.body()).map_err(|_| error(400, "invalid_request"))?;
        command.validate().map_err(|e| storage_error(e, false))?;
        let lease = self.authorize(session, request).await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        let body = connection
            .store
            .put_question(&actor, case, &command)
            .await
            .map_err(|e| storage_error(e, true))?;
        connection.close().await.map_err(|_| unavailable(true))?;
        Ok(Reply {
            status: StatusCode::OK,
            body: body.to_string().into_bytes(),
            lease: Some(ReplyLease::Request(lease)),
            headers: None,
            _cause: None,
        })
    }
    pub(crate) async fn recover_query(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        case: &str,
        id: &str,
    ) -> Result<Reply, Reply> {
        let lease = self.authorize(session, request).await?;
        let (policy, deadline) = self
            .data_policy
            .as_ref()
            .ok_or_else(|| unavailable(false))?
            .prepare(&lease)
            .await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        let mut body = connection
            .store
            .attempt(&actor, case, id)
            .await
            .map_err(|e| storage_error(e, false))?;
        if let Some(query_id) = body["query_id"].as_str() {
            let query = connection
                .store
                .query_for_save(&actor, case, query_id)
                .await
                .map_err(|e| storage_error(e, false))?;
            crate::evidence::check_retained(
                &policy,
                &query.policy["inputs"],
                &query.sql,
                &query.scope,
                deadline,
            )
            .await?;
            let mut public_query = json!({"sql":query.sql});
            if policy
                .requirements()
                .forbidden_columns
                .iter()
                .any(|name| name == "ts")
            {
                public_query["window_availability"] = "restricted".into();
            } else {
                for key in ["from", "to"] {
                    public_query[key] = query.scope[key]
                        .as_str()
                        .ok_or_else(|| unavailable(false))?
                        .into();
                }
            }
            body["execution"] = json!({"id":query_id,"rows":query.rows,"completion":"complete","query":public_query,"origin":crate::query::public_origin(&query.source["origin"])});
        }
        body.as_object_mut()
            .ok_or_else(|| unavailable(false))?
            .remove("query_id");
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
