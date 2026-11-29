//! Authored SQL documents. Loading a search grants no query execution authority.
use crate::{Reply, ReplyLease, Service, content_type, error, storage_error, unavailable};
use http::{Method, Request, StatusCode};
use lookout_auth::Session;
use lookout_store::saved_search::{DeleteSavedSearch, SavedSearch, SavedSearchCommand};

pub(crate) struct Route<'a> {
    team: &'a str,
    operation: Operation<'a>,
}
enum Operation<'a> {
    List(Option<&'a str>),
    Read(&'a str),
    Save,
    Delete(&'a str),
}
enum Command {
    List { after: Option<String>, limit: u32 },
    Read,
    Save(SavedSearchCommand),
    Delete(DeleteSavedSearch),
}
pub(crate) fn route<'a>(method: &Method, path: &'a str) -> Option<Route<'a>> {
    let (team, tail) = path.strip_prefix("/api/teams/")?.split_once('/')?;
    if !crate::uuid(team) {
        return None;
    }
    let operation = match (method, tail) {
        (&Method::GET, "searches") => Operation::List(None),
        (&Method::POST, "searches") => Operation::Save,
        (&Method::GET, tail) if tail.starts_with("searches/after/") => {
            let cursor = tail.strip_prefix("searches/after/")?;
            if !crate::uuid(cursor) {
                return None;
            }
            Operation::List(Some(cursor))
        }
        (&Method::GET, tail) => {
            let id = tail.strip_prefix("searches/")?;
            if !crate::uuid(id) {
                return None;
            }
            Operation::Read(id)
        }
        (&Method::POST, tail) => {
            let id = tail.strip_prefix("searches/")?.strip_suffix("/delete")?;
            if !crate::uuid(id) {
                return None;
            }
            Operation::Delete(id)
        }
        _ => return None,
    };
    Some(Route { team, operation })
}
fn parse(route: &Route<'_>, request: &Request<Vec<u8>>) -> Result<Command, Reply> {
    let invalid = || error(400, "invalid_request");
    if request.body().len() > 65536 {
        return Err(invalid());
    }
    if matches!(route.operation, Operation::List(_) | Operation::Read(_)) {
        if !request.body().is_empty() {
            return Err(invalid());
        }
    } else {
        content_type(request)?;
    }
    if request.uri().query().is_some() {
        return Err(invalid());
    }
    match route.operation {
        Operation::List(after) => Ok(Command::List {
            after: after.map(str::to_owned),
            limit: 20,
        }),
        Operation::Read(_) => Ok(Command::Read),
        Operation::Save => {
            let command: SavedSearchCommand =
                serde_json::from_slice(request.body()).map_err(|_| invalid())?;
            command.validate().map_err(|_| invalid())?;
            Ok(Command::Save(command))
        }
        Operation::Delete(id) => {
            let command: DeleteSavedSearch =
                serde_json::from_slice(request.body()).map_err(|_| invalid())?;
            command.validate().map_err(|_| invalid())?;
            if command.id != id {
                return Err(invalid());
            }
            Ok(Command::Delete(command))
        }
    }
}

impl Service {
    /// Resolve execution attribution under independent current search.read
    /// authority. A query.execute grant must never imply access to saved SQL.
    pub(crate) async fn resolve_query_search(
        &self,
        session: &Session,
        actor: &str,
        team: &str,
        id: &str,
        revision: i64,
        sql: &str,
    ) -> Result<Option<SavedSearch>, Reply> {
        if !crate::uuid(team) || !crate::uuid(id) || revision < 1 {
            return Ok(None);
        }
        let request = Request::get(format!("/api/teams/{team}/searches/{id}"))
            .body(Vec::new())
            .map_err(|_| error(400, "invalid_request"))?;
        let lease = match self.authorize(session, &request).await {
            Ok(lease) => lease,
            Err(reply) if reply.status == StatusCode::FORBIDDEN => return Ok(None),
            Err(reply) => return Err(reply),
        };
        let mut connection = self.database.connect(lease.clone()).await?;
        let search = match connection.store.saved_search(actor, team, id).await {
            Ok(search) => Some(search),
            Err(lookout_store::Error::Denied) => None,
            Err(error) => return Err(storage_error(error, false)),
        };
        connection.close().await?;
        // The resolved document is staged until its own original read lease
        // permits publication into the query's independently admitted work.
        let mut current = lease.lock().await;
        current
            .publish(|| search.filter(|search| search.revision == revision && search.sql == sql))
            .await
            .map_err(crate::access_error)
    }
    pub(crate) async fn saved_search_request(
        &self,
        session: &Session,
        request: &Request<Vec<u8>>,
        target: Route<'_>,
    ) -> Result<Reply, Reply> {
        let command = parse(&target, request)?;
        let mutation = matches!(command, Command::Save(_) | Command::Delete(_));
        // Explicit search.read/search.write authority is independent of telemetry
        // access. Authored SQL may contain literals and is disclosed only to its
        // chosen audience; execution always obtains separate current admission.
        let lease = self.authorize(session, request).await?;
        let mut connection = self.database.connect(lease.clone()).await?;
        let principal = session.identity().principal();
        let actor = connection
            .store
            .actor_for_identity(&principal.issuer, &principal.subject)
            .await
            .map_err(|e| storage_error(e, false))?;
        let body = match command {
            Command::List { after, limit } => serde_json::to_vec(
                &connection
                    .store
                    .saved_searches(&actor, target.team, after.as_deref(), limit)
                    .await
                    .map_err(|e| storage_error(e, false))?,
            ),
            Command::Read => {
                let Operation::Read(id) = target.operation else {
                    return Err(unavailable(false));
                };
                serde_json::to_vec(
                    &connection
                        .store
                        .saved_search(&actor, target.team, id)
                        .await
                        .map_err(|e| storage_error(e, false))?,
                )
            }
            Command::Save(command) => serde_json::to_vec(
                &connection
                    .store
                    .save_search(&actor, target.team, &command)
                    .await
                    .map_err(|e| storage_error(e, true))?,
            ),
            Command::Delete(command) => serde_json::to_vec(
                &connection
                    .store
                    .delete_saved_search(&actor, target.team, &command)
                    .await
                    .map_err(|e| storage_error(e, true))?,
            ),
        }
        .map_err(|_| unavailable(mutation))?;
        connection
            .close()
            .await
            .map_err(|_| unavailable(mutation))?;
        Ok(Reply {
            status: StatusCode::OK,
            body,
            lease: Some(ReplyLease::Request(lease)),
            headers: None,
            _cause: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const TEAM: &str = "00000000-0000-4000-8000-000000000001";
    const SEARCH: &str = "00000000-0000-4000-8000-000000000002";

    #[test]
    fn routes_bind_canonical_team_search_and_method() {
        let list = format!("/api/teams/{TEAM}/searches");
        assert!(matches!(
            route(&Method::GET, &list).unwrap().operation,
            Operation::List(None)
        ));
        assert!(matches!(
            route(&Method::POST, &list).unwrap().operation,
            Operation::Save
        ));
        let read = format!("{list}/{SEARCH}");
        let parsed = route(&Method::GET, &read).unwrap();
        assert_eq!(parsed.team, TEAM);
        assert!(matches!(parsed.operation, Operation::Read(id) if id == SEARCH));
        assert!(route(&Method::POST, &read).is_none());
        assert!(route(&Method::DELETE, &read).is_none());
        assert!(route(&Method::GET, &format!("{list}/after/{SEARCH}")).is_some());
        assert!(route(&Method::POST, &format!("{list}/after/{SEARCH}")).is_none());
        assert!(route(&Method::GET, &format!("{list}/after/not-an-id")).is_none());
        let delete = format!("{read}/delete");
        assert!(
            matches!(route(&Method::POST, &delete).unwrap().operation, Operation::Delete(id) if id == SEARCH)
        );
        assert!(route(&Method::GET, &delete).is_none());
        for path in [
            format!("{list}/"),
            format!("{read}/"),
            format!("{delete}/"),
            "/api/teams/not-a-team/searches".into(),
            format!("{list}/%32"),
            format!("{list}/00000000-0000-4000-8000-00000000000A"),
        ] {
            assert!(route(&Method::GET, &path).is_none());
            assert!(route(&Method::POST, &path).is_none());
        }
    }

    #[test]
    fn pagination_rejects_ambiguous_or_unbounded_inputs() {
        let path = format!("/api/teams/{TEAM}/searches");
        let target = route(&Method::GET, &path).unwrap();
        let request = Request::get(&path).body(Vec::new()).unwrap();
        assert!(matches!(
            parse(&target, &request).unwrap_or_else(|_| panic!("valid default page")),
            Command::List {
                after: None,
                limit: 20
            }
        ));
        let next_path = format!("{path}/after/{SEARCH}");
        let target = route(&Method::GET, &next_path).unwrap();
        let request = Request::get(&next_path).body(Vec::new()).unwrap();
        assert!(
            matches!(parse(&target, &request).unwrap_or_else(|_| panic!("valid cursor")), Command::List { after: Some(id), limit: 20 } if id == SEARCH)
        );
        let target = route(&Method::GET, &path).unwrap();
        for query in [
            "limit=2",
            "limit=0",
            "limit=101",
            "limit=1&limit=2",
            "after=bad",
            "actor=x",
            "limit=%32",
            "limit=+2",
            "after=",
            "limit=2&",
        ] {
            let request = Request::get(format!("{path}?{query}"))
                .body(Vec::new())
                .unwrap();
            assert!(parse(&target, &request).is_err(), "{query}");
        }
        let request = Request::get(&path).body(b"unexpected".to_vec()).unwrap();
        assert!(parse(&target, &request).is_err());
    }

    #[test]
    fn save_and_delete_reject_forged_actor_unknown_fields_and_wrong_revision() {
        let path = format!("/api/teams/{TEAM}/searches");
        let target = route(&Method::POST, &path).unwrap();
        let valid = json!({"id":SEARCH,"title":"Errors","sql":"SELECT ts FROM logs", "visibility":"team","expected_revision":0,"request_key":"save-1"});
        let request = |value: serde_json::Value| {
            Request::post(&path)
                .header("content-type", "application/json")
                .body(value.to_string().into_bytes())
                .unwrap()
        };
        assert!(matches!(
            parse(&target, &request(valid.clone())).unwrap_or_else(|_| panic!("valid saved draft")),
            Command::Save(_)
        ));
        for (field, value) in [
            ("actor", json!(TEAM)),
            ("team_id", json!(TEAM)),
            ("expected_revision", json!(-1)),
            ("sql", json!("x".repeat(32769))),
            ("visibility", json!("public")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(parse(&target, &request(invalid)).is_err());
        }
        let invalid = Request::post(&path)
            .header("content-type", "application/json")
            .body(vec![b' '; 65537])
            .unwrap();
        assert!(parse(&target, &invalid).is_err());
        let delete_path = format!("{path}/{SEARCH}/delete");
        let delete = route(&Method::POST, &delete_path).unwrap();
        let valid = json!({"id":SEARCH,"expected_revision":1,"request_key":"delete-1"});
        assert!(matches!(
            parse(&delete, &request(valid.clone())).unwrap_or_else(|_| panic!("valid deletion")),
            Command::Delete(_)
        ));
        let mut wrong = valid;
        wrong["id"] = TEAM.into();
        assert!(parse(&delete, &request(wrong)).is_err());
    }
}
