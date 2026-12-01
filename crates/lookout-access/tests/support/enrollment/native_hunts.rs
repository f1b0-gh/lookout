//! Joined acceptance through the running Huntr worker and its enrolled physical target.
use crate::{Clock, Result};
use lookout_auth::{BrowserAuth, Session};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;

#[path = "native_hunt_checkpoint.rs"]
mod rank_checkpoint;
#[path = "native_hunt_retention.rs"]
mod retention;
#[path = "native_hunt_scale.rs"]
mod scale;

const TEAM: &str = "00000000-0000-4000-8000-000000000003";

#[derive(Clone)]
struct Cases {
    service: Arc<lookout_api::Service>,
    source_request: Option<String>,
    replay: Option<String>,
    checkpoint: Option<&'static str>,
    client: Client,
    url: String,
}
impl Cases {
    async fn response(
        &self,
        session: Option<&Session>,
        csrf: bool,
        path: &str,
        body: &Value,
    ) -> Result<reqwest::Response> {
        let mut request = self
            .client
            .post(format!("{}{path}", self.url))
            .header("host", "client.example")
            .header("origin", "https://client.example")
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(request_id) = &self.source_request {
            request = request.header("x-lookout-hunt-request", request_id);
        }
        if let Some(replay) = &self.replay {
            request = request.header("x-lookout-hunt-replay", replay);
        }
        if let Some(mode) = self.checkpoint {
            request = request.header("x-lookout-hunt-checkpoint", mode);
        }
        if let Some(s) = session {
            request = request.header(
                "cookie",
                format!("__Host-lookout_session={}", s.token().expose()),
            );
            if csrf {
                request = request.header("x-csrf-token", s.csrf().expose());
            }
        }
        Ok(request.send().await?)
    }

    async fn post_bytes(
        &self,
        session: Option<&Session>,
        csrf: bool,
        path: &str,
        body: &Value,
    ) -> Result<(u16, bytes::Bytes)> {
        let response = self.response(session, csrf, path, body).await?;
        if self.checkpoint.is_some() {
            // This signed fixture has fewer than 501 originals. Neither the
            // small governed view nor its denial may issue a corpus proof.
            for name in [
                "x-lookout-hunt-checkpoint",
                "x-lookout-hunt-checkpoint-prepared",
                "x-lookout-hunt-current-checkpoint",
            ] {
                assert!(response.headers().get(name).is_none());
            }
        }
        Ok((response.status().as_u16(), response.bytes().await?))
    }
    async fn post(
        &self,
        session: Option<&Session>,
        csrf: bool,
        path: &str,
        body: &Value,
    ) -> Result<(u16, Value)> {
        let (status, bytes) = self.post_bytes(session, csrf, path, body).await?;
        Ok((status, serde_json::from_slice(&bytes)?))
    }
    async fn authorized(&self, actor: &Session, path: &str, body: &Value) -> Result<(u16, Value)> {
        let (status, bytes) = self.authorized_bytes(actor, path, body).await?;
        Ok((status, serde_json::from_slice(&bytes)?))
    }
    async fn authorized_bytes(
        &self,
        actor: &Session,
        path: &str,
        body: &Value,
    ) -> Result<(u16, bytes::Bytes)> {
        let until = tokio::time::Instant::now() + Duration::from_secs(195);
        loop {
            let (status, bytes) = self.post_bytes(Some(actor), true, path, body).await?;
            if !(status == 503
                || status == 409
                    && serde_json::from_slice::<Value>(&bytes)?["error"] == "result_changed")
                || tokio::time::Instant::now() >= until
            {
                return Ok((status, bytes));
            }
            eprintln!("signed hunt fixture retry after HTTP {status}");
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
}
pub(super) async fn check(
    service: lookout_api::Service,
    db: &tokio_postgres::Client,
    auth: &Arc<BrowserAuth>,
    alice: &Session,
    clock: &Arc<Clock>,
) -> Result<()> {
    let run = PathBuf::from(std::env::var("LOOKOUT_RUN")?);
    assert!(
        run.parent() == Some(std::path::Path::new("/tmp/lookout")) && run.canonicalize()? == run
    );
    let mut source = json!({
        "tenant":"tenant", "producer":"producer", "host_group":"dmz",
        "payload_fields":["message","host_group","src_ip","owner"],
        "definitions":{"name":{"component:name":"message"}}
    });
    let host = std::env::var("LOOKOUT_HUNT_HOST").as_deref() == Ok("1");
    if host {
        source["event_metadata_projection"] = json!("ecs-host-v1");
        source["payload_fields"] = json!([
            "message",
            "host_group",
            "src_ip",
            "owner",
            "host_id",
            "host_name"
        ]);
    }
    if std::env::var("LOOKOUT_HUNT_RANK_DESTINATION_IP").as_deref() == Ok("1") {
        source["destination_ip_filter"] = json!(true);
        source["payload_fields"]
            .as_array_mut()
            .ok_or("missing fixture fields")?
            .push(json!("dst_ip"));
    }
    let config = json!({
        "request_proof_seconds":120, "worker_socket":run.join("worker.sock"), "authority_socket":run.join("authority.sock"),
        "teams":{(TEAM):source}
    });
    let service = Arc::new(service.with_hunts(serde_json::from_value(config)?)?);
    // Every full run gets a new investigation and request in the external worker's ledger.
    let ids = db.query_one("UPDATE lookout.investigation SET id=gen_random_uuid() WHERE id='00000000-0000-4000-8000-000000000001' RETURNING id::text,gen_random_uuid()::text",&[]).await?;
    let case_id: String = ids.get(0);
    let request_id: String = ids.get(1);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let cases = Cases {
        service: service.clone(),
        source_request: None,
        replay: None,
        checkpoint: None,
        client: Client::builder()
            .timeout(Duration::from_secs(145))
            .build()?,
        url: format!(
            "http://{}/api/cases/{case_id}/hunts",
            listener.local_addr()?
        ),
    };
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(service.serve(listener, async {
        let _ = stopped.await;
    }));
    let result = exercise(cases, db, auth, alice, clock, &request_id, host).await;
    let _ = stop.send(());
    server.await??;
    let receipt = result?;
    std::fs::write(
        run.join("hunt-http-receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(())
}
fn gzip_view_request(
    path: &str,
    request_id: &str,
    session: &Session,
) -> Result<http::Request<Vec<u8>>> {
    Ok(http::Request::post(path)
        .header("host", "client.example")
        .header("origin", "https://client.example")
        .header("content-type", "application/json")
        .header("accept-encoding", "gzip")
        .header("x-lookout-hunt-request", request_id)
        .header(
            "cookie",
            format!("__Host-lookout_session={}", session.token().expose()),
        )
        .header("x-csrf-token", session.csrf().expose())
        .body(br#"{"page_size":1}"#.to_vec())?)
}

async fn observe_gzip_write(reply: lookout_api::Reply) -> Result<Value> {
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let reader = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (writer, _) = listener.accept().await?;
    let mut bytes = Vec::new();
    let mut bounded = reader.take(4 * 1024 * 1024 + 8192);
    let (written, read) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(30), reply.write_to(writer)),
        tokio::time::timeout(Duration::from_secs(35), bounded.read_to_end(&mut bytes))
    );
    let (outcome, kind, cause) = match written {
        Ok(Ok(())) => ("completed", None, None),
        Ok(Err(err)) => {
            let cause = match err.to_string().as_str() {
                "case membership lock ended" => "case membership lock ended",
                "case membership unavailable" => "case membership unavailable",
                "enrolled operation authority unavailable" => {
                    "enrolled operation authority unavailable"
                }
                _ => "other",
            };
            ("io_error", Some(format!("{:?}", err.kind())), Some(cause))
        }
        Err(_) => ("timed_out", None, None),
    };
    let frame = bytes.windows(4).position(|v| v == b"\r\n\r\n");
    let headers = frame.and_then(|end| std::str::from_utf8(&bytes[..end]).ok());
    let status = headers.and_then(|h| {
        h.lines()
            .next()?
            .strip_prefix("HTTP/1.1 ")?
            .split(' ')
            .next()?
            .parse::<u16>()
            .ok()
    });
    let length = headers.and_then(|h| {
        h.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
    });
    let gzip = headers.is_some_and(|h| {
        h.lines()
            .any(|line| line.eq_ignore_ascii_case("content-encoding: gzip"))
    });
    Ok(
        json!({"write_outcome":outcome,"io_error_kind":kind,"known_cause":cause,"socket_bytes":bytes.len(),
              "read_complete":matches!(read,Ok(Ok(_))) && bounded.limit()>0,"http_status":status,"content_length":length,"http_body_bytes":frame.map(|end| bytes.len()-end-4),
              "gzip_header":gzip,"gzip_body":frame.is_some_and(|end|bytes[end+4..].starts_with(&[0x1f,0x8b]))}),
    )
}

// Each probe exercises the production socket. A short, independently signed
// Charlie session bounds one lease without changing the shared clock or policy.
async fn gzip_delivery_checks(
    cases: &Cases,
    auth: &BrowserAuth,
    clock: &Clock,
    request_id: &str,
) -> Result<Value> {
    use lo_gnap_db::StoreClock;
    let path = format!("{}/view", reqwest::Url::parse(&cases.url)?.path());
    let view = Cases {
        source_request: Some(request_id.to_owned()),
        ..cases.clone()
    };
    let evidence = PathBuf::from(std::env::var("LOOKOUT_RUN")?).join("gzip-delivery.json");
    let mut observation = json!({});
    let control = crate::signin(auth, clock, "charlie").await?;
    let (status, page) = view
        .authorized(&control, "/view", &json!({"page_size":1}))
        .await?;
    if status != 200 || page["rows"][0]["status"] != "available" {
        return Err("pre-delivery gzip probe requires an available signed original".into());
    }
    for (field, expires) in [("revoked_session", false), ("expired_grant", true)] {
        let session = if expires {
            let start = auth.begin()?;
            let callback =
                crate::oidc::authorize(&start.authorization_url, "charlie", clock.now()?, 45)
                    .await?;
            let signed = auth.finish(start.browser.expose(), &callback).await?;
            if signed.expires_at().saturating_sub(clock.now()?) > 45 {
                return Err("issuer exceeded the requested probe lifetime".into());
            }
            signed
        } else {
            control.clone()
        };
        let request = || gzip_view_request(&path, request_id, &session);
        let live = observe_gzip_write(cases.service.handle(request()?).await).await?;
        observation[field] = json!({"live_control":live});
        std::fs::write(&evidence, serde_json::to_vec(&observation)?)?;
        if live["http_status"] != 200
            || live["write_outcome"] != "completed"
            || live["content_length"] != live["http_body_bytes"]
            || live["gzip_header"] != true
            || live["gzip_body"] != true
            || live["read_complete"] != true
        {
            return Err("current signed gzip probe did not publish its encoded original".into());
        }
        let reply = cases.service.handle(request()?).await;
        let remaining = session.expires_at().saturating_sub(clock.now()?);
        let active = auth.with_session(&session, || ()).is_ok();
        let held = std::time::Instant::now();
        if expires {
            tokio::time::sleep(Duration::from_secs(remaining.saturating_sub(1))).await;
            let end = tokio::time::Instant::now() + Duration::from_secs(3);
            while clock.now()? < session.expires_at() {
                if tokio::time::Instant::now() >= end {
                    return Err("signed expiry clock stopped advancing".into());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        } else {
            auth.logout(
                session.token().expose(),
                auth.origin(),
                session.csrf().expose(),
            )?;
        }
        let unavailable = matches!(
            auth.with_session(&session, || ()),
            Err(lookout_auth::Error::Session)
        );
        let sample = observe_gzip_write(reply).await?;
        observation[field]["prepared_session_active"] = json!(active);
        observation[field]["remaining_seconds_when_prepared"] = json!(remaining);
        observation[field]["held_ms"] = json!(held.elapsed().as_millis());
        observation[field]["session_unavailable_at_write"] = json!(unavailable);
        observation[field]["delivery"] = sample.clone();
        observation[format!("{field}_bytes")] = sample["socket_bytes"].clone();
        std::fs::write(&evidence, serde_json::to_vec(&observation)?)?;
        if !active
            || !unavailable
            || sample["read_complete"] != true
            || sample["socket_bytes"] != 0
            || sample["io_error_kind"] != "PermissionDenied"
            || sample["known_cause"] != "enrolled operation authority unavailable"
        {
            return Err(
                "stale signed gzip writer did not verify native denial with zero socket bytes"
                    .into(),
            );
        }
    }
    Ok(observation)
}
async fn exercise(
    cases: Cases,
    db: &tokio_postgres::Client,
    auth: &Arc<BrowserAuth>,
    alice: &Session,
    clock: &Arc<Clock>,
    request_id: &str,
    host: bool,
) -> Result<Value> {
    let bob = crate::signin(auth, clock, "bob").await?;
    add_member(db, &bob, "Bob").await?;
    let charlie = crate::signin(auth, clock, "charlie").await?;
    add_member(db, &charlie, "Charlie").await?;
    if std::env::var("LOOKOUT_HUNT_RETENTION").as_deref() == Ok("1") {
        return retention::exercise(&cases, db, alice, &charlie, request_id).await;
    }
    let mut submit = json!({"request_id":request_id,"hunt_reason":"Investigate relay resolution","start_us":1700000000000000_i64,"end_us":1700000000000100_i64,
        "event_filters":[{"field":"owner","value":"lab"},{"field":"src_ip","value":"192.0.2.1"}],
        "lookups":[{"ioc":"relay","definition":"name","predicates":[{"scope":"component","name":"name","op":"equal","value":"relay.example"}]}]});
    if host {
        submit["event_filters"].as_array_mut().unwrap().extend([
            json!({"field":"host.id","value":"endpoint-42"}),
            json!({"field":"host.name","value":"Relay.Example"}),
        ]);
    }
    let read = json!({});
    assert_eq!(cases.post(None, false, "/view", &read).await?.0, 401);
    assert_eq!(cases.post(Some(alice), false, "", &submit).await?.0, 403);
    let (denied, hidden) = cases.authorized(&bob, "/view", &read).await?;
    assert_eq!(denied, 403, "narrow field and row grant returned {hidden}");
    assert!(hidden.get("requests").is_none() && hidden.get("rows").is_none());
    let (status, refused) = cases.authorized(&bob, "", &submit).await?;
    assert_eq!(status, 403, "narrow grant on filtered create: {refused}");
    assert!(refused.get("requests").is_none() && refused.get("rows").is_none());
    if std::env::var_os("HUNT_SCALE_ROWS").is_some() {
        return Box::pin(scale::exercise(&cases, alice, &bob, auth, clock, &submit)).await;
    }
    let result = submit_ready(&cases, alice, &submit).await?;
    if std::env::var("LOOKOUT_HUNT_RANK_CHECKPOINT").as_deref() == Ok("1") {
        return rank_checkpoint::exercise(&cases, alice, &bob, request_id, &result).await;
    }
    let expected_ids: &[i64] = if host { &[0, 3] } else { &[0, 1, 2, 3] };
    let rows = assert_rows(&result, &[request_id], expected_ids, host);
    let shared_id: String = db
        .query_one("SELECT gen_random_uuid()::text", &[])
        .await?
        .get(0);
    let mut shared = submit.clone();
    shared["hunt_id"] = result["requests"][0]["hunt_id"].clone();
    shared["request_id"] = json!(&shared_id);
    let shared_view = submit_ready(&cases, &charlie, &shared).await?;
    assert_eq!(
        assert_rows(&shared_view, &[request_id, &shared_id], expected_ids, host),
        rows
    );
    let scoped = Cases {
        source_request: Some(request_id.to_owned()),
        ..cases.clone()
    };
    let (status, bytes) = scoped.authorized_bytes(alice, "/view", &read).await?;
    let selected: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(status, 200, "selected request {selected}");
    assert_eq!(selected["source_request_id"], request_id);
    assert_eq!(selected["requests"].as_array().unwrap().len(), 1);
    assert_eq!(
        assert_rows(&selected, &[request_id], expected_ids, host),
        rows
    );
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let replay = Cases {
        replay: Some(format!("{digest};0")),
        checkpoint: Some("v1"),
        ..scoped.clone()
    };
    let (status, compact) = replay.authorized(alice, "/view", &read).await?;
    assert_eq!(status, 200, "rank replay {compact}");
    assert_eq!(compact["sha256"], digest);
    assert_eq!(compact["rank_replay"], "v1");
    assert_eq!(compact["positions"], json!([0]));
    assert_eq!(compact["rows"], json!([selected["rows"][0]]));
    assert_eq!(compact["row_count"], expected_ids.len());
    let closing = Cases {
        checkpoint: Some("current-v1"),
        ..replay.clone()
    };
    let (status, guard) = closing.authorized(alice, "/view", &read).await?;
    assert_eq!(status, 200);
    assert_eq!(guard, compact);
    let (status, hidden) = replay.authorized(&bob, "/view", &read).await?;
    assert_eq!(status, 403);
    assert!(hidden.get("sha256").is_none() && hidden.get("rows").is_none());
    let (status, hidden) = scoped.authorized(&bob, "/view", &read).await?;
    assert_eq!(status, 403);
    assert!(hidden.get("rows").is_none() && hidden.get("requests").is_none());
    let (status, alice_released) = cases
        .authorized(alice, "/release", &json!({"request_id":request_id}))
        .await?;
    assert_eq!(status, 200, "release Alice {alice_released}");
    assert_eq!(
        assert_rows(&alice_released, &[&shared_id], expected_ids, host),
        rows
    );
    let (status, released) = scoped.authorized(alice, "/view", &read).await?;
    assert_eq!(status, 200);
    assert_eq!(released["rows"], json!([]));
    let (status, history) = cases
        .authorized(&charlie, "/release", &json!({"request_id":shared_id}))
        .await?;
    assert_eq!(status, 200, "release Charlie {history}");
    assert_eq!(history["rows"], json!([]));
    for (id, actor) in [(request_id, "alice"), (shared_id.as_str(), "charlie")] {
        let record = history["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["request_id"] == id)
            .unwrap();
        assert_eq!(record["status"], "released");
        assert_eq!(record["hunt_reason"], "Investigate relay resolution");
        assert_eq!(record["actor"]["subject"], actor);
        assert_eq!(record["end_actor"], record["actor"]);
        assert!(record["ended_us"].is_i64());
    }
    let absent_id: String = db
        .query_one("SELECT gen_random_uuid()::text", &[])
        .await?
        .get(0);
    let mut absent = submit.clone();
    absent["request_id"] = json!(&absent_id);
    if host {
        absent["event_filters"][3]["value"] = json!("relay.example");
    } else {
        absent["event_filters"][0]["value"] = json!("other-owner");
    }
    let empty = submit_ready(&cases, alice, &absent).await?;
    let record = empty["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["request_id"] == absent_id)
        .unwrap();
    assert_eq!(record["matched_count"], 0);
    assert_eq!(empty["rows"], json!([]));
    assert_eq!(
        cases
            .authorized(alice, "/release", &json!({"request_id":absent_id}))
            .await?
            .0,
        200
    );
    let filters = if host {
        let id_only = host_id_readback(&cases, alice, db, submit).await?;
        json!({"matched":rows.len(),"wrong_host_case":0,"narrow_grant_status":403,"host_id_only":id_only})
    } else {
        json!({"matched":rows.len(),"wrong_owner":0,"narrow_grant_status":403})
    };
    db.execute("UPDATE lookout.membership SET active=false WHERE actor_id='00000000-0000-4000-8000-000000000002'",&[]).await?;
    assert_eq!(cases.post(Some(alice), true, "/view", &read).await?.0, 403);
    Ok(
        json!({"create_status":200,"ready_count":rows.len(),"native_hot_read":true,"rows":rows,"two_signed_actors":true,"request_scoped_view":true,"same_original_filters":filters,"first_release_retained_rows":true,"last_release_removed_rows":true,"narrow_grant_status":denied,"unauthenticated_status":401,"missing_csrf_status":403,"released":true,"reason_retained":true,"revoked_member_status":403}),
    )
}

async fn host_id_readback(
    cases: &Cases,
    alice: &Session,
    db: &tokio_postgres::Client,
    mut submit: Value,
) -> Result<Value> {
    let id: String = db
        .query_one("SELECT gen_random_uuid()::text", &[])
        .await?
        .get(0);
    submit["request_id"] = json!(&id);
    submit["event_filters"] = json!([{"field":"host.id","value":"endpoint-42"}]);
    let read = submit_ready(cases, alice, &submit).await?;
    let rows = assert_rows(&read, &[&id], &[0, 2, 3], true);
    let null_row = read["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["occurrence_id"] == "relay-2")
        .unwrap();
    assert_eq!(null_row["payload"].get("host_name"), Some(&Value::Null));
    let (status, released) = cases
        .authorized(alice, "/release", &json!({"request_id":id}))
        .await?;
    assert_eq!(status, 200, "release host-ID request {released}");
    assert_eq!(released["rows"], json!([]));
    let ids: Vec<_> = rows.iter().map(|r| &r["occurrence_id"]).collect();
    Ok(
        json!({"occurrences":ids, "nullable_occurrence":null_row["occurrence_id"],
              "host_name":null_row["payload"]["host_name"],"released":true}),
    )
}

async fn add_member(db: &tokio_postgres::Client, session: &Session, name: &str) -> Result<()> {
    let member = session.identity().principal();
    db.execute("WITH actor AS (INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES(gen_random_uuid(),$1,$2,$3) RETURNING id) INSERT INTO lookout.membership(team_id,actor_id) SELECT $4::text::uuid, id FROM actor", &[&member.issuer, &member.subject, &name, &TEAM]).await?;
    Ok(())
}

async fn submit_ready(cases: &Cases, actor: &Session, submit: &Value) -> Result<Value> {
    let (status, mut view) = cases.authorized(actor, "", submit).await?;
    assert_eq!(status, 200, "submit {view}");
    let end = tokio::time::Instant::now() + Duration::from_secs(360);
    loop {
        let state = view["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["request_id"] == submit["request_id"])
            .unwrap()["status"]
            .as_str();
        match state {
            Some("ready") => return Ok(view),
            Some("searching" | "publishing" | "authorization_wait")
                if tokio::time::Instant::now() < end => {}
            _ => return Err(format!("submitted request did not become ready: {view}").into()),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (status, page) = if state == Some("authorization_wait") {
            cases.authorized(actor, "", submit).await?
        } else {
            cases.authorized(actor, "/view", &json!({})).await?
        };
        assert_eq!(status, 200, "view {page}");
        view = page;
    }
}

fn assert_rows(result: &Value, requests: &[&str], expected_ids: &[i64], host: bool) -> Vec<Value> {
    use std::collections::BTreeSet;
    let mut rows = Vec::new();
    let mut ids = BTreeSet::new();
    let source = result["rows"].as_array().unwrap();
    assert_eq!(source.len(), expected_ids.len());
    for &i in expected_ids {
        let row = source
            .iter()
            .find(|r| r["occurrence_id"] == format!("relay-{i}"))
            .unwrap();
        let mut expected = json!({"message":format!("relay.example event {i}"),"host_group":"dmz","owner":"lab","src_ip":"192.0.2.1"});
        if host {
            expected["host_id"] = json!("endpoint-42");
            expected["host_name"] = if i == 2 {
                Value::Null
            } else {
                json!("Relay.Example")
            };
        }
        assert_eq!(row["payload"], expected);
        assert_eq!(row["status"], "available");
        assert_eq!(row["event_time_us"], 1700000000000000_i64 + i);
        assert!(ids.insert(row["hot_id"].as_str().unwrap().parse::<i64>().unwrap()));
        let provenance: BTreeSet<_> = row["provenance"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                assert_eq!(p["iocs"], json!(["relay"]));
                p["request_id"].as_str().unwrap()
            })
            .collect();
        assert_eq!(provenance, requests.iter().copied().collect());
        rows.push(json!({"occurrence_id":row["occurrence_id"], "event_time_us":row["event_time_us"], "hot_id":row["hot_id"]}));
    }
    rows
}
