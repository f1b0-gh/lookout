//! Tenant HTTP service. Only admitted, typed reads cross the private fixture socket.
use super::{Authority, Result, case, next, send, string};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Write, os::fd::AsFd, path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream, unix::pipe},
    sync::Mutex,
    time::timeout,
};
#[path = "receiver_http.rs"]
mod wire;
use wire::Reply;

struct Site {
    owner: Authority,
    audit: Vec<Value>,
}

fn refused(_: Box<dyn std::error::Error + Send + Sync>) -> Value {
    json!({"allow":false,"reason":"authority_refused"})
}

impl Site {
    fn record(&mut self, stage: &str, decision: &Value) -> bool {
        let mut row = json!({"stage":stage});
        for key in [
            "allow",
            "grant",
            "pdp",
            "dogwood",
            "principal",
            "tenant",
            "body_sha256",
            "policy_version",
            "reason",
            "gnap_status",
            "issuer_key_sha256",
        ] {
            if let Some(value) = decision.get(key) {
                row[key] = value.clone();
            }
        }
        self.audit.push(row);
        decision["allow"] == true
    }

    async fn release(&mut self, admissions: &[String], reply: &Reply) -> Result<bool> {
        let digest = format!("{:x}", Sha256::digest(&reply.body));
        for handle in admissions.iter().rev() {
            let receipt = self
                .owner
                .release(handle, &reply.body)
                .await
                .unwrap_or_else(refused);
            if !self.record("release", &receipt) {
                return Ok(false);
            }
            if string(&receipt, "result_sha256")? != digest {
                return Err("release receipt differs from the outgoing HTTP body".into());
            }
        }
        Ok(true)
    }
}

async fn source(run: &Path, command: &Value) -> Result<Value> {
    let mut socket = UnixStream::connect(run.join("source.sock")).await?;
    let mut data = serde_json::to_vec(command)?;
    data.push(b'\n');
    socket.write_all(&data).await?;
    socket.shutdown().await?;
    let mut bytes = Vec::new();
    BufReader::new(socket)
        .take((wire::MAX_BODY + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .await?;
    if bytes.len() > wire::MAX_BODY || !bytes.ends_with(b"\n") {
        return Err("invalid source reply".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Event {
    id: i64,
    ts: String,
    src_ip: std::net::Ipv4Addr,
}

#[derive(Deserialize)]
struct SearchResult {
    rows: Vec<Event>,
    native_query_id: String,
}

async fn deliver(
    site: &Mutex<Site>,
    run: &Path,
    request: &Value,
    decision: &Value,
    admissions: &mut Vec<String>,
) -> Result<Reply> {
    let tenant = string(decision, "tenant")?;
    let body = string(request, "body")?;
    let mut export_policy = Value::Null;
    let command = match string(decision, "op")? {
        "search" => json!({"op":"search", "ip":string(decision,"ip")?}),
        "summary" => {
            let mut state = site.lock().await;
            let export = state.owner.export(body).await.unwrap_or_else(refused);
            if !state.record("export", &export) {
                return Reply::denied();
            }
            admissions.push(string(&export, "context")?.to_owned());
            export_policy = export["policy_version"].clone();
            json!({"op":"summary"})
        }
        _ => return Reply::denied(),
    };
    let data = timeout(Duration::from_secs(60), source(run, &command)).await??;
    if data["status"] == "unavailable" {
        return unavailable();
    }
    let mut evidence = None;
    let value = if command["op"] == "search" {
        let result: SearchResult = serde_json::from_value(data)?;
        if result.rows.len() > 200 {
            return unavailable();
        }
        let execution = uuid::Uuid::new_v4().to_string();
        let response = json!({"status":"complete","coverage":"provisional","tenant":tenant,"execution":execution,"rows":result.rows});
        let query: Value = serde_json::from_str(body)?;
        let record = json!({"case":case(tenant)?,"response":response,"principal":decision["principal"],
            "policy":decision["policy_version"],"request_sha256":decision["body_sha256"],
            "window":[query["from"],query["to"]],"native_query_id":result.native_query_id});
        evidence = Some((run.join(format!("execution-{execution}.json")), record));
        response
    } else {
        json!({"tenant":tenant, "source":"customer-antalya","projection":super::PROJECTION,"revision":1,
            "policy":export_policy,"coverage":"provisional","rule":string(&data,"rule")?,
            "count":data["count"].as_u64().ok_or("missing rule count")?,
            "window_start":string(&data,"window_start")?, "window_end":string(&data,"window_end")?})
    };
    let reply = Reply::json(StatusCode::OK, &value)?;
    if !site.lock().await.release(admissions, &reply).await? {
        return Reply::denied();
    }
    if let Some((path, record)) = evidence {
        let pending = path.with_extension("pending");
        let mut file = std::fs::File::create_new(&pending)?;
        let publish = || -> Result<()> {
            serde_json::to_writer(&mut file, &record)?;
            file.write_all(b"\n")?;
            drop(file);
            std::fs::rename(&pending, &path)?;
            Ok(())
        };
        if let Err(error) = publish() {
            std::fs::remove_file(pending)?;
            return Err(error);
        }
    }
    Ok(reply)
}

fn unavailable() -> Result<Reply> {
    Reply::json(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({"status":"unavailable","coverage":"unknown"}),
    )
}

async fn dispatch(site: &Mutex<Site>, run: &Path, request: Value) -> Result<Reply> {
    let mut state = site.lock().await;
    let decision = state.owner.handle(&request).await.unwrap_or_else(refused);
    if request["path"] == "/gnap/grant" {
        let status = if decision.get("access_token").is_some() {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        return Reply::json(status, &decision);
    }
    if !state.record("admission", &decision) {
        return Reply::denied();
    }
    let mut admissions = vec![string(&decision, "context")?.to_owned()];
    drop(state);
    let result = deliver(site, run, &request, &decision, &mut admissions).await;
    let mut state = site.lock().await;
    for handle in admissions {
        state.owner.pending.remove(&handle);
    }
    result
}

async fn http_loop(listener: UnixListener, run: &Path, site: &Mutex<Site>) -> Result<()> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let reply = match timeout(Duration::from_secs(30), wire::request(&mut socket)).await {
            Ok(Ok(request)) => match dispatch(site, run, request).await {
                Ok(reply) => reply,
                Err(error) => {
                    eprintln!("tenant HTTP read or release failed: {error}");
                    unavailable()?
                }
            },
            _ => Reply::json(
                StatusCode::BAD_REQUEST,
                &json!({"status":"invalid_request"}),
            )?,
        };
        // A disconnected client ends this exchange; the next connection still gets served.
        let _ = timeout(Duration::from_secs(30), reply.write(socket)).await;
    }
}

async fn controls(site: &Mutex<Site>) -> Result<()> {
    let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
    let mut pipe = BufReader::new(pipe::Receiver::from_owned_fd(fd)?);
    loop {
        let mut line = Vec::new();
        if (&mut pipe)
            .take(524289)
            .read_until(b'\n', &mut line)
            .await?
            == 0
        {
            return Ok(());
        }
        if line.len() > 524288 || !line.ends_with(b"\n") {
            return Err("invalid operator frame".into());
        }
        let v: Value = serde_json::from_slice(&line)?;
        let mut state = site.lock().await;
        let result = match string(&v, "command")? {
            "audit" => Ok(json!({"audit":state.audit})),
            "incident" => state.owner.incident.record(
                v["active"].as_bool().ok_or("missing incident state")?,
                string(&v, "source")?,
            ),
            "revoke" => state.owner.revoke(),
            _ => Err("unknown private operator command".into()),
        };
        send(&mut std::io::stdout().lock(), result)?;
    }
}

pub(crate) async fn serve(name: &str, run: &Path) -> Result<()> {
    let init = next(&mut std::io::stdin().lock())?.ok_or("missing trust provisioning")?;
    if string(&init, "command")? != "provision" {
        return Err("expected trust provisioning".into());
    }
    let site = Mutex::new(Site {
        owner: Authority::new(name, &init["public"]).await?,
        audit: Vec::new(),
    });
    let path = run.join("api.sock");
    let listener = UnixListener::bind(&path)?;
    send(
        &mut std::io::stdout().lock(),
        Ok(site.lock().await.owner.identity()),
    )?;
    let result = tokio::select! {
        result = controls(&site) => result,
        result = http_loop(listener, run, &site) => result,
    };
    let _ = std::fs::remove_file(path);
    site.into_inner().owner.store.close().await?;
    result
}
