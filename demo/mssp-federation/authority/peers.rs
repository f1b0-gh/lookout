//! Role-separated private pipe adapters. HTTP metadata and payload are supplied by the transport.
use super::credential::{Credential, PublicActor};
use super::{Journal, Result, issue, rights, start_server};
#[path = "incident.rs"]
mod incident;
#[path = "receiver.rs"]
pub(super) mod receiver;
use incident::Incident;
use lo_gnap_as::{
    ResourceAuthorization, Server,
    downstream::ResourceConstraintContext,
    preauthorization::continuity::{AcceptedProof, Approval, ApprovalRegistry},
};
use lo_gnap_core::{Access, AccessToken, ActorScope, Principal, TokenResponses, parse_response};
use lo_gnap_db::{
    AuthorizationConstraint, OutputFence, OutputObservation, SlateGnapStore, StoreClock,
    SystemClock,
};
use lo_gnap_http::{AuthenticatedRequest, RequestEnvelope};
use lo_gnap_policy::{Decision, Permission, PolicySnapshot, Right, SharedPolicy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{BufRead, Read, Write},
    sync::Arc,
};

const OPS: [&str; 3] = ["search", "summary", "export"];
const SUMMARY: &str = "/api/summaries/alerts-per-rule-15m-v1";
const EXPORT: &str = "/api/exports/summary";
const PROJECTION: &str = "alerts-per-rule-15m-v1";
const ANALYST_DOMAIN: &str = "hsig-lo-http-v1:mssp-analyst";
const PRINCIPAL_ISSUER: &str = "lo:authenticated-appkey";

fn case(tenant: &str) -> Result<&'static str> {
    match tenant {
        "X1" => Ok("00000000-0000-4000-8000-000000000001"),
        "X2" => Ok("00000000-0000-4000-8000-000000000002"),
        _ => Err("unknown tenant".into()),
    }
}
fn host(tenant: &str, grant: bool) -> Result<String> {
    case(tenant)?;
    let role = if grant { "as" } else { "lookout" };
    Ok(format!(
        "{role}-{}.experiment.invalid",
        tenant.to_ascii_lowercase()
    ))
}
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {key}").into())
}
fn next(stdin: &mut impl BufRead) -> Result<Option<Value>> {
    let mut bytes = Vec::new();
    if stdin.take(524289).read_until(b'\n', &mut bytes)? == 0 {
        return Ok(None);
    }
    if bytes.len() > 524288 || !bytes.ends_with(b"\n") {
        return Err("invalid private frame".into());
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}
fn send(output: &mut impl Write, result: Result<Value>) -> Result<()> {
    let value = result.unwrap_or_else(|_| json!({"allow":false,"reason":"authority_refused"}));
    serde_json::to_writer(&mut *output, &value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
fn signed(
    actor: &Credential,
    tenant: &str,
    path: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> Result<Value> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err("invalid path".into());
    }
    let host = host(tenant, path == "/gnap/grant")?;
    let envelope = actor.sign(&format!("https://{host}{path}"), token, body)?;
    let mut headers = vec![("host".to_owned(), host)];
    for (name, value) in envelope.headers {
        headers.push((name, String::from_utf8(value)?));
    }
    Ok(
        json!({"request":{"method":envelope.method,"path":path,"headers":headers,"body":String::from_utf8(envelope.body)?}}),
    )
}
pub fn signer() -> Result<()> {
    let actor = Credential::provision(ANALYST_DOMAIN)?;
    let mut tokens = BTreeMap::<String, AccessToken>::new();
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    while let Some(v) = next(&mut input)? {
        let response = (|| -> Result<Value> {
            match string(&v, "command")? {
                "public" => Ok(json!({"public":actor.public()})),
                "grant" => {
                    let body = serde_json::to_vec(
                        &json!({"client":{"key":lo_sig_appkey::key_id(&actor.binding)},"access_token":{"access":rights(&["search","summary"])}}),
                    )?;
                    signed(&actor, string(&v, "tenant")?, "/gnap/grant", None, body)
                }
                "accept" => {
                    let tenant = string(&v, "tenant")?;
                    case(tenant)?;
                    let Some(TokenResponses::Single(token)) =
                        parse_response(&serde_json::to_vec(&v["grant"])?)?.access_token
                    else {
                        return Err("missing token".into());
                    };
                    if token.is_bearer() || token.access != rights(&["search", "summary"]) {
                        return Err("unexpected grant rights".into());
                    }
                    tokens.insert(tenant.into(), token);
                    Ok(json!({"accepted":true}))
                }
                "sign" => {
                    let token = tokens.get(string(&v, "token_tenant")?).ok_or("no grant")?;
                    signed(
                        &actor,
                        string(&v, "tenant")?,
                        string(&v, "path")?,
                        Some(token.value.expose()),
                        string(&v, "body")?.as_bytes().to_vec(),
                    )
                }
                _ => Err("unknown sender command".into()),
            }
        })();
        send(&mut output, response)?;
    }
    Ok(())
}

fn resource(tenant: &str, op: &str) -> Result<String> {
    let name = if op == "search" {
        case(tenant)?
    } else {
        PROJECTION
    };
    Ok(format!("lookout:{tenant}:Y:{name}"))
}
fn snapshot(
    tenant: &str,
    analyst: &str,
    worker: &str,
    generation: u64,
    until: u64,
) -> Result<PolicySnapshot> {
    let mut rules = Vec::new();
    let mut catalogue = Vec::new();
    for op in OPS {
        let resource = resource(tenant, op)?;
        let did = if op == "export" { worker } else { analyst };
        if op == "export" || generation == 1 {
            rules.push(format!("permit(principal, action == Action::{}, resource == Resource::{}) when {{ principal.subject == {} && principal.issuer == {} }};",json!(op),json!(resource),json!(did),json!(PRINCIPAL_ISSUER)));
        }
        catalogue.push(Right {
            access: Access::Reference(op.into()),
            checks: vec![Permission {
                action: op.into(),
                resource,
            }],
        });
    }
    Ok(PolicySnapshot::from_document(&serde_json::to_vec(
        &json!({"version":1,"generation":generation,"expires_at":until,"source":rules.join("\n"),"actions":OPS,"catalogue":catalogue}),
    )?)?)
}
struct Pending {
    authorization: ResourceAuthorization,
    decision: Value,
}
struct Authority {
    tenant: String,
    origin: String,
    audience: String,
    issuer_key: String,
    actor: PublicActor,
    worker: Credential,
    worker_token: AccessToken,
    approvals: Arc<ApprovalRegistry>,
    policy: SharedPolicy,
    server: Server,
    store: Arc<SlateGnapStore>,
    incident: Incident,
    pending: BTreeMap<String, Pending>,
    until: u64,
}

impl Authority {
    async fn new(tenant: &str, doc: &Value) -> Result<Self> {
        let origin = format!("https://{}", host(tenant, true)?);
        let audience = format!("https://{}", host(tenant, false)?);
        let actor = PublicActor::provision(doc)?;
        let worker = Credential::provision(&format!("hsig-lo-http-v1:worker-{tenant}"))?;
        let now = SystemClock.now()?;
        let until = now.checked_add(3600).ok_or("clock overflow")?;
        let approval = |id: &str, did: String, ops: &[&str]| -> Result<Approval> {
            Ok(Approval {
                id: id.into(),
                revision: 1,
                scope: ActorScope::unscoped(Some(did))?,
                issuer: origin.clone(),
                audience: audience.clone(),
                rights: rights(ops),
                proofs: vec![AcceptedProof::HttpSig],
                not_before: now,
                expires_at: until,
                may_delegate: false,
                constraints: vec![AuthorizationConstraint::Account {
                    tenant: tenant.into(),
                    audience: audience.clone(),
                    account: "Y".into(),
                }],
            })
        };
        let approvals = Arc::new(ApprovalRegistry::provision(
            Arc::new(Journal::default()),
            vec![
                approval("analyst", actor.did(), &["search", "summary"])?,
                approval("worker", worker.did(), &["export"])?,
            ],
            now,
        )?);
        let policy = SharedPolicy::new(
            snapshot(tenant, &actor.did(), &worker.did(), 1, until)?,
            now,
        )?;
        let (store, issuer_key, server) =
            start_server(tenant, &origin, &audience, &policy, &approvals).await?;
        let worker_token = issue(&server, &store, &worker, &["export"]).await?;
        let incident = Incident::new(tenant, case(tenant)?, &actor.did())?;
        Ok(Self {
            tenant: tenant.into(),
            origin,
            audience,
            actor,
            worker,
            approvals,
            policy,
            server,
            store,
            worker_token,
            issuer_key,
            incident,
            pending: BTreeMap::new(),
            until,
        })
    }
    fn identity(&self) -> Value {
        json!({"tenant":self.tenant,"issuer":self.origin,"issuer_key_sha256":self.issuer_key,
          "audience":self.audience,"analyst":self.actor.did(),"worker":self.worker.did(),"case":case(&self.tenant).ok()})
    }
    async fn handle(&mut self, request: &Value) -> Result<Value> {
        let path = string(request, "path")?;
        if !path.starts_with('/') || path.starts_with("//") || string(request, "method")? != "POST"
        {
            return Err("unsupported method/target".into());
        }
        let grant = path == "/gnap/grant";
        let expected = host(&self.tenant, grant)?;
        let fields: Vec<(String, String)> = serde_json::from_value(request["headers"].clone())?;
        let mut hosts = fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("host"));
        if hosts.next().map(|(_, v)| v) != Some(&expected) || hosts.next().is_some() {
            return Err("wrong Host".into());
        }
        let headers = fields
            .into_iter()
            .map(|(k, v)| (k, v.into_bytes()))
            .collect();
        let proof = self
            .actor
            .verify(
                RequestEnvelope::new(
                    "POST",
                    &format!("https://{expected}{path}"),
                    headers,
                    string(request, "body")?.as_bytes().to_vec(),
                )?,
                &self.store,
            )
            .await?;
        if grant {
            let response = Box::pin(self.server.dispatch(&proof)).await?;
            return Ok(lo_gnap_core::parse_json(&response.body)?);
        }
        self.admit(path, proof).await
    }
    async fn export(&mut self, body: &str) -> Result<Value> {
        let proof = self
            .worker
            .request(
                &format!("{}{EXPORT}", self.audience),
                Some(self.worker_token.value.expose()),
                body.as_bytes().to_vec(),
                &self.store,
            )
            .await?;
        self.admit(EXPORT, proof).await
    }
    fn current(&self) -> Result<(PolicySnapshot, u64)> {
        Ok(self
            .policy
            .snapshot_with_clock(|| SystemClock.now().map_err(|_| lo_gnap_policy::Error::Clock))?)
    }
    fn revoke(&mut self) -> Result<Value> {
        let now = SystemClock.now()?;
        self.approvals.withdraw("analyst", now)?;
        self.policy.replace(
            snapshot(
                &self.tenant,
                &self.actor.did(),
                &self.worker.did(),
                2,
                self.until,
            )?,
            now,
        )?;
        Ok(
            json!({"allow":true,"tenant":self.tenant,"op":"revoke","policy_version":self.current()?.0.version()}),
        )
    }
    async fn admit(&mut self, path: &str, proof: AuthenticatedRequest) -> Result<Value> {
        let actor = proof.actor_did().ok_or("missing authenticated DID")?;
        let body: Value = lo_gnap_core::parse_json(proof.body())?;
        let mut search_ip = None;
        let (op, in_scope) = match path {
            SUMMARY | EXPORT => {
                let op = if path == SUMMARY { "summary" } else { "export" };
                (op, body == json!({"recipient":"Y","projection":PROJECTION}))
            }
            p if p.starts_with("/api/cases/") && p.ends_with("/queries") => {
                let input = lookout_executor::Input::parse(proof.body())?;
                search_ip = input
                    .sql
                    .strip_prefix("SELECT id, ts, src_ip FROM logs WHERE src_ip = '")
                    .and_then(|suffix| suffix.strip_suffix("' ORDER BY id"))
                    .and_then(|text| {
                        text.parse::<std::net::Ipv4Addr>()
                            .ok()
                            .filter(|ip| ip.to_string() == text)
                    });
                let exact_window =
                    body["from"] == "2026-11-28T09:00:00Z" && body["to"] == "2026-11-28T09:15:00Z";
                let exact_fields = body.as_object().is_some_and(|o| o.len() == 3);
                (
                    "search",
                    p == format!("/api/cases/{}/queries", case(&self.tenant)?)
                        && search_ip.is_some()
                        && exact_window
                        && exact_fields,
                )
            }
            _ => return Err("unknown resource".into()),
        };
        let resource = if in_scope {
            resource(&self.tenant, op)?
        } else {
            format!("lookout:{}:outside-customer-policy", self.tenant)
        };
        let (policy, now) = self.current()?;
        let permission = Permission {
            action: op.into(),
            resource,
        };
        let report = policy.evaluate_principal(
            &Principal {
                issuer: PRINCIPAL_ISSUER.into(),
                subject: actor.into(),
            },
            &permission,
            proof.key_id(),
            now,
        )?;
        let cedar = report.decision == Decision::Allow && !report.truncated;
        let dogwood = if op == "search" {
            self.incident.evaluate(actor, now)?
        } else {
            json!({"decision":"not_applicable"})
        };
        let mut result = json!({"allow":false,"tenant":self.tenant,"op":op,"principal":actor,"issuer":self.origin,"issuer_key_sha256":self.issuer_key,"audience":self.audience,
            "policy_version":policy.version(),"policy_ids":report.policy_ids,"resource":permission.resource,"body_sha256":format!("{:x}",Sha256::digest(proof.body())),
            "grant":"denied","pdp":if cedar{"allow"}else{"deny"},"dogwood":dogwood});
        let context = ResourceConstraintContext {
            tenant: &self.tenant,
            action: op,
            resource: &permission.resource,
            account: Some("Y"),
        };
        let authorization = match Box::pin(self.server.authorize_resource_constrained_guarded_at(
            &proof,
            rights(&[op]),
            &self.audience,
            Some(&context),
        ))
        .await
        {
            Ok(auth) => auth,
            Err(e) => {
                result["gnap_status"] = json!(e.reply(lo_gnap_http::Endpoint::Resource).status);
                return Ok(result);
            }
        };
        result["grant"] = json!("authorized");
        result["grant_id"] = json!(authorization.claims().jti);
        result["valid_until"] = json!(authorization.valid_until());
        if !cedar || dogwood["decision"] == "deny" {
            return Ok(result);
        }
        self.pending
            .retain(|_, p| p.authorization.valid_until() > now);
        if self.pending.len() >= 32 {
            return Err("pending output capacity".into());
        }
        let handle = lo_gnap_binding_host::oauth_client::random_secret()
            .map_err(|_| "context generation")?;
        result["allow"] = json!(true);
        if let Some(ip) = search_ip {
            result["ip"] = json!(ip);
        }
        self.pending.insert(
            handle.expose().into(),
            Pending {
                authorization,
                decision: result.clone(),
            },
        );
        result["context"] = json!(handle.expose());
        Ok(result)
    }
    async fn release(&mut self, handle: &str, bytes: &[u8]) -> Result<Value> {
        let Pending {
            authorization,
            mut decision,
        } = self
            .pending
            .remove(handle)
            .ok_or("unknown or consumed release")?;
        decision["allow"] = json!(false);
        let (fresh, observations) = match OutputObservation::capture(Box::pin(
            self.server.refresh_resource(&authorization),
        ))
        .await
        {
            Ok(value) => value,
            Err(_) => {
                decision["grant"] = json!("denied");
                decision["reason"] = json!("current_authority_withheld");
                return Ok(decision);
            }
        };
        let fence = OutputFence::acquire(&observations).await?;
        fence.check_public_admission().await?;
        let (policy, now) = self.current()?;
        fresh.check_at(now)?;
        fence.reject_withdrawal()?;
        if json!(policy.version()) != decision["policy_version"] {
            return Ok(decision);
        }
        if decision["op"] == "search" {
            let report = self
                .incident
                .evaluate(string(&decision, "principal")?, now)?;
            let matches = report["decision"] == "allow"
                && report["revision"] == decision["dogwood"]["revision"];
            decision["dogwood"] = report;
            if !matches {
                return Ok(decision);
            }
        }
        decision["allow"] = json!(true);
        decision["result_sha256"] = json!(format!("{:x}", Sha256::digest(bytes)));
        Ok(decision)
    }
}

pub async fn issuer(name: &str) -> Result<()> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let init = next(&mut input)?.ok_or("missing trust provisioning")?;
    if string(&init, "command")? != "provision" {
        return Err("first command must provision customer trust".into());
    }
    let mut owner = Authority::new(name, &init["public"]).await?;
    send(&mut output, Ok(owner.identity()))?;
    while let Some(v) = next(&mut input)? {
        let result = async {
            match string(&v, "command")? {
                "http" => owner.handle(&v["request"]).await,
                "export" => owner.export(string(&v, "body")?).await,
                "discard" => {
                    owner.pending.remove(string(&v, "context")?);
                    Ok(json!({"discarded":true}))
                }
                "release" => {
                    owner
                        .release(string(&v, "context")?, string(&v, "result")?.as_bytes())
                        .await
                }
                "incident" => owner.incident.record(
                    v["active"].as_bool().ok_or("incident active")?,
                    string(&v, "source")?,
                ),
                "revoke" => owner.revoke(),
                _ => Err("unknown owner command".into()),
            }
        }
        .await;
        send(&mut output, result)?;
    }
    owner.store.close().await?;
    Ok(())
}
