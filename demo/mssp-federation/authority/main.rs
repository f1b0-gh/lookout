//! Private campaign controller. The pipe is held by one trusted experiment driver.
#![forbid(unsafe_code)]
mod credential;
mod peers;
use credential::{Credential, seed};
use lo_gnap_as::{
    Server, ServerConfig,
    downstream::ResourceConstraintContext,
    preauthorization::continuity::{AcceptedProof, Approval, ApprovalRegistry},
};
use lo_gnap_core::{Access, AccessToken, ActorScope, Principal, TokenResponses, parse_response};
use lo_gnap_db::{
    Aes256Gcm, AuthorizationConstraint, GnapStore, OutputFence, OutputObservation, StoreClock,
    StoreOptions, SystemClock,
};
use lo_gnap_http::actor::{ActorJournal, Error as JournalError};
use lo_gnap_jwt::native::{JwtIssuer, MlDsa44PublicKey};
use lo_gnap_policy::{Decision, Permission, PolicySnapshot, Right, SharedPolicy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, Read, Write},
    sync::{Arc, Mutex},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ACTIONS: [&str; 6] = [
    "summary",
    "pivot",
    "evidence",
    "export",
    "alert_export",
    "alert_queue",
];
const PROJECTION: &str = "alerts-per-rule-15m-v1";
const ALERT_REF: &str = "customer-alert-ref-v1";
const RECIPIENT: &str = "mssp";

// One ephemeral compare/exchange store per tenant. The maintained GNAP registry
// owns the approval semantics, history and irreversible withdrawal tombstones.
#[derive(Default)]
struct Journal(Mutex<Option<Vec<u8>>>);
impl ActorJournal for Journal {
    fn load(&self) -> std::result::Result<Option<Vec<u8>>, JournalError> {
        Ok(self.0.lock().map_err(|_| JournalError::Unknown)?.clone())
    }
    fn compare_exchange(
        &self,
        old: Option<&[u8]>,
        new: &[u8],
    ) -> std::result::Result<(), JournalError> {
        let mut slot = self.0.lock().map_err(|_| JournalError::Unknown)?;
        if slot.as_deref() != old {
            return Err(JournalError::Unknown);
        }
        *slot = Some(new.to_vec());
        Ok(())
    }
}
fn rights(ops: &[&str]) -> Vec<Access> {
    ops.iter()
        .map(|s| Access::Reference((*s).to_owned()))
        .collect()
}
fn resource(tenant: &str, op: &str) -> String {
    let name = match op {
        "summary" | "export" => PROJECTION,
        "alert_export" | "alert_queue" => ALERT_REF,
        "pivot" => "ip-window-v1",
        "evidence" => "case-evidence-reference-v1",
        _ => "unknown",
    };
    format!("lookout:{tenant}:{RECIPIENT}:{name}")
}
fn policy(
    tenant: &str,
    analyst: &str,
    worker: &str,
    generation: u64,
    until: u64,
) -> Result<PolicySnapshot> {
    let mut rules = Vec::new();
    for op in ACTIONS {
        if tenant == "A" && matches!(op, "alert_export" | "alert_queue") {
            continue;
        }
        let did = if matches!(op, "export" | "alert_export") {
            worker
        } else {
            if generation > 1 || (tenant == "A" && op != "summary") {
                continue;
            }
            analyst
        };
        rules.push(format!("permit(principal, action == Action::{}, resource == Resource::{}) when {{ principal.subject == {} && principal.issuer == \"lo:authenticated-appkey\" }};",
            json!(op),json!(resource(tenant,op)),json!(did)));
    }
    let catalogue = ACTIONS.map(|op| Right {
        access: Access::Reference(op.to_owned()),
        checks: vec![Permission {
            action: op.to_owned(),
            resource: resource(tenant, op),
        }],
    });
    Ok(PolicySnapshot::from_document(&serde_json::to_vec(
        &json!({
            "version":1,"generation":generation,"expires_at":until,
            "source":rules.join("\n"),"actions":ACTIONS,"catalogue":catalogue,
        }),
    )?)?)
}
struct Tenant {
    name: &'static str,
    origin: String,
    audience: String,
    issuer_key: String,
    store: Arc<GnapStore>,
    server: Server,
    approvals: Arc<ApprovalRegistry>,
    policy: SharedPolicy,
    analyst: Arc<Credential>,
    worker: Credential,
    analyst_token: AccessToken,
    worker_token: AccessToken,
    until: u64,
}
async fn issue(
    server: &Server,
    store: &GnapStore,
    actor: &Credential,
    ops: &[&str],
) -> Result<AccessToken> {
    let body = serde_json::to_vec(
        &json!({"client":{"key":lo_sig_appkey::key_id(&actor.binding)},"access_token":{"access":rights(ops)}}),
    )?;
    let proof = actor
        .request(
            &format!("{}/gnap/grant", server.origin()),
            None,
            body,
            store,
        )
        .await?;
    let response = Box::pin(server.dispatch(&proof)).await?;
    if response.status != 200 {
        return Err(format!("grant issuance HTTP {}", response.status).into());
    }
    match parse_response(&response.body)?.access_token {
        Some(TokenResponses::Single(token)) => Ok(token),
        _ => Err("missing single holder-bound token".into()),
    }
}
async fn start_server(
    name: &str,
    origin: &str,
    audience: &str,
    policy: &SharedPolicy,
    approvals: &Arc<ApprovalRegistry>,
) -> Result<(Arc<GnapStore>, String, Server)> {
    let store = Arc::new(
        lo_gnap_db::LedgerFixture::start(&format!("mssp-{}", name.to_ascii_lowercase()))
            .await?
            .into_store(
                Arc::new(Aes256Gcm::new(seed()?)?),
                Arc::new(SystemClock),
                StoreOptions::default(),
                lo_gnap_db::Admission::default(),
                seed()?,
            )
            .await?,
    );
    let jwt_seed = seed()?;
    let issuer_key = format!(
        "{:x}",
        Sha256::digest(MlDsa44PublicKey::from_seed(&jwt_seed).as_bytes())
    );
    let issuer = JwtIssuer::from_seed(&jwt_seed, origin, &format!("mssp-{name}"), audience)?;
    let server = Server::new(
        ServerConfig {
            origin: origin.to_owned(),
            grant_lifetime: 1800,
            token_lifetime: 1800,
            management_lifetime: 1800,
        },
        store.clone(),
        policy.clone(),
        issuer,
        Arc::new(SystemClock),
    )?
    .with_required_preauthorizer(approvals.clone());
    Ok((store, issuer_key, server))
}
impl Tenant {
    async fn provision(name: &'static str, analyst: Arc<Credential>) -> Result<Self> {
        let origin = format!(
            "https://as-{}.experiment.invalid",
            name.to_ascii_lowercase()
        );
        let audience = format!(
            "https://lookout-{}.experiment.invalid",
            name.to_ascii_lowercase()
        );
        let worker = Credential::provision(&format!("hsig-lo-http-v1:worker-{name}"))?;
        let now = SystemClock.now()?;
        let until = now.checked_add(3600).ok_or("clock overflow")?;
        let (reader_ops, worker_ops): (&[&str], &[&str]) = if name == "A" {
            (&["summary"], &["export"])
        } else {
            (
                &["summary", "pivot", "evidence", "alert_queue"],
                &["export", "alert_export"],
            )
        };
        let approval = |id: &str, actor: &Credential, ops: &[&str]| -> Result<Approval> {
            Ok(Approval {
                id: id.to_owned(),
                revision: 1,
                scope: ActorScope::unscoped(Some(actor.did()))?,
                issuer: origin.clone(),
                audience: audience.clone(),
                rights: rights(ops),
                proofs: vec![AcceptedProof::HttpSig],
                not_before: now,
                expires_at: until,
                may_delegate: false,
                constraints: vec![AuthorizationConstraint::Account {
                    tenant: name.to_owned(),
                    audience: audience.clone(),
                    account: RECIPIENT.to_owned(),
                }],
            })
        };
        let approvals = Arc::new(ApprovalRegistry::provision(
            Arc::new(Journal::default()),
            vec![
                approval("analyst", &analyst, reader_ops)?,
                approval("export-worker", &worker, worker_ops)?,
            ],
            now,
        )?);
        let policy =
            SharedPolicy::new(policy(name, &analyst.did(), &worker.did(), 1, until)?, now)?;
        let (store, issuer_key, server) =
            start_server(name, &origin, &audience, &policy, &approvals).await?;
        let analyst_token = issue(&server, &store, &analyst, reader_ops).await?;
        let worker_token = issue(&server, &store, &worker, worker_ops).await?;
        Ok(Self {
            name,
            origin,
            audience,
            issuer_key,
            store,
            server,
            approvals,
            policy,
            analyst,
            worker,
            analyst_token,
            worker_token,
            until,
        })
    }

    fn snapshot(&self) -> Result<(PolicySnapshot, u64)> {
        Ok(self
            .policy
            .snapshot_with_clock(|| SystemClock.now().map_err(|_| lo_gnap_policy::Error::Clock))?)
    }
    fn revoke(&self) -> Result<Value> {
        let now = SystemClock.now()?;
        self.approvals.withdraw("analyst", now)?;
        let next = policy(
            self.name,
            &self.analyst.did(),
            &self.worker.did(),
            2,
            self.until,
        )?;
        self.policy.replace(next, now)?;
        let (snapshot, _) = self.snapshot()?;
        Ok(
            json!({"allow":true,"tenant":self.name,"op":"revoke","principal":"local-campaign-admin","policy_version":snapshot.version()}),
        )
    }
    async fn decide(
        &self,
        op: &str,
        body: &Value,
        holder: &Credential,
        token: &AccessToken,
    ) -> Result<Value> {
        let digest_body = serde_json::to_vec(body)?;
        let digest = format!("{:x}", Sha256::digest(&digest_body));
        let uri = format!("{}/experiment/{op}", self.audience);
        let proof = holder
            .request(&uri, Some(token.value.expose()), digest_body, &self.store)
            .await?;
        let actor = proof
            .actor_did()
            .ok_or("missing native authenticated actor")?;
        // Names in the trusted route select the operation family. The requested
        // recipient and projection are also inputs to the concrete Cedar resource.
        // Unrecognized or absent values cannot alias a permitted resource ID.
        let output_projection = match op {
            "summary" | "export" => Some(PROJECTION),
            "alert_export" | "alert_queue" => Some(ALERT_REF),
            _ => None,
        };
        let (account, requested_resource) = if let Some(expected) = output_projection {
            let recipient = body.get("recipient").and_then(Value::as_str);
            let projection = body.get("projection").and_then(Value::as_str);
            let requested = if recipient == Some(RECIPIENT) && projection == Some(expected) {
                resource(self.name, op)
            } else {
                format!("lookout:{}:unreleased-projection", self.name)
            };
            (recipient, requested)
        } else {
            (Some(RECIPIENT), resource(self.name, op))
        };
        let permission = Permission {
            action: op.to_owned(),
            resource: requested_resource,
        };
        let (snapshot, now) = self.snapshot()?;
        let report = snapshot.evaluate_principal(
            &Principal {
                issuer: "lo:authenticated-appkey".into(),
                subject: actor.to_owned(),
            },
            &permission,
            proof.key_id(),
            now,
        )?;
        let permitted = report.decision == Decision::Allow && !report.truncated;
        let context = ResourceConstraintContext {
            tenant: self.name,
            action: op,
            resource: &permission.resource,
            account,
        };
        let authorization = Box::pin(self.server.authorize_resource_constrained_guarded_at(
            &proof,
            rights(&[op]),
            &self.audience,
            Some(&context),
        ))
        .await;
        let mut reply = json!({"allow":false,"tenant":self.name,"op":op,"principal":actor,"issuer":self.origin,"issuer_key_sha256":self.issuer_key,
            "policy_version":snapshot.version(),"policy_ids":report.policy_ids,"resource":permission.resource,"body_sha256":digest,
            "grant":"denied","pdp":if permitted{"allow"}else{"deny"}});
        if let Err(error) = &authorization {
            let status = error.reply(lo_gnap_http::Endpoint::Resource).status;
            reply["gnap_status"] = json!(status);
            if !matches!(status, 401 | 403) {
                reply["grant"] = json!("unavailable");
                reply["reason"] = json!("authority_unavailable");
            }
        }
        if let Ok(auth) = authorization {
            let (auth, observations) =
                OutputObservation::capture(Box::pin(self.server.refresh_resource(&auth))).await?;
            let fence = OutputFence::acquire(&observations).await?;
            fence.check_public_admission().await?;
            let (current, now) = self.snapshot()?;
            auth.check_at(now)?;
            fence.reject_withdrawal()?;
            if current.version() != snapshot.version() {
                return Err("policy changed during release".into());
            }
            reply["grant"] = json!("authorized");
            reply["allow"] = json!(permitted);
            reply["grant_id"] = json!(auth.claims().jti);
            reply["valid_until"] = json!(auth.valid_until());
        }
        Ok(reply)
    }
}
fn denied(request: &Value, why: &str) -> Value {
    json!({"allow":false,"tenant":request.get("tenant"),"op":request.get("op"),"principal":null,"policy_version":null,"reason":why})
}
async fn controls(a: &Tenant, b: &Tenant) -> Result<()> {
    let body = json!({"recipient": RECIPIENT, "projection": PROJECTION});
    for (scenario, holder, token, expected_policy) in [
        (
            "foreign_issuer",
            b.analyst.as_ref(),
            &a.analyst_token,
            "allow",
        ),
        ("wrong_holder", &b.worker, &b.analyst_token, "deny"),
    ] {
        let result = b.decide("summary", &body, holder, token).await?;
        if result["allow"] != false
            || result["grant"] != "denied"
            || result["pdp"] != expected_policy
        {
            return Err(format!("negative control failed: {scenario}").into());
        }
        println!("{}", json!({"control": scenario, "decision":result}));
    }
    b.policy.set_unavailable()?;
    if b.decide("summary", &body, &b.analyst, &b.analyst_token)
        .await
        .is_ok()
    {
        return Err("disabled policy source produced a decision".into());
    }
    let a_live = a
        .decide("summary", &body, &a.analyst, &a.analyst_token)
        .await?;
    if a_live["allow"] != true {
        return Err("other tenant lost authority".into());
    }
    println!(
        "{}",
        json!({"control":"unavailable_policy_source","tenant_b":"withheld","tenant_a":a_live})
    );
    Ok(())
}
async fn serve(check_controls: bool) -> Result<()> {
    let analyst = Arc::new(Credential::provision("hsig-lo-http-v1:mssp-analyst")?);
    let a = Tenant::provision("A", analyst.clone()).await?;
    let b = Tenant::provision("B", analyst).await?;
    if check_controls {
        controls(&a, &b).await?;
        a.store.close().await?;
        b.store.close().await?;
        return Ok(());
    }
    let input = std::io::stdin();
    let mut stdin = input.lock();
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    loop {
        let mut line = Vec::new();
        if (&mut stdin).take(65537).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.len() > 65536 || !line.ends_with(b"\n") {
            return Err("invalid command framing".into());
        }
        let value = lo_gnap_core::parse_json(&line).unwrap_or(Value::Null);
        let tenant = match value.get("tenant").and_then(Value::as_str) {
            Some("A") => Some(&a),
            Some("B") => Some(&b),
            _ => None,
        };
        let op = value.get("op").and_then(Value::as_str).unwrap_or("");
        let body = value.get("body").cloned().unwrap_or_else(|| json!({}));
        let valid = value.as_object().is_some_and(|o| {
            o.keys()
                .all(|k| matches!(k.as_str(), "tenant" | "op" | "body"))
        }) && body.is_object();
        let response = match (tenant, valid) {
            (Some(t), true) if op == "revoke" => t.revoke(),
            (Some(t), true) if ACTIONS.contains(&op) => {
                let (holder, token) = if matches!(op, "export" | "alert_export") {
                    (&t.worker, &t.worker_token)
                } else {
                    (t.analyst.as_ref(), &t.analyst_token)
                };
                t.decide(op, &body, holder, token).await
            }
            _ => Ok(denied(&value, "invalid_command")),
        };
        let response = response.unwrap_or_else(|error| {
            eprintln!("authority withheld {op}: {error}");
            denied(&value, "authority_unavailable")
        });
        serde_json::to_writer(&mut stdout, &response)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    a.store.close().await?;
    b.store.close().await?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let runtime = lookout_access::runtime()?;
    // stdin/stdout owners are deliberately confined to a single private thread.
    std::thread::Builder::new()
        .name("mssp-campaign".into())
        .stack_size(24 * 1024 * 1024)
        .spawn(move || {
            runtime.block_on(async {
                match args
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    [] => serve(false).await,
                    ["--controls"] => serve(true).await,
                    ["--signer"] => peers::signer(),
                    ["--issuer", name] => peers::issuer(name).await,
                    ["--receiver", name, run] => peers::receiver::serve(name, run.as_ref()).await,
                    _ => Err(
                        "expected --controls, --signer, --issuer TENANT or --receiver TENANT DIR"
                            .into(),
                    ),
                }
            })
        })?
        .join()
        .map_err(|_| "authority thread failed")?
}
