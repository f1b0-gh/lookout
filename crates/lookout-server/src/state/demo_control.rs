//! Explicit create-only local demo release. Actor and approval names describe
//! the synthetic controller domain and cannot grant application users access.
use super::{generate, seed};
use crate::{
    Result,
    config::{private_directory, private_read, write_new},
    native_source,
};
use lo_control::{Approval, ControlAuthority, Direction, Operation, journal::ManagedJournal};
use lo_gnap_as::{
    Server, ServerConfig,
    policy_management::{DeploymentCommand, DeploymentManager, deployment_principal},
};
use lo_gnap_core::{BrowserSessionId, TokenResponses, VerifiedIdentity};
use lo_gnap_db::{SessionTokens, SlateGnapStore, StoreClock, SystemClock};
use lo_gnap_http::{ProofContext, RequestEnvelope, authenticate_request, sign_request};
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lo_pdp_sdk::{ActivationRequest, DeploymentContract};
use lo_policy_journal::evidence::PolicyEvidenceReference;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
};
const ORIGIN: &str = "https://controller.lookout-demo.invalid";
const AUDIENCE: &str = "https://release.lookout-demo.invalid";
const DOMAIN: &str = "lookout-demo-release";
const TENANT: &str = "lookout-demo";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    root: PathBuf,
    source_file: PathBuf,
    business_file: PathBuf,
    issuer: String,
    tokens: PathBuf,
    #[serde(default)]
    release_operations: Option<u8>,
    #[serde(default)]
    lifetime_seconds: Option<u64>,
}
struct SignatureClock;
impl lo_sig::Clock for SignatureClock {
    type Error = lo_gnap_db::StoreError;
    fn now(&self) -> std::result::Result<i64, Self::Error> {
        SystemClock
            .now()?
            .try_into()
            .map_err(|_| lo_gnap_db::StoreError::Clock)
    }
}
fn pin(root: &Path, name: &str, bytes: &[u8]) -> Result<Value> {
    let path = root.join(name);
    write_new(&path, bytes)?;
    Ok(json!({"path":path,"sha256":format!("{:x}",Sha256::digest(bytes))}))
}
/// The local demo operator drives a separately generated loopback OIDC issuer.
/// The maintained code-flow adapter verifies nonce, PKCE, issuer, audience and
/// signature before the identity can become an editor, activator or approver.
async fn actors(issuer: &str, token_root: &Path) -> Result<Vec<(VerifiedIdentity, SessionTokens)>> {
    private_directory(token_root)?;
    let provider = super::demo_oidc::provider(issuer).await?;
    let mut result = Vec::new();
    for name in ["demo-editor", "demo-activator", "demo-release-approver"] {
        let browser = BrowserSessionId(format!("synthetic-{name}"));
        let actor = super::demo_oidc::actor(&provider, name, browser, "", || {
            Ok(String::from_utf8(private_read(&token_root.join(name))?)?)
        })
        .await?;
        result.push(actor);
    }
    Ok(result)
}
fn bundle(operations: &[Operation], generation: u64, until: u64) -> Value {
    let catalogue: Vec<_> = operations.iter().map(Operation::right).collect();
    json!({"version":1,"expires_at":until,"policy":{"kind":"control","document":{"version":1,"generation":generation,"expires_at":until,"source":"permit(principal,action,resource);","actions":["apply","restore"],"catalogue":catalogue}}})
}
async fn select(
    store: &Arc<SlateGnapStore>,
    operations: &[Operation],
    actors: &[(VerifiedIdentity, SessionTokens)],
    until: u64,
    root: &Path,
) -> Result<(SharedPolicy, Value, VerifiedIdentity)> {
    for (actor, tokens) in actors {
        store.put_session(actor, tokens.clone()).await?;
    }
    let [(editor, _), (activator, _), (approver, _)] = actors else {
        return Err("Three verified demo approval actors are required".into());
    };
    let definition = serde_json::to_vec(
        &json!({"version":1,"policy_id":"demo-controller","purpose":"control",
        "policy_scope":{"tenant":TENANT,"audience":AUDIENCE},"activation_scope":{"tenant":TENANT,"audience":format!("{AUDIENCE}/activation")},
        "editors":[deployment_principal(editor.principal())?],"activators":[deployment_principal(activator.principal())?],"consumers":["demo-controller"],
        "valid_until":until,"mapping_digest":"11".repeat(32),"template":bundle(operations,1,until)}),
    )?;
    let contract = pin(root, "control-contract.json", &definition)?;
    let manager = DeploymentManager::new(
        store.clone(),
        DeploymentContract::from_document(&definition)?,
        Arc::new(SystemClock),
    );
    manager.provision("synthetic-initial", until).await?;
    for revision in 0u64..2 {
        let bytes = serde_json::to_vec(&bundle(operations, revision + 1, until))?;
        manager
            .prepare_from_session(
                editor.session(),
                DeploymentCommand::Publish {
                    expected: revision.checked_sub(1),
                    change_id: &format!("synthetic-publish-{revision}"),
                    document: &bytes,
                    accept_before: until,
                },
            )
            .await?
            .commit()
            .await?;
        let record = manager
            .candidate_revision(Some(revision))
            .await?
            .ok_or("Published synthetic revision is missing")?;
        manager
            .prepare_from_session(
                activator.session(),
                DeploymentCommand::Activate(&ActivationRequest {
                    expected: revision,
                    change_id: &format!("synthetic-activate-{revision}"),
                    target: Some(PolicyEvidenceReference {
                        revision: record.revision,
                        digest: record.digest,
                    }),
                    accept_before: until,
                }),
            )
            .await?
            .commit()
            .await?;
    }
    let selected = manager.prepare_active("demo-controller").await?;
    Ok((
        SharedPolicy::new(
            PolicySnapshot::from_document(selected.control_document()?)?,
            SystemClock.now()?,
        )?,
        contract,
        approver.clone(),
    ))
}
pub(crate) async fn run(path: &Path) -> Result<()> {
    let request: Request = crate::native::files::decode(&private_read(path)?)?;
    let scheduled = request.release_operations.is_some();
    let count = request.release_operations.unwrap_or(1);
    let lifetime = request
        .lifetime_seconds
        .unwrap_or(if scheduled { 14400 } else { 86400 });
    if !(1..=64).contains(&count)
        || lifetime < 300
        || lifetime > if scheduled { 14400 } else { 86400 }
    {
        return Err("Demo schedule requires 1..64 exact operations and an explicit bounded lifetime (at most four hours for scheduled releases)".into());
    }
    let root = &request.root;
    let parent = root.parent().ok_or("Missing demo run directory")?;
    private_directory(parent)?;
    if !parent.starts_with("/tmp/lookout")
        || parent == Path::new("/tmp/lookout")
        || root.file_name().is_none()
        || !root.components().all(|c| {
            matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )
        })
    {
        return Err(
            "Explicit create-only demo release requires a fresh root inside an owned private run"
                .into(),
        );
    }
    let source_bytes = private_read(&request.source_file)?;
    let source: native_source::Config = crate::native::files::decode(&source_bytes)?;
    let business_bytes = private_read(&request.business_file)?;
    let run: PathBuf = root.components().take(4).collect();
    private_directory(&run)?;
    if [
        &request.business_file,
        &request.source_file,
        &request.tokens,
    ]
    .iter()
    .any(|path| !path.starts_with(&run))
    {
        return Err("Local demo approval files must share the original private run".into());
    }
    crate::native::validate_demo_business(&business_bytes, &run).await?;
    let business: Value = crate::native::files::decode(&business_bytes)?;
    source.check_demo_source(&run)?;
    let prepared = source.open().await?;
    fs::DirBuilder::new().mode(0o700).create(root)?;
    let now = SystemClock.now()?;
    let until = now.checked_add(lifetime).ok_or("Clock overflow")?;
    let material = generate(ORIGIN, AUDIENCE, now, until)?;
    let journal_path = root.join("release-journal");
    fs::DirBuilder::new().mode(0o700).create(&journal_path)?;
    let journal = ManagedJournal::provision(&journal_path, DOMAIN)?;
    let revision = journal.revision()?;
    let plan = seed()?;
    let body = br#"{"purpose":"synthetic-demo-enrollment","generation":2}"#;
    let target = "https://participant.lookout-demo.invalid/enrollment";
    let base_operation = Operation::new(
        plan,
        2,
        TENANT,
        AUDIENCE,
        "PUT",
        target,
        Direction::Apply,
        body.to_vec(),
    )?;
    let operations = (0..count)
        .map(|index| {
            Ok(base_operation
                .clone()
                .with_control_revision(
                    DOMAIN,
                    revision
                        .checked_add(u64::from(index))
                        .ok_or("Release revision overflow")?,
                )?
                .with_participants(prepared.cohort.clone())?)
        })
        .collect::<Result<Vec<_>>>()?;
    let op = operations.first().ok_or("Missing exact source release")?;
    lookout_native::control_plan::release(op.clone())?;
    let store_root = root.join("gnap");
    fs::DirBuilder::new().mode(0o700).create(&store_root)?;
    let store = Arc::new(material.store(root, true).await?);
    let outcome = async {
        let verified = actors(&request.issuer, &request.tokens).await?;
        let (policy, contract, approver) = select(&store, &operations, &verified, until, root).await?;
        let binding = lo_appkey::Binding::decode(&material.binding)?;
        let keyset = lo_appkey::KeySet::decode(&material.keyset)?;
        let key = lo_appkey::MlDsa44Key::from_seed(&material.application_seed);
        let signer = lo_sig_appkey::HttpSigner::new(&key, &binding)?;
        let key_id = lo_sig_appkey::key_id(&binding);
        let approval_expires = until.min(approver.expires_at());
        let approvals = operations.iter().enumerate().map(|(index, operation)| Approval {
            id: if scheduled { format!("synthetic-local-source-release/{index}") } else { "synthetic-local-source-release".into() },
            revision: 1,
            key: key_id.clone(),
            identity: approver.clone(),
            operation: operation.clone(),
            expires_at: approval_expires,
        }).collect();
        let authority = Arc::new(ControlAuthority::new(policy.clone(), approvals, Arc::new(SystemClock))?);
        let issuer = lo_gnap_jwt::native::JwtIssuer::from_seed(&material.jwt_seed, ORIGIN, "demo-key", AUDIENCE)?;
        issuer.replace_from_seed_until(&material.jwt_seed, "demo-key", &[], until)?;
        let history = pin(root,"issuer-history.json",&issuer.export_history()?)?;
        let issuer_seed = pin(root, "issuer-seed", &material.jwt_seed)?;
        let issuer_config = json!({
            "version":1, "issuer":ORIGIN, "audience":AUDIENCE, "key_id":"demo-key",
            "seed":issuer_seed, "history":history, "retained":[], "observed_at":now, "valid_until":until
        });
        let issuer_file = pin(root,"issuer.json",&serde_json::to_vec(&issuer_config)?)?;
        let settings = ServerConfig {
            origin: ORIGIN.into(), grant_lifetime: 3600, token_lifetime: 3600, management_lifetime: 3600,
        };
        let server = Server::new(settings,store.clone(),policy,issuer,Arc::new(SystemClock))?
            .with_required_preauthorizer(authority);
        let checkpoint = lo_sig_appkey::TrustedCheckpoint {
            aid:lo_kernel::Aid(material.aid), head:(lo_kernel::Sn(1),material.head),
            observed_at:now, valid_until:until
        };
        let refs: Vec<&[u8]> = material.events.iter().map(Vec::as_slice).collect();
        let view = lo_sig_appkey::View {
            aid: binding.aid(), domain: binding.domain(), checkpoint: Some(&checkpoint),
            evidence: Some(lo_sig_appkey::Evidence {keyset:&keyset,events:&refs})
        };
        let signed = |uri: &str, token: Option<&str>, body: Vec<u8>, nonce: &str| -> Result<RequestEnvelope> {
            let mut headers = vec![("content-type".into(),b"application/json".to_vec())];
            if let Some(token) = token {
                headers.push(("authorization".into(),format!("GNAP {token}").into_bytes()));
            }
            let issued = i64::try_from(SystemClock.now()?)?;
            // lo-control requires POST on /changes/<id>; PUT describes the
            // participant target bound inside this independent signed operation.
            let request = RequestEnvelope::new("POST",uri,headers,body)?;
            Ok(sign_request(request,&signer,issued,issued.checked_add(300).ok_or("Release proof clock overflow")?,nonce)?)
        };
        let token_body = serde_json::to_vec(&json!({"client":{"key":key_id},"access_token":{"access":[op.access()]}}))?;
        let request = signed(&format!("{ORIGIN}/gnap/grant"),None,token_body,"synthetic-controller-grant")?;
        let proof = authenticate_request(request,ProofContext {view,clock:&SignatureClock,replay:store.as_ref()}).await?;
        let reply = server.dispatch(&proof).await?;
        if reply.status != 200 {
            return Err(format!("Synthetic exact release grant refused ({})",reply.status).into());
        }
        let response = lo_gnap_core::parse_response(&reply.body)?;
        let Some(TokenResponses::Single(token)) = response.access_token else {
            return Err("Missing exact release token".into());
        };
        let event_files = material.events.iter().enumerate()
            .map(|(i, bytes)| pin(root,&format!("event-{i}"),bytes)).collect::<Result<Vec<_>>>()?;
        let client_config = json!({
            "version":1,"binding":pin(root,"binding",&material.binding)?,
            "keyset":pin(root,"keyset",&material.keyset)?,"events":event_files,
            "checkpoint":{"aid":material.aid,"sequence":1,"digest":material.head,"observed_at":now,"valid_until":until}
        });
        let client = pin(root,"client.json",&serde_json::to_vec(&client_config)?)?;
        let envelope = signed(&op.endpoint(),Some(token.value.expose()),op.body().to_vec(),"synthetic-controller-release")?;
        let envelope_bytes=serde_json::to_vec(&json!({
            "method":envelope.method, "uri":envelope.uri, "headers":envelope.headers, "body":envelope.body
        }))?;
        let proof_file=pin(root,"release-proof.json",&envelope_bytes)?;
        let mut release = json!({
            "journal":{"path":journal_path,"domain":DOMAIN},
            "operation":{"plan":plan,"generation":2,"tenant":TENANT,"audience":AUDIENCE,"method":"PUT",
                         "target":target,"direction":"apply","body":pin(root,"release-body",body)?,"expected_revision":revision},
            "client":client,"issuer":issuer_file,"proof":proof_file,"contract":contract,"consumer":"demo-controller",
            "approval":{"id":"synthetic-local-source-release","revision":1,"session":approver.session().0,"expires_at":approval_expires}
        });
        if scheduled {
            release["schedule"] = json!({"operations":count,
                "signing_seed":pin(root,"controller-signing-seed",&material.application_seed)?});
            eprintln!("Approved {count} exact local source releases through Unix second {approval_expires}; original GNAP and release journal must be retained");
        }
        let control = json!({
            "store":{"root":store_root,"namespace":"lookout-local","identity":material.owner,
                     "protection_key":pin(root,"protection.key",&material.protection)?},
            "server":{"origin":ORIGIN,"grant_lifetime":3600,"token_lifetime":3600,"management_lifetime":3600},
            "release":release
        });
        Result::Ok(json!({"version":1,"source":serde_json::from_slice::<Value>(&source_bytes)?,
                          "business":business,"control":control}))
    }.await;
    store.close().await?;
    write_new(
        &root.join("source.json"),
        &serde_json::to_vec_pretty(&outcome?)?,
    )?;
    Ok(())
}
