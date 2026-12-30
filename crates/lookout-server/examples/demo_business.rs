//! Create-only business policy custody for the explicitly synthetic local source.
#![forbid(unsafe_code)]
use lo_pdp_sdk::{CompilerMapping, DeploymentContract, ManagedDeployment, ManagementCaller};
use lo_policy_journal::evidence::PolicyEvidenceReference;
#[path = "../src/placement.rs"]
mod placement;
use lo_storage_host::{
    policy::{Clock, Config, Error, open_vsr},
    protection::Aes256Gcm,
};
use lookout_policy_fields::FieldDefinition;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ALICE: &str = "10000000-0000-4000-8000-000000000001";
const BOB: &str = "10000000-0000-4000-8000-000000000002";
const ISSUER: &str = "http://127.0.0.1:4350/realms/lookout";
struct System;
impl Clock for System {
    fn unix_seconds(&self) -> std::result::Result<u64, Error> {
        Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| lo_policy_journal::Error::Clock)?
            .as_secs())
    }
}
fn pin(path: &Path, bytes: &[u8]) -> Result<Value> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(json!({"path":path,"sha256":format!("{:x}",Sha256::digest(bytes))}))
}
fn fields() -> Value {
    json!({
        "language":"dogwood",
        "source":format!(
            "permit(principal,action,resource) when {{resource.classification == \"public\"}}; permit(principal,action,resource) when {{principal.issuer == {} && principal.subject == {}}};",
            json!(ISSUER), json!(ALICE)
        ),
        "schema":"entity User { issuer: String, subject: String }; namespace SOC { entity Field { name: String, classification: String }; action ReadField appliesTo { principal: User, resource: Field, context: {} }; }",
        "columns":{"id":"public","owner":"public","src_ip":"public","message":"sensitive","host_group":"public","tier":"public","ts":"public"}
    })
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(
        args.next()
            .ok_or("Provide a fresh business export directory under a private /tmp/lookout run")?,
    );
    let parent = root.parent().ok_or("Missing parent directory")?;
    let meta = fs::symlink_metadata(parent)?;
    if args.next().is_some()
        || !parent.starts_with("/tmp/lookout")
        || parent == Path::new("/tmp/lookout")
        || parent.canonicalize()? != parent
        || !meta.is_dir()
        || meta.uid() != fs::metadata("/proc/self")?.uid()
        || meta.mode() & 0o077 != 0
        || !root.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err("An owned canonical private run directory is required".into());
    }
    placement::endpoint(&root.join("store"))?;
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    lookout_access::runtime()?.block_on(provision(&root))
}
async fn provision(root: &Path) -> Result<()> {
    let clock = Arc::new(System);
    let until = clock
        .unix_seconds()?
        .checked_add(86400)
        .ok_or("Clock overflow")?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let fields = fields();
    let field_definition: FieldDefinition = serde_json::from_value(fields.clone())?;
    let field_file = pin(&root.join("fields.json"), &serde_json::to_vec(&fields)?)?;
    let schema = "entity User { issuer: String, subject: String }; entity Item { owner: String }; action read appliesTo {principal: User, resource: Item, context: {}};";
    let mapping_bytes = serde_json::to_vec(
        &json!({"version":1,"schema":schema,"resource_type":"Item","host_binding":{
        "version":2,"relation":"logs.events_ice_v","semantics":"soc-log-text-v1","attributes":{"owner":"owner"},
        "field_policy_digest":field_definition.binding_digest()?}}),
    )?;
    let mapping = CompilerMapping::from_host_document(&mapping_bytes)?;
    let mapping_file = pin(&root.join("mapping.json"), &mapping_bytes)?;
    let mut source = String::new();
    for (subject, owner) in [(ALICE, "alice"), (BOB, "reviewer")] {
        // The authenticated host uses the serialized issuer/subject tuple as its entity ID.
        let principal = serde_json::to_string(&(ISSUER, subject))?;
        source.push_str(&format!(
            "permit(principal == User::{}, action, resource) when {{ resource.owner == {} }};\n",
            json!(principal),
            json!(owner)
        ));
    }
    let document = json!({"version":1,"expires_at":until,"policy":{"kind":"cedar","schema":schema,"source":source}});
    let definition = serde_json::to_vec(
        &json!({"version":1,"policy_id":"analyst-data","purpose":"business",
        "policy_scope":{"tenant":"lookout-demo","audience":"https://policy.example/data"},
        "activation_scope":{"tenant":"lookout-demo","audience":"https://policy.example/data/active"},
        "editors":["demo-editor"],"activators":["demo-activator"],"consumers":["lookout"],
        "valid_until":until,"mapping_digest":mapping.digest(),"template":document}),
    )?;
    let contract_file = pin(&root.join("contract.json"), &definition)?;
    let store_root = root.join("store");
    fs::DirBuilder::new().mode(0o700).create(&store_root)?;
    let mut key = [0u8; 32];
    let mut identity = [0u8; 32];
    OsRng.try_fill_bytes(&mut key)?;
    OsRng.try_fill_bytes(&mut identity)?;
    let protection_key = pin(&root.join("protection.key"), &key)?;
    let namespace = "lookout-demo-business";
    let store = open_vsr(
        &placement::endpoint(&store_root)?,
        Config::new(namespace, identity),
        Arc::new(Aes256Gcm::new(key)?),
        clock.clone(),
        deadline,
        true,
    )
    .await?;
    let publish = async {
        let mut manager = ManagedDeployment::new(
            store.clone(),
            DeploymentContract::from_document(&definition)?,
            clock,
        )?;
        manager.provision("demo-initial", until, deadline).await?;
        let revision = manager
            .publish(
                &ManagementCaller::from_authenticated_host("demo-editor", until)?,
                None,
                "demo-publish",
                &serde_json::to_vec(&document)?,
                until,
                deadline,
            )
            .await?;
        manager
            .activate(
                &ManagementCaller::from_authenticated_host("demo-activator", until)?,
                0,
                "demo-activate",
                Some(PolicyEvidenceReference {
                    revision: revision.revision,
                    digest: revision.digest,
                }),
                until,
                deadline,
            )
            .await?;
        Result::Ok(())
    }
    .await;
    store.close().await?;
    publish?;
    pin(
        &root.join("business.json"),
        &serde_json::to_vec_pretty(
            &json!({"store":{"root":store_root,"namespace":namespace,"identity":identity,"protection_key":protection_key},"contracts":[contract_file],"mapping":mapping_file,"fields":field_file,"consumer":"lookout"}),
        )?,
    )?;
    Ok(())
}
