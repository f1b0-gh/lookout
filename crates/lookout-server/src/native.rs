//! Operator-configured source composition from original protected owners.
//! Startup never provisions a policy store, approves a release or adopts SQL.
pub(crate) mod files;
mod lifecycle;
mod owners;
mod stores;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) mod trust;
use crate::Result;
use files::PinnedFile;
use lifecycle::Enrollment;
use lo_control::{
    Approval, ControlAuthority, Direction, Operation,
    journal::{Authority, ManagedJournal},
};
use lo_gnap_as::{Server, ServerConfig, policy_management::DeploymentManager};
use lo_gnap_db::StoreClock;
use lo_gnap_http::RequestEnvelope;
use lo_gnap_policy::{PolicySnapshot, SharedPolicy};
use lo_pdp_sdk::{CompilerMapping, DeploymentContract, ManagedCompiler};
use lookout_api::{DataPolicy, QuerySource};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    source: crate::native_source::Config,
    business: Business,
    control: Control,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Business {
    store: stores::ExistingStore,
    contracts: Vec<PinnedFile>,
    mapping: PinnedFile,
    fields: PinnedFile,
    consumer: String,
}
/// Validate the same private business descriptor consumed by the server and
/// reopen its selected immutable deployment before the operator issues a grant.
pub(crate) async fn validate_demo_business(bytes: &[u8], run: &Path) -> Result<()> {
    let business: Business = files::decode(bytes)?;
    if business.contracts.len() != 1
        || business.consumer != "lookout"
        || !business.store.in_demo_run(run)
        || std::iter::once(&business.fields)
            .chain(std::iter::once(&business.mapping))
            .chain(&business.contracts)
            .any(|file| !file.path.starts_with(run))
    {
        return Err("Expected one original synthetic business contract, mapping, fields and protected store in this run".into());
    }
    let fields = files::decode(&business.fields.read(131072)?)?;
    let mapping_bytes = business.mapping.read(65536)?;
    files::unique(&mapping_bytes)?;
    let contract_bytes = business.contracts[0].read(65536)?;
    files::unique(&contract_bytes)?;
    let clock = Arc::new(owners::Clock::default());
    let deadline = Instant::now() + Duration::from_secs(30);
    let store = business
        .store
        .open_business(
            crate::placement::endpoint(business.store.root())?,
            clock.clone(),
            deadline,
        )
        .await?;
    let validation = async {
        let mut deployment = lo_pdp_sdk::ManagedDeployment::new(
            store.clone(),
            DeploymentContract::from_document(&contract_bytes)?,
            clock,
        )?;
        deployment.prepare_active(deadline).await?;
        let compiler = ManagedCompiler::new(
            store.clone(),
            vec![DeploymentContract::from_document(&contract_bytes)?],
            CompilerMapping::from_host_document(&mapping_bytes)?,
            &business.consumer,
        )?;
        DataPolicy::new(
            Arc::new(compiler),
            CompilerMapping::from_host_document(&mapping_bytes)?,
            fields,
        )?;
        Result::Ok(())
    }
    .await;
    store.close().await?;
    validation
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    store: stores::ExistingStore,
    server: ServerSettings,
    release: Release,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerSettings {
    origin: String,
    grant_lifetime: u64,
    token_lifetime: u64,
    management_lifetime: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    path: PathBuf,
    domain: String,
}
impl Journal {
    fn open(&self) -> Result<ManagedJournal> {
        files::directory(&self.path)?;
        ManagedJournal::open(&self.path, &self.domain)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    journal: Journal,
    operation: Command,
    client: PinnedFile,
    issuer: PinnedFile,
    proof: PinnedFile,
    contract: PinnedFile,
    consumer: String,
    approval: Approved,
    #[serde(default)]
    schedule: Option<lifecycle::Config>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    plan: [u8; 32],
    generation: u64,
    tenant: String,
    audience: String,
    method: String,
    target: String,
    direction: String,
    body: PinnedFile,
    expected_revision: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approved {
    id: String,
    revision: u64,
    session: String,
    expires_at: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    uri: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

pub(crate) struct Prepared {
    pub queries: QuerySource,
    pub policy: DataPolicy,
    pub owner: Owner,
}
pub(crate) struct Owner {
    enrollment: Option<Arc<Enrollment>>,
    stores: Option<owners::Stores>,
    _journal: Option<ManagedJournal>,
}
impl Owner {
    fn start_close(&mut self) -> Option<tokio::task::JoinHandle<Result<()>>> {
        let mut stores = self.stores.take()?;
        let enrollment = self.enrollment.take();
        let journal = self._journal.take();
        if let Some(enrollment) = &enrollment {
            enrollment.close();
        }
        let runtime = stores.runtime.clone();
        // Transfer one complete cleanup bundle. Both explicit close and Drop
        // retain stores/journal until an in-flight release leaves its gate.
        Some(runtime.spawn(async move {
            if let Some(enrollment) = enrollment {
                enrollment.shutdown().await;
            }
            stores.close().await??;
            drop(journal);
            Result::Ok(())
        }))
    }
    pub async fn close(mut self) -> Result<()> {
        if let Some(cleanup) = self.start_close() {
            cleanup.await??;
        }
        Ok(())
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        // Dropping a join handle detaches this same ordered cleanup task.
        drop(self.start_close());
    }
}

pub(crate) async fn prepare(path: &Path, application_store: &Path) -> Result<Prepared> {
    let bytes = crate::config::private_read(path)?;
    let document: Document = files::decode(&bytes)?;
    document.source.validate()?;
    if document.version != 1
        || document.business.contracts.is_empty()
        || document.business.contracts.len() > 32
    {
        return Err("Unsupported native source deployment configuration".into());
    }
    for root in [
        application_store,
        document.business.store.root(),
        document.control.store.root(),
    ] {
        crate::placement::endpoint(root)?;
    }
    let mut roots = vec![
        application_store,
        document.business.store.root(),
        document.control.store.root(),
        document.control.release.journal.path.as_path(),
    ];
    roots.extend(document.source.journal_paths());
    for (index, root) in roots.iter().enumerate() {
        files::directory(root)?;
        if roots[..index]
            .iter()
            .any(|other| root.starts_with(other) || other.starts_with(root))
        {
            return Err(
                "Native and application custody roots must be distinct and non-overlapping".into(),
            );
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let clock = Arc::new(owners::Clock::default());
    let mut stores = owners::Stores::new()?;
    let result = tokio::time::timeout_at(deadline, compose(document, clock, deadline, &mut stores))
        .await
        .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { error.into() })
        .and_then(|result| result);
    match result {
        Ok((queries, policy, enrollment, journal)) => Ok(Prepared {
            queries,
            policy,
            owner: Owner {
                enrollment: Some(enrollment),
                stores: Some(stores),
                _journal: journal,
            },
        }),
        Err(error) => {
            stores.close().await??;
            Err(error)
        }
    }
}

async fn compose(
    document: Document,
    clock: Arc<owners::Clock>,
    deadline: Instant,
    stores: &mut owners::Stores,
) -> Result<(
    QuerySource,
    DataPolicy,
    Arc<Enrollment>,
    Option<ManagedJournal>,
)> {
    let native = document.source.open().await?;
    let business = &document.business;
    let mapping_bytes = business.mapping.read(65536)?;
    files::unique(&mapping_bytes)?;
    let mapping = CompilerMapping::from_host_document(&mapping_bytes)?;
    let field_bytes = business.fields.read(131072)?;
    let contracts = business
        .contracts
        .iter()
        .map(|file| {
            let bytes = file.read(65536)?;
            files::unique(&bytes)?;
            DeploymentContract::from_document(&bytes).map_err(Into::into)
        })
        .collect::<Result<Vec<_>>>()?;
    let policy_store = business
        .store
        .open_business(
            crate::placement::endpoint(business.store.root())?,
            clock.clone(),
            deadline,
        )
        .await?;
    stores.business = Some(policy_store.clone());
    let compiler = Arc::new(ManagedCompiler::new(
        policy_store,
        contracts,
        CompilerMapping::from_host_document(&mapping_bytes)?,
        &business.consumer,
    )?);
    let policy = DataPolicy::new(compiler, mapping, files::decode(&field_bytes)?)?
        .with_observation_seconds(business.store.business_observation_seconds()?)?;
    let executor = Arc::new(lookout_executor::Executor::local(
        native.database,
        &native.role,
        native.target,
        CompilerMapping::from_host_document(&mapping_bytes)?,
        files::decode(&field_bytes)?,
    )?);

    let control = document.control;
    let settings = control.server;
    let origin = url::Url::parse(&settings.origin)?;
    if origin.scheme() != "https"
        || origin.origin().ascii_serialization() != settings.origin
        || settings.grant_lifetime == 0
        || settings.token_lifetime == 0
        || settings.management_lifetime < settings.token_lifetime
    {
        return Err("Invalid original control server configuration".into());
    }
    let release = control.release;
    let command = release.operation;
    let base_operation = Operation::new(
        command.plan,
        command.generation,
        &command.tenant,
        &command.audience,
        &command.method,
        &command.target,
        match command.direction.as_str() {
            "apply" => Direction::Apply,
            "restore" => Direction::Restore,
            _ => return Err("Invalid original release direction".into()),
        },
        command.body.read(65536)?,
    )?;
    let count = release
        .schedule
        .as_ref()
        .map_or(1, |schedule| schedule.operations);
    if !(1..=64).contains(&count) {
        return Err(
            "Source schedule requires between one and 64 independently approved operations".into(),
        );
    }
    let operations = (0..count)
        .map(|index| {
            Ok(base_operation
                .clone()
                .with_control_revision(
                    &release.journal.domain,
                    command
                        .expected_revision
                        .checked_add(u64::from(index))
                        .ok_or("Source schedule revision overflow")?,
                )?
                .with_participants(native.cohort.clone())?)
        })
        .collect::<Result<Vec<_>>>()?;
    let operation = operations
        .first()
        .ok_or("Missing approved source operation")?
        .clone();
    let mut journal = release.journal.open()?;
    let gnap = control
        .store
        .open_gnap(
            crate::placement::endpoint(control.store.root())?,
            clock.clone(),
            deadline,
        )
        .await?;
    stores.gnap = Some(gnap.clone());
    let client = trust::ClientConfig::read(&release.client)?.load(clock.as_ref())?;
    let issuer = trust::IssuerConfig::read(&release.issuer)?.load(clock.as_ref())?;
    if issuer.issuer() != settings.origin || issuer.audience() != command.audience {
        return Err("Original release issuer differs from its configured scope".into());
    }
    let contract_bytes = release.contract.read(65536)?;
    files::unique(&contract_bytes)?;
    let manager = DeploymentManager::new(
        gnap.clone(),
        DeploymentContract::from_document(&contract_bytes)?,
        clock.clone(),
    );
    let selected = Arc::new(manager.prepare_active(&release.consumer).await?);
    let control_policy = SharedPolicy::new(
        PolicySnapshot::from_document(selected.control_document()?)?,
        clock.now()?,
    )?;
    let approved = release.approval;
    let session = gnap
        .get_session(&lo_gnap_core::BrowserSessionId(approved.session))
        .await?
        .ok_or("Original verified release approval session is unavailable")?;
    let now = clock.now()?;
    if now < session.identity.authenticated_at()
        || now >= session.identity.expires_at()
        || now >= approved.expires_at
    {
        return Err("Original release approval attribution is expired".into());
    }
    let schedule_expires_at = approved
        .expires_at
        .min(session.identity.expires_at())
        .min(selected.valid_until());
    let approvals = operations
        .iter()
        .enumerate()
        .map(|(index, operation)| Approval {
            id: if release.schedule.is_some() {
                format!("{}/{}", approved.id, index)
            } else {
                approved.id.clone()
            },
            revision: approved.revision,
            key: client.key_id.clone(),
            identity: session.identity.clone(),
            operation: operation.clone(),
            expires_at: approved.expires_at,
        })
        .collect();
    let authority = Arc::new(ControlAuthority::new(
        control_policy.clone(),
        approvals,
        clock.clone(),
    )?);
    let server = Arc::new(
        Server::new(
            ServerConfig {
                origin: settings.origin.clone(),
                grant_lifetime: settings.grant_lifetime,
                token_lifetime: settings.token_lifetime,
                management_lifetime: settings.management_lifetime,
            },
            gnap.clone(),
            control_policy,
            issuer,
            clock.clone(),
        )?
        .with_required_preauthorizer(authority.clone()),
    );
    // Preserve exact configured bootstrap custody in either mode. A schedule
    // reads these bytes only as history; it never authenticates or replays them.
    let envelope: Envelope = files::decode(&release.proof.read(524288)?)?;
    if let Some(schedule) = release.schedule {
        let seed = schedule
            .signing_seed
            .read(32)?
            .try_into()
            .map_err(|_| "Scheduled controller signing seed requires 32 bytes")?;
        let enrollment = Arc::new(
            Enrollment::scheduled(lifecycle::Schedule {
                operations,
                journal,
                server,
                selected,
                authority,
                clock,
                store: gnap,
                client,
                seed,
                origin: settings.origin,
                expires_at: schedule_expires_at,
                #[cfg(test)]
                pause: None,
            })
            .await?,
        );
        let queries = QuerySource::new(executor, enrollment.clone());
        return Ok((queries, policy, enrollment, None));
    }
    let proof = client
        .client
        .authenticate(
            RequestEnvelope::new(
                &envelope.method,
                &envelope.uri,
                envelope.headers,
                envelope.body,
            )?,
            clock.as_ref(),
            gnap.as_ref(),
        )
        .await?;
    let enrolled = lookout_native::control_plan::enroll(
        operation,
        &mut journal,
        Authority {
            server: server.as_ref(),
            proof: &proof,
            clock: clock.as_ref(),
            selected: selected.as_ref(),
            provider: &authority,
        },
    )
    .await?
    .into_owned(
        server.clone(),
        selected.clone(),
        authority.clone(),
        clock.clone(),
    )?;
    eprintln!(
        "Native source release expires at Unix second {}",
        enrolled.not_after()
    );
    let enrolled = Arc::new(Enrollment::fixed(Arc::new(enrolled)));
    let queries = QuerySource::new(executor, enrolled.clone());
    Ok((queries, policy, enrolled, Some(journal)))
}
