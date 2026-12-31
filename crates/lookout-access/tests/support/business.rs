//! Actual protected policy store; identities still come from the signed OIDC
//! fixture and request leases from the native GNAP exchange in the parent test.
use super::{Clock, Result};
use lo_gnap_db::StoreClock;
use lo_pdp_sdk::{
    CompilerMapping, DeploymentContract, ManagedCompiler, ManagedDeployment, ManagementCaller,
};
use lo_policy_journal::evidence::PolicyEvidenceReference;
use lo_storage_host::{
    policy::{Config, Error, open_vsr},
    protection::Aes256Gcm,
};
use lookout_access::{Host, SessionGrant};
use lookout_auth::Session;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

struct PolicyClock {
    clock: Arc<Clock>,
    _group: Option<lo_gnap_db::LedgerFixture>,
}
impl lo_storage_host::policy::Clock for PolicyClock {
    fn unix_seconds(&self) -> std::result::Result<u64, Error> {
        self.clock
            .now()
            .map_err(|_| Error::Journal(lo_policy_journal::Error::Clock))
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

#[allow(clippy::too_many_arguments)]
pub async fn check(
    host: &Arc<Host>,
    grant_store: Arc<lo_gnap_db::GnapStore>,
    clock: &Arc<Clock>,
    alice: &Session,
    bob: &Session,
    alice_grant: &mut SessionGrant,
    bob_grant: &mut SessionGrant,
    material: Arc<super::native::Fixture>,
    auth: &Arc<lookout_auth::BrowserAuth>,
    native_source: Option<Arc<lookout_native::native_clickhouse::ClickHouseParticipant>>,
    native_api: bool,
    native_browser: bool,
) -> Result<()> {
    let now = clock.now()?;
    let cold = super::enrollment::native_query::cold();
    let owner = if cold {
        "owner?: String"
    } else {
        "owner: String"
    };
    let schema = format!(
        "entity User {{ issuer: String, subject: String }}; entity Item {{ {owner} }}; action read appliesTo {{principal: User, resource: Item, context: {{}}}};"
    );
    let matches_owner = |value: &str| {
        if cold {
            format!("(resource has owner && resource.owner == {value})")
        } else {
            format!("resource.owner == {value}")
        }
    };
    let mut mapping_value = json!({"version":1,"schema":schema,"resource_type":"Item","host_binding":{
        "version":1,"relation":"logs.events_ice_v","semantics":"soc-log-text-v1","attributes":{"owner":"owner"}
    }});
    if native_source.is_some() || native_api {
        mapping_value["host_binding"]["version"] = 2.into();
        mapping_value["host_binding"]["field_policy_digest"] =
            super::enrollment::native_query::fields()
                .binding_digest()?
                .into();
    }
    let mapping = CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_value)?)?;
    // The handoff fixture explicitly deploys broader data rights for Bob.
    // Membership or Alice's retained history must not supply those rights.
    let source = if std::env::var("LOOKOUT_HUNT_HOST").as_deref() == Ok("1")
        || std::env::var("LOOKOUT_HUNT_RANK_DESTINATION_IP").as_deref() == Ok("1")
    {
        // Isolate the missing field grant for Bob in each enrolled profile.
        "permit(principal, action, resource) when { principal.subject == \"alice\" || principal.subject == \"charlie\" || principal.subject == \"bob\" };".to_owned()
    } else if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        format!(
            "permit(principal, action, resource) when {{ principal.subject == \"alice\" || principal.subject == \"charlie\" }}; permit(principal, action, resource) when {{ principal.subject == \"bob\" && {} }};",
            matches_owner("\"reviewer\"")
        )
    } else if native_api {
        format!(
            "permit(principal, action, resource) when {{ {} || principal.subject == \"bob\" }};",
            matches_owner("principal.subject")
        )
    } else {
        format!(
            "permit(principal, action, resource) when {{ {} }};",
            matches_owner("principal.subject")
        )
    };
    let (valid, activate) = if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        (now + 900, now + 900)
    } else {
        (now + 300, now + 200)
    };
    let document = json!({"version":1,"expires_at":valid,"policy":{"kind":"cedar","schema":schema,
        "source":source}});
    let definition = serde_json::to_vec(
        &json!({"version":1,"policy_id":"analyst-data","purpose":"business",
        "policy_scope":{"tenant":"lookout-test","audience":"https://policy.example/data"},
        "activation_scope":{"tenant":"lookout-test","audience":"https://policy.example/data/active"},
        "editors":["editor"],"activators":["activator"],"consumers":["lookout"],
        "valid_until":valid,"mapping_digest":mapping.digest(),"template":document}),
    )?;
    let (endpoint, group) = match super::restart::context()? {
        Some(context) => (context.endpoint("business")?, None),
        None => {
            let group = lo_gnap_db::LedgerFixture::start("lookout-business-test").await?;
            (group.endpoint(), Some(group))
        }
    };
    let policy_clock = Arc::new(PolicyClock {
        clock: clock.clone(),
        _group: group,
    });
    super::restart::save_business(&definition, &serde_json::to_vec(&mapping_value)?)?;
    let mut store_config = Config::new("lookout-business-test", [8; 32]);
    if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
        store_config.operation_timeout = std::time::Duration::from_secs(120);
    }
    let store = open_vsr(
        &endpoint,
        store_config,
        Arc::new(Aes256Gcm::new([4; 32])?),
        policy_clock.clone(),
        deadline(),
        true,
    )
    .await?;
    let mut manager = ManagedDeployment::new(
        store.clone(),
        DeploymentContract::from_document(&definition)?,
        policy_clock,
    )?;
    manager.provision("init", activate, deadline()).await?;
    let published = manager
        .publish(
            &ManagementCaller::from_authenticated_host("editor", valid)?,
            None,
            "initial",
            &serde_json::to_vec(&document)?,
            activate,
            deadline(),
        )
        .await?;
    manager
        .activate(
            &ManagementCaller::from_authenticated_host("activator", valid)?,
            0,
            "activate",
            Some(PolicyEvidenceReference {
                revision: published.revision,
                digest: published.digest,
            }),
            activate,
            deadline(),
        )
        .await?;
    let compiler = ManagedCompiler::new(
        store.clone(),
        vec![DeploymentContract::from_document(&definition)?],
        CompilerMapping::from_host_document(&serde_json::to_vec(&mapping_value)?)?,
        "lookout",
    )?;

    if native_api && native_source.is_none() {
        super::enrollment::retained_api::check(
            host,
            clock,
            alice,
            alice_grant,
            auth,
            Arc::new(compiler),
            mapping,
        )
        .await?;
        store.close().await?;
        return Ok(());
    }

    if let Some(source) = native_source {
        if native_api {
            super::enrollment::native_api::check(
                host,
                clock,
                alice,
                auth,
                Arc::new(compiler),
                mapping,
                material,
                source,
                native_browser,
            )
            .await?;
        } else {
            super::enrollment::native_query::check(
                host, clock, alice, &compiler, &mapping, material, source,
            )
            .await?;
        }
        store.close().await?;
        return Ok(());
    }

    let mut alice_lease = host
        .admit(alice, alice_grant, "GET", "/api/alerts", vec![])
        .await?;
    let mut bob_lease = host
        .admit(bob, bob_grant, "GET", "/api/alerts", vec![])
        .await?;
    let original_expiry = alice_lease.evidence()?["valid_until"].as_u64().unwrap();
    let selected = alice_lease.bind_data_policy(&compiler, &mapping).await?;
    let other = bob_lease.bind_data_policy(&compiler, &mapping).await?;
    assert_ne!(selected.request().principal, other.request().principal);
    assert_eq!(selected.request().principal_attributes["subject"], "alice");
    assert_eq!(other.request().principal_attributes["subject"], "reviewer");
    assert_eq!(
        selected.request().principal_attributes["issuer"],
        alice.identity().principal().issuer
    );
    assert!(selected.valid_until() <= original_expiry);
    assert!(
        alice_lease
            .bind_data_policy(&compiler, &mapping)
            .await
            .is_err(),
        "an existing selection was replaced"
    );
    assert_eq!(alice_lease.publish(|| 7).await?, 7);

    // A mismatched mapping must poison preparation, not permit an ungoverned
    // fallback on the same request lease after the error is caught.
    let mut wrong_mapping: Value = mapping_value.clone();
    wrong_mapping["host_binding"]["attributes"]["owner"] = "message".into();
    let wrong_mapping = CompilerMapping::from_host_document(&serde_json::to_vec(&wrong_mapping)?)?;
    let mut failed = host
        .admit(alice, alice_grant, "GET", "/api/alerts", vec![])
        .await?;
    assert!(
        failed
            .bind_data_policy(&compiler, &wrong_mapping)
            .await
            .is_err()
    );
    assert!(failed.publish(|| ()).await.is_err());
    drop((alice_lease, bob_lease));

    let enrolled = super::enrollment::check(
        host,
        grant_store,
        clock,
        alice,
        alice_grant,
        &compiler,
        &mapping,
        material,
        auth,
    )
    .await?;

    // The socket/withdrawal assertions are distinct requests. Do not carry
    // their short leases across the unrelated enrollment exercise above: that
    // would test expiry instead of withdrawing an otherwise live policy.
    let mut alice_lease = host
        .admit(alice, alice_grant, "GET", "/api/alerts", vec![])
        .await?;
    alice_lease.bind_data_policy(&compiler, &mapping).await?;
    let mut bob_lease = host
        .admit(bob, bob_grant, "GET", "/api/alerts", vec![])
        .await?;
    bob_lease.bind_data_policy(&compiler, &mapping).await?;
    bob_lease.publish(|| ()).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let socket = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
    let (mut receiver, _) = listener.accept().await?;
    let lease = Arc::new(tokio::sync::Mutex::new(alice_lease));
    let mut socket = lookout_access::io::AuthorizedSocket::new(socket, lease.clone());
    socket.write_all(b"permitted").await?;
    let mut bytes = [0; 9];
    receiver.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"permitted");
    enrolled.publish(|_| Ok(())).await?;
    manager
        .activate(
            &ManagementCaller::from_authenticated_host("activator", now + 300)?,
            1,
            "withdraw",
            None,
            now + 200,
            deadline(),
        )
        .await?;
    assert!(
        enrolled.publish(|_| Ok(())).await.is_err(),
        "enrollment bypassed withdrawn business policy"
    );
    assert!(enrolled.is_closed());
    // GNAP and the browser session remain valid; only the business source changed.
    assert!(lease.lock().await.check().is_ok());
    assert_eq!(
        socket.write_all(b"forbidden").await.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    drop(socket);
    let mut rest = vec![];
    receiver.read_to_end(&mut rest).await?;
    assert!(
        rest.is_empty(),
        "withdrawn business authority leaked socket bytes"
    );
    assert!(bob_lease.check().is_ok());
    assert!(bob_lease.publish(|| ()).await.is_err());
    store.close().await?;
    Ok(())
}
