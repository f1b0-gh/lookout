use super::{custody::Identity, peers, setup, write_json, Result, LIFETIME};
use lo_crypto_profiles::policy::Compatibility;
use lo_hop::{
    channel::WicServer,
    routing::{Budget, Limits, RelayPolicy, Rendezvous, Role, WicRelay},
};
use lo_routing::router::Decision;
use lo_x509::wic::WorkloadBinding;
use serde_json::{json, Value};
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet};

struct Owners {
    y: WorkloadBinding,
    x1: WorkloadBinding,
    x2: WorkloadBinding,
    refusals: Mutex<Vec<Value>>,
}

impl RelayPolicy for Owners {
    fn check(&self, peer: &WorkloadBinding, alias: &[u8], role: Role) -> Decision {
        let expected = match (alias, role) {
            (b"X1" | b"X2", Role::Open) => Some(&self.y),
            (b"X1", Role::Register) => Some(&self.x1),
            (b"X2", Role::Register) => Some(&self.x2),
            _ => None,
        };
        if Some(peer) == expected {
            return Decision::Accept;
        }
        if let Ok(mut refusals) = self.refusals.lock() {
            refusals.push(
                json!({"uri":peer.uri(),"alias":String::from_utf8_lossy(alias),
                                 "register":role == Role::Register}),
            );
        }
        Decision::Reject
    }
}

pub async fn serve(directory: &Path, id: &Identity, pins: &Value) -> Result<Value> {
    let budget = Budget::new(32, 1048576)?;
    let pre = budget.partition(5, 0)?;
    let meeting = Rendezvous::new(
        budget.clone(),
        2,
        Limits::new(Duration::from_secs(60), LIFETIME)?,
    )?;
    let owners = Arc::new(Owners {
        y: setup::binding(&pins["Y"]),
        x1: setup::binding(&pins["X1"]),
        x2: setup::binding(&pins["X2"]),
        refusals: Mutex::new(Vec::new()),
    });
    let mut allowances = Vec::new();
    let mut trust = Vec::new();
    for role in ["Y", "X1", "X2"] {
        allowances.push((setup::binding(&pins[role]), budget.partition(3, 262144)?));
        trust.push(setup::trust(&pins[role], false));
    }
    let server = Arc::new(WicServer::new(lo_proxy::wic::Server::new_peers(
        id.remote.clone(),
        id.certificate.clone(),
        trust,
        Arc::new(Compatibility),
    )?));
    let relay = Arc::new(
        WicRelay::new(
            meeting.clone(),
            owners.clone(),
            setup::relay_service(),
            peers::limits()?,
        )
        .with_owner_budgets(allowances)?,
    );
    let listener = Arc::new(TcpListener::bind(std::env::var("RELAY_ADDRESS")?).await?);
    write_json(
        directory.join("address.json"),
        json!({"relay":listener.local_addr()?.to_string()}),
    );
    // Exactly four successful legs (register/open per tenant) and one denied X1 registration for X2.
    let mut tasks = JoinSet::new();
    for _ in 0..5 {
        let (listener, server, pre, relay) =
            (listener.clone(), server.clone(), pre.clone(), relay.clone());
        tasks.spawn(async move {
            relay
                .accept_from(&listener, &server, &pre, Duration::from_secs(75))
                .await
        });
    }
    let mut accepted = 0;
    let mut denied = 0;
    while let Some(result) = tasks.join_next().await {
        match result? {
            Ok(()) => accepted += 1,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => denied += 1,
            Err(error) => return Err(error.into()),
        }
    }
    drop(relay);
    drop(pre);
    meeting.shutdown();
    let refusals = owners
        .refusals
        .lock()
        .map_err(|_| "poisoned policy observation")?
        .clone();
    Ok(
        json!({"accepted_legs":accepted,"denied_legs":denied,"refusals":refusals,
              "pending":meeting.pending(),"remaining":budget.available()}),
    )
}
