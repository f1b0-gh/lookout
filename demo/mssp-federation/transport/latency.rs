//! Optional same-host comparison of an inner WIC stream over direct and relayed TCP.
use super::{bridge, peers, Result};
#[path = "../lo-hop/tests/wic_support.rs"]
mod wic_support;

use lo_crypto_profiles::policy::Compatibility;
use lo_hop::{
    channel::{StreamService, WicClient, WicServer},
    routing::{
        Budget, Connector, Limits, RelayPolicy, Rendezvous, RendezvousConnect, Role, RoutedIo,
        TcpAccept, TcpConnect, WicConnector, WicRelay,
    },
};
use lo_routing::router::Decision;
use lo_x509::wic::WorkloadBinding;
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use wic_support::{endpoints, Identity};

struct Route {
    y: WorkloadBinding,
    x: WorkloadBinding,
}
impl RelayPolicy for Route {
    fn check(&self, peer: &WorkloadBinding, alias: &[u8], role: Role) -> Decision {
        if alias == b"X2"
            && ((role == Role::Open && peer == &self.y)
                || (role == Role::Register && peer == &self.x))
        {
            Decision::Accept
        } else {
            Decision::Reject
        }
    }
}

async fn leg(
    address: SocketAddr,
    client: &WicClient,
    role: Role,
    service: &StreamService,
) -> Result<RoutedIo> {
    let tcp = TcpConnect::new(address, Budget::new(4, 262144)?, Limits::default());
    let outer = WicConnector::new(tcp, client, service, peers::limits()?);
    Ok(
        RendezvousConnect::new(outer, b"X2", role, Limits::default())?
            .open()
            .await?,
    )
}

async fn inner(
    raw: (RoutedIo, RoutedIo),
    y: &Identity,
    x: &Identity,
) -> Result<(bridge::Stream, bridge::Stream)> {
    let (client, server) = endpoints(y, x);
    let svc = StreamService::new(b"lookout/X2/http")?;
    let (c, s) = tokio::try_join!(client.connect(raw.0, &svc), server.accept(raw.1, &svc))?;
    Ok(tokio::try_join!(
        c.into_stream(&svc, peers::limits()?),
        s.into_stream(&svc, peers::limits()?)
    )?)
}

async fn exchange(
    (client, server): &mut (bridge::Stream, bridge::Stream),
    data: &[u8],
) -> Result<i64> {
    let start = Instant::now();
    let sender = async {
        client.evidence().ensure_current().await?;
        bridge::send_frame(client, data).await?;
        assert_eq!(bridge::read_frame(client).await?, data);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let receiver = async {
        let request = bridge::read_frame(&mut *server).await?;
        server.evidence().ensure_current().await?;
        bridge::send_frame(server, &request).await?;
        Ok(())
    };
    tokio::try_join!(sender, receiver)?;
    Ok(start.elapsed().as_micros().try_into()?)
}

async fn close((client, server): &mut (bridge::Stream, bridge::Stream)) -> Result<()> {
    let initiator = async {
        bridge::send_frame(client, &[]).await?;
        client.shutdown().await?;
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok::<(), std::io::Error>(())
    };
    let responder = async {
        assert!(bridge::read_frame(&mut *server).await?.is_empty());
        server.shutdown().await?;
        assert_eq!(server.read(&mut [0]).await?, 0);
        Ok(())
    };
    tokio::try_join!(initiator, responder)?;
    Ok(())
}

fn percentiles(mut us: Vec<i64>) -> serde_json::Value {
    us.sort_unstable();
    json!({"p50":us[us.len().div_ceil(2)-1],"p95":us[(95*us.len()).div_ceil(100)-1]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "same-host direct WIC control for relay latency"]
async fn warm_loopback() -> Result<()> {
    let y = Identity::new("wimse://latency.test/Y").await;
    let x = Identity::new("wimse://latency.test/X2").await;
    let r = Identity::new("wimse://latency.test/relay").await;

    let direct_listener = TcpListener::bind("127.0.0.1:0").await?;
    let direct_address = direct_listener.local_addr()?;
    let direct_budget = Budget::new(4, 262144)?;
    let dial = TcpConnect::new(direct_address, direct_budget.clone(), Limits::default());
    let accept = TcpAccept::new(direct_listener, direct_budget, Limits::default());
    let start = Instant::now();
    let mut direct = inner(tokio::try_join!(dial.open(), accept.open())?, &y, &x).await?;
    let direct_setup = start.elapsed().as_micros();
    eprintln!("Direct inner WIC stream admitted");

    let (y_outer, _) = endpoints(&y, &r);
    let (x_outer, _) = endpoints(&x, &r);
    let server = WicServer::new(lo_proxy::wic::Server::new_peers(
        r.remote.clone(),
        r.certificate.clone(),
        vec![y.trust(), x.trust()],
        Arc::new(Compatibility),
    )?);
    let budget = Budget::new(32, 1048576)?;
    let pre = budget.partition(5, 0)?;
    let meeting = Rendezvous::new(budget.clone(), 2, Limits::default())?;
    let svc = StreamService::new(b"lo-routing/relay")?;
    let policy = Route {
        y: y.workload.clone(),
        x: x.workload.clone(),
    };
    let relay = WicRelay::new(
        meeting.clone(),
        Arc::new(policy),
        svc.clone(),
        peers::limits()?,
    )
    .with_owner_budgets(vec![
        (y.workload.clone(), budget.partition(3, 262144)?),
        (x.workload.clone(), budget.partition(3, 262144)?),
    ])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let host = tokio::spawn(async move {
        let accept = || relay.accept_from(&listener, &server, &pre, Duration::from_secs(60));
        tokio::try_join!(accept(), accept())
    });
    let start = Instant::now();
    let open = async {
        tokio::time::timeout(Duration::from_secs(60), async {
            while meeting.pending() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        leg(address, &y_outer, Role::Open, &svc).await
    };
    let raw = tokio::try_join!(open, leg(address, &x_outer, Role::Register, &svc))?;
    let mut routed = inner(raw, &y, &x).await?;
    let relay_setup = start.elapsed().as_micros();
    eprintln!("Relayed inner WIC stream admitted");

    let mut pairs = Vec::new();
    for i in 0..110 {
        let payload = vec![i as u8; 256];
        let (direct_us, relayed_us) = if i % 2 == 0 {
            (
                exchange(&mut direct, &payload).await?,
                exchange(&mut routed, &payload).await?,
            )
        } else {
            let r = exchange(&mut routed, &payload).await?;
            (exchange(&mut direct, &payload).await?, r)
        };
        if i >= 10 {
            pairs.push((direct_us, relayed_us));
        }
    }
    eprintln!(
        "Validated {} measured pairs, closing both routes",
        pairs.len()
    );
    tokio::try_join!(close(&mut direct), close(&mut routed))?;
    drop((direct, routed));
    host.await??;
    println!(
        "{}",
        json!({"units":"microseconds","payload_bytes_each_way":256,"warmup_pairs":10,
        "direct":percentiles(pairs.iter().map(|p|p.0).collect()),
        "relayed":percentiles(pairs.iter().map(|p|p.1).collect()),
        "paired_relay_minus_direct":percentiles(pairs.iter().map(|p|p.1-p.0).collect()),
        "setup_once":{"direct":direct_setup,"relayed":relay_setup},"pairs":pairs})
    );
    y.close().await;
    x.close().await;
    r.close().await;
    Ok(())
}
