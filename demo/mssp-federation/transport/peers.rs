use super::{bridge, custody::Identity, read_json, setup, write_json, Result, LIFETIME, TENANTS};
use lo_crypto_profiles::policy::Compatibility;
use lo_hop::{
    channel::{StreamLimits, StreamService, WicServer},
    routing::{
        Budget, Connector, Limits, RendezvousConnect, Role, RoutedIo, TcpConnect, WicConnector,
    },
};
use serde_json::{json, Value};
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};

pub fn limits() -> Result<StreamLimits> {
    Ok(StreamLimits::new(
        Duration::from_secs(150),
        Duration::from_secs(90),
        LIFETIME,
    )?)
}

async fn route(
    directory: &Path,
    id: &Identity,
    relay: &Value,
    alias: &str,
    role: Role,
    notify: bool,
) -> Result<RoutedIo> {
    let addr = read_json(directory.join("address.json"));
    let address: SocketAddr = addr["relay"]
        .as_str()
        .ok_or("missing relay address")?
        .parse()?;
    let limits = Limits::new(Duration::from_secs(60), LIFETIME)?;
    let carrier = TcpConnect::new(address, Budget::new(4, 262144)?, limits);
    let outer = setup::client(id, relay, false);
    let service = setup::relay_service();
    let admitted = WicConnector::new(carrier, &outer, &service, self::limits()?);
    let mut request = RendezvousConnect::new(admitted, alias.as_bytes(), role, limits)?;
    if notify {
        let marker = directory.join("registered.json");
        request = request.on_registered(move || write_json(marker, json!(true)));
    }
    Ok(request.open().await?)
}

fn peer(stream: &bridge::Stream) -> Result<Value> {
    Ok(stream
        .evidence()
        .with_current(|p| json!({"aid":p.workload().parent().0,"uri":p.workload().uri()}))?)
}

async fn admit(
    directory: &Path,
    id: &Identity,
    pins: &Value,
    tenant: &str,
) -> Result<bridge::Stream> {
    let service = StreamService::new(format!("lookout/{tenant}/http").as_bytes())?;
    let raw = route(directory, id, &pins["relay"], tenant, Role::Open, false).await?;
    eprintln!("Y paired with {tenant}; beginning end-to-end WIC");
    let channel = setup::client(id, &pins[tenant], false)
        .connect_detailed(raw, &service)
        .await?;
    let stream = channel.into_stream(&service, limits()?).await?;
    eprintln!("Y admitted {tenant}");
    Ok(stream)
}

async fn client(directory: &Path, tenant: &str, mut stream: bridge::Stream) -> Result<Value> {
    let peer = peer(&stream)?;
    let counts = bridge::client(&mut stream, &directory.join(format!("{tenant}.sock"))).await?;
    Ok(json!({"peer":peer, "counts":counts, "alias":tenant}))
}

pub async fn serve(directory: &Path, role: &str, id: &Identity, pins: &Value) -> Result<Value> {
    if role == "Y" {
        let first = admit(directory, id, pins, TENANTS[0]).await?;
        let second = admit(directory, id, pins, TENANTS[1]).await?;
        let (x1, x2) = tokio::join!(
            client(directory, TENANTS[0], first),
            client(directory, TENANTS[1], second)
        );
        return Ok(json!({"X1":x1?,"X2":x2?}));
    }
    let mut refused = false;
    if role == "X1" {
        match route(directory, id, &pins["relay"], "X2", Role::Register, false).await {
            Ok(_) => return Err("X1 registered X2's alias".into()),
            Err(error) => {
                // LO closes the authenticated control stream on alias owner refusal.
                let expected = error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof);
                if !expected {
                    return Err(error);
                }
                refused = true;
            }
        }
    }
    let raw = route(directory, id, &pins["relay"], role, Role::Register, true).await?;
    let service = StreamService::new(format!("lookout/{role}/http").as_bytes())?;
    let inner = WicServer::new(lo_proxy::wic::Server::new(
        id.remote.clone(),
        id.certificate.clone(),
        setup::trust(&pins["Y"], false),
        Arc::new(Compatibility),
    )?);
    let mut stream = inner
        .accept(raw, &service)
        .await?
        .into_stream(&service, limits()?)
        .await?;
    eprintln!("{role} admitted Y");
    let peer = peer(&stream)?;
    let backend = std::env::var("HTTP_BACKEND")?;
    let counts = bridge::beneficiary(&mut stream, Path::new(&backend)).await?;
    Ok(json!({"alias":role,"peer":peer,"counts":counts,"wrong_owner_refused":refused}))
}
