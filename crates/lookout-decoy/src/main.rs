#![forbid(unsafe_code)]
use lookout_decoy::{Engine, capture::Capture, transport};
use std::{io, net::SocketAddr};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let address = args
        .next()
        .unwrap_or_else(|| "127.0.0.1:8789".into())
        .parse::<SocketAddr>()?;
    let deployment = args.next().unwrap_or_else(|| "lookout-local".into());
    if args.next().is_some() || !address.ip().is_loopback() {
        return Err(
            io::Error::other("use a loopback address and optional deployment label").into(),
        );
    }
    let engine = Engine::new(&deployment)?;
    let listener = TcpListener::bind(address).await?;
    let capture = Capture::start(io::stdout(), &deployment)?;
    transport::serve(listener, engine, capture).await?;
    Ok(())
}
