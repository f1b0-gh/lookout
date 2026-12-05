//! Bounded loopback HTTPS front for the existing trusted local HTTP transport.
use crate::{
    Result,
    config::{Config, private_read},
};
use rustls::pki_types::pem::PemObject;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::oneshot, task::JoinSet};
mod certificates;

pub fn acceptor(config: &Config) -> Result<tokio_rustls::TlsAcceptor> {
    let certs =
        rustls::pki_types::CertificateDer::pem_slice_iter(&private_read(&config.certificate)?)
            .collect::<std::result::Result<Vec<_>, _>>()?;
    certificates::check_certificate_chain(&certs)?;
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(&private_read(&config.private_key)?)?;
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP384R1];
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    if certified
        .key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP384_SHA384])
        .is_none()
    {
        return Err("Lookout HTTPS requires an ECDSA P-384 key".into());
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(tls)))
}
pub async fn serve(
    listener: TcpListener,
    upstream: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    http_timeout: Duration,
    mut shutdown: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=&mut shutdown=>break,
            _=connections.join_next(), if !connections.is_empty()=>{},
            accepted=listener.accept(), if connections.len()<32=>{
                let (stream,_)=accepted?;
                let acceptor=acceptor.clone();
                connections.spawn(async move {
                    let started=std::time::Instant::now();
                    let trace=std::env::var_os("LOOKOUT_TRANSPORT_TIMINGS").is_some();
                    let mut connection=None;
                    let result=tokio::time::timeout(http_timeout + Duration::from_secs(5),async {
                        let mut tls=tokio::time::timeout(Duration::from_secs(5),acceptor.accept(stream)).await??;
                        let mut backend=tokio::net::TcpStream::connect(upstream).await?;
                        connection=backend.local_addr().ok().map(|address| address.port());
                        tokio::io::copy_bidirectional(&mut tls,&mut backend).await
                    }).await;
                    if trace {
                        let copied=result.as_ref().ok().and_then(|r| r.as_ref().ok());
                        eprintln!(
                            "Lookout transport: phase=tls connection={connection:?} elapsed={:?} timed_out={} io_error_kind={:?} completed_copy_bytes={copied:?}",
                            started.elapsed(),result.is_err(),
                            result.as_ref().ok().and_then(|r| r.as_ref().err()).map(std::io::Error::kind),
                        );
                    }
                });
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}
