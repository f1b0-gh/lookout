//! Bounded HTTPS front for the trusted loopback HTTP transport.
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
    if config.access == crate::config::Access::PrivateNetwork {
        let origin = url::Url::parse(&config.origin)?;
        certificates::check_network_leaf(
            certs.first().ok_or("missing HTTPS certificate")?,
            origin.domain().ok_or("missing HTTPS hostname")?,
        )?;
    }
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(&private_read(&config.private_key)?)?;
    build_acceptor(certs, key)
}

fn build_acceptor(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<tokio_rustls::TlsAcceptor> {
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
    capacity: usize,
    mut shutdown: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _=&mut shutdown=>break,
            (stream,peer) = lookout_api::next_connection(&mut connections, capacity, "TLS", || listener.accept()) => {
                if !peer.ip().is_loopback() && !matches!(peer.ip(), std::net::IpAddr::V4(ip) if ip.is_private()) {
                    continue;
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn private_dns_origin_reaches_the_local_upstream_over_verified_tls() -> Result<()> {
        let host = "lookout.team.example";
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let cert = rcgen::CertificateParams::new(vec![host.to_owned()])?.self_signed(&key)?;
        certificates::check_network_leaf(cert.der(), host)?;
        let acceptor = build_acceptor(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone())?;
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client));
        // Keep both test sockets local, even on a host with a private interface.
        let front = TcpListener::bind("127.0.0.1:0").await?;
        let address = front.local_addr()?;
        let back = TcpListener::bind("127.0.0.1:0").await?;
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(
            front,
            back.local_addr()?,
            acceptor,
            Duration::from_secs(10),
            32,
            stopped,
        ));
        let request = b"GET / HTTP/1.1\r\nHost: lookout.team.example\r\n\r\n";
        let tcp = tokio::net::TcpStream::connect(address).await?;
        let mut channel = tls.connect(ServerName::try_from(host)?, tcp).await?;
        channel.write_all(request).await?;
        let (mut upstream, _) =
            tokio::time::timeout(Duration::from_secs(5), back.accept()).await??;
        let mut bytes = vec![0; request.len()];
        tokio::time::timeout(Duration::from_secs(5), upstream.read_exact(&mut bytes)).await??;
        assert_eq!(bytes.as_slice(), request);
        let _ = stop.send(());
        server.await??;
        Ok(())
    }
}
