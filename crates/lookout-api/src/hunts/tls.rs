//! TLS settings shared by the worker client and the authority listener.
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, DnsName, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use serde::Deserialize;
use std::{
    io,
    io::Write as _,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    worker_url: String,
    pub(super) authority_listen: SocketAddr,
    ca_file: PathBuf,
    certificate_file: PathBuf,
    private_key_file: PathBuf,
}

pub(super) struct Peer {
    dns: DnsName<'static>,
    port: u16,
    pub(super) host: String,
    config: Config,
    credentials: Mutex<(rotation::Generation, Credentials)>,
}

mod rotation;

#[derive(Clone)]
struct Credentials {
    client: TlsConnector,
    server: TlsAcceptor,
}

fn endpoint(url: &str) -> io::Result<(DnsName<'static>, u16)> {
    let invalid = || io::Error::other("expected an HTTPS worker origin with a DNS name");
    let uri: http::Uri = url.parse().map_err(|_| invalid())?;
    let authority = uri.authority().ok_or_else(invalid)?;
    let host = authority.host();
    if url.contains('#')
        || uri.scheme_str() != Some("https")
        || uri.path() != "/"
        || uri.query().is_some()
        || authority.as_str().contains('@')
        || host.ends_with('.')
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(invalid());
    }
    let port = match authority.as_str().split_once(':') {
        Some((_, port)) => port
            .parse::<u16>()
            .ok()
            .filter(|v| *v != 0)
            .ok_or_else(invalid)?,
        None => 443,
    };
    Ok((
        DnsName::try_from(host.to_owned()).map_err(|_| invalid())?,
        port,
    ))
}

impl Credentials {
    fn load(config: &Config, dns: &DnsName<'static>) -> io::Result<Self> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&config.ca_file).map_err(io::Error::other)? {
            roots
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
        let roots = Arc::new(roots);
        let chain = CertificateDer::pem_file_iter(&config.certificate_file)
            .map_err(io::Error::other)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        let key =
            PrivateKeyDer::from_pem_file(&config.private_key_file).map_err(io::Error::other)?;
        let provider = Arc::new(lo_tls_policy::crypto_provider());
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(io::Error::other)?;
        let server_verifier = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(io::Error::other)?;
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ExactPeer {
                name: dns.clone(),
                verifier: server_verifier,
            }))
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .map_err(io::Error::other)?;
        client.resumption = rustls::client::Resumption::disabled();
        let mut server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(Arc::new(ExactPeer {
                name: dns.clone(),
                verifier: client_verifier,
            }))
            .with_single_cert(chain, key)
            .map_err(io::Error::other)?;
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(Self {
            server: TlsAcceptor::from(Arc::new(server)),
            client: TlsConnector::from(Arc::new(client)),
        })
    }
}

impl Peer {
    pub(super) fn load(config: &Config) -> io::Result<Self> {
        let (dns, port) = endpoint(&config.worker_url)?;
        let generation = rotation::Generation::read(config)?;
        let credentials = Credentials::load(config, &dns)?;
        generation.confirm(config)?;
        Ok(Self {
            host: format!("{}:{port}", dns.as_ref()),
            dns,
            port,
            config: config.clone(),
            credentials: Mutex::new((generation, credentials)),
        })
    }

    fn current(&self) -> io::Result<Credentials> {
        let mut cached = self
            .credentials
            .lock()
            .map_err(|_| io::Error::other("hunt TLS credential cache unavailable"))?;
        let generation = rotation::Generation::read(&self.config)?;
        if cached.0 != generation {
            let credentials = Credentials::load(&self.config, &self.dns)?;
            generation.confirm(&self.config)?;
            *cached = (generation, credentials);
        }
        Ok(cached.1.clone())
    }

    pub(super) fn acceptor(&self) -> io::Result<TlsAcceptor> {
        Ok(self.current()?.server)
    }

    pub(super) async fn connect(&self) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect((self.dns.as_ref(), self.port)).await?;
        self.current()?
            .client
            .connect(ServerName::from(self.dns.clone()), tcp)
            .await
    }
}

// WebPKI verifies trust, validity, usage and the handshake signatures. The
// additional enrollment check requires the literal DNS SAN even when standard
// hostname verification accepts a wildcard.
#[derive(Debug)]
struct ExactPeer<V: ?Sized> {
    name: DnsName<'static>,
    verifier: Arc<V>,
}

impl<V: ?Sized> ExactPeer<V> {
    fn check(&self, leaf: &CertificateDer<'_>) -> Result<(), Error> {
        let cert = webpki::EndEntityCert::try_from(leaf)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if cert
            .valid_dns_names()
            .any(|san| san.eq_ignore_ascii_case(self.name.as_ref()))
        {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(CertificateError::NotValidForName))
        }
    }
}

impl ServerCertVerifier for ExactPeer<WebPkiServerVerifier> {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self
            .verifier
            .verify_server_cert(leaf, chain, name, ocsp, now)?;
        self.check(leaf)?;
        Ok(verified)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls12_signature(msg, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls13_signature(msg, cert, sig)
    }
}

impl ClientCertVerifier for ExactPeer<dyn ClientCertVerifier> {
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.verifier.verify_client_cert(leaf, chain, now)?;
        self.check(leaf)?;
        Ok(verified)
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier.root_hint_subjects()
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls12_signature(msg, cert, sig)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verifier.verify_tls13_signature(msg, cert, sig)
    }
}

// Pull ciphertext into caller-owned memory. A cancelled write discards it and
// drops the connection. A later rustls flush or read cannot release that data.
pub(super) fn records<D: rustls::SideData>(
    session: &mut rustls::ConnectionCommon<D>,
    bytes: &[u8],
) -> io::Result<Vec<u8>> {
    session.writer().write_all(bytes)?;
    let mut encrypted = Vec::new();
    while session.wants_write() {
        if session.write_tls(&mut encrypted)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    Ok(encrypted)
}

#[cfg(test)]
mod tests;
