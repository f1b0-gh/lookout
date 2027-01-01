use super::*;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const HUNTR: &str = "huntr.azpipeline.internal";
const LOOKOUT: &str = "lookout.azdata.internal";
const VALID_UNTIL: &str = "20990101000000Z";
const EXPIRED: &str = "20000102000000Z";

struct Pki(PathBuf);
impl Pki {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "hunt-pki-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos()
        ));
        assert!(path.starts_with("/tmp/lookout/"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let pki = Self(path);
        pki.openssl(&[
            "req",
            "-new",
            "-x509",
            "-sha384",
            "-noenc",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-days",
            "2",
            "-subj",
            "/CN=private-test-ca",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ])?;
        fs::write(
            pki.0.join("ca.cnf"),
            "[ca]\ndefault_ca=issuer\n[issuer]\nprivate_key=ca.key\ncertificate=ca.pem\ndatabase=index\nserial=serial\nnew_certs_dir=.\ndefault_md=sha384\npolicy=names\nunique_subject=no\n[names]\ncommonName=supplied\n",
        )?;
        fs::write(pki.0.join("index"), "")?;
        fs::write(pki.0.join("serial"), "01\n")?;
        pki.issue("lookout", LOOKOUT, VALID_UNTIL)?;
        pki.issue("huntr", HUNTR, VALID_UNTIL)?;
        pki.issue("wrong", "other.azpipeline.internal", VALID_UNTIL)?;
        pki.issue("wildcard", "*.azpipeline.internal", VALID_UNTIL)?;
        pki.issue("expired", HUNTR, EXPIRED)?;
        Ok(pki)
    }

    fn openssl(&self, args: &[&str]) -> io::Result<()> {
        let output = Command::new("openssl")
            .current_dir(&self.0)
            .args(args)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    fn issue(&self, id: &str, dns: &str, end_date: &str) -> io::Result<()> {
        fs::write(
            self.0.join("extensions"),
            format!(
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:{dns}\n"
            ),
        )?;
        self.openssl(&[
            "req",
            "-new",
            "-noenc",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-subj",
            "/CN=irrelevant",
            "-keyout",
            &format!("{id}.key"),
            "-out",
            "leaf.csr",
        ])?;
        self.openssl(&[
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-in",
            "leaf.csr",
            "-extfile",
            "extensions",
            "-startdate",
            "20000101000000Z",
            "-enddate",
            end_date,
            "-out",
            &format!("{id}.pem"),
        ])
    }

    fn peer(&self, id: &str, expected: &str, ca: &Path) -> io::Result<Peer> {
        Peer::load(&Config {
            worker_url: format!("https://{expected}"),
            authority_listen: "127.0.0.1:0".parse().map_err(io::Error::other)?,
            ca_file: ca.join("ca.pem"),
            certificate_file: self.0.join(format!("{id}.pem")),
            private_key_file: self.0.join(format!("{id}.key")),
        })
    }
}
impl Drop for Pki {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).expect("remove test PKI");
    }
}

// Exercise the deployed certificate verifiers through a real TCP handshake.
// DNS resolution is bypassed only to route the test connection to loopback.
async fn exchange(client: &Peer, server: &Peer) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp = TcpStream::connect(listener.local_addr()?).await?;
    let (server_tcp, _) = listener.accept().await?;
    let send = async {
        let mut tls = client
            .current()?
            .client
            .connect(ServerName::from(client.dns.clone()), tcp)
            .await?;
        tls.write_all(b"request").await?;
        tls.flush().await?;
        let mut response = [0; 2];
        tls.read_exact(&mut response).await?;
        assert_eq!(&response, b"ok");
        Ok::<(), io::Error>(())
    };
    let receive = async {
        let mut tls = server.acceptor()?.accept(server_tcp).await?;
        let mut request = [0; 7];
        tls.read_exact(&mut request).await?;
        assert_eq!(&request, b"request");
        tls.write_all(b"ok").await?;
        tls.flush().await
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(send, receive)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn requires_enrolled_peer_and_current_private_ca_in_both_roles() -> io::Result<()> {
    let pki = Pki::new()?;
    let foreign = Pki::new()?;
    let lookout = pki.peer("lookout", HUNTR, &pki.0)?;
    let huntr = pki.peer("huntr", LOOKOUT, &pki.0)?;
    exchange(&lookout, &huntr).await?;
    exchange(&huntr, &lookout).await?;
    for id in ["wrong", "wildcard", "expired"] {
        let impersonator = pki.peer(id, LOOKOUT, &pki.0)?;
        assert!(
            exchange(&lookout, &impersonator).await.is_err(),
            "worker accepted {id}"
        );
        assert!(
            exchange(&impersonator, &lookout).await.is_err(),
            "callback accepted {id}"
        );
    }
    let impersonator = foreign.peer("huntr", LOOKOUT, &pki.0)?;
    assert!(exchange(&lookout, &impersonator).await.is_err());
    assert!(exchange(&impersonator, &lookout).await.is_err());
    pki.issue("rotated", HUNTR, VALID_UNTIL)?;
    let rotated = pki.peer("rotated", LOOKOUT, &pki.0)?;
    exchange(&lookout, &rotated).await?;
    exchange(&rotated, &lookout).await
}

#[tokio::test]
async fn renews_client_and_server_after_a_projected_volume_swap() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let old = Pki::new()?;
    let new = Pki::new()?;
    let active = old.0.join("active");
    symlink(&old.0, &active)?;
    let lookout = old.peer("active/lookout", HUNTR, &active)?;
    let previous = old.peer("huntr", LOOKOUT, &old.0)?;
    let next = new.peer("huntr", LOOKOUT, &new.0)?;
    exchange(&lookout, &previous).await?;
    assert!(exchange(&next, &lookout).await.is_err());
    let replacement = old.0.join("incoming");
    let broken = old.0.join("mixed");
    fs::create_dir(&broken)?;
    symlink(new.0.join("ca.pem"), broken.join("ca.pem"))?;
    symlink(new.0.join("lookout.pem"), broken.join("lookout.pem"))?;
    symlink(old.0.join("lookout.key"), broken.join("lookout.key"))?;
    symlink(&broken, &replacement)?;
    fs::rename(&replacement, &active)?;
    assert!(exchange(&lookout, &previous).await.is_err());
    assert!(exchange(&previous, &lookout).await.is_err());
    symlink(&new.0, &replacement)?;
    fs::rename(replacement, &active)?;
    exchange(&lookout, &next).await?;
    exchange(&next, &lookout).await?;
    assert!(exchange(&lookout, &previous).await.is_err());
    assert!(exchange(&previous, &lookout).await.is_err());
    Ok(())
}

#[test]
fn accepts_only_fixed_dns_https_origins() {
    for origin in [
        "http://huntr.internal",
        "https://127.0.0.1",
        "https://[::1]",
        "https://*.internal",
        "https://user@huntr.internal",
        "https://huntr.internal/path",
        "https://huntr.internal/#fragment",
        "https://huntr.internal?a=1",
        "https://huntr.internal:0",
        "https://huntr.internal:70000",
    ] {
        assert!(endpoint(origin).is_err(), "{origin}");
    }
    let (dns, port) = endpoint("https://huntr.azpipeline.internal:30443").unwrap();
    assert_eq!((dns.as_ref(), port), (HUNTR, 30443));
}

#[tokio::test]
async fn authenticated_session_cannot_flush_withheld_ciphertext() -> io::Result<()> {
    let pki = Pki::new()?;
    let lookout = pki.peer("lookout", HUNTR, &pki.0)?;
    let huntr = pki.peer("huntr", LOOKOUT, &pki.0)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp = TcpStream::connect(listener.local_addr()?).await?;
    let (other, _) = listener.accept().await?;
    let (client_tls, server_tls) = (lookout.current()?.client, huntr.acceptor()?);
    let (mut client, mut server) = tokio::try_join!(
        client_tls.connect(ServerName::from(lookout.dns.clone()), tcp),
        server_tls.accept(other),
    )?;
    let released = records(client.get_mut().1, b"authorized")?;
    client.get_mut().0.write_all(&released).await?;
    let mut received = [0; 10];
    server.read_exact(&mut received).await?;
    assert_eq!(&received, b"authorized");
    let withheld = records(client.get_mut().1, b"protected")?;
    assert!(!withheld.is_empty());
    drop(withheld);
    client.flush().await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), server.read_u8())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn callback_requires_client_certificate() -> io::Result<()> {
    let pki = Pki::new()?;
    let lookout = pki.peer("lookout", HUNTR, &pki.0)?;
    let ca = CertificateDer::from_pem_file(pki.0.join("ca.pem")).map_err(io::Error::other)?;
    let mut roots = RootCertStore::empty();
    roots.add(ca).map_err(io::Error::other)?;
    let client = ClientConfig::builder_with_provider(Arc::new(lo_tls_policy::crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = TlsConnector::from(Arc::new(client));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let tcp = TcpStream::connect(listener.local_addr()?).await?;
    let (other, _) = listener.accept().await?;
    let (_, accepted) = tokio::join!(
        client.connect(ServerName::try_from(LOOKOUT).unwrap(), tcp),
        lookout.acceptor()?.accept(other)
    );
    assert!(accepted.is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires a private deployed worker, network route, and both test certificates"]
async fn private_network_denial() -> io::Result<()> {
    use crate::hunts::http1::{AUTHORITY_DENIED, worker_request};
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, BufReader};
    let read = |key| -> io::Result<Vec<u8>> {
        fs::read(std::env::var_os(key).ok_or_else(|| io::Error::other("missing probe input path"))?)
    };
    let config: Config = serde_json::from_slice(&read("LOOKOUT_HUNT_PROBE_HTTPS")?)?;
    let peer = Peer::load(&config)?;
    let input: Value = serde_json::from_slice(&read("LOOKOUT_HUNT_PROBE_VIEW")?)?;
    let mut binding = json!({});
    for key in ["actor", "case_id", "tenant", "producer", "host_group"] {
        binding[key] = input
            .get(key)
            .ok_or_else(|| io::Error::other("missing test view field"))?
            .clone();
    }
    if let Some(fields) = input.get("event_filter_columns") {
        binding["event_filter_columns"] = fields.clone();
    }
    let mut nonce = [0; 32];
    std::io::Read::read_exact(&mut fs::File::open("/dev/urandom")?, &mut nonce)?;
    binding["authority_id"] = nonce
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into();
    let mut view = binding.clone();
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        + Duration::from_secs(30);
    view["authority_expires_us"] = u64::try_from(expires.as_micros())
        .map_err(io::Error::other)?
        .into();
    view["native_target"] = input
        .get("native_target")
        .ok_or_else(|| io::Error::other("missing native target"))?
        .clone();
    let listener = TcpListener::bind(config.authority_listen).await?;
    let receive = async {
        let (tcp, _) = listener.accept().await?;
        let mut tls = peer.acceptor()?.accept(tcp).await?;
        let request = crate::transport::read_request(&mut tls).await?;
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri(), "/v1/authority/check");
        assert_eq!(serde_json::from_slice::<Value>(request.body())?, binding);
        tls.write_all(AUTHORITY_DENIED).await?;
        tls.shutdown().await
    };
    let send = async {
        let mut tls = peer.connect().await?;
        let req = worker_request("/v1/hunts/view", &peer.host, &serde_json::to_vec(&view)?);
        tls.write_all(&req).await?;
        tls.flush().await?;
        let mut status = String::new();
        BufReader::new(tls.take(512)).read_line(&mut status).await?;
        let mut fields = status.split_whitespace();
        assert!(matches!(fields.next(), Some("HTTP/1.0" | "HTTP/1.1")));
        assert_eq!(
            fields.next(),
            Some("403"),
            "worker must deny unknown authority"
        );
        Ok::<(), io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::try_join!(send, receive)
    })
    .await??;
    Ok(())
}
