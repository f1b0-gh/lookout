//! Browser campaign only: self-signed loopback TLS gateway and scripted IdP.
//! This exercises real cookies/redirects/API traffic, not deployed TLS trust.
use crate::{Clock, Result};
use lo_gnap_db::StoreClock;
use lookout_auth::Session;
use rustls::pki_types::pem::PemObject;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub async fn check(
    service: Arc<lookout_api::Service>,
    database: &tokio_postgres::Client,
    alice: &Session,
    clock: &Clock,
    enrollments: Arc<AtomicUsize>,
) -> Result<()> {
    // The browser must create the investigation itself. Only users, membership
    // and the upstream alert are fixture provisioning.
    database
        .batch_execute("DELETE FROM lookout.investigation")
        .await?;
    for (id, subject) in [
        ("00000000-0000-4000-8000-000000000005", "bob"),
        ("00000000-0000-4000-8000-000000000006", "charlie"),
    ] {
        database.execute("INSERT INTO lookout.actor(id,issuer,subject,display_name) VALUES($1::text::uuid,$2,$3,$3)", &[&id,&alice.identity().principal().issuer,&subject]).await?;
        database.execute("INSERT INTO lookout.membership(team_id,actor_id) VALUES('00000000-0000-4000-8000-000000000003',$1::text::uuid)", &[&id]).await?;
    }
    let http = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream = http.local_addr()?;
    let tls = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let tls_port = tls.local_addr()?.port();
    let (stop_http, http_stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(service.serve(http, async {
        let _ = http_stopped.await;
    }));
    let (stop_tls, tls_stopped) = tokio::sync::oneshot::channel();
    let gateway = tokio::spawn(gateway(tls, upstream, tls_stopped));
    let outcome = async {
        let script = std::path::PathBuf::from(std::env::var("LOOKOUT_BROWSER_SCRIPT")?);
        let directory = std::path::PathBuf::from(std::env::var("LOOKOUT_NATIVE_CAMPAIGN_ROOT")?);
        assert!(directory.starts_with("/tmp/lookout/"));
        let output = directory.join("browser-handoff.json");
        let log = std::fs::File::create(directory.join("browser-console.log"))?;
        let mut child = tokio::process::Command::new("node")
            .arg(script).arg(tls_port.to_string()).arg(clock.now()?.to_string()).arg(&output)
            .stdout(std::process::Stdio::from(log.try_clone()?)).stderr(std::process::Stdio::from(log))
            .kill_on_drop(true).spawn()?;
        let status = match tokio::time::timeout(Duration::from_secs(240), child.wait()).await {
            Ok(status) => status?,
            Err(_) => { child.kill().await?; child.wait().await?; return Err("native browser campaign timed out".into()); }
        };
        if !status.success() { return Err("native browser failed; inspect campaign browser-console.log".into()); }
        let result: serde_json::Value = serde_json::from_slice(&std::fs::read(output)?)?;
        let case = result["case_id"].as_str().ok_or("browser case id")?;
        let evidence = result["evidence_id"].as_str().ok_or("browser evidence id")?;
        let stored = database.query_one("SELECT i.created_by::text,e.rows,n.body,e.actor_id=n.actor_id,e.actor_id::text FROM lookout.investigation i JOIN lookout.evidence e ON e.investigation_id=i.id JOIN lookout.note n ON n.evidence_id=e.id WHERE i.id=$1::text::uuid AND e.id=$2::text::uuid", &[&case,&evidence]).await?;
        assert_eq!(stored.get::<_,String>(0), "00000000-0000-4000-8000-000000000002");
        assert_eq!(stored.get::<_,serde_json::Value>(1), serde_json::json!([{"id":1,"owner":"alice"},{"id":5,"owner":"alice"}]));
        assert_eq!(stored.get::<_,String>(2), "Observed owner rows; review their surrounding activity.");
        assert!(stored.get::<_,bool>(3));
        assert_eq!(stored.get::<_,String>(4), "00000000-0000-4000-8000-000000000002");
        let bob_evidence = result["bob_evidence_id"].as_str().ok_or("Bob evidence id")?;
        assert_ne!(evidence, bob_evidence);
        let contributed = database.query_one("SELECT e.rows,n.body,e.actor_id::text,n.actor_id=e.actor_id,q.actor_id=e.actor_id,q.id<>a.query_id,i.revision FROM lookout.evidence e JOIN lookout.note n ON n.evidence_id=e.id JOIN lookout.query_execution q ON q.id=e.query_id JOIN lookout.investigation i ON i.id=e.investigation_id JOIN lookout.evidence a ON a.id=$3::text::uuid WHERE e.investigation_id=$1::text::uuid AND e.id=$2::text::uuid", &[&case,&bob_evidence,&evidence]).await?;
        assert_eq!(contributed.get::<_,serde_json::Value>(0), serde_json::json!([{"id":4,"owner":"alice"}]));
        assert_eq!(contributed.get::<_,String>(1), "Reviewed the additional event. Approval remains unknown.");
        assert_eq!(contributed.get::<_,String>(2), "00000000-0000-4000-8000-000000000005");
        assert!(contributed.get::<_,bool>(3));
        assert!(contributed.get::<_,bool>(4));
        assert!(contributed.get::<_,bool>(5));
        assert_eq!(contributed.get::<_,i64>(6), 4);
        let question=database.query_one("SELECT q.status,q.revision,q.assignee_id::text,(SELECT count(*) FROM lookout.question_evidence e WHERE e.question_id=q.id) FROM lookout.question q WHERE q.investigation_id=$1::text::uuid", &[&case]).await?;
        assert_eq!(question.get::<_,String>(0), "unknown");
        assert_eq!(question.get::<_,i64>(1), 1);
        assert_eq!(question.get::<_,String>(2), "00000000-0000-4000-8000-000000000005");
        assert_eq!(question.get::<_,i64>(3), 1);
        let count: i64 = database.query_one("SELECT count(*) FROM lookout.query_execution", &[]).await?.get(0);
        assert_eq!(count, 2, "only the two deliberate queries may execute");
        assert_eq!(enrollments.load(Ordering::SeqCst), 2);
        let activities: Vec<String> = database.query("SELECT actor_id::text FROM lookout.activity WHERE investigation_id=$1::text::uuid AND kind='evidence_and_note_saved' ORDER BY recorded_at,id", &[&case]).await?.into_iter().map(|row| row.get(0)).collect();
        assert_eq!(activities, ["00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000005"]);
        assert_eq!(result["bob_contributed"], true);
        assert_eq!(result["bob_read"], true);
        assert_eq!(result["guard_visible"], true);
        assert_eq!(result["charlie_denied"], true);
        assert_eq!(result["secure_http_only_cookie"], true);
        eprintln!("native browser: signed login, inbox, new case, query, saved evidence/note, Bob read and independent contribution, original evidence preserved and Charlie refusal verified");
        Ok(())
    }.await;
    let _ = stop_http.send(());
    let _ = stop_tls.send(());
    server.await??;
    gateway.await??;
    outcome
}

pub(crate) async fn gateway(
    listener: tokio::net::TcpListener,
    upstream: std::net::SocketAddr,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../lookout-auth/tests/support/test-only-cert.pem"
    )))
    .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::pem_slice_iter(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../lookout-auth/tests/support/test-only-rsa.pem"
    )))
    .next()
    .transpose()?
    .ok_or("test TLS key")?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            connection = listener.accept(), if connections.len() < 64 => {
                let (stream, _) = connection?;
                let acceptor = acceptor.clone();
                connections.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(50), async move {
                        let mut tls = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await??;
                        let mut backend = tokio::net::TcpStream::connect(upstream).await?;
                        tokio::io::copy_bidirectional(&mut tls, &mut backend).await?;
                        Ok::<_, std::io::Error>(())
                    }).await;
                });
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}
