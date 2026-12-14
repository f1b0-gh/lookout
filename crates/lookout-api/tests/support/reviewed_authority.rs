//! Private TLS test authority. It verifies the RS signature before returning its stored decision.
use super::{Result, fail};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use lo_gnap_http::{RequestEnvelope, credential::CredentialVerifier};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};
use tokio::net::TcpListener;

pub const AUDIENCE: &str = "https://client.example";
pub const URI: &str = "https://client.example/api/alerts";
pub const RESOURCE: &str = "lookout:tenant:A:site:site-a1:alerts";
pub const ALIAS: &str = "fixture-lookout-resource-server";
pub const BINDING: &str = "lookout-site-a1-alert-read";
pub const SOURCE_BINDING: &str = "lookout-site-a1-source-read";
pub const SOURCE_TOKEN: &str = "source-bound-token";
pub const ALLOW: u8 = 0;
pub const FOREIGN_SITE: u8 = 1;
pub const REVOKE_AFTER_SELECT: u8 = 2;
pub const WITHDRAWN: u8 = 3;
pub const FOREIGN_AUDIENCE: u8 = 4;
pub const AS_ERROR: u8 = 5;
pub const MALFORMED_RESPONSE: u8 = 6;
pub const INCONSISTENT_AUDIENCE: u8 = 7;

pub struct Decision {
    pub source_uri: String,
    pub source_resource: String,
    pub mode: AtomicU8,
    pub observations: AtomicUsize,
    pub issuer: String,
    pub holder: String,
    pub verifier: Arc<dyn CredentialVerifier>,
    pub database: Arc<tokio_postgres::Client>,
}
impl Decision {
    async fn introspect(&self, req: http::Request<Incoming>) -> Result<Value> {
        let (parts, body) = req.into_parts();
        let body = body.collect().await?.to_bytes();
        let headers = parts
            .headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        let wire = RequestEnvelope::new(
            parts.method.as_str(),
            &format!("{}/gnap/introspect", self.issuer),
            headers,
            body.to_vec(),
        )?;
        let verified = self.verifier.authenticate(wire).await?;
        let request: Value = serde_json::from_slice(&body)?;
        let source = request["access_token"] == SOURCE_TOKEN;
        let (resource, kind, uri, binding) = if source {
            (
                self.source_resource.as_str(),
                "lookout-source-event",
                self.source_uri.as_str(),
                SOURCE_BINDING,
            )
        } else {
            (RESOURCE, "lookout-site-alerts", URI, BINDING)
        };
        let mut operation = json!({"tenant":"A","audience":AUDIENCE,"action":"read","resource":resource,"body_sha256":Sha256::digest([]).as_slice()});
        let rights =
            json!([{"type":kind,"actions":["read"],"locations":[uri],"identifier":resource}]);
        if request["lo_operation"] != operation || request["access"] != rights {
            return Ok(json!({"active":false}));
        }
        if verified.token().is_some()
            || request["proof"] != "httpsig"
            || request["resource_server"] != ALIAS
            || request["lo_want_reviewed_subject"] != true
            || (!source && request["access_token"] != "fixture-bound-token")
            || request.get("lo_reviewed_subject").is_some()
        {
            return Err(fail("unexpected signed RS request"));
        }
        self.observations.fetch_add(1, Ordering::SeqCst);
        let mode = self.mode.load(Ordering::SeqCst);
        match mode {
            AS_ERROR => return Ok(json!({"error":"invalid_request"})),
            MALFORMED_RESPONSE => return Ok(json!({"active":"yes"})),
            _ => {}
        }
        if mode == REVOKE_AFTER_SELECT {
            // The grant is withdrawn after this request's exact SQL statement finishes,
            // while its registry row is still locked and before any response data is sent.
            let queried:bool=self.database.query_one("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name='lookout-reviewed-reader' AND state='idle in transaction' AND query LIKE '%jsonb_to_recordset%')",&[]).await?.get(0);
            if queried {
                let locked=self.database.query_one("SELECT team_id FROM lookout.registry_tenant WHERE tenant='A' FOR UPDATE NOWAIT",&[]).await.unwrap_err();
                assert_eq!(
                    locked.code(),
                    Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE)
                );
                self.mode.store(WITHDRAWN, Ordering::SeqCst);
            }
        }
        if self.mode.load(Ordering::SeqCst) == WITHDRAWN {
            return Ok(json!({"active":false}));
        }
        let site = if mode == FOREIGN_SITE {
            "site-a2"
        } else {
            "site-a1"
        };
        let audience = match mode {
            FOREIGN_AUDIENCE | INCONSISTENT_AUDIENCE => "https://other.example",
            _ => AUDIENCE,
        };
        if mode == FOREIGN_AUDIENCE {
            operation["audience"] = json!(audience);
        }
        Ok(
            json!({"active":true,"iss":format!("{}/gnap/grant",self.issuer),"aud":audience,"key":self.holder,
            "exp":super::now()+60,"access":rights,"lo_operation":operation,"lo_reviewed_subject":{
                "principal":{"issuer":self.issuer,"subject":"alice"},"application_id":"lookout","binding_id":binding,"site":site,"resource_server":ALIAS}}),
        )
    }
}
pub struct Gateway {
    pub origin: String,
    pub roots: Vec<u8>,
    pub issuer: crate::oidc::Issuer,
    listener: TcpListener,
    oidc_upstream: String,
    accept: tokio_rustls::TlsAcceptor,
}
impl Gateway {
    pub async fn new() -> Result<Self> {
        Self::new_callback("https://client.example/auth/callback").await
    }
    pub async fn new_callback(callback: &str) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("https://localhost:{}", listener.local_addr()?.port());
        let backend = TcpListener::bind("127.0.0.1:0").await?;
        let oidc_upstream = format!("http://{}", backend.local_addr()?);
        let issuer =
            crate::oidc::Issuer::start_at_callback(backend, origin.clone(), None, callback).await?;
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(
            ca_params,
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?,
        )?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
        let certificate =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.signed_by(&key, &ca)?;
        let roots = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(ca.der())
        )
        .into_bytes();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
        Ok(Self {
            origin,
            roots,
            issuer,
            listener,
            oidc_upstream,
            accept: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        })
    }
    pub fn serve(self, decision: Option<Arc<Decision>>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _issuer = self.issuer;
            let upstream = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            while let Ok((tcp, _)) = self.listener.accept().await {
                let (accept, origin, upstream, decision) = (
                    self.accept.clone(),
                    self.oidc_upstream.clone(),
                    upstream.clone(),
                    decision.clone(),
                );
                tokio::spawn(async move {
                    let tls = match accept.accept(tcp).await {
                        Ok(stream) => stream,
                        Err(err) => {
                            eprintln!("qualification TLS handshake rejected: {err}");
                            return;
                        }
                    };
                    let app = service_fn(move |req: http::Request<Incoming>| {
                        let (origin, upstream, decision) =
                            (origin.clone(), upstream.clone(), decision.clone());
                        async move {
                            let result = if let Some(decision) = decision
                                && req.uri().path() == "/gnap/introspect"
                            {
                                decision.introspect(req).await.map(|body| {
                                    http::Response::builder()
                                        .status(if body.get("error").is_some() {
                                            400
                                        } else {
                                            200
                                        })
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(body.to_string())))
                                        .unwrap()
                                })
                            } else {
                                proxy(req, &origin, &upstream).await
                            };
                            Ok::<_, std::convert::Infallible>(result.unwrap_or_else(|e| {
                                eprintln!("private fixture rejected request: {e}");
                                http::Response::builder()
                                    .status(403)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            }))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), app)
                        .await;
                });
            }
        })
    }
}
async fn proxy(
    req: http::Request<Incoming>,
    origin: &str,
    client: &reqwest::Client,
) -> Result<http::Response<Full<Bytes>>> {
    let (parts, body) = req.into_parts();
    let mut request = client.request(parts.method, format!("{origin}{}", parts.uri));
    if let Some(value) = parts.headers.get("content-type") {
        request = request.header("content-type", value);
    }
    let result = request
        .body(body.collect().await?.to_bytes())
        .send()
        .await?;
    let mut response = http::Response::builder().status(result.status());
    for name in ["content-type", "location"] {
        if let Some(value) = result.headers().get(name) {
            response = response.header(name, value);
        }
    }
    Ok(response.body(Full::new(result.bytes().await?))?)
}
