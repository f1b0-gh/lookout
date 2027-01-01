// Adapted from gnap 8391239c demos/lo-enroll/issuer.rs (Apache-2.0).
//! Loopback OIDC test issuer with real RSA signatures.
//! User identity, MFA and authentication time are scripted inputs, not attestation.
use crate::{Result, fail, require};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use lo_gnap_binding_host::oauth_client::{pkce_s256, random_secret};
use lo_gnap_host::{OidcConfig, OidcProvider, Transport};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Mutex;

type Response = http::Response<Full<Bytes>>;
pub type BrowserClock = Arc<dyn Fn() -> Result<u64> + Send + Sync>;
struct Code {
    verifier_challenge: String,
    redirect: String,
    claims: Value,
}
struct State {
    origin: String,
    callback: String,
    key: ring::signature::RsaKeyPair,
    codes: Mutex<BTreeMap<String, Code>>,
    browser_clock: Option<BrowserClock>,
}
pub struct Issuer {
    pub origin: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Issuer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn response(status: u16, value: Value) -> Result<Response> {
    Ok(http::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&value)?)))?)
}
impl State {
    fn sign(&self, claims: &Value) -> Result<String> {
        let message = format!(
            "{}.{}",
            B64.encode(br#"{"alg":"RS256","kid":"demo-rsa"}"#),
            B64.encode(serde_json::to_vec(claims)?)
        );
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                message.as_bytes(),
                &mut signature,
            )
            .map_err(|_| fail("demo OIDC signing"))?;
        Ok(format!("{message}.{}", B64.encode(signature)))
    }
    async fn handle(&self, request: http::Request<Incoming>) -> Result<Response> {
        let path = request.uri().path();
        if request.method() == http::Method::GET && path == "/.well-known/openid-configuration" {
            return response(
                200,
                json!({"issuer":self.origin,"authorization_endpoint":format!("{}/authorize",self.origin),"token_endpoint":format!("{}/token",self.origin),"jwks_uri":format!("{}/jwks",self.origin),"response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["none"],"code_challenge_methods_supported":["S256"]}),
            );
        }
        if request.method() == http::Method::GET && path == "/jwks" {
            let parts: ring::signature::RsaPublicKeyComponents<Vec<u8>> = self.key.public().into();
            return response(
                200,
                json!({"keys":[{"kty":"RSA","kid":"demo-rsa","alg":"RS256","use":"sig","n":B64.encode(parts.n),"e":B64.encode(parts.e)}]}),
            );
        }
        if request.method() == http::Method::GET && path == "/authorize" {
            let params: BTreeMap<String, String> =
                url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
                    .into_owned()
                    .collect();
            let get = |key: &str| {
                params
                    .get(key)
                    .cloned()
                    .ok_or_else(|| fail("demo authorization parameter"))
            };
            require(
                get("client_id")? == "enroll-demo" && get("code_challenge_method")? == "S256",
                "demo client or PKCE mismatch",
            )?;
            let redirect = get("redirect_uri")?;
            require(redirect == self.callback, "demo callback mismatch")?;
            if !params.contains_key("demo_subject")
                && let Some(clock) = &self.browser_clock
            {
                let escape = |value: &str| {
                    value
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                        .replace('"', "&quot;")
                        .replace('\'', "&#39;")
                };
                let fields = params
                    .iter()
                    .map(|(key, value)| {
                        format!(
                            "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                            escape(key),
                            escape(value)
                        )
                    })
                    .collect::<String>();
                let html = format!(
                    "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Simulated identity provider</title><body><h1>Simulated identity provider</h1><p>Test accounts only. No real user authentication.</p><form action=\"/authorize\" method=\"get\">{fields}<input type=\"hidden\" name=\"demo_now\" value=\"{}\"><input type=\"hidden\" name=\"demo_age\" value=\"0\"><input type=\"hidden\" name=\"demo_lifetime\" value=\"300\"><input type=\"hidden\" name=\"demo_hardware\" value=\"true\"><label for=\"test-analyst\">Analyst</label><select id=\"test-analyst\" name=\"demo_subject\"><option value=\"alice\">Alice</option><option value=\"bob\">Bob</option><option value=\"charlie\">Charlie</option></select><button type=\"submit\">Continue as test analyst</button></form></body></html>",
                    clock()?
                );
                return Ok(http::Response::builder()
                    .status(200)
                    .header("content-type", "text/html; charset=utf-8")
                    .header("cache-control", "no-store")
                    .body(Full::new(Bytes::from(html)))?);
            }
            let now = get("demo_now")?.parse::<u64>()?;
            let age = get("demo_age")?.parse::<u64>()?;
            let lifetime = get("demo_lifetime")?.parse::<u64>()?;
            let hardware = get("demo_hardware")? == "true";
            let subject = get("demo_subject")?;
            require(
                matches!(
                    subject.as_str(),
                    "alice"
                        | "bob"
                        | "charlie"
                        | "reviewer"
                        | "outsider"
                        | "incident-operator"
                        | "recovery-operator"
                ) || (cfg!(test)
                    && subject
                        .strip_prefix("load-")
                        .is_some_and(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()))),
                "unknown simulated subject",
            )?;
            let claims = json!({"iss":self.origin,"sub":subject,"aud":"enroll-demo","nonce":get("nonce")?,"iat":now,"exp":now.checked_add(lifetime).ok_or_else(||fail("demo expiry"))?,"auth_time":now.checked_sub(age).ok_or_else(||fail("demo authentication age"))?,"amr":if hardware {vec!["hwk","mfa"]}else{vec!["mfa"]}});
            let code = random_secret().map_err(|_| fail("demo code entropy"))?;
            self.codes.lock().await.insert(
                code.expose().into(),
                Code {
                    verifier_challenge: get("code_challenge")?,
                    redirect: redirect.clone(),
                    claims,
                },
            );
            let mut target = url::Url::parse(&redirect)?;
            target
                .query_pairs_mut()
                .append_pair("code", code.expose())
                .append_pair("state", &get("state")?)
                .append_pair("iss", &self.origin);
            return Ok(http::Response::builder()
                .status(302)
                .header("location", target.as_str())
                .body(Full::new(Bytes::new()))?);
        }
        if request.method() == http::Method::POST && path == "/token" {
            let bytes = request.into_body().collect().await?.to_bytes();
            require(bytes.len() < 16384, "demo token request limit")?;
            let params: BTreeMap<String, String> =
                url::form_urlencoded::parse(&bytes).into_owned().collect();
            let get = |key: &str| params.get(key).ok_or_else(|| fail("demo token parameter"));
            require(
                get("grant_type")? == "authorization_code" && get("client_id")? == "enroll-demo",
                "demo token grant mismatch",
            )?;
            let code = self
                .codes
                .lock()
                .await
                .remove(get("code")?)
                .ok_or_else(|| fail("consumed or unknown demo code"))?;
            require(
                pkce_s256(get("code_verifier")?) == code.verifier_challenge
                    && get("redirect_uri")? == &code.redirect,
                "demo PKCE binding",
            )?;
            return response(
                200,
                json!({"access_token":"simulated-oidc-access","token_type":"Bearer","expires_in":300,"id_token":self.sign(&code.claims)?}),
            );
        }
        response(404, json!({"error":"not_found"}))
    }
}
impl Issuer {
    pub async fn start() -> Result<Self> {
        Self::start_inner(None).await
    }
    #[allow(dead_code)] // Shared fixture: only the full browser campaign uses the form.
    pub async fn start_browser(clock: BrowserClock) -> Result<Self> {
        Self::start_inner(Some(clock)).await
    }
    async fn start_inner(browser_clock: Option<BrowserClock>) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin = format!("http://{}", listener.local_addr()?);
        Self::start_at(listener, origin, browser_clock).await
    }
    /// Advertise the external HTTPS issuer when a disposable TLS gateway owns this listener.
    pub async fn start_at(
        listener: tokio::net::TcpListener,
        origin: String,
        browser_clock: Option<BrowserClock>,
    ) -> Result<Self> {
        Self::start_at_callback(
            listener,
            origin,
            browser_clock,
            "https://client.example/auth/callback",
        )
        .await
    }
    pub async fn start_at_callback(
        listener: tokio::net::TcpListener,
        origin: String,
        browser_clock: Option<BrowserClock>,
        callback: &str,
    ) -> Result<Self> {
        let der = rustls::pki_types::PrivateKeyDer::pem_slice_iter(
            include_bytes!("test-only-rsa.pem").as_slice(),
        )
        .next()
        .transpose()?
        .ok_or_else(|| fail("demo RSA fixture"))?;
        let state = Arc::new(State {
            callback: callback.into(),
            origin: origin.clone(),
            key: ring::signature::RsaKeyPair::from_der(der.secret_der())
                .map_err(|_| fail("demo RSA key"))?,
            codes: Mutex::new(BTreeMap::new()),
            browser_clock,
        });
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let state = state.clone();
                        async move {
                            let reply = match state.handle(request).await {
                                Ok(reply) => reply,
                                Err(_) => http::Response::new(Full::new(Bytes::from_static(
                                    b"demo issuer refused request",
                                ))),
                            };
                            Ok::<_, std::convert::Infallible>(reply)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self { origin, task })
    }
}
pub async fn provider(origin: &str) -> Result<OidcProvider> {
    Ok(OidcProvider::discover(OidcConfig::public_client(
        origin,
        "enroll-demo",
        "https://client.example",
        Transport::LoopbackHttp,
    )?)
    .await?)
}

pub async fn authorize(uri: &str, subject: &str, now: u64, lifetime: u64) -> Result<String> {
    let mut uri = url::Url::parse(uri)?;
    uri.query_pairs_mut()
        .append_pair("demo_subject", subject)
        .append_pair("demo_now", &now.to_string())
        .append_pair("demo_age", "0")
        .append_pair("demo_lifetime", &lifetime.to_string())
        .append_pair("demo_hardware", "true");
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .get(uri)
        .send()
        .await?;
    require(response.status() == 302, "fixture authorization redirect")?;
    let callback = url::Url::parse(
        response
            .headers()
            .get("location")
            .ok_or_else(|| fail("missing location"))?
            .to_str()?,
    )?;
    Ok(callback
        .query()
        .ok_or_else(|| fail("missing callback"))?
        .into())
}
