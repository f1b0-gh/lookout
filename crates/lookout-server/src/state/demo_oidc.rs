//! Exact verified controller identity and ID-token custody for the local
//! operator. The same helper drives the isolated native adoption campaign.
use crate::Result;
use lo_gnap_binding_host::oauth_client::{AuthorizationResponse, random_secret};
use lo_gnap_core::{BrowserSessionId, Secret, VerifiedIdentity};
use lo_gnap_db::{SessionTokens, StoreClock, SystemClock};
use lo_gnap_host::{OidcConfig, OidcMembershipPolicy, OidcProvider, Transport};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Read, Write};

pub(crate) async fn provider(issuer: &str) -> Result<OidcProvider> {
    let url = url::Url::parse(issuer)?;
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || url.port().is_none()
        || url.origin().ascii_serialization() != issuer
    {
        return Err("A dedicated numeric loopback synthetic approval issuer is required".into());
    }
    Ok(OidcProvider::discover(OidcConfig::public_client(
        issuer,
        "source-demo-controller",
        "https://controller.lookout-demo.invalid",
        Transport::LoopbackHttp,
    )?)
    .await?)
}

pub(crate) async fn actor(
    provider: &OidcProvider,
    name: &str,
    browser: BrowserSessionId,
    protocol_prefix: &str,
    original_token: impl FnOnce() -> Result<String>,
) -> Result<(VerifiedIdentity, SessionTokens)> {
    let fresh = || random_secret().map_err(|_| "Missing OS entropy for OIDC request");
    let state = fresh()?;
    let verifier = fresh()?;
    let nonce = fresh()?;
    let url = provider.authorization_url(&state, &nonce, &verifier);
    let prompt = format!(
        "{}{}",
        protocol_prefix,
        serde_json::json!({"subject":name,"authorization_url":url})
    );
    // This CLI is supervised by its operator process. Input size is bounded;
    // a Tokio timeout cannot interrupt a blocking stdin read.
    let callback = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut output = std::io::stdout().lock();
        writeln!(output, "{prompt}")?;
        output.flush()?;
        let mut bytes = Vec::new();
        let n = std::io::stdin()
            .lock()
            .take(8193)
            .read_until(b'\n', &mut bytes)?;
        if !(2..=8192).contains(&n) || bytes.pop() != Some(b'\n') {
            return Err("Missing bounded OIDC callback".into());
        }
        Ok(String::from_utf8(bytes)?)
    })
    .await??;
    let callback =
        AuthorizationResponse::parse(&callback).map_err(|_| "Malformed OIDC callback")?;
    if callback.state.expose() != state.expose()
        || callback.denied
        || callback.issuer.as_deref() != Some(provider.config().issuer())
    {
        return Err("Synthetic OIDC callback differs from the original request".into());
    }
    let code = callback.code.ok_or("Missing OIDC authorization code")?;
    // This maintained verified-code result includes the digest of the exact ID
    // token received at the token endpoint. No group claim grants any right.
    let policy = OidcMembershipPolicy::from_document(
        br#"{"version":1,"claim":"groups","max_age_seconds":300}"#,
    )?;
    let verified = provider
        .verify_authorization_code_with_membership(
            &code,
            &verifier,
            nonce.expose(),
            browser,
            &policy,
            || SystemClock.now().map_err(|_| lo_gnap_host::Error::Clock),
        )
        .await
        .map_err(lo_gnap_host::Error::from)?;
    let identity = verified.authentication().identity();
    let token = original_token()?;
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    if identity.principal().issuer != provider.config().issuer()
        || identity.principal().subject != name
        || digest != *verified.assertion_digest()
    {
        return Err(
            "Retained approval token or actor differs from the verified OIDC exchange".into(),
        );
    }
    Ok((
        identity.clone(),
        SessionTokens {
            authentication_id_token: None,
            id_token: Secret::new(token),
            access_token: None,
            refresh_token: None,
        },
    ))
}
