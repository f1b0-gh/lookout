use crate::{
    Result,
    config::{Config, private_read},
};
use lo_crypto_profiles::policy::{Decision, Operation, Request, Role};
use lo_gnap_client::{HttpOptions, IntrospectionClient, standalone::ProvisionedSigner};
use lo_gnap_db::{SlateGnapStore, StoreClock, SystemClock};
use lo_gnap_http::credential::{ProvisionedEs384, ProvisionedKey};
use lookout_api::EnrolledSiteAlerts;
use lookout_store::site_alerts::SiteAlerts;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    authority_origin: String,
    authority_ca_file: PathBuf,
    resource_server: String,
    resource_id: String,
    audience: String,
    resource_uri: String,
    source_profile: PathBuf,
    source_sha256: String,
    applicant_issuer: String,
    presenter: Key,
    holder: Key,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    file: PathBuf,
    not_before: u64,
    not_after: u64,
}

struct Clock;
impl lo_sig::Clock for Clock {
    type Error = io::Error;
    fn now(&self) -> io::Result<i64> {
        let t = SystemClock
            .now()
            .map_err(|_| io::Error::other("site grant clock"))?;
        i64::try_from(t).map_err(|_| io::Error::other("site grant clock"))
    }
}

pub(crate) fn load(
    path: &Path,
    config: &Config,
    store: Arc<SlateGnapStore>,
) -> Result<EnrolledSiteAlerts> {
    let profile: Profile = serde_json::from_slice(&private_read(path)?)?;
    let origin = url::Url::parse(&profile.authority_origin)?;
    let uri = url::Url::parse(&profile.resource_uri)?;
    if profile.applicant_issuer != config.issuer
        || origin.scheme() != "https"
        || origin.origin().ascii_serialization() != profile.authority_origin
        || profile.authority_origin == config.origin
        || uri.origin().ascii_serialization() != config.origin
        || !uri.username().is_empty()
        || uri.password().is_some()
        || uri.query().is_some()
        || uri.fragment().is_some()
        || !matches!(uri.path(), "/api/alerts" | "/lookout/api/alerts")
        || profile.resource_id.is_empty()
        || profile.resource_id.len() > 255
        || profile.resource_id.chars().any(char::is_control)
    {
        return Err(io::Error::other("site alert authority or resource differs").into());
    }
    let bytes = private_read(&profile.source_profile)?;
    if format!("{:x}", Sha256::digest(&bytes)) != profile.source_sha256 {
        return Err(io::Error::other("site alert source digest differs").into());
    }
    let source = SiteAlerts::from_profile(&bytes)?;
    if profile.resource_id
        != format!(
            "lookout:tenant:{}:site:{}:alerts",
            source.tenant(),
            source.site()
        )
    {
        return Err(
            io::Error::other("registered resource does not select this tenant and site").into(),
        );
    }
    let signer = Arc::new(ProvisionedSigner::from_pkcs8(
        &private_read(&profile.presenter.file)?,
        profile.presenter.not_before,
        profile.presenter.not_after,
    )?);
    let public = ProvisionedKey::new(
        &private_read(&profile.holder.file)?,
        profile.holder.not_before,
        profile.holder.not_after,
    )?;
    if signer.key_id() == public.key_id() {
        return Err(
            io::Error::other("site alert holder and resource server must be distinct").into(),
        );
    }
    let end = profile.holder.not_after.min(profile.presenter.not_after);
    let start = profile.holder.not_before.max(profile.presenter.not_before);
    let gate = Arc::new(move |r: Request| match SystemClock.now() {
        Ok(now)
            if (start..end).contains(&now)
                && r.algorithm == lo_crypto_profiles::Algorithm::Es384
                && r.role == Role::HttpMessage
                && r.operation == Operation::AcceptLive =>
        {
            Decision::Accept
        }
        Ok(_) => Decision::Reject,
        Err(_) => Decision::Unknown,
    });
    let verifier = Arc::new(ProvisionedEs384::new(
        vec![public],
        Arc::new(Clock),
        store,
        gate,
    )?);
    let authority = IntrospectionClient::new_provisioned(
        &format!("{}/gnap/introspect", profile.authority_origin),
        &format!("{}/gnap/grant", profile.authority_origin),
        &profile.audience,
        &profile.resource_server,
        signer,
        HttpOptions {
            ca_pem: Some(private_read(&profile.authority_ca_file)?),
            timeout: std::time::Duration::from_secs(3),
            response_limit: 65536,
        },
    )?;
    Ok(EnrolledSiteAlerts {
        source,
        public_uri: profile.resource_uri,
        resource_id: profile.resource_id,
        verifier,
        authority,
    })
}
