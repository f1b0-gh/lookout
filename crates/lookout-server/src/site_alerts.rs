mod appkeys;
pub(crate) mod commissioning;

use crate::native::files::PinnedFile;
use crate::{
    Result,
    config::{Config, private_read},
};
use lo_crypto_profiles::policy::{Decision, Operation, Request, Role};
use lo_gnap_client::{HttpOptions, IntrospectionClient, standalone::ProvisionedSigner};
use lo_gnap_db::{SlateGnapStore, StoreClock, SystemClock};
use lo_gnap_http::credential::{CredentialVerifier, ProvisionedEs384, ProvisionedKey};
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
    #[serde(default)]
    reviewed_binding_id: Option<String>,
    #[serde(default)]
    browser_socket: Option<PathBuf>,
    #[serde(default)]
    source_event: Option<SourceEventProfile>,
    presenter: Presenter,
    holder: Holder,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceEventProfile {
    binding_id: String,
    alert_id: String,
    source_event_id: String,
    file: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Presenter {
    Provisioned(Key),
    Appkey {
        trust: PinnedFile,
        scalar_file: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Holder {
    Provisioned(Key),
    Appkey { trust: PinnedFile },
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

pub(crate) enum LoadedSite {
    Account(EnrolledSiteAlerts),
    Reviewed(lookout_api::ReviewedSite),
}

pub(crate) fn load(path: &Path, config: &Config, store: Arc<SlateGnapStore>) -> Result<LoadedSite> {
    let profile: Profile = serde_json::from_slice(&private_read(path)?)?;
    if let Some(binding) = &profile.reviewed_binding_id
        && (binding.is_empty()
            || binding.len() > 255
            || binding.chars().any(char::is_control)
            || profile.authority_origin != "https://gnap.gnappy.org"
            || !matches!(&profile.presenter, Presenter::Appkey { .. })
            || !matches!(&profile.holder, Holder::Appkey { .. }))
    {
        return Err(io::Error::other(
            "reviewed site reads require a registered native presenter and holder",
        )
        .into());
    }
    if (profile.browser_socket.is_some() || profile.source_event.is_some())
        && profile.reviewed_binding_id.is_none()
    {
        return Err("site browser requires the reviewed authorization profile".into());
    }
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
    let introspect = format!("{}/gnap/introspect", profile.authority_origin);
    let grant = format!("{}/gnap/grant", profile.authority_origin);
    let options = HttpOptions {
        ca_pem: Some(private_read(&profile.authority_ca_file)?),
        timeout: std::time::Duration::from_secs(20),
        response_limit: 65536,
    };
    let (verifier, authority) = match (&profile.presenter, &profile.holder) {
        (Presenter::Provisioned(presenter), Holder::Provisioned(holder)) => {
            let (verifier, signer) = provisioned(presenter, holder, store)?;
            (
                verifier,
                IntrospectionClient::new_provisioned(
                    &introspect,
                    &grant,
                    &profile.audience,
                    &profile.resource_server,
                    signer,
                    options,
                )?,
            )
        }
        (Presenter::Appkey { trust, scalar_file }, Holder::Appkey { trust: holder }) => {
            let (verifier, signer) = appkeys::load(trust, scalar_file, holder, &origin, store)?;
            (
                verifier,
                IntrospectionClient::new_pinned(
                    &introspect,
                    &grant,
                    &profile.audience,
                    &profile.resource_server,
                    signer,
                    options,
                )?,
            )
        }
        _ => {
            return Err(io::Error::other("site holder and presenter proof profiles differ").into());
        }
    };
    let reader = EnrolledSiteAlerts {
        source,
        public_uri: profile.resource_uri,
        resource_id: profile.resource_id,
        verifier,
        authority,
    };
    Ok(match profile.reviewed_binding_id {
        None => LoadedSite::Account(reader),
        Some(binding) => {
            let mut site = lookout_api::ReviewedSite::new(
                reader,
                profile.applicant_issuer,
                binding,
                profile.resource_server,
            );
            if let Some(event) = profile.source_event {
                let pin = PinnedFile {
                    path: event.file,
                    sha256: hex::decode(event.sha256)?
                        .try_into()
                        .map_err(|_| "invalid source event digest")?,
                };
                let content = String::from_utf8(pin.read(1_048_576)?)?;
                site = site.with_source_event(
                    event.alert_id,
                    event.source_event_id,
                    event.binding_id,
                    content,
                )?;
            }
            if let Some(path) = profile.browser_socket {
                site = site.with_browser(lookout_api::site_browser::SiteBrowser::new(&path)?);
            }
            LoadedSite::Reviewed(site)
        }
    })
}

fn provisioned(
    presenter: &Key,
    holder: &Key,
    store: Arc<SlateGnapStore>,
) -> Result<(Arc<dyn CredentialVerifier>, Arc<ProvisionedSigner>)> {
    let signer = Arc::new(ProvisionedSigner::from_pkcs8(
        &private_read(&presenter.file)?,
        presenter.not_before,
        presenter.not_after,
    )?);
    let public = ProvisionedKey::new(
        &private_read(&holder.file)?,
        holder.not_before,
        holder.not_after,
    )?;
    if signer.key_id() == public.key_id() {
        return Err(
            io::Error::other("site alert holder and resource server must be distinct").into(),
        );
    }
    let end = holder.not_after.min(presenter.not_after);
    let start = holder.not_before.max(presenter.not_before);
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
    Ok((verifier, signer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn both_authentication_profiles_parse_without_changing_the_legacy_shape() {
        let pin = json!({"path": "/private/public-trust.json", "sha256": "0".repeat(64)});
        let mut profile = json!({
            "authority_origin": "https://gnap.example",
            "authority_ca_file": "/private/ca.pem",
            "resource_server": "rs", "resource_id": "test", "audience": "aud",
            "resource_uri": "https://home.example/lookout/api/alerts",
            "source_profile": "/private/source.json", "source_sha256": "0".repeat(64),
            "applicant_issuer": "https://issuer.example/realms/A",
            "presenter": {"file":"/private/rs.pkcs8","not_before":1,"not_after":2},
            "holder": {"file":"/private/public.sec1","not_before":1,"not_after":2}
        });
        assert!(serde_json::from_value::<Profile>(profile.clone()).is_ok());
        profile["presenter"] = json!({"trust":pin,"scalar_file":"/private/scalar"});
        profile["holder"] = json!({"trust":pin});
        assert!(serde_json::from_value::<Profile>(profile).is_ok());
    }
}
