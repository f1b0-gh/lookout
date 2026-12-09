//! Sign site-selected enrollment challenges with the credential used by this holder.
use super::{Holder, Presenter, Profile, appkeys};
use crate::{
    Config, Result,
    config::private_read,
    native::files::{self, PinnedFile},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

mod agent;
mod browser;
mod custody;
use custody::{public_key, signing_key};

const POP: &[u8] = b"GNAP-Application-Enrollment-PoP-v1\0";
const REFRESH: &[u8] = b"GNAP-Application-Enrollment-Refresh-v1\0";
const DOMAIN: &[u8] = b"hsig-lo-http-v1:gnap.gnappy.org";
const LIMIT: usize = 1_048_576;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Client,
    ResourceServer,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    id: String,
    site: String,
    application: String,
    role: Role,
    cluster: String,
    namespace: String,
    deployment: String,
    binding: SiteBinding,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SiteBinding {
    binding_id: String,
    application_id: String,
    audience: String,
    resource_id: String,
    action: String,
}

impl Slot {
    fn validate(&self, tenant: &str, role: Role) -> Result<()> {
        let identifiers = [
            &self.id,
            &self.site,
            &self.cluster,
            &self.namespace,
            &self.deployment,
            &self.binding.binding_id,
        ];
        if tenant.is_empty()
            || tenant.len() > 128
            || self.role != role
            || self.application != "lookout"
            || self.binding.application_id != self.application
            || self.binding.action != "read"
            || identifiers
                .iter()
                .any(|id| id.is_empty() || id.len() > 255 || id.chars().any(char::is_control))
            || self.binding.resource_id
                != format!("lookout:tenant:{tenant}:site:{}:alerts", self.site)
        {
            return Err("invalid Lookout holder assignment".into());
        }
        let audience = url::Url::parse(&self.binding.audience)?;
        if audience.scheme() != "https"
            || !audience.username().is_empty()
            || audience.password().is_some()
            || audience.query().is_some()
            || audience.fragment().is_some()
            || audience.host_str().is_none()
        {
            return Err("invalid Lookout holder audience".into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    tenant: String,
    slot: Slot,
    deployment_uid: String,
    custody: Custody,
}

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
enum Custody {
    ResourceServer {
        server_config: PinnedFile,
    },
    Client {
        trust: PinnedFile,
        scalar_file: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    challenge: String,
    #[serde(default)]
    dossier: Option<String>,
}

fn nonce(value: &str) -> Result<()> {
    let bytes = B64.decode(value)?;
    if bytes.len() != 32 || B64.encode(&bytes) != value {
        return Err("invalid holder nonce".into());
    }
    Ok(())
}

impl Assignment {
    fn credential(&self) -> Result<(lo_appkey::Binding, lo_sig::SigningKey, Option<String>)> {
        let uid = self.deployment_uid.as_bytes();
        if uid.len() != 36
            || uid.iter().enumerate().any(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    *b != b'-'
                } else {
                    !b.is_ascii_digit() && !(b'a'..=b'f').contains(b)
                }
            })
        {
            return Err("invalid holder deployment UID".into());
        }
        let (trust, scalar, alias) = match &self.custody {
            Custody::Client { trust, scalar_file } => {
                self.slot.validate(&self.tenant, Role::Client)?;
                (appkeys::trusted(trust, DOMAIN)?, scalar_file.clone(), None)
            }
            Custody::ResourceServer { server_config } => {
                self.slot.validate(&self.tenant, Role::ResourceServer)?;
                let config: Config = files::decode(&server_config.read(LIMIT)?)?;
                config.validate()?;
                let site_file = config
                    .site_alerts_file
                    .or(config.site_alerts_staging_file)
                    .ok_or("Lookout host has no site alert profile")?;
                let profile: Profile = files::decode(&private_read(&site_file)?)?;
                let Presenter::Appkey { trust, scalar_file } = profile.presenter else {
                    return Err("an enrolled Lookout RS AppKey is required".into());
                };
                let Holder::Appkey { trust: applicant } = profile.holder else {
                    return Err("Lookout client AppKey trust required".into());
                };
                let presenter = appkeys::trusted(&trust, DOMAIN)?;
                let applicant = appkeys::trusted(&applicant, DOMAIN)?;
                if profile.authority_origin != "https://gnap.gnappy.org"
                    || profile.applicant_issuer != config.issuer
                    || profile
                        .reviewed_binding_id
                        .as_ref()
                        .is_some_and(|id| id != &self.slot.binding.binding_id)
                    || profile.resource_uri != format!("{}/api/alerts", self.slot.binding.audience)
                    || profile.resource_id != self.slot.binding.resource_id
                    || profile.audience != self.slot.binding.audience
                    || profile.resource_server.is_empty()
                    || presenter.binding().public_key() == applicant.binding().public_key()
                {
                    return Err("Lookout RS registration and assignment differ".into());
                }
                (presenter, scalar_file, Some(profile.resource_server))
            }
        };
        let binding = trust.binding().clone();
        let key = signing_key(&scalar, &lo_sig_appkey::key_id(&binding))?;
        if key.public_key() != binding.public_key() {
            return Err("holder scalar differs from native AppKey".into());
        }
        Ok((binding, key, alias))
    }
}

fn proof_bytes(domain: &[u8], statement: &[u8]) -> Vec<u8> {
    [domain, statement].concat()
}

fn evidence(assignment: &Assignment, challenge: Challenge, renewal: bool) -> Result<Vec<u8>> {
    nonce(&challenge.challenge)?;
    if challenge.dossier.is_some() != renewal {
        return Err("renewal requires the original dossier bytes".into());
    }
    let (binding, key, alias) = assignment.credential()?;
    signed_evidence(assignment, challenge, &binding, &key, alias.as_deref())
}

fn signed_evidence(
    assignment: &Assignment,
    challenge: Challenge,
    binding: &lo_appkey::Binding,
    key: &lo_sig::SigningKey,
    alias: Option<&str>,
) -> Result<Vec<u8>> {
    let actor = format!("did:lo:1:{}", hex::encode(binding.aid().0));
    let identity = json!({"tenant":assignment.tenant,"slot":assignment.slot,"deployment_uid":assignment.deployment_uid,"actor":actor});
    let key_id = lo_sig_appkey::key_id(binding);
    let mut statement = identity.clone();
    statement["key_id"] = json!(key_id);
    statement["challenge"] = json!(challenge.challenge);
    let mut dossier = identity;
    dossier["resource_server"] = json!(alias);
    if let Some(previous) = challenge.dossier {
        let raw = B64.decode(previous)?;
        let prior: Value = files::decode(&raw)?;
        let signed: Vec<u8> = B64.decode(
            prior["evidence"]["statement"]
                .as_str()
                .ok_or("missing original statement")?,
        )?;
        let initial: Value = files::decode(&signed)?;
        let old_nonce = initial["challenge"]
            .as_str()
            .ok_or("missing original nonce")?;
        nonce(old_nonce)?;
        let mut expected = statement.clone();
        expected["resource_server"] = json!(alias);
        expected["challenge"] = json!(old_nonce);
        let sig = B64.decode(
            prior["evidence"]["signature"]
                .as_str()
                .ok_or("missing original signature")?,
        )?;
        let verifier = lo_sig::VerificationKey::es384(&key_id, binding.public_key())?;
        dossier["evidence"] = json!({"binding":B64.encode(binding.encode()),"statement":B64.encode(&signed),"signature":B64.encode(&sig)});
        if initial != expected
            || prior != dossier
            || old_nonce == challenge.challenge
            || !verifier.try_verify(&proof_bytes(POP, &signed), &sig)?
        {
            return Err("original dossier does not prove this holder and assignment".into());
        }
        statement["evidence_sha256"] = json!(hex::encode(Sha256::digest(&raw)));
        let bytes = serde_json::to_vec(&statement)?;
        let sig = key.try_sign(&proof_bytes(REFRESH, &bytes))?;
        return Ok(serde_json::to_vec(
            &json!({"statement":B64.encode(bytes),"signature":B64.encode(sig),"public_key":B64.encode(key.public_key())}),
        )?);
    }
    statement["resource_server"] = json!(alias);
    let bytes = serde_json::to_vec(&statement)?;
    dossier["evidence"] = json!({"binding":B64.encode(binding.encode()),"statement":B64.encode(&bytes),"signature":B64.encode(key.try_sign(&proof_bytes(POP,&bytes))?)});
    Ok(serde_json::to_vec(&dossier)?)
}

pub(crate) fn run(command: &str, path: &Path) -> Result<()> {
    if command == "holder-agent" {
        return agent::serve(path);
    }
    if command == "holder-query" {
        return agent::query(path);
    }
    let bytes = if command == "holder-key" {
        public_key(path)?.into_bytes()
    } else {
        let mut raw = Vec::new();
        io::stdin()
            .lock()
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > LIMIT {
            return Err("holder challenge too large".into());
        }
        evidence(
            &files::decode(&private_read(path)?)?,
            files::decode(&raw)?,
            command == "holder-renew",
        )?
    };
    io::stdout().lock().write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests;
