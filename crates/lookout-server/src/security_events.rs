//! Receiver trust for the existing GNAP AS; this module owns no signing keys.
use crate::{Result, config::private_read};
use lookout_access::security_events::Receiver;
use serde::Deserialize;
use std::{path::Path, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    issuer: String,
    audience: String,
    kid: String,
    public_jwk: serde_json::Value,
}
pub(crate) fn load(path: &Path, issuer: &str, audience: &str) -> Result<Arc<Receiver>> {
    let trust: Trust = serde_json::from_slice(&private_read(path)?)?;
    configure(trust, issuer, audience)
}
fn configure(trust: Trust, issuer: &str, audience: &str) -> Result<Arc<Receiver>> {
    // The local host's GNAP Server uses origin as issuer; `config.issuer` is
    // the distinct OIDC identity provider and is not an AS trust substitute.
    if trust.issuer != issuer || trust.audience != audience {
        return Err("security event trust must bind the configured GNAP AS and resource".into());
    }
    let key =
        lo_gnap_jwt::MlDsa44PublicKey::from_jwk_json(&serde_json::to_vec(&trust.public_jwk)?)?;
    let verifier =
        lo_gnap_jwt::set::SetVerifier::new(&trust.issuer, &trust.kid, &trust.audience, key)?;
    Ok(Arc::new(Receiver::new(verifier)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receiver_pins_the_existing_as_and_accepts_only_public_set_keys() {
        let signer = lo_gnap_jwt::set::SetSigner::from_seed(
            &[61; 32],
            "https://gnap.example",
            "set",
            "lookout",
        )
        .unwrap();
        let public_jwk: serde_json::Value =
            serde_json::from_slice(&signer.public_key().to_jwk_json().unwrap()).unwrap();
        let trust = || Trust {
            issuer: "https://gnap.example".into(),
            audience: "lookout".into(),
            kid: "set".into(),
            public_jwk: public_jwk.clone(),
        };
        assert!(configure(trust(), "https://gnap.example", "lookout").is_ok());
        assert!(configure(trust(), "https://oidc.example", "lookout").is_err());
        assert!(configure(trust(), "https://gnap.example", "other").is_err());
        let mut private = trust();
        private.public_jwk["priv"] = "secret".into();
        assert!(configure(private, "https://gnap.example", "lookout").is_err());
    }
}
