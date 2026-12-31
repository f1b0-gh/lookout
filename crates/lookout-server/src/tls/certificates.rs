use crate::Result;
use p384::pkcs8::DecodePublicKey;
use rustls::pki_types::CertificateDer;
use x509_parser::{oid_registry::OID_SIG_ECDSA_WITH_SHA384, parse_x509_certificate};

pub(super) fn check_network_leaf(der: &CertificateDer<'_>, hostname: &str) -> Result<()> {
    use x509_parser::extensions::GeneralName;
    let (_, leaf) =
        parse_x509_certificate(der.as_ref()).map_err(|_| "invalid HTTPS leaf certificate")?;
    let san = leaf
        .subject_alternative_name()?
        .ok_or("missing HTTPS subject alternative name")?;
    if !leaf.validity().is_valid()
        || !san.value.general_names.iter().any(
            |name| matches!(name, GeneralName::DNSName(dns) if dns.eq_ignore_ascii_case(hostname)),
        )
    {
        return Err("network certificate must be current and name the exact Lookout host".into());
    }
    Ok(())
}

pub(super) fn check_certificate_chain(certs: &[CertificateDer<'_>]) -> Result<()> {
    for der in certs {
        let (remaining, cert) = parse_x509_certificate(der.as_ref())
            .map_err(|_| "invalid Lookout HTTPS X.509 certificate")?;
        if !remaining.is_empty() {
            return Err("trailing data in Lookout HTTPS certificate".into());
        }
        let signature = &cert.signature_algorithm;
        if signature != &cert.tbs_certificate.signature
            || signature.algorithm != OID_SIG_ECDSA_WITH_SHA384
            || signature.parameters.is_some()
        {
            return Err("Lookout HTTPS certificates require ECDSA with SHA-384".into());
        }
        p384::PublicKey::from_public_key_der(cert.public_key().raw)
            .map_err(|_| "Lookout HTTPS certificates require a named P-384 public key")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        CertificateParams, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    };

    #[test]
    fn shared_host_rejects_an_unrelated_origin_or_wildcard() -> Result<()> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let hostname = "lookout.team.example";
        for name in [hostname, "other.team.example", "*.team.example"] {
            let cert = CertificateParams::new(vec![name.to_owned()])?.self_signed(&key)?;
            assert_eq!(
                check_network_leaf(cert.der(), hostname).is_ok(),
                name == hostname
            );
        }
        Ok(())
    }

    #[test]
    fn checks_signature_and_subject_key_throughout_the_presented_chain() -> Result<()> {
        let params = CertificateParams::new(vec!["localhost".to_owned()])?;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let certificate = params.self_signed(&key)?;
        let issuer = Issuer::from_params(&params, &key);
        let other_issuer = Issuer::from_params(&params, &other_key);
        let wrong_key = params.signed_by(&other_key, &issuer)?;
        let wrong_signature = params.signed_by(&key, &other_issuer)?;
        check_certificate_chain(std::slice::from_ref(certificate.der()))?;
        for invalid in [wrong_key, wrong_signature] {
            assert!(
                check_certificate_chain(&[certificate.der().clone(), invalid.der().clone()])
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_disagreeing_certificate_signature_identifiers_and_trailing_data() -> Result<()> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let certificate = CertificateParams::default().self_signed(&key)?;
        let der = certificate.der().as_ref();
        let algorithm = OID_SIG_ECDSA_WITH_SHA384;
        let oid = algorithm.as_bytes();
        let positions: Vec<_> = der
            .windows(oid.len())
            .enumerate()
            .filter_map(|(index, bytes)| (bytes == oid).then_some(index))
            .collect();
        assert_eq!(positions.len(), 2);
        for position in positions {
            let mut mutated = der.to_vec();
            mutated[position + oid.len() - 1] = 0x7f;
            assert!(check_certificate_chain(&[mutated.into()]).is_err());
        }
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert!(check_certificate_chain(&[trailing.into()]).is_err());
        Ok(())
    }
}
