use crate::{
    Result,
    config::private_read,
    native::{
        files::PinnedFile,
        trust::{ClientConfig, PinnedClient},
    },
};
use lo_appkey::{ApplicationProfile, Purpose};
use lo_crypto_profiles::policy::{Decision, Gate, Operation, Request, Role};
use lo_gnap_client::SoftwareSigner;
use lo_gnap_db::{SlateGnapStore, StoreClock, SystemClock};
use lo_gnap_http::{
    AuthenticatedRequest, ProofError, RequestEnvelope, credential::CredentialVerifier,
};
use lo_sig::ProviderFuture;
use std::{io, path::Path, sync::Arc};
use zeroize::Zeroizing;

struct HolderVerifier {
    trust: Arc<PinnedClient>,
    replay: Arc<SlateGnapStore>,
    gate: Arc<dyn Gate>,
}

impl CredentialVerifier for HolderVerifier {
    fn authenticate<'a>(
        &'a self,
        request: RequestEnvelope,
    ) -> ProviderFuture<'a, std::result::Result<AuthenticatedRequest, ProofError>> {
        Box::pin(async move {
            self.trust
                .authenticate_with_gate(
                    request,
                    &SystemClock,
                    self.replay.as_ref(),
                    self.gate.clone(),
                )
                .await
        })
    }
}

pub(super) fn trusted(pin: &PinnedFile, domain: &[u8]) -> Result<Arc<PinnedClient>> {
    let client = ClientConfig::read(pin)?
        .load_profile(&SystemClock, ApplicationProfile::Es384)?
        .client;
    let binding = client.binding();
    if binding.purpose() != Purpose::Application || binding.domain() != domain {
        return Err(
            io::Error::other("site AppKey requires the enrolled ES384 application domain").into(),
        );
    }
    Ok(Arc::new(client))
}

pub(super) fn gate(
    trust: &Arc<PinnedClient>,
    operation: Operation,
    clock: impl StoreClock + 'static,
) -> Arc<dyn Gate> {
    let trust = Arc::clone(trust);
    Arc::new(move |r: Request| {
        if r.algorithm == lo_crypto_profiles::Algorithm::Es384
            && matches!(r.role, Role::HttpMessage | Role::Possession)
            && r.operation == operation
            && trust.current_checkpoint(&clock).is_ok()
        {
            Decision::Accept
        } else {
            Decision::Reject
        }
    })
}

pub(super) fn load(
    presenter: &PinnedFile,
    scalar_file: &Path,
    holder: &PinnedFile,
    authority: &url::Url,
    replay: Arc<SlateGnapStore>,
) -> Result<(Arc<dyn CredentialVerifier>, Arc<SoftwareSigner>)> {
    let host = authority
        .host_str()
        .ok_or_else(|| io::Error::other("missing site authority host"))?;
    let domain = format!("hsig-lo-http-v1:{host}");
    let presenter = trusted(presenter, domain.as_bytes())?;
    let holder = trusted(holder, domain.as_bytes())?;
    let binding = presenter.binding();
    if holder.binding().public_key() == binding.public_key() {
        return Err(
            io::Error::other("site presenter and holder require distinct signing keys").into(),
        );
    }
    let secret = Zeroizing::new(private_read(scalar_file)?);
    let scalar = secret
        .as_slice()
        .try_into()
        .map_err(|_| io::Error::other("expected raw ES384 presenter scalar"))?;
    let signer = SoftwareSigner::from_es384_scalar(scalar, &binding.encode())?;
    let signer = signer.with_algorithm_gate(gate(&presenter, Operation::Sign, SystemClock));
    let holder_gate = gate(&holder, Operation::AcceptLive, SystemClock);
    Ok((
        Arc::new(HolderVerifier {
            trust: holder,
            gate: holder_gate,
            replay,
        }),
        Arc::new(signer),
    ))
}

#[cfg(test)]
mod tests;
