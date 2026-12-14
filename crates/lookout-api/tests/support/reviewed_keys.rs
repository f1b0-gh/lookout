//! Two independent ephemeral LO control chains anchor the application's P-384 key and the RS key.
use super::{Result, native, now};
use lo_appkey::{Binding, KeySet, Purpose};
use lo_crypto_profiles::policy::{Decision, Gate, Operation, Request, Role};
use lo_gnap_client::SoftwareSigner;
use lo_gnap_db::SlateGnapStore;
use lo_gnap_http::{
    AuthenticatedRequest, ProofContext, ProofError, RequestEnvelope,
    authenticate_request_for_key_with_gate, credential::CredentialVerifier,
};
use lo_kernel::{Sn, event::decode_event, signing::SlhDsaShake128sKey};
use std::sync::Arc;

struct Time;
impl lo_sig::Clock for Time {
    type Error = std::io::Error;
    fn now(&self) -> std::io::Result<i64> {
        Ok(now() as i64)
    }
}
struct RoleTrust {
    binding: Binding,
    keys: KeySet,
    events: Vec<Vec<u8>>,
    head: lo_sig_appkey::TrustedCheckpoint,
    store: Arc<SlateGnapStore>,
    gate: Arc<dyn Gate>,
}
impl CredentialVerifier for RoleTrust {
    fn authenticate<'a>(
        &'a self,
        req: RequestEnvelope,
    ) -> lo_sig::ProviderFuture<'a, std::result::Result<AuthenticatedRequest, ProofError>> {
        Box::pin(async move {
            let events = self.events.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let view = lo_sig_appkey::View {
                aid: self.binding.aid(),
                domain: self.binding.domain(),
                checkpoint: Some(&self.head),
                evidence: Some(lo_sig_appkey::Evidence {
                    keyset: &self.keys,
                    events: &events,
                }),
            };
            authenticate_request_for_key_with_gate(
                req,
                ProofContext {
                    view,
                    clock: &Time,
                    replay: self.store.as_ref(),
                },
                Some(&lo_sig_appkey::key_id(&self.binding)),
                self.gate.clone(),
            )
            .await
        })
    }
}
fn gate(operation: Operation) -> Arc<dyn Gate> {
    Arc::new(move |r: Request| {
        if r.algorithm == lo_crypto_profiles::Algorithm::Es384
            && matches!(r.role, Role::Possession | Role::HttpMessage)
            && r.operation == operation
        {
            Decision::Accept
        } else {
            Decision::Reject
        }
    })
}
pub fn credential(
    seed: u8,
    store: Arc<SlateGnapStore>,
) -> Result<(Arc<SoftwareSigner>, Arc<dyn CredentialVerifier>)> {
    fixture_credential(seed, store, b"hsig-lo-http-v1:localhost", None)
}
pub fn fixture_credential(
    seed: u8,
    store: Arc<SlateGnapStore>,
    domain: &[u8],
    directory: Option<&std::path::Path>,
) -> Result<(Arc<SoftwareSigner>, Arc<dyn CredentialVerifier>)> {
    let mut entropy = native::Entropy(lo_sim::Rng::new(u64::from(seed)));
    let mut first = SlhDsaShake128sKey::generate(&mut entropy);
    let mut second = SlhDsaShake128sKey::generate(&mut entropy);
    let third = SlhDsaShake128sKey::generate(&mut entropy);
    let genesis = first
        .sign_event(&native::event(
            0,
            [0; 32],
            first.key_digest(),
            second.key_digest(),
            [0; 32],
        ))
        .unwrap();
    let inception = decode_event(&genesis).unwrap();
    let aid = inception.inception_aid().unwrap();
    let at = now();
    let scalar = [seed; 48];
    let public = lo_sig::SigningKey::es384("test-only", scalar).unwrap();
    let binding = Binding::es384(
        aid,
        Purpose::Application,
        domain,
        0,
        at - 30,
        at + 3600,
        public.public_key().try_into().unwrap(),
    )
    .unwrap();
    let mut keys = KeySet::new(aid);
    keys.grant(binding.clone()).unwrap();
    let anchor = second
        .sign_event(&native::event(
            1,
            inception.said(),
            second.key_digest(),
            third.key_digest(),
            keys.commitment(),
        ))
        .unwrap();
    let head = lo_sig_appkey::TrustedCheckpoint {
        aid,
        head: (Sn(1), decode_event(&anchor).unwrap().said()),
        observed_at: at - 30,
        valid_until: at + 1800,
    };
    if let Some(directory) = directory {
        use serde_json::json;
        use sha2::{Digest, Sha256};
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
        let file = |name: &str, bytes: &[u8]| -> Result<serde_json::Value> {
            let path = directory.join(name);
            let mut handle = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            handle.write_all(bytes)?;
            Ok(json!({"path":path,"sha256":format!("{:x}",Sha256::digest(bytes))}))
        };
        let trust = json!({"version":1,"binding":file("binding",&binding.encode())?,"keyset":file("keys",&keys.encode())?,
            "events":[file("first",&genesis)?,file("second",&anchor)?],"checkpoint":{"aid":aid.0,"sequence":1,"digest":head.head.1,"observed_at":head.observed_at,"valid_until":head.valid_until}});
        file("trust.json", &serde_json::to_vec(&trust)?)?;
        file("appkey.scalar", &scalar)?;
    }
    let signer = SoftwareSigner::from_es384_scalar(&scalar, &binding.encode())?
        .with_algorithm_gate(gate(Operation::Sign));
    Ok((
        Arc::new(signer),
        Arc::new(RoleTrust {
            binding,
            keys,
            events: vec![genesis, anchor],
            head,
            store,
            gate: gate(Operation::AcceptLive),
        }),
    ))
}
