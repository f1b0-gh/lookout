//! Ephemeral provisioning adapted from Lookout's crates/lookout-server/src/state.rs.
//! Only public keysets, KELs and checkpoints participate in proof verification.
use super::Result;
use lo_appkey::{Binding, KeySet, MlDsa44Key, Purpose};
use lo_gnap_db::{SlateGnapStore, StoreClock, StoreError, SystemClock};
use lo_gnap_http::{
    AuthenticatedRequest, ProofContext, RequestEnvelope, authenticate_request, sign_request,
};
use lo_kernel::{
    Sn,
    event::{ControllerSuite, Event, decode_event},
    signing::SlhDsaShake128sKey,
};
use lo_sig_appkey::{Evidence, HttpSigner, TrustedCheckpoint, View};
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore, SeedableRng};

pub fn seed() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

fn event(
    sn: u64,
    prior: [u8; 32],
    key_digest: [u8; 32],
    next: [u8; 32],
    anchor: [u8; 32],
) -> Event<'static> {
    let controller = ControllerSuite::SlhDsaShake128s;
    Event {
        controller,
        sn: Sn(sn),
        prior,
        key_digest,
        next_digest: controller.commit_next(controller, &next),
        anchor,
        att_digest: [0; 32],
        checkpoint: [0; 32],
        rcv_digest: [0; 32],
        signature: &[],
    }
}
struct Clock;
impl lo_sig::Clock for Clock {
    type Error = StoreError;
    fn now(&self) -> std::result::Result<i64, StoreError> {
        SystemClock.now()?.try_into().map_err(|_| StoreError::Clock)
    }
}
pub struct Credential {
    key: MlDsa44Key,
    pub binding: Binding,
    keyset: KeySet,
    kel: [Vec<u8>; 2],
    checkpoint: TrustedCheckpoint,
}
impl Credential {
    pub fn provision(domain: &str) -> Result<Self> {
        let mut rng = ChaCha20Rng::from_seed(seed()?);
        let mut first = SlhDsaShake128sKey::generate(&mut rng);
        let mut second = SlhDsaShake128sKey::generate(&mut rng);
        let third = SlhDsaShake128sKey::generate(&mut rng);
        let inception = first
            .sign_event(&event(
                0,
                [0; 32],
                first.key_digest(),
                second.key_digest(),
                [0; 32],
            ))
            .map_err(|e| format!("controller inception {e:?}"))?;
        let decoded = decode_event(&inception).map_err(|e| format!("inception decode {e:?}"))?;
        let aid = decoded.inception_aid().ok_or("missing inception")?;
        let key = MlDsa44Key::from_seed(&seed()?);
        let now = SystemClock.now()?;
        let until = now.checked_add(3600).ok_or("clock overflow")?;
        let binding = Binding::new(
            aid,
            Purpose::Application,
            domain.as_bytes(),
            0,
            now,
            until,
            key.public_key(),
        )?;
        let mut keyset = KeySet::new(aid);
        keyset.grant(binding.clone())?;
        let anchor = second
            .sign_event(&event(
                1,
                decoded.said(),
                second.key_digest(),
                third.key_digest(),
                keyset.commitment(),
            ))
            .map_err(|e| format!("controller anchor {e:?}"))?;
        let head = decode_event(&anchor)
            .map_err(|e| format!("anchor decode {e:?}"))?
            .said();
        Ok(Self {
            key,
            binding,
            keyset,
            kel: [inception, anchor],
            checkpoint: TrustedCheckpoint {
                aid,
                head: (Sn(1), head),
                observed_at: now,
                valid_until: until,
            },
        })
    }
    pub fn did(&self) -> String {
        lo_gnap_http::actor::did(&self.binding.aid().0)
    }

    pub fn sign(&self, uri: &str, token: Option<&str>, body: Vec<u8>) -> Result<RequestEnvelope> {
        let now = i64::try_from(SystemClock.now()?)?;
        let mut headers = vec![("content-type".to_owned(), b"application/json".to_vec())];
        if let Some(token) = token {
            headers.push((
                "authorization".to_owned(),
                format!("GNAP {token}").into_bytes(),
            ));
        }
        let envelope = RequestEnvelope::new("POST", uri, headers, body)?;
        let nonce = lo_gnap_binding_host::oauth_client::random_secret()
            .map_err(|_| "nonce generation failed")?;
        Ok(sign_request(
            envelope,
            &HttpSigner::new(&self.key, &self.binding)?,
            now,
            now + 30,
            nonce.expose(),
        )?)
    }

    pub async fn request(
        &self,
        uri: &str,
        token: Option<&str>,
        body: Vec<u8>,
        replay: &SlateGnapStore,
    ) -> Result<AuthenticatedRequest> {
        self.verify(self.sign(uri, token, body)?, replay).await
    }

    pub fn public(&self) -> serde_json::Value {
        serde_json::json!({"keyset":self.keyset.encode(),"events":self.kel})
    }

    async fn verify(
        &self,
        signed: RequestEnvelope,
        replay: &SlateGnapStore,
    ) -> Result<AuthenticatedRequest> {
        verify(
            signed,
            replay,
            &self.keyset,
            &self.kel,
            &self.checkpoint,
            self.binding.domain(),
        )
        .await
    }
}

pub struct PublicActor {
    keyset: KeySet,
    kel: [Vec<u8>; 2],
    checkpoint: TrustedCheckpoint,
}

impl PublicActor {
    pub fn provision(document: &serde_json::Value) -> Result<Self> {
        let encoded: Vec<u8> = serde_json::from_value(document["keyset"].clone())?;
        let kel: [Vec<u8>; 2] = serde_json::from_value(document["events"].clone())?;
        let keyset = KeySet::decode(&encoded)?;
        let binding = keyset
            .bindings()
            .next()
            .ok_or("missing public key binding")?;
        if keyset.bindings().count() != 1 || binding.domain() != b"hsig-lo-http-v1:mssp-analyst" {
            return Err("expected a single analyst application key".into());
        }
        let head = decode_event(&kel[1])
            .map_err(|e| format!("invalid anchor {e:?}"))?
            .said();
        let checkpoint = TrustedCheckpoint {
            aid: keyset.aid(),
            head: (Sn(1), head),
            observed_at: SystemClock.now()?,
            valid_until: binding.not_after(),
        };
        Ok(Self {
            keyset,
            kel,
            checkpoint,
        })
    }
    pub fn did(&self) -> String {
        lo_gnap_http::actor::did(&self.keyset.aid().0)
    }
    pub async fn verify(
        &self,
        signed: RequestEnvelope,
        replay: &SlateGnapStore,
    ) -> Result<AuthenticatedRequest> {
        verify(
            signed,
            replay,
            &self.keyset,
            &self.kel,
            &self.checkpoint,
            b"hsig-lo-http-v1:mssp-analyst",
        )
        .await
    }
}

async fn verify(
    signed: RequestEnvelope,
    replay: &SlateGnapStore,
    keyset: &KeySet,
    kel: &[Vec<u8>; 2],
    checkpoint: &TrustedCheckpoint,
    domain: &[u8],
) -> Result<AuthenticatedRequest> {
    let events = kel.each_ref().map(Vec::as_slice);
    Ok(authenticate_request(
        signed,
        ProofContext {
            view: View {
                aid: checkpoint.aid,
                domain,
                checkpoint: Some(checkpoint),
                evidence: Some(Evidence {
                    keyset,
                    events: &events,
                }),
            },
            clock: &Clock,
            replay,
        },
    )
    .await?)
}
