//! Deterministic keys ONLY for this local laboratory example.
use lo_appkey::{Binding, KeySet, MlDsa44Key, Purpose};
use lo_kernel::{
    Sn,
    event::{Event, Profile, decode_event},
    signing::SlhDsaShake128sKey,
};
use slh_dsa::signature::rand_core::{CryptoRng, RngCore};
pub const DOMAIN: &[u8] = b"hsig-lo-http-v1:api.example";
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Objects(lo_gnap_db::object_store::Error),
    Store(lo_gnap_db::StoreError),
    Json(serde_json::Error),
    Proof(lo_gnap_http::ProofError),
    Signer(lo_sig_appkey::SignerError),
    Application(lo_appkey::Error),
    State(lo_gnap_core::StateError),
    Response(lo_gnap_core::ResponseError),
    Identity(lo_gnap_core::IdentityError),
    Interaction(lo_gnap_core::InteractionError),
    Fixture(FixtureFailure),
    Invariant(Check),
}
#[derive(Debug)]
pub enum FixtureFailure {
    InceptionSigning,
    InceptionDecoding,
    NotInception,
    AnchorSigning,
    AnchorDecoding,
    MissingSession,
    MissingInteraction,
    MissingGrant,
}
#[derive(Debug)]
pub enum Check {
    PendingToken,
    LoginIssuedRights,
    OtherBrowser,
    FinishReplay,
    FinalResponse,
    InitialResource,
    ExpiredToken,
    OldToken,
    RotatedResource,
    RevokedToken,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
macro_rules! from_error {
    ($variant:ident,$source:ty) => {
        impl From<$source> for Error {
            fn from(error: $source) -> Self {
                Self::$variant(error)
            }
        }
    };
}
from_error!(Io, std::io::Error);
from_error!(Objects, lo_gnap_db::object_store::Error);
from_error!(Store, lo_gnap_db::StoreError);
from_error!(Json, serde_json::Error);
from_error!(Proof, lo_gnap_http::ProofError);
from_error!(Signer, lo_sig_appkey::SignerError);
from_error!(Application, lo_appkey::Error);
from_error!(State, lo_gnap_core::StateError);
from_error!(Response, lo_gnap_core::ResponseError);
from_error!(Identity, lo_gnap_core::IdentityError);
from_error!(Interaction, lo_gnap_core::InteractionError);
pub struct Entropy(pub lo_sim::Rng);
impl RngCore for Entropy {
    fn next_u32(&mut self) -> u32 {
        self.0.next() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next()
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            *b = self.0.next() as u8;
        }
    }
    fn try_fill_bytes(
        &mut self,
        bytes: &mut [u8],
    ) -> Result<(), slh_dsa::signature::rand_core::Error> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for Entropy {}

struct DemoRandom;
impl RngCore for DemoRandom {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_ne_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_ne_bytes(bytes)
    }
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new()
            .fill(buf)
            .expect("OS entropy for the explicit demo controller")
    }
    fn try_fill_bytes(
        &mut self,
        buf: &mut [u8],
    ) -> Result<(), slh_dsa::signature::rand_core::Error> {
        self.fill_bytes(buf);
        Ok(())
    }
}
impl CryptoRng for DemoRandom {}
pub fn demo_seed() -> [u8; 32] {
    let mut seed = [0; 32];
    DemoRandom.fill_bytes(&mut seed);
    seed
}

pub struct Fixture {
    pub key: MlDsa44Key,
    pub binding: Binding,
    pub set: KeySet,
    pub kel: Vec<Vec<u8>>,
    pub checkpoint: lo_sig_appkey::TrustedCheckpoint,
}
impl Fixture {
    pub fn new() -> Result<Self, Error> {
        Self::new_seeded(7001, [0x71; 32])
    }
    /// Provision one controller for the full initial policy interval of
    /// the multi-session API scenario. No issued grant can be extended.
    pub fn for_case_workflow(policy_expiry: u64) -> Result<Self, Error> {
        Self::generate(
            Entropy(lo_sim::Rng::new(7001)),
            [0x71; 32],
            DOMAIN,
            1000,
            policy_expiry,
        )
    }
    /// Explicit independent identity for disposable holder-binding controls.
    pub fn new_seeded(seed: u64, application_seed: [u8; 32]) -> Result<Self, Error> {
        Self::new_seeded_domain(seed, application_seed, DOMAIN)
    }
    /// A separately provisioned application domain for a disposable laboratory.
    /// Reopening must retain this original binding and controller history.
    pub fn new_seeded_domain(
        seed: u64,
        application_seed: [u8; 32],
        domain: &[u8],
    ) -> Result<Self, Error> {
        Self::generate(
            Entropy(lo_sim::Rng::new(seed)),
            application_seed,
            domain,
            1000,
            if std::env::var("LOOKOUT_HUNT_JOIN").as_deref() == Ok("1") {
                2200
            } else {
                1200
            },
        )
    }
    pub fn live_demo() -> Result<Self, Error> {
        let now = lo_gnap_db::StoreClock::now(&lo_gnap_db::SystemClock)?;
        Self::generate(DemoRandom, demo_seed(), DOMAIN, now, now + 3600)
    }
    fn generate(
        mut rng: impl CryptoRng + RngCore,
        application_seed: [u8; 32],
        domain: &[u8],
        now: u64,
        until: u64,
    ) -> Result<Self, Error> {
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
            .map_err(|_| Error::Fixture(FixtureFailure::InceptionSigning))?;
        let decoded = decode_event(&inception)
            .map_err(|_| Error::Fixture(FixtureFailure::InceptionDecoding))?;
        let aid = decoded
            .inception_aid()
            .ok_or(Error::Fixture(FixtureFailure::NotInception))?;
        let key = MlDsa44Key::from_seed(&application_seed);
        let binding = Binding::new(
            aid,
            Purpose::Application,
            domain,
            0,
            now.saturating_sub(100),
            until + 800,
            key.public_key(),
        )?;
        let mut set = KeySet::new(aid);
        set.grant(binding.clone())?;
        let anchor = second
            .sign_event(&event(
                1,
                decoded.said(),
                second.key_digest(),
                third.key_digest(),
                set.commitment(),
            ))
            .map_err(|_| Error::Fixture(FixtureFailure::AnchorSigning))?;
        let head = (
            Sn(1),
            decode_event(&anchor)
                .map_err(|_| Error::Fixture(FixtureFailure::AnchorDecoding))?
                .said(),
        );
        Ok(Self {
            key,
            binding,
            set,
            kel: vec![inception, anchor],
            checkpoint: lo_sig_appkey::TrustedCheckpoint {
                aid,
                head,
                observed_at: now,
                valid_until: until,
            },
        })
    }
    pub fn refs(&self) -> Vec<&[u8]> {
        self.kel.iter().map(Vec::as_slice).collect()
    }
    pub fn view<'a>(&'a self, refs: &'a [&'a [u8]]) -> lo_sig_appkey::View<'a> {
        lo_sig_appkey::View {
            aid: self.binding.aid(),
            domain: DOMAIN,
            checkpoint: Some(&self.checkpoint),
            evidence: Some(lo_sig_appkey::Evidence {
                keyset: &self.set,
                events: refs,
            }),
        }
    }
}
pub fn event(
    sn: u64,
    prior: [u8; 32],
    key_digest: [u8; 32],
    next: [u8; 32],
    anchor: [u8; 32],
) -> Event<'static> {
    let controller = Profile::SLH_DSA_SHAKE_128S;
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
