// Adapted from SQLCoord startup/trust.rs; Apache-2.0.
// Changes: maintained Lookout imports/visibility and owned lifecycle; see SOURCE.json.
//! Original host trust, independent of received requests and token claims.
//! Loading does not provision keys, renew checkpoints or rotate issuer history.
use super::files::{self, PinnedFile};
use lo_control::cas::Error;
use lo_gnap_db::StoreClock;
use lo_gnap_db::StoreError;
use lo_gnap_http::{
    AuthenticatedRequest, ProofContext, ProofError, RequestEnvelope,
    authenticate_request_for_key_with_gate,
};
use lo_gnap_jwt::native::{JwtIssuer, VerificationKey};
use lo_sig_appkey::TrustedCheckpoint;
use serde::Deserialize;
use std::{path::PathBuf, sync::Mutex};

fn time(clock: &dyn StoreClock, observed: u64, until: u64, floor: u64) -> Result<u64, Error> {
    let now = clock.now()?;
    if observed >= until || now < observed.max(floor) || now >= until {
        return Err("Original SQL trust is expired, unavailable or clock-regressed".into());
    }
    Ok(now)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    aid: [u8; 32],
    sequence: u64,
    digest: [u8; 32],
    observed_at: u64,
    valid_until: u64,
}

impl From<&Checkpoint> for TrustedCheckpoint {
    fn from(cp: &Checkpoint) -> Self {
        Self {
            aid: lo_kernel::Aid(cp.aid),
            head: (lo_kernel::Sn(cp.sequence), cp.digest),
            observed_at: cp.observed_at,
            valid_until: cp.valid_until,
        }
    }
}

/// A separately observed timestamp can renew the same enrolled head.
/// Rotation and revocation require validation of a new packet and binding.
struct LiveObservation {
    path: PathBuf,
    latest: Mutex<(u64, u64)>,
}

impl LiveObservation {
    fn read(
        &self,
        anchor: &TrustedCheckpoint,
        clock: &dyn StoreClock,
    ) -> Result<TrustedCheckpoint, Error> {
        let mut latest = self
            .latest
            .lock()
            .map_err(|_| "Observation lock unavailable")?;
        let candidate: Checkpoint = files::decode(&files::read_private(&self.path, 4096)?)?;
        let next = TrustedCheckpoint::from(&candidate);
        time(clock, next.observed_at, next.valid_until, 0)?;
        if next.aid != anchor.aid
            || next.head != anchor.head
            || next.valid_until - next.observed_at > 300
            || next.observed_at < latest.0
            || (next.observed_at == latest.0 && next.valid_until != latest.1)
        {
            return Err(
                "Observation differs from the enrolled head or its current time window".into(),
            );
        }
        *latest = (next.observed_at, next.valid_until);
        Ok(next)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    version: u8,
    binding: PinnedFile,
    keyset: PinnedFile,
    #[serde(default)]
    events: Vec<PinnedFile>,
    operational_packet: Option<PinnedFile>,
    checkpoint: Checkpoint,
    checkpoint_file: Option<PathBuf>,
}

/// Public holder identity and the same validated trust for request signatures.
/// This carries no grant or approval and must be mapped to the host's business
/// identity independently of request input.
pub struct ClientTrust {
    pub key_id: String,
    pub client: PinnedClient,
}
impl ClientConfig {
    pub fn read(input: &PinnedFile) -> Result<Self, Error> {
        let config: Self = files::decode(&input.read(65_536)?)?;
        config.validate()?;
        Ok(config)
    }
    fn validate(&self) -> Result<(), Error> {
        let supported = match self.version {
            1 => {
                self.checkpoint_file.is_none()
                    && self.operational_packet.is_none()
                    && (1..=256).contains(&self.events.len())
            }
            2 | 3 => {
                self.operational_packet.is_some()
                    && self.events.is_empty()
                    && (self.version == 3) == self.checkpoint_file.is_some()
            }
            _ => false,
        };
        if !supported {
            return Err("Unsupported SQL client trust configuration".into());
        }
        Ok(())
    }
    pub fn load(&self, clock: &dyn StoreClock) -> Result<ClientTrust, Error> {
        self.load_profile(clock, lo_appkey::ApplicationProfile::MlDsa44)
    }

    pub(crate) fn load_profile(
        &self,
        clock: &dyn StoreClock,
        profile: lo_appkey::ApplicationProfile,
    ) -> Result<ClientTrust, Error> {
        self.validate()?;
        let mut checkpoint = TrustedCheckpoint::from(&self.checkpoint);
        let observation = self.checkpoint_file.as_ref().map(|path| LiveObservation {
            path: path.clone(),
            latest: Mutex::new((checkpoint.observed_at, checkpoint.valid_until)),
        });
        if let Some(live) = &observation {
            if profile != lo_appkey::ApplicationProfile::Es384
                || checkpoint.observed_at >= checkpoint.valid_until
            {
                return Err("Live observations require a pinned operational ES384 head".into());
            }
            checkpoint = live.read(&checkpoint, clock)?;
        }
        let now = time(clock, checkpoint.observed_at, checkpoint.valid_until, 0)?;
        let binding = lo_appkey::Binding::decode(&self.binding.read(1700)?)?;
        if binding.profile() != profile {
            return Err("Client binding differs from the selected application key profile".into());
        }
        let keyset = lo_appkey::KeySet::decode(&self.keyset.read(131_072)?)?;
        let request = lo_appkey::Request {
            aid: checkpoint.aid,
            key_id: binding.id(),
            purpose: lo_appkey::Purpose::Application,
            domain: binding.domain(),
            now,
        };
        let mut client = if let Some(packet) = &self.operational_packet {
            PinnedClient::from_operational(binding, keyset, packet, checkpoint, now)?
        } else {
            let mut remaining = 262_144;
            let mut events = Vec::with_capacity(self.events.len());
            for event in &self.events {
                let bytes = event.read(remaining)?;
                remaining -= bytes.len();
                events.push(bytes);
            }
            let refs: Vec<_> = events.iter().map(Vec::as_slice).collect();
            if keyset.authorize_lo_at(&refs, checkpoint.head, request)
                != lo_appkey::Decision::Accept
            {
                return Err(
                    "SQL client evidence does not authenticate the original checkpoint".into(),
                );
            }
            PinnedClient::new(binding, keyset, events, checkpoint)?
        };
        // KEL verification may outlive its original window or the application
        // key. Recheck both without deriving a new checkpoint or expiry.
        client.observation = observation;
        let current = client.current_checkpoint(clock)?;
        time(clock, current.observed_at, current.valid_until, now)?;
        Ok(ClientTrust {
            key_id: lo_sig_appkey::key_id(&client.binding),
            client,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedKey {
    key_id: String,
    public_key: PinnedFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerConfig {
    version: u8,
    issuer: String,
    audience: String,
    key_id: String,
    seed: PinnedFile,
    history: PinnedFile,
    retained: Vec<RetainedKey>,
    observed_at: u64,
    valid_until: u64,
}
impl IssuerConfig {
    pub fn read(input: &PinnedFile) -> Result<Self, Error> {
        let config: Self = files::decode(&input.read(65_536)?)?;
        config.validate()?;
        Ok(config)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.version != 1 || self.retained.len() >= lo_gnap_jwt::MAX_ISSUER_KEYS {
            return Err("Unsupported SQL issuer trust configuration".into());
        }
        Ok(())
    }
    /// Restore original native issuer lifecycle state and its exact accepted
    /// keys. The existing AS API requires the current seed even for a host that
    /// only authorizes existing tokens. No credential is issued by loading.
    pub fn load(&self, clock: &dyn StoreClock) -> Result<JwtIssuer, Error> {
        self.validate()?;
        let now = time(clock, self.observed_at, self.valid_until, 0)?;
        let history = self.history.read(1_048_576)?;
        files::unique(&history)?;
        let issuer = JwtIssuer::restore_history(&history, &self.issuer, &self.audience)?;
        let original = issuer.export_history()?;
        let seed: [u8; 32] = self
            .seed
            .read(32)?
            .try_into()
            .map_err(|_| "SQL issuer seed requires exactly 32 bytes")?;
        let retained = self
            .retained
            .iter()
            .map(|key| {
                Ok(VerificationKey {
                    kid: key.key_id.clone(),
                    public_key: lo_gnap_jwt::MlDsa44PublicKey::from_bytes(
                        &key.public_key.read(1312)?,
                    )?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        issuer.replace_from_seed_until(&seed, &self.key_id, &retained, self.valid_until)?;
        if issuer.export_history()? != original {
            return Err("SQL startup cannot rotate or replace original issuer history".into());
        }
        time(clock, self.observed_at, self.valid_until, now)?;
        Ok(issuer)
    }
}

enum ClientEvidence {
    Direct(Vec<Vec<u8>>),
    Operational(Box<lo_did::Resolver>),
}

pub struct PinnedClient {
    binding: lo_appkey::Binding,
    keyset: lo_appkey::KeySet,
    evidence: ClientEvidence,
    checkpoint: TrustedCheckpoint,
    observation: Option<LiveObservation>,
}
impl PinnedClient {
    pub(crate) fn binding(&self) -> &lo_appkey::Binding {
        &self.binding
    }

    pub(crate) fn current_checkpoint(
        &self,
        clock: &dyn StoreClock,
    ) -> Result<TrustedCheckpoint, Error> {
        let cp = match &self.observation {
            Some(live) => live.read(&self.checkpoint, clock)?,
            None => self.checkpoint.clone(),
        };
        let now = time(clock, cp.observed_at, cp.valid_until, 0)?;
        if self.keyset.authorize(lo_appkey::Request {
            aid: self.binding.aid(),
            purpose: lo_appkey::Purpose::Application,
            key_id: self.binding.id(),
            domain: self.binding.domain(),
            now,
        }) != lo_appkey::Decision::Accept
        {
            return Err("Application key is no longer authorized".into());
        }
        Ok(cp)
    }

    /// Explicit scheduled controller custody, never an analyst credential.
    pub(crate) fn sign(
        &self,
        request: RequestEnvelope,
        seed: &[u8; 32],
        now: u64,
        nonce: &str,
    ) -> Result<RequestEnvelope, Error> {
        let key = lo_appkey::MlDsa44Key::from_seed(seed);
        let signer = lo_sig_appkey::HttpSigner::new(&key, &self.binding)?;
        let now = i64::try_from(now)?;
        Ok(lo_gnap_http::sign_request(
            request,
            &signer,
            now,
            now.checked_add(300).ok_or("Source proof clock overflow")?,
            nonce,
        )?)
    }
    /// Authenticate exact bytes against this original client and replay owner.
    /// This establishes proof only; callers must separately authorize its use.
    pub(crate) async fn authenticate(
        &self,
        request: RequestEnvelope,
        clock: &dyn StoreClock,
        replay: &(dyn lo_sig::AsyncReplayStore<Error = StoreError> + Send),
    ) -> Result<lo_gnap_http::AuthenticatedRequest, Error> {
        Ok(self
            .authenticate_with_gate(
                request,
                clock,
                replay,
                std::sync::Arc::new(lo_crypto_profiles::policy::Compatibility),
            )
            .await?)
    }

    pub(crate) async fn authenticate_with_gate(
        &self,
        request: RequestEnvelope,
        clock: &dyn StoreClock,
        replay: &(dyn lo_sig::AsyncReplayStore<Error = StoreError> + Send),
        gate: std::sync::Arc<dyn lo_crypto_profiles::policy::Gate>,
    ) -> Result<AuthenticatedRequest, ProofError> {
        let checkpoint = self
            .current_checkpoint(clock)
            .map_err(|_| ProofError::Binding)?;
        let refs: Vec<&[u8]>;
        let view = match &self.evidence {
            ClientEvidence::Direct(events) => {
                refs = events.iter().map(Vec::as_slice).collect();
                lo_sig_appkey::VerificationView::Direct(lo_sig_appkey::View {
                    aid: self.binding.aid(),
                    domain: self.binding.domain(),
                    checkpoint: Some(&checkpoint),
                    evidence: Some(lo_sig_appkey::Evidence {
                        keyset: &self.keyset,
                        events: &refs,
                    }),
                })
            }
            ClientEvidence::Operational(resolver) => {
                lo_sig_appkey::VerificationView::Operational(lo_sig_appkey::OperationalView {
                    aid: self.binding.aid(),
                    domain: self.binding.domain(),
                    checkpoint: Some(&checkpoint),
                    evidence: Some(lo_sig_appkey::OperationalEvidence {
                        keyset: &self.keyset,
                        resolver,
                    }),
                })
            }
        };
        let clock = SignatureClock(clock);
        authenticate_request_for_key_with_gate(
            request,
            ProofContext {
                view,
                clock: &clock,
                replay,
            },
            Some(&lo_sig_appkey::key_id(&self.binding)),
            gate,
        )
        .await
    }
    /// These public trust bytes must come from independent host configuration,
    /// not the request. The native verifier checks their chain on every proof.
    pub fn new(
        binding: lo_appkey::Binding,
        keyset: lo_appkey::KeySet,
        events: Vec<Vec<u8>>,
        checkpoint: lo_sig_appkey::TrustedCheckpoint,
    ) -> Result<Self, Error> {
        if events.is_empty()
            || events.len() > 256
            || events.iter().map(Vec::len).sum::<usize>() > 262144
        {
            return Err("Invalid pinned SQL client history".into());
        }
        Self::with_evidence(binding, keyset, ClientEvidence::Direct(events), checkpoint)
    }

    fn from_operational(
        binding: lo_appkey::Binding,
        keyset: lo_appkey::KeySet,
        packet: &PinnedFile,
        checkpoint: lo_sig_appkey::TrustedCheckpoint,
        now: u64,
    ) -> Result<Self, Error> {
        let limits = lo_did::Limits {
            max_events: 4096,
            max_bytes: 1_048_576,
        };
        let mut resolver = lo_did::Resolver::new(lo_did::Did::from_aid(checkpoint.aid), limits);
        let head = lo_did::Version {
            sn: checkpoint.head.0,
            said: checkpoint.head.1,
        };
        if resolver.ingest_packet(&packet.read(limits.max_bytes)?)? != lo_did::Update::Appended
            || resolver.head() != Some(head)
        {
            return Err("Operational packet does not authenticate the pinned DID head".into());
        }
        let request = lo_appkey::Request {
            aid: checkpoint.aid,
            key_id: binding.id(),
            purpose: lo_appkey::Purpose::Application,
            domain: binding.domain(),
            now,
        };
        if lo_did::operational::authorize_current(&resolver, Some(&keyset), Some(head), request)
            != lo_appkey::Decision::Accept
        {
            return Err("Current DID document does not authorize the operational binding".into());
        }
        Self::with_evidence(
            binding,
            keyset,
            ClientEvidence::Operational(Box::new(resolver)),
            checkpoint,
        )
    }

    fn with_evidence(
        binding: lo_appkey::Binding,
        keyset: lo_appkey::KeySet,
        evidence: ClientEvidence,
        checkpoint: lo_sig_appkey::TrustedCheckpoint,
    ) -> Result<Self, Error> {
        if binding.aid() != keyset.aid()
            || checkpoint.aid != binding.aid()
            || keyset.binding(binding.id()) != Some(&binding)
            || checkpoint.observed_at >= checkpoint.valid_until
        {
            return Err("Invalid pinned SQL client trust".into());
        }
        Ok(Self {
            binding,
            keyset,
            evidence,
            checkpoint,
            observation: None,
        })
    }
}

struct SignatureClock<'a>(&'a dyn StoreClock);
impl lo_sig::Clock for SignatureClock<'_> {
    type Error = StoreError;
    fn now(&self) -> Result<i64, StoreError> {
        self.0.now()?.try_into().map_err(|_| StoreError::Clock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixed(u64);
    impl StoreClock for Fixed {
        fn now(&self) -> Result<u64, StoreError> {
            Ok(self.0)
        }
    }
    #[test]
    fn operational_packet_configuration_requires_explicit_exclusive_evidence() {
        let pin = serde_json::json!({"path": "/test/public", "sha256": "a".repeat(64)});
        let mut profile = serde_json::json!({
            "version": 2, "binding": pin, "keyset": pin, "operational_packet": pin,
            "checkpoint": {"aid": vec![0; 32], "sequence": 2,
                "digest": vec![0; 32], "observed_at": 1, "valid_until": 2}
        });
        let accepted = |v: &serde_json::Value| {
            serde_json::from_value::<ClientConfig>(v.clone())
                .is_ok_and(|config| config.validate().is_ok())
        };
        assert!(accepted(&profile));
        profile["events"] = serde_json::json!([pin]);
        assert!(!accepted(&profile));
        profile["version"] = 1.into();
        assert!(!accepted(&profile));
        profile
            .as_object_mut()
            .unwrap()
            .remove("operational_packet");
        assert!(accepted(&profile));
    }

    #[test]
    fn original_trust_window_refuses_future_expired_and_regressed_clocks() {
        assert_eq!(time(&Fixed(1001), 1000, 1050, 1000).unwrap(), 1001);
        for (now, observed, until, floor) in [
            (999, 1000, 1050, 0),
            (1050, 1000, 1050, 0),
            (1001, 1000, 1050, 1002),
            (1001, 1050, 1000, 0),
        ] {
            assert!(time(&Fixed(now), observed, until, floor).is_err());
        }
    }
}

#[cfg(test)]
#[path = "trust_operational_tests.rs"]
mod operational_tests;
