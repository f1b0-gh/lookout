//! Local provisioning is explicit and create-only. Serving reopens original trust.
use crate::{
    Result,
    config::{Config, private_read, write_new},
};
use lo_appkey::{Binding, KeySet, MlDsa44Key, Purpose};
use lo_gnap_db::{GnapStore, StoreClock};
use lo_kernel::{
    Sn,
    event::{Event, Profile, decode_event},
    signing::SlhDsaShake128sKey,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use std::{os::unix::fs::DirBuilderExt, path::Path, sync::Arc};

#[derive(Debug)]
enum NativeError {
    Sign(lo_kernel::signing::SignError),
    Decode(lo_kernel::event::DecodeError),
    NotInception,
}
impl std::fmt::Display for NativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sign(e) => write!(f, "controller signing: {e:?}"),
            Self::Decode(e) => write!(f, "controller decoding: {e:?}"),
            Self::NotInception => f.write_str("missing inception"),
        }
    }
}
impl std::error::Error for NativeError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Material {
    origin: String,
    resource: String,
    application_seed: [u8; 32],
    jwt_seed: [u8; 32],
    protection: [u8; 32],
    owner: [u8; 32],
    binding: Vec<u8>,
    keyset: Vec<u8>,
    events: Vec<Vec<u8>>,
    aid: [u8; 32],
    head: [u8; 32],
    issued: u64,
    expires: u64,
}
pub(crate) fn seed() -> Result<[u8; 32]> {
    let mut seed = [0; 32];
    rand_core::OsRng.try_fill_bytes(&mut seed)?;
    Ok(seed)
}
pub(crate) fn event(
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
pub async fn init(config: &Config) -> Result<()> {
    crate::placement::endpoint(&config.state.join("gnap"))?;
    let subjects = users::active_subjects(config).await?;
    // No automatic repair of partial provisioning: retain it for operator inspection.
    crate::config::private_directory(
        config
            .state
            .parent()
            .ok_or_else(|| std::io::Error::other("state parent"))?,
    )?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&config.state)?;
    let now = lo_gnap_db::SystemClock.now()?;
    let expires = now
        .checked_add(7 * 24 * 3600)
        .ok_or_else(|| std::io::Error::other("clock overflow"))?;
    let material = generate(&config.origin, &config.resource, now, expires)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(config.state.join("gnap"))?;
    let store = material.configured_store(config, true).await?;
    store.close().await?;
    write_new(
        &config.state.join("authority.json"),
        &serde_json::to_vec(&material)?,
    )?;
    users::install(config, &material, subjects)?;
    write_new(&config.state.join("owner.lock"), b"")?;
    Ok(())
}
pub(crate) fn generate(origin: &str, resource: &str, now: u64, expires: u64) -> Result<Material> {
    let application_seed = seed()?;
    let (keyset, [inception, anchor]) =
        anchored_keys(origin, now, expires, &[application_seed], None)?;
    let aid = keyset.aid();
    let binding = application_binding(origin, aid, now, expires, &application_seed)?;
    let head = decode_event(&anchor).map_err(NativeError::Decode)?.said();
    Ok(Material {
        origin: origin.to_owned(),
        resource: resource.to_owned(),
        application_seed,
        jwt_seed: seed()?,
        protection: seed()?,
        owner: seed()?,
        binding: binding.encode(),
        keyset: keyset.encode(),
        events: vec![inception, anchor],
        aid: aid.0,
        head,
        issued: now,
        expires,
    })
}
fn application_binding(
    origin: &str,
    aid: lo_kernel::Aid,
    now: u64,
    expires: u64,
    application_seed: &[u8; 32],
) -> Result<Binding> {
    let key = MlDsa44Key::from_seed(application_seed);
    let domain = format!("hsig-lo-http-v1:{}", origin);
    Ok(Binding::new(
        aid,
        Purpose::Application,
        domain.as_bytes(),
        0,
        now,
        expires,
        key.public_key(),
    )?)
}

fn anchored_keys(
    origin: &str,
    now: u64,
    expires: u64,
    seeds: &[[u8; 32]],
    registrations: Option<users::Registrations<'_>>,
) -> Result<(KeySet, [Vec<u8>; 2])> {
    if seeds.is_empty() || seeds.len() > lo_appkey::MAX_SLOTS {
        return Err("invalid application key count".into());
    }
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
            if registrations.is_some() {
                lo_did::activation_anchor()
            } else {
                [0; 32]
            },
        ))
        .map_err(NativeError::Sign)?;
    let decoded = decode_event(&inception).map_err(NativeError::Decode)?;
    let aid = decoded.inception_aid().ok_or(NativeError::NotInception)?;
    let mut keyset = KeySet::new(aid);
    let mut ids = Vec::with_capacity(seeds.len());
    for seed in seeds {
        let binding = application_binding(origin, aid, now, expires, seed)?;
        ids.push(binding.id());
        keyset.grant(binding)?;
    }
    let commitment = match registrations {
        None => keyset.commitment(),
        Some(registrations) => registrations.manifest(&keyset, &ids)?.anchor(),
    };
    let anchor = second
        .sign_event(&event(
            1,
            decoded.said(),
            second.key_digest(),
            third.key_digest(),
            commitment,
        ))
        .map_err(NativeError::Sign)?;
    Ok((keyset, [inception, anchor]))
}

pub(crate) mod demo_control;
mod demo_oidc;
pub(crate) mod users;
impl Material {
    pub fn load(config: &Config) -> Result<Self> {
        let value: Self =
            serde_json::from_slice(&private_read(&config.state.join("authority.json"))?)?;
        let now = lo_gnap_db::SystemClock.now()?;
        if value.origin != config.origin
            || value.resource != config.resource
            || now < value.issued
            || now >= value.expires
        {
            return Err(std::io::Error::other("authority scope or validity does not match; provision independently reviewed trust").into());
        }
        Ok(value)
    }
    pub async fn configured_store(&self, config: &Config, provision: bool) -> Result<GnapStore> {
        let opts = lo_gnap_db::StoreOptions {
            max_records: config.capacity.records,
        };
        let store = self
            .store_with_options(
                &config.state,
                provision,
                opts,
                config.capacity.buffered_index,
            )
            .await?;
        #[cfg(feature = "grant-index")]
        if !provision && config.capacity.homes.is_none() {
            return Ok(users::ready(store, config.capacity.ready_batch));
        }
        Ok(store)
    }
    pub async fn store(&self, path: &Path, provision: bool) -> Result<GnapStore> {
        self.store_with_options(path, provision, lo_gnap_db::StoreOptions::default(), false)
            .await
    }
    async fn store_with_options(
        &self,
        path: &Path,
        provision: bool,
        opts: lo_gnap_db::StoreOptions,
        buffered: bool,
    ) -> Result<GnapStore> {
        #[cfg(not(feature = "grant-index"))]
        if buffered {
            return Err("buffered index requires grant-index".into());
        }
        let root = path.join("gnap");
        crate::config::private_directory(&root)?;
        let endpoint = crate::placement::endpoint(&root)?;
        let protector = Arc::new(lo_gnap_db::Aes256Gcm::new(self.protection)?);
        let clock = Arc::new(lo_gnap_db::SystemClock);

        let admission = lo_gnap_db::Admission::default();
        let store = if provision {
            GnapStore::provision_ledger(
                "lookout-local",
                endpoint,
                protector,
                clock,
                opts,
                admission,
                self.owner,
            )
            .await?
        } else {
            GnapStore::open_ledger(
                "lookout-local",
                endpoint,
                protector,
                clock,
                opts,
                admission,
                self.owner,
            )
            .await?
        };
        #[cfg(feature = "grant-index")]
        if !provision {
            let directory = index_directory(&root)?;
            return Ok(if buffered {
                store.with_buffered_ledger_index(&directory).await?
            } else {
                store.with_ledger_index(&directory).await?
            });
        }
        Ok(store)
    }
    pub fn issuer(&self, origin: &str) -> Result<lo_gnap_jwt::native::JwtIssuer> {
        Ok(lo_gnap_jwt::native::JwtIssuer::from_seed(
            &self.jwt_seed,
            origin,
            "lookout-local",
            origin,
        )?)
    }
}

/// Keep the rebuildable projection separate from the authority material.
#[cfg(feature = "grant-index")]
fn index_directory(root: &Path) -> Result<std::path::PathBuf> {
    let directory = root.join("index");
    match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    crate::config::private_directory(&directory)?;
    match std::fs::symlink_metadata(directory.join("rows.redb")) {
        Ok(meta) if !meta.is_file() => {
            return Err(std::io::Error::other("expected an ordinary grant index file").into());
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    Ok(directory)
}

#[cfg(all(test, feature = "grant-index"))]
#[test]
fn grant_index_reopens_privately_and_rejects_redirects() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("lookout-index-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    let dir = index_directory(&root).unwrap();
    assert_eq!(dir, index_directory(&root).unwrap());
    symlink(root.join("other"), dir.join("rows.redb")).unwrap();
    assert!(index_directory(&root).is_err());
    std::fs::remove_file(dir.join("rows.redb")).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    symlink(&root, &dir).unwrap();
    assert!(index_directory(&root).is_err());
    std::fs::remove_file(dir).unwrap();
    std::fs::remove_dir(root).unwrap();
}
