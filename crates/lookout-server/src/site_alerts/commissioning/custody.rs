use crate::{
    Result,
    config::{private_directory, private_read},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand_core::{OsRng, RngCore};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

pub(super) fn signing_key(path: &Path, id: &str) -> Result<lo_sig::SigningKey> {
    let bytes = Zeroizing::new(private_read(path)?);
    let raw: &[u8; 48] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "expected raw P-384 holder scalar")?;
    Ok(lo_sig::SigningKey::es384(id, *raw)?)
}

/// A short exclusive lock serializes initialization and readers across replicas
/// that share the same private role volume. The committed name is never replaced.
pub(super) fn public_key(directory: &Path) -> Result<String> {
    private_directory(directory)?;
    let guard = File::open(directory)?;
    guard.lock()?;
    let path = directory.join("appkey.scalar");
    if !path.try_exists()? {
        let mut raw = Zeroizing::new([0u8; 48]);
        loop {
            OsRng
                .try_fill_bytes(raw.as_mut())
                .map_err(|_| "holder entropy unavailable")?;
            if p384::SecretKey::from_slice(raw.as_ref()).is_ok() {
                break;
            }
        }
        let pending = directory.join(".appkey.scalar.pending");
        if pending.try_exists()? {
            std::fs::remove_file(&pending)?;
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(raw.as_ref())?;
        file.sync_all()?;
        std::fs::hard_link(&pending, &path)?;
        std::fs::remove_file(&pending)?;
        guard.sync_all()?;
    }
    Ok(URL_SAFE_NO_PAD.encode(signing_key(&path, "lookout-enrollment")?.public_key()))
}
