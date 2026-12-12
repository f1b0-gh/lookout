// Adapted from SQLCoord startup/files.rs; Apache-2.0.
// Changes: maintained Lookout imports/visibility and owned lifecycle; see SOURCE.json.
use lo_control::cas::Error;
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The pin is supplied independently by trusted host configuration. Computing
/// it from an incoming file would not establish approval. No Debug/Serialize:
/// these paths can identify private credentials or policy inputs.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    #[serde(deserialize_with = "pin_digest")]
    pub sha256: [u8; 32],
}

/// Keep the historical byte-array representation while accepting a bounded,
/// canonical operator-facing SHA-256. No generic JSON value or allocation.
fn pin_digest<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
    struct Pin;
    impl<'de> serde::de::Visitor<'de> for Pin {
        type Value = [u8; 32];
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("64 lowercase hexadecimal characters or exactly 32 bytes")
        }
        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(E::custom("Invalid canonical SHA-256 pin"));
            }
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b - b'a' + 10
                }
            };
            let mut result = [0; 32];
            for (byte, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
                *byte = (digit(pair[0]) << 4) | digit(pair[1]);
            }
            Ok(result)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error as _;
            let mut result = [0; 32];
            for (index, byte) in result.iter_mut().enumerate() {
                *byte = sequence
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(index, &self))?;
            }
            if sequence.next_element::<u8>()?.is_some() {
                return Err(A::Error::invalid_length(33, &self));
            }
            Ok(result)
        }
    }
    deserializer.deserialize_any(Pin)
}
fn private(metadata: &Metadata) -> Result<(), Error> {
    let owner = std::fs::metadata("/proc/self")?.uid();
    if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return Err("SQL startup input must be private to the process owner".into());
    }
    Ok(())
}
fn canonical(path: &Path) -> Result<Metadata, Error> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err("SQL startup input requires a canonical path without symlinks".into());
    }
    let metadata = std::fs::symlink_metadata(path)?;
    private(&metadata)?;
    Ok(metadata)
}
pub(crate) fn directory(path: &Path) -> Result<(), Error> {
    if !canonical(path)?.is_dir() {
        return Err("SQL startup store root is not a private directory".into());
    }
    Ok(())
}
impl PinnedFile {
    /// Read once with a bounded allocation. Pin the opened bytes and retain
    /// those bytes for parsing, rather than checking and later reopening a path.
    pub fn read(&self, limit: usize) -> Result<Vec<u8>, Error> {
        if limit == 0 || limit > 1_048_576 || self.sha256 == [0; 32] {
            return Err("Invalid SQL startup input pin or budget".into());
        }
        let bytes = read_private(&self.path, limit)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.sha256 {
            return Err("SQL startup input differs from its independent pin".into());
        }
        Ok(bytes)
    }
}

/// Read the opened private inode once, including across atomic file replacement.
pub(super) fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    if limit == 0 || limit > 1_048_576 {
        return Err("Invalid private input budget".into());
    }
    let before = canonical(path)?;
    if !before.is_file() || before.len() == 0 || before.len() > limit as u64 {
        return Err("SQL startup input is not a bounded regular file".into());
    }
    let file = File::open(path)?;
    let opened = file.metadata()?;
    private(&opened)?;
    if !opened.is_file() || opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err("SQL startup input changed while opening".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("Private input exceeds its byte budget".into());
    }
    Ok(bytes)
}

pub(crate) fn unique(bytes: &[u8]) -> Result<serde_json::Value, Error> {
    strict_json::parse(std::str::from_utf8(bytes)?)
        .map_err(|_| "Invalid or ambiguous SQL startup document".into())
}
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_value(unique(bytes)?).map_err(|_| "Invalid SQL startup document shape".into())
}

mod strict_json {
    // Reject duplicates before a generic Value can erase requirements.
    use serde::{
        Deserialize, Deserializer,
        de::{Error, MapAccess, SeqAccess, Visitor},
    };
    use serde_json::{Map, Number, Value};
    use std::fmt;

    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct UniqueVisitor;
            impl<'de> Visitor<'de> for UniqueVisitor {
                type Value = Unique;
                fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                    formatter.write_str("JSON with unique object members")
                }
                fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Unique, A::Error> {
                    let mut values = Map::new();
                    while let Some(key) = access.next_key::<String>()? {
                        if values.contains_key(&key) {
                            return Err(A::Error::custom("duplicate JSON object member"));
                        }
                        values.insert(key, access.next_value::<Unique>()?.0);
                    }
                    Ok(Unique(Value::Object(values)))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Unique, A::Error> {
                    let mut values = Vec::new();
                    while let Some(value) = access.next_element::<Unique>()? {
                        values.push(value.0)
                    }
                    Ok(Unique(Value::Array(values)))
                }
                fn visit_bool<E: Error>(self, value: bool) -> Result<Unique, E> {
                    Ok(Unique(Value::Bool(value)))
                }
                fn visit_i64<E: Error>(self, value: i64) -> Result<Unique, E> {
                    Ok(Unique(Value::Number(value.into())))
                }
                fn visit_u64<E: Error>(self, value: u64) -> Result<Unique, E> {
                    Ok(Unique(Value::Number(value.into())))
                }
                fn visit_f64<E: Error>(self, value: f64) -> Result<Unique, E> {
                    Number::from_f64(value)
                        .map(|number| Unique(Value::Number(number)))
                        .ok_or_else(|| E::custom("invalid JSON number"))
                }
                fn visit_str<E: Error>(self, value: &str) -> Result<Unique, E> {
                    Ok(Unique(Value::String(value.to_owned())))
                }
                fn visit_string<E: Error>(self, value: String) -> Result<Unique, E> {
                    Ok(Unique(Value::String(value)))
                }
                fn visit_unit<E: Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
            }
            deserializer.deserialize_any(UniqueVisitor)
        }
    }
    pub(crate) fn parse(input: &str) -> Result<Value, serde_json::Error> {
        serde_json::from_str::<Unique>(input).map(|value| value.0)
    }
}
