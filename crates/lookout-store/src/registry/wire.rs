use super::{ExceptionMode, RegistryContext, RegistryError, RegistryResult};
use crate::digest;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{collections::HashSet, fmt, marker::PhantomData};

pub(super) const MAX_ITEMS: usize = 128;
pub(super) const MAX_YAML_BYTES: usize = 262_144;
pub const MAX_PACKAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_LEASE_SECONDS: i64 = 300;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant: String,
    pub environment: String,
    pub pipeline: String,
}

impl Scope {
    pub(super) fn validate(&self) -> RegistryResult<()> {
        identifier(&self.tenant)?;
        identifier(&self.environment)?;
        identifier(&self.pipeline)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionRevision {
    pub id: String,
    pub revision: i64,
    pub tenant: String,
    pub rule_commit: String,
    pub rule_ids: Vec<String>,
    pub filter_yaml: String,
    pub valid_from: i64,
    pub valid_until: i64,
    pub reason: String,
    pub owner: String,
    pub ticket: String,
    pub mode: ExceptionMode,
}

impl ExceptionRevision {
    /// Parse a bounded exception revision JSON object.
    pub fn from_json(bytes: &[u8]) -> RegistryResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PACKAGE_BYTES {
            return Err(RegistryError::Invalid("exception JSON size"));
        }
        let Object(revision) = serde_json::from_slice::<Object<Self>>(bytes)?;
        revision.validate()?;
        Ok(revision)
    }

    pub(super) fn validate(&self) -> RegistryResult<()> {
        identifier(&self.id)?;
        identifier(&self.tenant)?;
        identifier(&self.owner)?;
        if !printable(&self.ticket, 1024) {
            return Err(RegistryError::Invalid("site exception ticket"));
        }
        if self.revision <= 0
            || self.valid_from < 0
            || self.valid_until <= self.valid_from
            || !commit_id(&self.rule_commit)
            || !text(&self.reason, 8192)
            || !text(&self.filter_yaml, MAX_YAML_BYTES)
            || !(1..=MAX_ITEMS).contains(&self.rule_ids.len())
        {
            return Err(RegistryError::Invalid("exception revision"));
        }
        let mut targets = HashSet::new();
        for target in &self.rule_ids {
            identifier(target)?;
            if target.contains(['*', '?']) {
                return Err(RegistryError::Invalid("wildcard exception target"));
            }
            if !targets.insert(target) {
                return Err(RegistryError::Invalid("duplicate exception target"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub version: u8,
    pub tenant: String,
    pub generation: i64,
    pub issued_at: i64,
    pub valid_until: i64,
    #[serde(deserialize_with = "object_list")]
    pub exceptions: Vec<ExceptionRevision>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PackageMetadata {
    pub package_id: String,
    pub rule_commit: String,
    pub registry_generation: i64,
    pub valid_from: i64,
    pub valid_until: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPackage {
    pub(super) version: u8,
    pub(super) commit: String,
    #[serde(deserialize_with = "object")]
    pub(super) scope: Scope,
    #[serde(deserialize_with = "object")]
    pub(super) context: RegistryContext,
    #[serde(deserialize_with = "object_list")]
    pub(super) rules: Vec<Rule>,
    #[serde(deserialize_with = "object")]
    pub(super) snapshot: Snapshot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    path: String,
    content: String,
}

impl RawPackage {
    pub(super) fn decode(bytes: &[u8]) -> RegistryResult<(Self, PackageMetadata)> {
        if bytes.is_empty() || bytes.len() > MAX_PACKAGE_BYTES {
            return Err(RegistryError::Invalid("package size"));
        }
        let Object(raw) = serde_json::from_slice::<Object<Self>>(bytes)?;
        raw.validate(bytes)
    }

    pub(super) fn validate(self, bytes: &[u8]) -> RegistryResult<(Self, PackageMetadata)> {
        let raw = self;
        raw.scope.validate()?;
        if raw.version != 1
            || !commit_id(&raw.commit)
            || !hex(&raw.context.compiler, 64)
            || !hex(&raw.context.processing, 64)
            || !hex(&raw.context.catalogue, 64)
            || !(1..=MAX_ITEMS).contains(&raw.rules.len())
        {
            return Err(RegistryError::Invalid("package header"));
        }
        let mut yaml_bytes = 0;
        let mut former_path: Option<&str> = None;
        for rule in &raw.rules {
            if !path(&rule.path)
                || !text(&rule.content, MAX_YAML_BYTES)
                || former_path.is_some_and(|path| path >= rule.path.as_str())
            {
                return Err(RegistryError::Invalid("package rule file"));
            }
            yaml_bytes += rule.content.len();
            former_path = Some(&rule.path);
        }

        let snapshot = &raw.snapshot;
        if snapshot.version != 1
            || snapshot.tenant != raw.scope.tenant
            || snapshot.generation < 0
            || snapshot.issued_at < 0
            || snapshot.valid_until <= snapshot.issued_at
            || snapshot.valid_until - snapshot.issued_at > MAX_LEASE_SECONDS
            || snapshot.exceptions.len() > MAX_ITEMS
        {
            return Err(RegistryError::Invalid("snapshot header"));
        }
        let mut valid_until = snapshot.valid_until;
        let mut exception_ids = HashSet::new();
        for exception in &snapshot.exceptions {
            exception.validate()?;
            if exception.tenant != snapshot.tenant || !exception_ids.insert(&exception.id) {
                return Err(RegistryError::Invalid("snapshot exception identity"));
            }
            yaml_bytes += exception.filter_yaml.len();
            if exception.valid_until <= snapshot.issued_at {
                continue;
            }
            if exception.valid_from > snapshot.issued_at {
                valid_until = valid_until.min(exception.valid_from);
            } else {
                if exception.rule_commit != raw.commit {
                    return Err(RegistryError::Invalid("active exception rule commit"));
                }
                valid_until = valid_until.min(exception.valid_until);
            }
        }
        if yaml_bytes > MAX_YAML_BYTES {
            return Err(RegistryError::Invalid("combined YAML size"));
        }

        let package = PackageMetadata {
            package_id: digest(bytes),
            rule_commit: raw.commit.clone(),
            registry_generation: snapshot.generation,
            valid_from: snapshot.issued_at,
            valid_until,
        };
        Ok((raw, package))
    }
}

pub(super) fn identifier(value: &str) -> RegistryResult<()> {
    if printable(value, 128) {
        return Ok(());
    }
    Err(RegistryError::Invalid("registry identifier"))
}

fn printable(value: &str, limit: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= limit
        && value.bytes().all(|byte| (b' '..=b'~').contains(&byte))
}

fn path(value: &str) -> bool {
    printable(value, 1024)
        && !value.contains('\\')
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

fn text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.contains('\0')
}

fn commit_id(value: &str) -> bool {
    hex(value, 40) || hex(value, 64)
}

pub(super) fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

// Require maps while leaving field names, duplicates and missing values to the
// typed Serde records. Serde's default struct visitor also accepts sequences.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a registry JSON object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

pub(super) fn object<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Object::deserialize(deserializer).map(|Object(value)| value)
}

pub(super) fn object_list<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    Vec::<Object<T>>::deserialize(deserializer)
        .map(|list| list.into_iter().map(|Object(value)| value).collect())
}
