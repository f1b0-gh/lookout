//! Immutable artifact and action mapping admission; installation grants no authority.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
use wasmtime::{
    component::{
        types::{ComponentItem, Type},
        Component,
    },
    Engine,
};

/// A versioned package description. A precomposed component's bytes bind all
/// embedded dependencies; each public action maps to one inspected async export.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub format: u8,
    pub component: String,
    pub actions: BTreeMap<String, String>,
}
impl Descriptor {
    pub fn pin(&self) -> Result<String, String> {
        if self.format != 1
            || !valid_digest(&self.component)
            || self.actions.is_empty()
            || self.actions.len() > 32
            || self.actions.iter().any(|(a, e)| !label(a) || !label(e))
            || self.actions.values().collect::<BTreeSet<_>>().len() != self.actions.len()
        {
            return Err("package_contract".into());
        }
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|e| e.to_string())
    }
}
fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let bound = limit.checked_add(1).ok_or("file_budget")?;
    std::fs::File::open(path)
        .map_err(|e| e.to_string())?
        .take(bound)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("file_budget".into());
    }
    Ok(bytes)
}
/// An inspected in-memory computation. This API supplies no OS process boundary
/// or task authority; untrusted deployments use `WorkerPackage` instead.
/// Up to 32 live packages (including typed packages) share process admission;
/// native compilation memory per package requires the worker's OS memory limit.
pub struct Package {
    descriptor: Descriptor,
    engine: Engine,
    component: Component,
    component_profile: crate::ComponentProfile,
    // Declared last: return admission after the native engine/component drop.
    _admission: crate::admission::Permit,
}
impl Package {
    pub fn admit(bytes: &[u8], descriptor: Descriptor, approved: &str) -> Result<Self, String> {
        Self::admit_with_profile(bytes, descriptor, approved, crate::runtime::Profile::Local)
    }

    /// Inspect a package using an explicit trusted-host deployment profile.
    /// This supplies neither OS containment nor permission to execute a task.
    pub fn admit_with_profile(
        bytes: &[u8],
        descriptor: Descriptor,
        approved: &str,
        profile: crate::runtime::Profile,
    ) -> Result<Self, String> {
        Self::admit_with_component_profile(
            bytes,
            descriptor,
            approved,
            profile,
            crate::ComponentProfile::StandardV1,
        )
    }

    /// Inspect with an explicit component budget and engine deployment choice.
    /// In-process execution has fuel/guest bounds but no process deadline.
    pub fn admit_with_component_profile(
        bytes: &[u8],
        descriptor: Descriptor,
        approved: &str,
        profile: crate::runtime::Profile,
        component_profile: crate::ComponentProfile,
    ) -> Result<Self, String> {
        if descriptor.pin()? != approved {
            return Err("package_digest".into());
        }
        if bytes.len() > component_profile.component_bytes() {
            return Err("component_budget".into());
        }
        if digest(bytes) != descriptor.component {
            return Err("component_digest".into());
        }
        let admission = crate::admission::PACKAGES.acquire()?;
        let engine = crate::runtime::engine_with_profile(profile)?;
        let component = Component::new(&engine, bytes).map_err(|e| e.to_string())?;
        inspect(
            &engine,
            &component,
            descriptor.actions.values().map(String::as_str),
        )?;
        Ok(Self {
            descriptor,
            engine,
            component,
            component_profile,
            _admission: admission,
        })
    }
    pub fn component_profile(&self) -> crate::ComponentProfile {
        self.component_profile
    }
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }
    pub async fn execute(&self, action: &str, input: String) -> Result<String, String> {
        let export = self
            .descriptor
            .actions
            .get(action)
            .ok_or("unsupported_action")?;
        crate::runtime::execute_with_component_profile(
            &self.engine,
            &self.component,
            export,
            input,
            self.component_profile,
        )
        .await
    }
}
/// Validate the exact async string -> result<string,string> export set, and
/// reject external capabilities. Compiler-retained diagnostic imports only trap.
pub fn inspect<'a>(
    engine: &Engine,
    component: &Component,
    exports: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    let expected: BTreeSet<_> = exports.collect();
    let ty = component.component_type();
    if ty
        .exports(engine)
        .map(|(name, _)| name)
        .collect::<BTreeSet<_>>()
        != expected
    {
        return Err("action_exports".into());
    }
    for name in expected {
        let ComponentItem::ComponentFunc(f) =
            ty.get_export(engine, name).ok_or("action_exports")?.ty
        else {
            return Err("interface_contract".into());
        };
        let params: Vec<_> = f.params().collect();
        let results: Vec<_> = f.results().collect();
        if !f.async_()
            || params.len() != 1
            || params[0].1 != Type::String
            || !matches!(results.as_slice(), [Type::Result(r)] if r.ok()==Some(Type::String) && r.err()==Some(Type::String))
        {
            return Err("interface_contract".into());
        }
    }
    for (name, _) in ty.imports(engine) {
        if !TRAPPED.contains(&name) {
            return Err("unexpected_import".into());
        }
    }
    Ok(())
}
pub(crate) const TRAPPED: &[&str] = &[
    "wasi:cli/environment@0.3.0",
    "wasi:cli/exit@0.3.0",
    "wasi:cli/stderr@0.3.0",
    "wasi:cli/stdin@0.3.0",
    "wasi:cli/stdout@0.3.0",
    "wasi:cli/types@0.3.0",
    "wasi:cli/terminal-input@0.3.0",
    "wasi:cli/terminal-output@0.3.0",
    "wasi:cli/terminal-stderr@0.3.0",
    "wasi:cli/terminal-stdin@0.3.0",
    "wasi:cli/terminal-stdout@0.3.0",
    "wasi:clocks/monotonic-clock@0.3.0",
    "wasi:clocks/system-clock@0.3.0",
    "wasi:clocks/types@0.3.0",
];
