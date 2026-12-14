//! Native profile v1 maps reserved CPU units to bandwidth and memory units to
//! resident bytes. Profile v2 pins block-device I/O rates; v3 adds a finite task
//! count, with or without I/O limits. Staging is reserved by the
//! external storage owner and never released by a native usage observation.
use lo_promise::execution::Resources;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
mod io;
pub use io::{Device, IoLimits, IoMapping, IoUsage};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub cpu_quota_per_unit_us: u64,
    pub cpu_period_us: u64,
    pub memory_bytes_per_unit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    format: u32,
    name: String,
    reserved: Resources,
    mapping: Mapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    io: Option<Box<IoMapping>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tasks: Option<NonZeroU64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub memory_bytes: u64,
    pub io: Option<Box<IoLimits>>,
    /// Maximum tasks in the execution leaf, including the launcher and threads.
    /// Absent only for legacy profiles without a task-limit contract.
    pub tasks: Option<NonZeroU64>,
}
impl Limits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if !(1000..=1_000_000).contains(&self.cpu_period_us)
            || !(1000..=i64::MAX as u64).contains(&self.cpu_quota_us)
            || self.memory_bytes < 4096
            || self.memory_bytes > i64::MAX as u64
            || !self.memory_bytes.is_multiple_of(4096)
            || self
                .tasks
                .is_some_and(|tasks| tasks.get() > i64::MAX as u64)
        {
            return Err("native_resource_limit_out_of_range".into());
        }
        if let Some(io) = &self.io {
            io.validate()?;
        }
        Ok(())
    }
}
impl Profile {
    pub fn new(name: &str, reserved: Resources, mapping: Mapping) -> Result<Self, String> {
        let profile = Self {
            format: 1,
            name: name.into(),
            reserved,
            mapping,
            io: None,
            tasks: None,
        };
        profile.limits()?;
        Ok(profile)
    }
    pub fn new_with_io(
        name: &str,
        reserved: Resources,
        mapping: Mapping,
        io: IoMapping,
    ) -> Result<Self, String> {
        let profile = Self {
            format: 2,
            name: name.into(),
            reserved,
            mapping,
            io: Some(Box::new(io)),
            tasks: None,
        };
        profile.limits()?;
        Ok(profile)
    }
    /// Pin a finite process/thread limit in a version-3 profile.
    ///
    /// Rejects an invalid original profile, zero, or a count above `i64::MAX`.
    /// The count includes the trusted launcher; ancestor limits still apply.
    pub fn with_task_limit(mut self, max_tasks: u64) -> Result<Self, String> {
        self.limits()?;
        self.tasks = Some(NonZeroU64::new(max_tasks).ok_or("native_resource_limit_out_of_range")?);
        self.format = 3;
        self.limits()?;
        Ok(self)
    }
    pub fn reserved(&self) -> Resources {
        self.reserved
    }
    pub fn limits(&self) -> Result<Limits, String> {
        if !matches!(
            (
                self.format,
                self.io.as_deref(),
                self.reserved.io,
                self.tasks
            ),
            (1, None, 0, None)
                | (2, Some(_), 1.., None)
                | (3, None, 0, Some(_))
                | (3, Some(_), 1.., Some(_))
        ) || self.name.is_empty()
            || self.name.len() > 256
            || self.name.chars().any(char::is_control)
            || self.reserved.slots != 1
        {
            return Err("unsupported_native_resource_profile".into());
        }
        let limits = Limits {
            cpu_quota_us: self
                .reserved
                .cpu
                .checked_mul(self.mapping.cpu_quota_per_unit_us)
                .ok_or("native_resource_overflow")?,
            cpu_period_us: self.mapping.cpu_period_us,
            memory_bytes: self
                .reserved
                .memory
                .checked_mul(self.mapping.memory_bytes_per_unit)
                .ok_or("native_resource_overflow")?,
            io: self
                .io
                .as_ref()
                .map(|io| io.limits(self.reserved.io).map(Box::new))
                .transpose()?,
            tasks: self.tasks,
        };
        limits.validate()?;
        Ok(limits)
    }
    pub fn pin(&self) -> Result<String, String> {
        self.limits()?;
        serde_json::to_vec(self)
            .map(|bytes| crate::digest(&bytes))
            .map_err(|e| e.to_string())
    }
}

/// Point-in-time kernel measurements. None of these values establishes closure
/// or reduces the durable reservation, including zeros and missing samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub cpu_usage_us: u64,
    pub cpu_throttled_periods: u64,
    pub memory_current_bytes: u64,
    pub memory_oom_kills: u64,
}

/// Preserve the value wire format while clones of a live binding share the
/// immutable profile. This avoids enabling serde's rc feature for the workspace.
pub(crate) mod shared {
    use super::Profile;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;
    pub fn serialize<S: Serializer>(
        value: &Option<Arc<Profile>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_deref().serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Arc<Profile>>, D::Error> {
        Option::<Profile>::deserialize(deserializer).map(|profile| profile.map(Arc::new))
    }
}
