//! Host-selected finite bounds for pure string component computations.
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A resource budget, independent of engine deployment and task authority.
/// Select before package admission; a worker request cannot change this choice.
/// Both profiles retain the same 8 MiB per guest memory and 256 KiB Wasm stack.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ComponentProfile {
    #[default]
    #[serde(rename = "standard-v1")]
    StandardV1,
    #[serde(rename = "bounded-analysis-v1")]
    BoundedAnalysisV1,
}
impl ComponentProfile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::StandardV1 => "standard-v1",
            Self::BoundedAnalysisV1 => "bounded-analysis-v1",
        }
    }
    pub const fn component_bytes(self) -> usize {
        match self {
            Self::StandardV1 => 2 * 1024 * 1024,
            Self::BoundedAnalysisV1 => 4 * 1024 * 1024,
        }
    }
    pub const fn input_bytes(self) -> usize {
        match self {
            Self::StandardV1 => 8192,
            Self::BoundedAnalysisV1 => 65_536,
        }
    }
    pub const fn output_bytes(self) -> usize {
        match self {
            Self::StandardV1 => 4096,
            Self::BoundedAnalysisV1 => 131_072,
        }
    }
    pub const fn wire_bytes(self) -> usize {
        match self {
            Self::StandardV1 => 65_536,
            Self::BoundedAnalysisV1 => 1024 * 1024,
        }
    }
    pub const fn fuel(self) -> u64 {
        match self {
            Self::StandardV1 => 5_000_000,
            Self::BoundedAnalysisV1 => 50_000_000,
        }
    }
    /// Total worker exchange budget: startup, compilation, execution and IPC.
    /// This is not an in-process execution timer or a cleanup deadline.
    pub const fn timeout(self) -> Duration {
        match self {
            Self::StandardV1 => Duration::from_secs(4),
            Self::BoundedAnalysisV1 => Duration::from_secs(30),
        }
    }
    pub const fn is_standard(&self) -> bool {
        matches!(self, Self::StandardV1)
    }
    pub(crate) fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "standard-v1" => Ok(Self::StandardV1),
            "bounded-analysis-v1" => Ok(Self::BoundedAnalysisV1),
            _ => Err("component_profile_unknown".into()),
        }
    }
}
