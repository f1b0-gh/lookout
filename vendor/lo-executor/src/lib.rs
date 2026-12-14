//! Optional WASI 0.3 computation under caller-owned task authority.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
mod admission;
pub mod broker;
mod component_profile;
#[cfg(target_os = "linux")]
pub mod isolation;
pub mod launch;
#[cfg(target_os = "linux")]
pub mod native;
#[cfg(target_os = "linux")]
pub mod native_journal;
pub mod package;
pub mod process;
#[cfg(target_os = "linux")]
pub mod promise;
pub mod resources;
#[cfg(target_os = "linux")]
mod retained_files;
pub mod runtime;
#[cfg(target_os = "linux")]
pub mod supervisor;
pub mod typed;
pub mod worker;
pub use component_profile::ComponentProfile;
pub use package::{digest, Descriptor, Package};
pub use worker::WorkerPackage;
