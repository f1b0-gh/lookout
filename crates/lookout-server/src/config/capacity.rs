//! Operator admission bounds. These inputs confer no authority.
use super::{Result, private_read};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Capacity {
    pub sessions: usize,
    pub requests: usize,
    pub openings: usize,
    pub workers: usize,
    pub https_connections: usize,
    pub http_connections: usize,
    pub records: u64,
    pub ready_batch: usize,
    pub opening_preparations: Option<usize>,
    pub followup_preparations: Option<usize>,
    pub buffered_index: bool,
    pub homes: Option<PathBuf>,
    pub open_homes: usize,
}
impl Default for Capacity {
    fn default() -> Self {
        Self {
            sessions: 128,
            requests: 16,
            openings: 16,
            workers: 2,
            https_connections: 32,
            http_connections: 64,
            records: 100_000,
            ready_batch: 1,
            opening_preparations: None,
            followup_preparations: None,
            buffered_index: false,
            homes: None,
            open_homes: 32,
        }
    }
}
impl Capacity {
    pub(super) fn load(path: Option<&Path>) -> Result<Self> {
        let limits = match path {
            None => Self::default(),
            Some(path) => serde_json::from_slice(&private_read(path)?)?,
        };
        limits.validate()?;
        Ok(limits)
    }

    pub(crate) fn grant_limits(&self) -> Result<lookout_access::GrantLimits> {
        if self
            .followup_preparations
            .is_some_and(|n| n > self.requests)
        {
            return Err("followup_preparations exceeds requests".into());
        }
        lookout_access::GrantLimits::new(
            self.openings,
            self.ready_batch,
            self.opening_preparations,
            self.followup_preparations,
        )
        .map_err(|_| "invalid grant capacity settings or grant-index support missing".into())
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !(1..=4096).contains(&self.sessions)
            || !(1..=4096).contains(&self.requests)
            || !(1..=self.requests).contains(&self.openings)
            || !(1..=64).contains(&self.workers)
            || !(self.requests..=8192).contains(&self.https_connections)
            || !(self.https_connections..=8192).contains(&self.http_connections)
            || !(1..=262_144).contains(&self.records)
            || !(1..=8192).contains(&self.open_homes)
            || self.homes.as_ref().is_some_and(|p| !p.is_absolute())
            || (!cfg!(feature = "grant-index")
                && (self.homes.is_some() || self.ready_batch > 1 || self.buffered_index))
        {
            return Err("invalid capacity settings or grant-index support missing".into());
        }
        self.grant_limits()?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_bounds_and_oversubscription() {
        assert!(Capacity::default().validate().is_ok());
        for json in [
            r#"{"sessions":0}"#,
            r#"{"sessions":4097}"#,
            r#"{"requests":8}"#,
            r#"{"openings":17}"#,
            r#"{"workers":65}"#,
            r#"{"https_connections":15}"#,
            r#"{"http_connections":31}"#,
            r#"{"records":262145}"#,
            r#"{"ready_batch":5}"#,
            r#"{"opening_preparations":0}"#,
            r#"{"followup_preparations":0}"#,
            r#"{"openings":4,"opening_preparations":5}"#,
            r#"{"followup_preparations":17}"#,
            r#"{"homes":"relative"}"#,
        ] {
            assert!(
                serde_json::from_str::<Capacity>(json)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{json}"
            );
        }
        assert!(serde_json::from_str::<Capacity>(r#"{"workers":2,"typo":1}"#).is_err());
        let load = Capacity {
            sessions: 1200,
            requests: 1024,
            openings: 1000,
            workers: 8,
            https_connections: 1100,
            http_connections: 1200,
            records: 160_000,
            ..Capacity::default()
        };
        load.validate().unwrap();
    }

    #[test]
    fn preparation_bounds_are_independent_of_dispatch_and_admission() {
        let mut capacity: Capacity =
            serde_json::from_str(r#"{"opening_preparations":12,"followup_preparations":3}"#)
                .unwrap();
        for width in [1, 2, 4] {
            capacity.ready_batch = width;
            if width > 1 && !cfg!(feature = "grant-index") {
                assert!(capacity.validate().is_err());
                continue;
            }
            capacity.validate().unwrap();
            let limits = capacity.grant_limits().unwrap();
            assert_eq!(limits.opening_preparations(), Some(12));
            assert_eq!(limits.followup_preparations(), Some(3));
            assert_eq!((capacity.requests, capacity.openings), (16, 16));
        }
    }
}
