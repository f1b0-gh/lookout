//! One explicitly pinned block device; this does not account network/provider I/O.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub major: u32,
    pub minor: u32,
}
impl std::fmt::Display for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoMapping {
    pub device: Device,
    pub read_bytes_per_unit: u64,
    pub write_bytes_per_unit: u64,
    pub read_ops_per_unit: u64,
    pub write_ops_per_unit: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoLimits {
    pub device: Device,
    pub read_bytes_per_second: u64,
    pub write_bytes_per_second: u64,
    pub read_ops_per_second: u64,
    pub write_ops_per_second: u64,
}
impl IoMapping {
    pub(super) fn limits(&self, units: u64) -> Result<IoLimits, String> {
        let rate = |value: u64| {
            value
                .checked_mul(units)
                .ok_or_else(|| "native_io_overflow".to_string())
        };
        let limits = IoLimits {
            device: self.device,
            read_bytes_per_second: rate(self.read_bytes_per_unit)?,
            write_bytes_per_second: rate(self.write_bytes_per_unit)?,
            read_ops_per_second: rate(self.read_ops_per_unit)?,
            write_ops_per_second: rate(self.write_ops_per_unit)?,
        };
        limits.validate()?;
        Ok(limits)
    }
}
impl IoLimits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.device.major == 0
            || [
                self.read_bytes_per_second,
                self.write_bytes_per_second,
                self.read_ops_per_second,
                self.write_ops_per_second,
            ]
            .iter()
            .any(|v| !(1..=i64::MAX as u64).contains(v))
        {
            return Err("native_io_limit_out_of_range".into());
        }
        Ok(())
    }
    pub(crate) fn setting(&self) -> String {
        format!(
            "{} rbps={} wbps={} riops={} wiops={}",
            self.device,
            self.read_bytes_per_second,
            self.write_bytes_per_second,
            self.read_ops_per_second,
            self.write_ops_per_second
        )
    }
    pub(crate) fn verify(&self, text: &str) -> Result<(), String> {
        let values = fields(text, self.device, ["rbps", "wbps", "riops", "wiops"])?;
        if values
            != [
                self.read_bytes_per_second,
                self.write_bytes_per_second,
                self.read_ops_per_second,
                self.write_ops_per_second,
            ]
        {
            return Err("native_io_readback_mismatch".into());
        }
        Ok(())
    }
}
/// Counters are observations only: neither zero nor absence proves closure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoUsage {
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub reads: u64,
    pub writes: u64,
}
impl IoUsage {
    pub(crate) fn parse(text: &str, device: Device) -> Result<Self, String> {
        let [read_bytes, written_bytes, reads, writes] =
            fields(text, device, ["rbytes", "wbytes", "rios", "wios"])?;
        Ok(Self {
            read_bytes,
            written_bytes,
            reads,
            writes,
        })
    }
}
fn fields(text: &str, device: Device, keys: [&str; 4]) -> Result<[u64; 4], String> {
    let target = device.to_string();
    let mut result = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some(target.as_str()) {
            continue;
        }
        if result.is_some() {
            return Err("native_io_duplicate_device".into());
        }
        let mut values = [None; 4];
        for word in words {
            let (key, value) = word.split_once('=').ok_or("native_io_invalid_field")?;
            if let Some(index) = keys.iter().position(|candidate| *candidate == key) {
                if values[index].is_some() {
                    return Err("native_io_duplicate_field".into());
                }
                values[index] = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "native_io_invalid_value")?,
                );
            }
        }
        result = Some([
            values[0].ok_or("native_io_missing_field")?,
            values[1].ok_or("native_io_missing_field")?,
            values[2].ok_or("native_io_missing_field")?,
            values[3].ok_or("native_io_missing_field")?,
        ]);
    }
    result.ok_or_else(|| "native_io_device_missing".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readback_requires_exact_complete_unique_finite_device_rates() {
        let limits = IoLimits {
            device: Device {
                major: 252,
                minor: 1,
            },
            read_bytes_per_second: 1,
            write_bytes_per_second: 2,
            read_ops_per_second: 3,
            write_ops_per_second: 4,
        };
        let good = "252:1 wiops=4 rbps=1 riops=3 wbps=2";
        assert!(limits.verify(good).is_ok());
        for bad in [
            "",
            "252:1 rbps=1",
            "252:1 rbps=max wbps=2 riops=3 wiops=4",
            "252:1 rbps=2 wbps=2 riops=3 wiops=4",
            "252:2 rbps=1 wbps=2 riops=3 wiops=4",
        ] {
            assert!(limits.verify(bad).is_err());
        }
        assert!(limits.verify(&format!("{good}\n{good}")).is_err());
        assert!(limits.verify(&format!("{good} rbps=1")).is_err());
        assert!(IoUsage::parse("", limits.device).is_err());
        assert_eq!(
            IoUsage::parse(
                "252:1 rbytes=0 wbytes=8 rios=0 wios=1 dbytes=0 dios=0",
                limits.device
            )
            .unwrap()
            .written_bytes,
            8
        );
    }
}
