//! Bounded stderr prefix. Cursors count bytes; truncation and missing EOF differ.
use super::*;
pub const MAX_DIAGNOSTICS: usize = 65536;
pub const MAX_DIAGNOSTIC_PAGE: usize = 4096;
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub hex: String,
    pub dropped_bytes: u64,
    pub sealed: bool,
    pub eof: bool,
    pub error: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogPage {
    pub hex: String,
    pub next: usize,
    pub total: usize,
    pub dropped_bytes: u64,
    pub sealed: bool,
    pub eof: bool,
    pub error: Option<String>,
}
impl Log {
    pub fn validate(&self, previous: Option<&Self>) -> Result<()> {
        if self.hex.len() > MAX_DIAGNOSTICS * 2
            || !self.hex.len().is_multiple_of(2)
            || !self
                .hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.error.as_ref().is_some_and(|s| s.len() > 1024)
            || (self.eof && !self.sealed)
            || (!self.sealed && self.error.is_some())
            || (self.sealed && !self.eof && self.error.is_none())
            || (self.dropped_bytes > 0 && self.hex.len() != MAX_DIAGNOSTICS * 2)
        {
            return Err("native_diagnostics_contract".into());
        }
        if previous.is_some_and(|old| {
            !self.hex.starts_with(&old.hex)
                || self.dropped_bytes < old.dropped_bytes
                || (old.sealed && self != old)
        }) {
            return Err("native_diagnostics_regression".into());
        }
        Ok(())
    }
    pub fn page(&self, after: usize, limit: usize) -> Result<LogPage> {
        self.validate(None)?;
        let total = self.hex.len() / 2;
        if after > total || !(1..=MAX_DIAGNOSTIC_PAGE).contains(&limit) {
            return Err("native_diagnostics_cursor".into());
        }
        let next = total.min(after + limit);
        Ok(LogPage {
            hex: self.hex[after * 2..next * 2].into(),
            next,
            total,
            dropped_bytes: self.dropped_bytes,
            sealed: self.sealed,
            eof: self.eof,
            error: self.error.clone(),
        })
    }
}
pub(crate) struct Capture {
    directory: Directory,
    log: Log,
}
impl Capture {
    pub(super) fn create(directory: &Directory) -> Result<Self> {
        // Readers must never see a published diagnostics directory without its
        // initial snapshot. Staging is ignored by the lifecycle prefix reader.
        let (temporary, staged) = directory.temporary()?;
        let log = Log::default();
        staged.write_new("log.json", &encode(&log)?)?;
        directory.publish(&temporary, "diagnostics")?;
        Ok(Self {
            directory: staged,
            log,
        })
    }
    fn persist(&self) -> Result<()> {
        self.directory.replace("log.json", &encode(&self.log)?)
    }
    pub(crate) fn append(&mut self, bytes: &[u8]) -> Result<()> {
        if self.log.sealed {
            return Err("native_diagnostics_sealed".into());
        }
        let available = MAX_DIAGNOSTICS - self.log.hex.len() / 2;
        let retained = bytes.len().min(available);
        const HEX: &[u8] = b"0123456789abcdef";
        for b in &bytes[..retained] {
            self.log.hex.push(HEX[(b >> 4) as usize] as char);
            self.log.hex.push(HEX[(b & 15) as usize] as char);
        }
        self.log.dropped_bytes = self
            .log
            .dropped_bytes
            .saturating_add((bytes.len() - retained) as u64);
        self.persist()
    }
    pub(crate) fn seal(&mut self, eof: bool, error: Option<&str>) -> Result<()> {
        if self.log.sealed {
            return Ok(());
        }
        self.log.sealed = true;
        self.log.eof = eof;
        self.log.error = if eof {
            None
        } else {
            Some(diagnostic(error.unwrap_or("native_diagnostics_incomplete")))
        };
        self.persist()
    }
}
pub(super) fn read(directory: &Directory) -> Result<Option<Log>> {
    let Some(directory) = directory.optional_child("diagnostics")? else {
        return Ok(None);
    };
    let bytes = directory.read_snapshot("log.json", MAX_RECORD)?;
    let log: Log = decode(&bytes)?;
    log.validate(None)?;
    Ok(Some(log))
}
pub(super) fn interrupted(directory: &Directory) -> Result<Option<Log>> {
    let Some(mut log) = read(directory)? else {
        return Ok(None);
    };
    if !log.sealed {
        log.sealed = true;
        log.error = Some("agent_interrupted".into());
        directory
            .child("diagnostics")?
            .replace("log.json", &encode(&log)?)?;
    }
    Ok(Some(log))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binary_pages_and_cursors_are_bounded_and_prefix_monotonic() {
        let log = Log {
            hex: "00ff0180".into(),
            ..Log::default()
        };
        assert_eq!(log.page(1, 2).unwrap().hex, "ff01");
        assert_eq!(log.page(4, 1).unwrap().next, 4);
        assert!(log.page(5, 1).is_err());
        assert!(log.page(0, 4097).is_err());
        assert!(Log {
            hex: "00".into(),
            ..Log::default()
        }
        .validate(Some(&log))
        .is_err());
        let sealed = Log {
            sealed: true,
            eof: true,
            ..log
        };
        assert!(Log {
            hex: "00ff018000".into(),
            ..sealed.clone()
        }
        .validate(Some(&sealed))
        .is_err());
    }
}
