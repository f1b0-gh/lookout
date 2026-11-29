//! Read-only committed views and receiver-owned control state.
use super::*;
pub(super) const MAX_RETAINED: usize = 65536;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub owner: String,
    pub epoch: u64,
}
impl Authority {
    pub fn validate(&self) -> Result<()> {
        if !label(&self.owner) || self.epoch == 0 {
            return Err("native_journal_authority".into());
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryEntry {
    pub key: String,
    pub request: Option<Request>,
    pub phase: Option<Phase>,
    pub cleaned: bool,
    pub archived: bool,
    pub error: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryPage {
    pub entries: Vec<InventoryEntry>,
    pub next: Option<String>,
}
/// A committed view: no writer lock, launch sessions or mutation capabilities.
pub struct Reader {
    pub(super) directory: Directory,
    pub(super) identity: Identity,
}
fn valid_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn keys(directory: &Directory) -> Result<Vec<String>> {
    let mut keys = Vec::new();
    for name in directory.names(MAX_RETAINED + 2)? {
        if name == "identity.json" || name == "control" {
            continue;
        }
        if !valid_key(&name) {
            return Err("native_journal_entry".into());
        }
        keys.push(name);
    }
    Ok(keys)
}
pub(super) fn validate_archive(receipt: &Receipt) -> Result<()> {
    receipt.validate(&receipt.request, None)?;
    if receipt.diagnostics.as_ref().is_some_and(|log| !log.sealed)
        || !receipt.cleaned
        || !(receipt.closed || receipt.never_started)
        || !matches!(
            receipt.phase,
            Phase::Completed | Phase::Failed | Phase::Recovered | Phase::Abandoned | Phase::Cleaned
        )
        || (receipt.phase == Phase::Cleaned && receipt.result.is_none())
    {
        return Err("native_journal_archive_not_terminal".into());
    }
    Ok(())
}
fn archived(directory: &Directory, request: &Request) -> Result<Option<Receipt>> {
    directory
        .read_optional("archive.json", MAX_RECORD)?
        .map(|bytes| {
            let receipt: Receipt = decode(&bytes)?;
            validate_archive(&receipt)?;
            receipt.validate(request, None)?;
            Ok(receipt)
        })
        .transpose()
}
impl Reader {
    pub fn open(root: &Path, worker: &str, deployment: &str) -> Result<Self> {
        let directory = Directory::open(root)?;
        let identity: Identity = decode(&directory.read("identity.json", 4096)?)?;
        if identity.format != 1 || identity.worker != worker || identity.deployment != deployment {
            return Err("native_journal_identity".into());
        }
        Ok(Self {
            directory,
            identity,
        })
    }
    fn directory_for(&self, request: &Request) -> Result<Directory> {
        if request.worker != self.identity.worker || request.deployment != self.identity.deployment
        {
            return Err("native_journal_identity".into());
        }
        self.directory.child(&key(&request.binding)?)
    }
    fn input(&self, request: &Request) -> Result<String> {
        let assignment: Assignment = decode(
            &self
                .directory_for(request)?
                .read("assignment.json", 16384)?,
        )?;
        if assignment.request != *request
            || digest(assignment.input.as_bytes()) != request.binding.input_digest
        {
            return Err("native_journal_assignment".into());
        }
        Ok(assignment.input)
    }
    pub fn status(&self, request: &Request) -> Result<Receipt> {
        if let Some(receipt) = archived(&self.directory_for(request)?, request)? {
            return Ok(receipt);
        }
        let result = (|| {
            self.input(request)?;
            let directory = self.directory_for(request)?;
            let names = directory.names(MAX_EVENTS * 2 + 1)?;
            let mut previous = None;
            let mut count = 0;
            for name in names
                .iter()
                .filter(|s| s.as_str() != "assignment.json" && s.as_str() != "diagnostics")
            {
                if name.strip_prefix(".partial-").is_some_and(|suffix| {
                    let fields: Vec<_> = suffix.split('-').collect();
                    fields.len() == 2
                        && fields.iter().all(|field| {
                            !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit())
                        })
                }) {
                    continue;
                }
                if *name != format!("{count:04}.json") {
                    return Err("native_journal_event_gap".into());
                }
                let receipt: Receipt = decode(&directory.read(name, MAX_RECORD)?)?;
                receipt.validate(request, previous.as_ref())?;
                if receipt.events.len() != count + 1 {
                    return Err("native_journal_event_sequence".into());
                }
                previous = Some(receipt);
                count += 1;
            }
            previous.ok_or("native_journal_incomplete_reservation".into())
        })();
        // A concurrent archive publishes its immutable receipt before compaction.
        match result {
            Ok(mut receipt) => {
                if let Some(log) = diagnostics::read(&self.directory_for(request)?)? {
                    log.validate(receipt.diagnostics.as_ref())?;
                    receipt.diagnostics = Some(log);
                }
                Ok(receipt)
            }
            Err(error) => archived(&self.directory_for(request)?, request)?.ok_or(error),
        }
    }
    pub fn inventory(&self, after: Option<&str>, limit: usize) -> Result<InventoryPage> {
        if !(1..=64).contains(&limit) || after.is_some_and(|s| !valid_key(s)) {
            return Err("native_journal_inventory_cursor".into());
        }
        let keys = keys(&self.directory)?;
        let mut remaining = keys
            .into_iter()
            .filter(|key| after.is_none_or(|cursor| key.as_str() > cursor));
        let mut entries = Vec::new();
        for key in remaining.by_ref().take(limit) {
            let mut entry = InventoryEntry {
                key: key.clone(),
                request: None,
                phase: None,
                cleaned: false,
                archived: false,
                error: None,
            };
            let view = (|| {
                let directory = self.directory.child(&key)?;
                let request =
                    if let Some(bytes) = directory.read_optional("archive.json", MAX_RECORD)? {
                        entry.archived = true;
                        decode::<Receipt>(&bytes)?.request
                    } else {
                        match directory
                            .read("assignment.json", 16384)
                            .and_then(|bytes| decode::<Assignment>(&bytes))
                        {
                            Ok(assignment) => assignment.request,
                            Err(error) => {
                                // Archive may have published after the first lookup.
                                let Some(bytes) =
                                    directory.read_optional("archive.json", MAX_RECORD)?
                                else {
                                    return Err(error);
                                };
                                entry.archived = true;
                                decode::<Receipt>(&bytes)?.request
                            }
                        }
                    };
                if key != super::key(&request.binding)? {
                    return Err("native_journal_inventory_binding".into());
                }
                entry.request = Some(request.clone());
                self.status(&request)
            })();
            match view {
                Ok(receipt) => {
                    entry.phase = Some(receipt.phase);
                    entry.cleaned = receipt.cleaned;
                }
                Err(error) => entry.error = Some(diagnostic(&error)),
            }
            entries.push(entry);
        }
        let next = if remaining.next().is_some() {
            entries.last().map(|e| e.key.clone())
        } else {
            None
        };
        Ok(InventoryPage { entries, next })
    }
}
impl Journal {
    /// `provisioned` comes from trusted host configuration, never the request.
    /// The host must serialize this with the entire mutation it authorizes.
    pub fn authorize(
        &mut self,
        provisioned: &Authority,
        presented: &Authority,
    ) -> Result<Authority> {
        self.live()?;
        provisioned.validate()?;
        presented.validate()?;
        if presented != provisioned {
            return Err("native_journal_authority_mismatch".into());
        }
        let directory = match self.directory.optional_child("control")? {
            Some(directory) => directory,
            None => self.directory.create("control")?,
        };
        if let Some(bytes) = directory.read_optional("authority.json", 4096)? {
            let floor: Authority = decode(&bytes)?;
            floor.validate()?;
            if presented.epoch < floor.epoch
                || (presented.epoch == floor.epoch && presented.owner != floor.owner)
            {
                return Err("native_journal_authority_stale".into());
            }
            if &floor == presented {
                return Ok(floor);
            }
        }
        self.poisoned = true;
        directory.replace("authority.json", &encode(presented)?)?;
        self.poisoned = false;
        Ok(presented.clone())
    }
    /// Acknowledge an exact, durably retained terminal receipt. Tombstones are
    /// never forgotten; archiving only releases active execution capacity.
    pub fn archive(&mut self, request: &Request, expected: &str) -> Result<Receipt> {
        let receipt = self.status(request)?;
        validate_archive(&receipt)?;
        let bytes = encode(&receipt)?;
        if digest(&bytes) != expected {
            return Err("native_journal_archive_digest".into());
        }
        let directory = self.directory_for(request)?;
        if directory
            .read_optional("archive.json", MAX_RECORD)?
            .is_none()
        {
            directory.write_atomic_new("archive.json", &bytes)?;
        }
        // Idempotent compaction; interruption leaves a readable tombstone.
        for index in 0..receipt.events.len() {
            directory.remove_file(&format!("{index:04}.json"))?;
        }
        directory.remove_file("assignment.json")?;
        self.sessions.remove(&key(&request.binding)?);
        Ok(receipt)
    }
}
