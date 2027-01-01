//! Version one listed groups. Version two indexes assignments by the digest
//! of the exact subject under one pinned issuer. Each page and each group
//! is immutable. Only the small root is switched on a durable update.
use super::*;

const PAGE: usize = 256;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    version: u8,
    issuer: String,
    authority: [u8; 32],
    groups: Vec<String>,
    #[serde(default)]
    partitioned: bool,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Assignment {
    pub(super) group: String,
    pub(super) key: String,
    pub(super) revoked: bool,
}
#[derive(Clone, Default)]
pub(super) struct Roster {
    pub(super) entries: BTreeMap<String, Assignment>,
}

fn digest(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes))
}
fn valid_digest(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
fn object(directory: &Path, id: &str) -> Result<Zeroizing<Vec<u8>>> {
    if !valid_digest(id) {
        return Err("invalid roster reference".into());
    }
    let bytes = Zeroizing::new(private_read(&directory.join(format!("{id}.json")))?);
    if digest(&bytes) != id {
        return Err("changed browser signing file".into());
    }
    Ok(bytes)
}
fn save(directory: &Path, bytes: &[u8]) -> Result<String> {
    let id = digest(bytes);
    let path = directory.join(format!("{id}.json"));
    if path.try_exists()? {
        if object(directory, &id)?.as_slice() != bytes {
            return Err("conflicting browser signing file".into());
        }
    } else {
        write_new(&path, bytes)?;
    }
    Ok(id)
}
fn load_group(directory: &Path, file: &str, material: &Material) -> Result<Loaded> {
    let group: Group = serde_json::from_slice(&object(directory, file)?)?;
    group.load(material, lo_gnap_db::SystemClock.now()?)
}

impl Roster {
    pub(super) fn find(&self, subject: &str) -> Option<&Assignment> {
        self.entries.get(&digest(subject.as_bytes()))
    }

    pub(super) fn read(config: &Config, material: &Material) -> Result<Self> {
        let directory = config.state.join(DIRECTORY);
        private_directory(&directory)?;
        let index: Index = serde_json::from_slice(&private_read(&directory.join(INDEX))?)?;
        if index.issuer != config.issuer
            || index.authority != material.aid
            || index.partitioned != config.capacity.homes.is_some()
        {
            return Err("wrong roster authority, issuer or ledger layout".into());
        }
        let mut roster = Self::default();
        match index.version {
            1 if !index.partitioned => {
                for file in index.groups {
                    let group = load_group(&directory, &file, material)?;
                    roster.add(&file, &group, false)?;
                }
            }
            2 => {
                for file in index.groups {
                    let page: Vec<(String, Assignment)> =
                        serde_json::from_slice(&object(&directory, &file)?)?;
                    if page.is_empty() || page.len() > PAGE {
                        return Err("invalid assignment page".into());
                    }
                    for (id, assignment) in page {
                        if !valid_digest(&id)
                            || !valid_digest(&assignment.group)
                            || assignment.key.is_empty()
                            || assignment.key.len() > 512
                            || roster
                                .entries
                                .last_key_value()
                                .is_some_and(|(last, _)| last >= &id)
                            || roster.entries.len() >= lookout_access::MAX_BROWSER_SIGNERS
                        {
                            return Err("invalid assignment index".into());
                        }
                        roster.entries.insert(id, assignment);
                    }
                }
            }
            _ => return Err("unsupported browser signing roster".into()),
        }
        Ok(roster)
    }

    pub(super) fn groups(&self, config: &Config, material: &Material) -> Result<Vec<Loaded>> {
        let directory = config.state.join(DIRECTORY);
        let mut groups = Vec::new();
        let mut seen = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut files = BTreeSet::new();
        let mut instances = BTreeSet::new();
        let mut expected = 0;
        for assignment in self.entries.values().filter(|v| !v.revoked) {
            expected += 1;
            let file = &assignment.group;
            if !files.insert(file) {
                continue;
            }
            let mut group = load_group(&directory, file, material)?;
            if let Some(references) = &group.registrations
                && references.values().any(|id| !instances.insert(*id))
            {
                return Err("duplicate browser client reference".into());
            }
            group.signers.retain(|(subject, signer)| {
                self.find(subject)
                    .is_some_and(|a| !a.revoked && a.group == *file && a.key == signer.key_id())
            });
            for (subject, signer) in &group.signers {
                if !seen.insert(digest(subject.as_bytes()))
                    || !keys.insert(digest(signer.binding().public_key()))
                {
                    return Err("duplicate browser signer".into());
                }
            }
            groups.push(group);
        }
        if seen.len() != expected {
            return Err("incomplete browser signing roster".into());
        }
        Ok(groups)
    }

    fn add(&mut self, file: &str, group: &Loaded, replace: bool) -> Result<()> {
        for (subject, signer) in &group.signers {
            let entry = Assignment {
                group: file.to_owned(),
                key: signer.key_id(),
                revoked: false,
            };
            let old = self.entries.insert(digest(subject.as_bytes()), entry);
            if old.is_some() != replace || self.entries.len() > lookout_access::MAX_BROWSER_SIGNERS
            {
                return Err("conflicting or oversized browser signing roster".into());
            }
        }
        Ok(())
    }

    pub(super) fn enroll(
        &mut self,
        config: &Config,
        material: &Material,
        subjects: Vec<String>,
    ) -> Result<bool> {
        validate(&subjects, lookout_access::MAX_BROWSER_SIGNERS)?;
        // Tombstones survive subsequent database synchronizations.
        let new = subjects
            .into_iter()
            .filter(|s| self.find(s).is_none())
            .collect::<Vec<_>>();
        if self.entries.len() + new.len() > lookout_access::MAX_BROWSER_SIGNERS {
            return Err("browser signing roster is full".into());
        }
        // A controller signs only its own complete group. Bound CPU, live
        // seed material and concurrent writes regardless of roster length.
        let workers = config.capacity.workers.clamp(1, 4);
        for wave in new.chunks(workers * MAX_SLOTS) {
            if wave.len() <= MAX_SLOTS || workers == 1 {
                self.issue(config, material, wave, false)?;
                continue;
            }
            std::thread::scope(|scope| -> Result<()> {
                let mut tasks = Vec::new();
                for chunk in wave.chunks(MAX_SLOTS) {
                    tasks.push(
                        std::thread::Builder::new()
                            .name("lookout-enrollment".into())
                            .stack_size(16 * 1024 * 1024)
                            .spawn_scoped(scope, move || prepare(config, material, chunk))?,
                    );
                }
                for task in tasks {
                    let (file, group) = task
                        .join()
                        .map_err(|_| "browser enrollment worker failed")??;
                    self.add(&file, &group, false)?;
                }
                Ok(())
            })?;
        }
        Ok(!new.is_empty())
    }

    fn issue(
        &mut self,
        config: &Config,
        material: &Material,
        subjects: &[String],
        replace: bool,
    ) -> Result<()> {
        let (file, group) = prepare(config, material, subjects)?;
        self.add(&file, &group, replace)
    }

    pub(super) fn change(
        &mut self,
        config: &Config,
        material: &Material,
        subject: String,
        expected: &str,
        revoke: bool,
        restore: bool,
    ) -> Result<()> {
        let entry = self
            .entries
            .get_mut(&digest(subject.as_bytes()))
            .ok_or("unknown browser subject")?;
        if entry.key != expected || entry.revoked != restore || revoke && restore {
            return Err("stale browser key or wrong assignment state".into());
        }
        if revoke {
            entry.revoked = true;
            Ok(())
        } else {
            self.issue(config, material, &[subject], true)
        }
    }

    pub(super) fn commit(&self, config: &Config, material: &Material) -> Result<()> {
        let directory = config.state.join(DIRECTORY);
        let mut groups = Vec::new();
        // A new subject must not shift all subsequent sorted pages. Group
        // by the first digest character, then split only an oversized bucket.
        let mut bucket = Vec::new();
        let mut prefix = None;
        for (id, assignment) in &self.entries {
            let first = id.as_bytes().first();
            if !bucket.is_empty() && (first != prefix || bucket.len() == PAGE) {
                groups.push(save(&directory, &serde_json::to_vec(&bucket)?)?);
                bucket.clear();
            }
            prefix = first;
            bucket.push((id, assignment));
        }
        if !bucket.is_empty() {
            groups.push(save(&directory, &serde_json::to_vec(&bucket)?)?);
        }
        let index = Index {
            version: 2,
            issuer: config.issuer.clone(),
            authority: material.aid,
            groups,
            partitioned: config.capacity.homes.is_some(),
        };
        let pending = directory.join("index.pending");
        write_new(&pending, &serde_json::to_vec(&index)?)?;
        let dir = File::open(&directory)?;
        dir.sync_all()?;
        fs::rename(pending, directory.join(INDEX))?;
        dir.sync_all()?;
        File::open(&config.state)?.sync_all()?;
        Ok(())
    }
}

fn prepare(config: &Config, material: &Material, subjects: &[String]) -> Result<(String, Loaded)> {
    let group = Group::create(material, subjects)?;
    let bytes = Zeroizing::new(serde_json::to_vec(&group)?);
    let group = group.load(material, lo_gnap_db::SystemClock.now()?)?;
    let file = save(&config.state.join(DIRECTORY), &bytes)?;
    Ok((file, group))
}

#[cfg(all(test, feature = "grant-index"))]
pub(super) fn legacy_fixture(
    config: &Config,
    material: &Material,
    subjects: &[String],
) -> Result<()> {
    validate(subjects, MAX_SLOTS)?;
    let issued = lo_gnap_db::SystemClock.now()?;
    let seeds = subjects
        .iter()
        .map(|_| seed())
        .collect::<Result<Vec<_>>>()?;
    let (_, events) = anchored_keys(&material.origin, issued, material.expires, &seeds, None)?;
    let group = Group {
        issued,
        seeds,
        events,
        references: None,
        subjects: subjects.to_vec(),
    };
    let directory = config.state.join(DIRECTORY);
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let bytes = Zeroizing::new(serde_json::to_vec(&group)?);
    let loaded = group.load(material, lo_gnap_db::SystemClock.now()?)?;
    let file = save(&directory, &bytes)?;
    let mut roster = Roster::default();
    roster.add(&file, &loaded, false)?;
    roster.commit(config, material)
}
