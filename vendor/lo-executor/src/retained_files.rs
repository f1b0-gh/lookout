//! Dirfd-relative, bounded storage. Parents are trusted provisioning inputs;
//! protocol values never supply a path. Same-UID administration is out of scope.
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) struct Directory(File);
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
static NEXT: AtomicU64 = AtomicU64::new(0);

impl Directory {
    pub(crate) fn open(path: &Path) -> Result<Self, String> {
        fs::open(path, DIRECTORY, Mode::empty())
            .map(|fd| Self(File::from(fd)))
            .map_err(|e| e.to_string())
    }
    pub(crate) fn child(&self, name: &str) -> Result<Self, String> {
        fs::openat(&self.0, name, DIRECTORY, Mode::empty())
            .map(|fd| Self(File::from(fd)))
            .map_err(|e| e.to_string())
    }
    pub(crate) fn optional_child(&self, name: &str) -> Result<Option<Self>, String> {
        match fs::openat(&self.0, name, DIRECTORY, Mode::empty()) {
            Ok(fd) => Ok(Some(Self(File::from(fd)))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }
    /// Each acquisition needs a fresh open-file description, not a duplicated FD.
    pub(crate) fn lock(&self, exclusive: bool) -> Result<Self, String> {
        let guard = self.child(".")?;
        let operation = if exclusive {
            fs::FlockOperation::NonBlockingLockExclusive
        } else {
            fs::FlockOperation::NonBlockingLockShared
        };
        fs::flock(&guard.0, operation).map_err(|error| {
            if error == rustix::io::Errno::WOULDBLOCK {
                "broker_busy".into()
            } else {
                error.to_string()
            }
        })?;
        Ok(guard)
    }
    pub(crate) fn names(&self, limit: usize) -> Result<Vec<String>, String> {
        let fresh = self.child(".")?;
        let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
        let mut entries = fs::RawDir::new(&fresh.0, &mut buffer);
        let mut names = Vec::new();
        while let Some(entry) = entries.next() {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if names.len() >= limit {
                return Err("retained_directory_capacity".into());
            }
            names.push(
                std::str::from_utf8(name)
                    .map_err(|_| "retained_directory_name")?
                    .to_owned(),
            );
        }
        names.sort();
        Ok(names)
    }
    pub(crate) fn is_empty(&self) -> Result<bool, String> {
        let fresh = self.child(".")?;
        let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
        let mut entries = fs::RawDir::new(&fresh.0, &mut buffer);
        while let Some(entry) = entries.next() {
            let entry = entry.map_err(|e| e.to_string())?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(crate) fn remove_directory(&self, name: &str) -> Result<(), String> {
        fs::unlinkat(&self.0, name, AtFlags::REMOVEDIR).map_err(|e| e.to_string())?;
        self.sync()
    }
    pub(crate) fn create(&self, name: &str) -> Result<Self, String> {
        fs::mkdirat(&self.0, name, Mode::from_raw_mode(0o700)).map_err(|e| e.to_string())?;
        // Even an incomplete child permanently occupies a dispatch identity.
        self.sync()?;
        self.child(name)
    }
    pub(crate) fn temporary(&self) -> Result<(String, Self), String> {
        for _ in 0..32 {
            let name = format!(
                ".partial-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            match fs::mkdirat(&self.0, &name, Mode::from_raw_mode(0o700)) {
                Ok(()) => return self.child(&name).map(|dir| (name, dir)),
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("broker_temporary_capacity".into())
    }
    pub(crate) fn read(&self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        // NONBLOCK prevents a substituted FIFO from blocking before type checks.
        let fd = fs::openat(
            &self.0,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| e.to_string())?;
        Self::read_file(File::from(fd), limit, false)
    }
    /// A snapshot may have been atomically replaced after open. Its already-open
    /// unlinked inode is still a valid bounded snapshot; hardlinks remain refused.
    pub(crate) fn read_snapshot(&self, name: &str, limit: u64) -> Result<Vec<u8>, String> {
        let fd = fs::openat(
            &self.0,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| e.to_string())?;
        Self::read_file(File::from(fd), limit, true)
    }
    fn read_file(file: File, limit: u64, snapshot: bool) -> Result<Vec<u8>, String> {
        let metadata = file.metadata().map_err(|e| e.to_string())?;
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file()
            || (metadata.nlink() > 1 || (!snapshot && metadata.nlink() == 0))
            || metadata.len() > limit
        {
            return Err("broker_file_contract".into());
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > limit {
            return Err("broker_file_budget".into());
        }
        Ok(bytes)
    }
    pub(crate) fn read_optional(&self, name: &str, limit: u64) -> Result<Option<Vec<u8>>, String> {
        match fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => self.read(name, limit).map(Some),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
    pub(crate) fn replace(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let (temporary, directory) = self.temporary()?;
        directory.write_new("record.json", bytes)?;
        fs::renameat(&self.0, format!("{temporary}/record.json"), &self.0, name)
            .map_err(|e| e.to_string())?;
        self.sync()?;
        self.remove_directory(&temporary)
    }
    pub(crate) fn remove_file(&self, name: &str) -> Result<(), String> {
        match fs::unlinkat(&self.0, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => self.sync(),
            Err(error) => Err(error.to_string()),
        }
    }
    pub(crate) fn write_new(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let fd = fs::openat(
            &self.0,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| e.to_string())?;
        let mut file = File::from(fd);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| e.to_string())?;
        self.sync()
    }
    /// Publish one immutable record atomically. An interrupted staging directory
    /// is not a committed event and is retained for bounded forensic inspection.
    pub(crate) fn write_atomic_new(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let (temporary, directory) = self.temporary()?;
        directory.write_new("record.json", bytes)?;
        self.publish(&format!("{temporary}/record.json"), name)?;
        self.remove_directory(&temporary)
    }
    pub(crate) fn publish(&self, temporary: &str, name: &str) -> Result<(), String> {
        fs::renameat_with(&self.0, temporary, &self.0, name, RenameFlags::NOREPLACE)
            .map_err(|e| e.to_string())?;
        self.sync()
    }
    pub(crate) fn remove_temporary(&self, name: &str, directory: &Self) {
        // Only files created by staging are eligible; dispatch history is never removed.
        if self.child(name).and_then(|entry| entry.identity()).ok() != directory.identity().ok() {
            return;
        }
        for file in ["component.wasm", "descriptor.json"] {
            let _ = fs::unlinkat(&directory.0, file, AtFlags::empty());
        }
        let _ = fs::unlinkat(&self.0, name, AtFlags::REMOVEDIR);
    }
    pub(crate) fn sync(&self) -> Result<(), String> {
        self.0.sync_all().map_err(|e| e.to_string())
    }
    pub(crate) fn identity(&self) -> Result<(u64, u64), String> {
        use std::os::unix::fs::MetadataExt;
        let m = self.0.metadata().map_err(|e| e.to_string())?;
        Ok((m.dev(), m.ino()))
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    #[test]
    fn replaced_open_inode_remains_a_valid_snapshot_but_not_an_immutable_record() {
        let root =
            std::path::PathBuf::from(std::env::var_os("LO_NATIVE_JOURNAL_TEST_ROOT").unwrap())
                .join(format!("snapshot-replace-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let directory = Directory::open(&root).unwrap();
        directory.write_new("log.json", b"old").unwrap();
        let snapshot = File::open(root.join("log.json")).unwrap();
        let immutable = File::open(root.join("log.json")).unwrap();
        directory.replace("log.json", b"new").unwrap();
        assert_eq!(Directory::read_file(snapshot, 3, true).unwrap(), b"old");
        assert!(Directory::read_file(immutable, 3, false).is_err());
        assert_eq!(directory.read_snapshot("log.json", 3).unwrap(), b"new");
    }
}
