//! Observe changes to the three operator-owned files, including kubelet symlink swaps.
use super::Config;
use std::{fs, io, os::unix::fs::MetadataExt, path::Path};

#[derive(PartialEq, Eq)]
struct FileVersion {
    device: u64,
    inode: u64,
    changed_seconds: i64,
    changed_nanos: i64,
}

impl FileVersion {
    fn read(path: &Path) -> io::Result<Self> {
        let file = fs::metadata(path)?;
        if !file.is_file() || file.len() == 0 || file.len() > 256 * 1024 {
            return Err(io::Error::other("invalid hunt TLS credential file"));
        }
        Ok(Self {
            device: file.dev(),
            inode: file.ino(),
            changed_seconds: file.ctime(),
            changed_nanos: file.ctime_nsec(),
        })
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Generation([FileVersion; 3]);

impl Generation {
    pub(super) fn read(config: &Config) -> io::Result<Self> {
        Ok(Self([
            FileVersion::read(&config.ca_file)?,
            FileVersion::read(&config.certificate_file)?,
            FileVersion::read(&config.private_key_file)?,
        ]))
    }

    pub(super) fn confirm(&self, config: &Config) -> io::Result<()> {
        if *self == Self::read(config)? {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "hunt credentials changed while reading",
            ))
        }
    }
}
