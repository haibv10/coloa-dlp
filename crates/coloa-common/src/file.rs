//! A file whose label can be read and changed.

use std::ffi::OsString;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fs::{FileType, Mode, OFlags, Stat, XattrFlags};
use rustix::io::{Errno, Result};

use crate::label::{self, Label};

/// Refers to one file without opening its content.
///
/// All work goes through one descriptor. A user who swaps the file or a
/// directory above it for a symlink cannot redirect it to another file.
#[derive(Debug)]
pub struct Target(OwnedFd);

#[derive(Debug, PartialEq, Eq)]
pub enum LabelState {
    /// Not labelled, or on a filesystem that has no labels.
    Missing,
    Valid(Label),
    /// Not a valid label, and why. The file counts as secret.
    Invalid(String),
}

impl Target {
    /// Does not follow a symlink in the last part of the path.
    pub fn open(path: &Path) -> Result<Self> {
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        rustix::fs::open(path, flags, Mode::empty()).map(Self)
    }

    /// `fd` must be opened with `O_PATH`.
    pub fn from_fd(fd: OwnedFd) -> Self {
        Self(fd)
    }

    fn link(&self) -> String {
        format!("/proc/self/fd/{}", self.0.as_raw_fd())
    }

    /// Where the file is now.
    pub fn path(&self) -> Result<PathBuf> {
        let path = rustix::fs::readlink(self.link(), Vec::new())?;
        Ok(OsString::from_vec(path.into_bytes()).into())
    }

    pub fn stat(&self) -> Result<Stat> {
        rustix::fs::fstat(&self.0)
    }

    /// Opens the content for reading.
    pub fn read(&self) -> Result<File> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        rustix::fs::open(self.link(), flags, Mode::empty()).map(File::from)
    }

    pub fn label(&self) -> Result<LabelState> {
        // One byte more, so that a label that is too long can be noticed.
        let mut value = [0; label::LEN + 1];
        match rustix::fs::getxattr(self.link(), label::XATTR_NAME, &mut value) {
            Ok(len) => Ok(match Label::from_bytes(&value[..len]) {
                Ok(label) => LabelState::Valid(label),
                Err(error) => LabelState::Invalid(error.to_string()),
            }),
            Err(Errno::NODATA | Errno::OPNOTSUPP) => Ok(LabelState::Missing),
            Err(Errno::RANGE) => Ok(LabelState::Invalid("label is too long".into())),
            Err(error) => Err(error),
        }
    }

    /// Needs root.
    pub fn set_label(&self, label: &Label) -> Result<()> {
        rustix::fs::setxattr(
            self.link(),
            label::XATTR_NAME,
            &label.to_bytes(),
            XattrFlags::empty(),
        )
    }
}

pub fn is_regular(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode).is_file()
}

/// Modification time in nanoseconds, as stored in the label.
#[allow(clippy::unnecessary_cast)] // The types depend on the platform.
pub fn mtime_ns(stat: &Stat) -> u64 {
    // Times before 1970 wrap around, which is fine: they are only compared.
    (stat.st_mtime as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(stat.st_mtime_nsec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;

    #[test]
    fn target_follows_the_file_and_not_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        fs::write(dir.join("a"), "one").unwrap();
        let target = Target::open(&dir.join("a")).unwrap();
        fs::rename(dir.join("a"), dir.join("b")).unwrap();
        fs::write(dir.join("a"), "other").unwrap();

        assert_eq!(target.path().unwrap(), dir.join("b"));
        assert_eq!(target.stat().unwrap().st_size, 3);
        let mut text = String::new();
        target.read().unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "one");
        assert_eq!(target.label().unwrap(), LabelState::Missing);
    }

    #[test]
    fn symlinks_are_not_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("/etc/passwd", &link).unwrap();
        let target = Target::open(&link).unwrap();
        assert!(!is_regular(&target.stat().unwrap()));
        assert!(target.read().is_err());
    }
}
