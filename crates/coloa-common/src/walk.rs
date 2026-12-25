//! Lists the files below a directory.

use std::fs::{self, ReadDir};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// A file, or a path that could not be read.
pub type Entry = Result<PathBuf, (PathBuf, io::Error)>;

/// Yields every regular file, or the path that could not be read.
///
/// Does not follow symlinks and does not enter other filesystems. Directories
/// and files for which `skip` returns true are left out.
pub struct Walk<F> {
    dirs: Vec<PathBuf>,
    current: Option<(PathBuf, ReadDir)>,
    device: Option<u64>,
    skip: F,
}

impl<F: Fn(&Path) -> bool> Walk<F> {
    pub fn new(root: PathBuf, skip: F) -> Self {
        Self {
            dirs: vec![root],
            current: None,
            device: None,
            skip,
        }
    }

    fn open(&mut self, dir: &Path) -> io::Result<Option<ReadDir>> {
        let device = fs::symlink_metadata(dir)?.dev();
        if *self.device.get_or_insert(device) != device {
            return Ok(None);
        }
        fs::read_dir(dir).map(Some)
    }
}

impl<F: Fn(&Path) -> bool> Iterator for Walk<F> {
    type Item = Entry;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some((dir, entries)) = &mut self.current else {
                let dir = self.dirs.pop()?;
                match self.open(&dir) {
                    Ok(entries) => self.current = entries.map(|entries| (dir, entries)),
                    Err(error) => return Some(Err((dir, error))),
                }
                continue;
            };
            let entry = match entries.next() {
                Some(Ok(entry)) => entry,
                Some(Err(error)) => {
                    let dir = dir.clone();
                    self.current = None;
                    return Some(Err((dir, error)));
                }
                None => {
                    self.current = None;
                    continue;
                }
            };
            let path = entry.path();
            if (self.skip)(&path) {
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => self.dirs.push(path),
                Ok(kind) if kind.is_file() => return Some(Ok(path)),
                Ok(_) => {}
                Err(error) => return Some(Err((path, error))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_files_without_symlinks_and_skipped_directories() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("skip/c")).unwrap();
        for file in ["1", "a/2", "a/b/3", "skip/4", "skip/c/5"] {
            fs::write(root.join(file), "").unwrap();
        }
        std::os::unix::fs::symlink(root, root.join("a/loop")).unwrap();
        std::os::unix::fs::symlink(root.join("1"), root.join("a/link")).unwrap();

        let walk = Walk::new(root.to_owned(), |path| path.ends_with("skip"));
        let mut files: Vec<_> = walk
            .map(|file| file.unwrap().strip_prefix(root).unwrap().to_owned())
            .collect();
        files.sort();
        assert_eq!(files, ["1", "a/2", "a/b/3"].map(PathBuf::from));
    }

    #[test]
    fn missing_directory_is_reported() {
        let mut walk = Walk::new("/nonexistent".into(), |_| false);
        assert!(walk.next().unwrap().is_err());
        assert!(walk.next().is_none());
    }
}
