//! Which files the daemon scans.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use coloa_common::config::{self, Scan};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

#[derive(Clone)]
pub struct Scope {
    /// Without symlinks.
    pub roots: Vec<PathBuf>,
    exclude: GlobSet,
}

impl Scope {
    /// Leaves out directories that cannot be used, for which `watch` fails.
    pub fn new(scan: &Scan, mut watch: impl FnMut(&Path) -> Result<()>) -> Result<Self> {
        let mut roots = Vec::new();
        for path in &scan.paths {
            let mut add = || -> Result<PathBuf> {
                let real = path.canonicalize()?;
                config::check_scan_dir(&real)?;
                watch(&real)?;
                Ok(real)
            };
            match add().with_context(|| format!("cannot scan {}", path.display())) {
                Ok(real) => roots.push(real),
                Err(error) => eprintln!("{error:#}"),
            }
        }
        ensure!(!roots.is_empty(), "none of scan.paths can be scanned");

        let mut exclude = GlobSetBuilder::new();
        for pattern in &scan.exclude {
            exclude.add(GlobBuilder::new(pattern).literal_separator(true).build()?);
        }
        Ok(Self {
            roots,
            exclude: exclude.build()?,
        })
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        self.exclude.is_match(path)
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| path.starts_with(root))
            && !path.ancestors().any(|part| self.is_excluded(part))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_directories_cover_their_content() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let scan = Scan {
            paths: vec![root.clone(), "/nonexistent".into()],
            exclude: vec!["**/.git/**".into(), "**/cache".into(), "**/*.iso".into()],
        };
        let scope = Scope::new(&scan, |_| Ok(())).unwrap();
        assert_eq!(scope.roots, [root.as_path()]);
        assert!(scope.contains(&root.join("a/b.txt")));
        assert!(scope.contains(&root.join("a.git/b")));
        assert!(!scope.contains(&root.join("a/.git/b/c")));
        assert!(!scope.contains(&root.join("a/cache/b/c")));
        assert!(!scope.contains(&root.join("a/b.iso")));
        assert!(!scope.contains(Path::new("/other/a")));

        assert!(Scope::new(&scan, |_| anyhow::bail!("no")).is_err());
    }
}
