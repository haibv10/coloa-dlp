//! `coloa show` and `coloa label`.

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use coloa_common::file::{LabelState, Target, is_regular, mtime_ns};
use coloa_common::label::{Label, Level, Source};

const LEVELS: [(Level, &str); 4] = [
    (Level::Public, "public"),
    (Level::Internal, "internal"),
    (Level::Confidential, "confidential"),
    (Level::Secret, "secret"),
];

pub fn parse_level(text: &str) -> Result<Level> {
    let found = LEVELS.iter().find(|(_, name)| *name == text);
    let (level, _) = found.context("use public, internal, confidential or secret")?;
    Ok(*level)
}

pub fn level_name(level: Level) -> &'static str {
    LEVELS[level as usize].1
}

fn open(file: &Path) -> Result<Target> {
    let open = || {
        let target = Target::open(file)?;
        ensure!(is_regular(&target.stat()?), "not a regular file");
        Ok(target)
    };
    open().with_context(|| format!("cannot use {}", file.display()))
}

pub fn show(file: &Path) -> Result<ExitCode> {
    println!("{}", describe(&open(file)?.label()?));
    Ok(ExitCode::SUCCESS)
}

fn describe(state: &LabelState) -> String {
    match state {
        LabelState::Missing => "no label".into(),
        LabelState::Valid(label) => {
            let source = match label.source {
                Source::Auto => "found by a scan",
                Source::Manual => "set by hand",
            };
            format!("{} ({source})", level_name(label.level))
        }
        LabelState::Invalid(reason) => format!("invalid label, treated as secret: {reason}"),
    }
}

/// Without a level, asks the daemon to scan the file and replace the label.
pub fn set(file: &Path, level: Option<Level>) -> Result<ExitCode> {
    let target = open(file)?;
    let old = target.label()?;
    if level.is_none() && old == LabelState::Missing {
        return rescan(file);
    }
    // While it waits for the scan, the file keeps its level.
    let current = match old {
        LabelState::Valid(label) => label.level,
        _ => Level::Secret,
    };
    let stat = target.stat()?;
    let label = Label {
        level: level.unwrap_or(current),
        source: if level.is_some() {
            Source::Manual
        } else {
            Source::Auto
        },
        rules_id: 0,
        mtime_ns: mtime_ns(&stat),
        size: stat.st_size as u64,
    };
    match target.set_label(&label).map_err(io::Error::from) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            bail!("only root can change labels")
        }
        Err(error) => return Err(error).context("cannot set the label"),
    }
    match level {
        Some(_) => Ok(ExitCode::SUCCESS),
        None => rescan(file),
    }
}

/// The daemon looks at every file that was open for writing, changed or not.
fn rescan(file: &Path) -> Result<ExitCode> {
    OpenOptions::new()
        .append(true)
        .open(file)
        .with_context(|| format!("cannot ask for a scan of {}", file.display()))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_names_match_the_levels() {
        for (index, (level, name)) in LEVELS.into_iter().enumerate() {
            assert_eq!(level as usize, index);
            assert_eq!(level_name(level), name);
            assert_eq!(parse_level(name).unwrap(), level);
        }
        assert!(parse_level("SECRET").is_err());
    }
}
