//! `coloa scan`: shows what a scan finds, without changing anything.

use std::fmt::Display;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};
use coloa_common::CONFIG_PATH;
use coloa_common::config::Config;
use coloa_common::file::Target;
use coloa_common::label::Level;
use coloa_common::walk::Walk;
use coloa_scan::{Outcome, Scanner};

use crate::labels::level_name;

pub fn run(path: &Path) -> Result<ExitCode> {
    let rules = match fs::read_to_string(CONFIG_PATH) {
        Ok(text) => {
            Config::parse(&text)
                .with_context(|| format!("cannot use {CONFIG_PATH}"))?
                .rules
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).with_context(|| format!("cannot read {CONFIG_PATH}")),
    };
    let scanner = Scanner::new(&rules)?;

    let path = path
        .canonicalize()
        .with_context(|| format!("cannot scan {}", path.display()))?;
    let mut summary = Summary::default();
    if path.is_dir() {
        for file in Walk::new(path, |_| false) {
            match file {
                Ok(file) => summary.scan(&scanner, &file),
                Err((path, error)) => summary.fail(&path, error),
            }
        }
    } else {
        summary.scan(&scanner, &path);
    }
    println!(
        "{} files scanned, {} sensitive, {} of an unsupported type, {} failed",
        summary.scanned, summary.sensitive, summary.unsupported, summary.failed
    );
    Ok(if summary.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

#[derive(Default)]
struct Summary {
    scanned: u64,
    sensitive: u64,
    unsupported: u64,
    failed: u64,
}

impl Summary {
    fn scan(&mut self, scanner: &Scanner, path: &Path) {
        let file = match Target::open(path).and_then(|target| target.read()) {
            Ok(file) => file,
            Err(error) => return self.fail(path, error),
        };
        match scanner.scan(&file) {
            Outcome::Report(report) => {
                self.scanned += 1;
                if report.level > Level::Public {
                    self.sensitive += 1;
                    let hits: Vec<_> = report
                        .hits
                        .iter()
                        .map(|hit| format!("{} x{}", hit.rule, hit.count))
                        .collect();
                    let level = level_name(report.level);
                    println!("{level:12} {} ({})", path.display(), hits.join(", "));
                }
            }
            Outcome::Unsupported => self.unsupported += 1,
            Outcome::Skipped(reason) => self.fail(path, reason),
        }
    }

    fn fail(&mut self, path: &Path, reason: impl Display) {
        self.failed += 1;
        eprintln!("{}: {reason}", path.display());
    }
}
