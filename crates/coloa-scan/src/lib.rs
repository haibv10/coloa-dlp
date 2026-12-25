//! Finds sensitive content in files.
//!
//! The daemon does not call this library directly: the files are untrusted, so
//! it hands them to the sandboxed `coloa-worker` over [`protocol`].

mod detect;
mod extract;
pub mod protocol;

use std::fs::File;

use coloa_common::label::Level;
use serde::{Deserialize, Serialize};

pub use detect::{Scanner, rules_id};

/// What a scan found. Holds rule names and counts, never the content itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub level: Level,
    pub hits: Vec<Hit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub rule: String,
    pub count: usize,
    pub level: Level,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Report(Report),
    /// Not a file type that can be scanned.
    Unsupported,
    /// The file could not be scanned, and why.
    Skipped(String),
}

impl Scanner {
    pub fn scan(&self, file: &File) -> Outcome {
        match extract::text(file) {
            Ok(Some(text)) => Outcome::Report(self.detect(&text)),
            Ok(None) => Outcome::Unsupported,
            Err(error) => Outcome::Skipped(format!("{error:#}")),
        }
    }
}
