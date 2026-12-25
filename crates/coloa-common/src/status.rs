//! What the daemon tells `coloa status`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Mode;

/// How often the daemon writes its status, in seconds.
pub const INTERVAL: u64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    /// When this was written, in seconds since 1970.
    pub updated: u64,
    pub mode: Mode,
    pub scan_paths: Vec<PathBuf>,
    /// Whether files are still waiting to be scanned.
    pub scanning: bool,
    pub scanned: u64,
    pub skipped: u64,
    pub blocked: u64,
    pub would_block: u64,
    pub lost_events: u64,
}
