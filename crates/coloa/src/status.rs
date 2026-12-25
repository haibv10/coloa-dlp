//! `coloa status`.

use std::fs;
use std::io::ErrorKind;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use coloa_common::STATUS_PATH;
use coloa_common::config::Mode;
use coloa_common::status::{INTERVAL, Status};

pub fn run() -> Result<ExitCode> {
    let text = match fs::read(STATUS_PATH) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            println!("The daemon is not running. Files are not protected.");
            return Ok(ExitCode::FAILURE);
        }
        Err(error) => return Err(error).with_context(|| format!("cannot read {STATUS_PATH}")),
    };
    let status: Status = serde_json::from_slice(&text)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // The daemon removes the file when it stops, so an old one means a crash.
    let age = now.saturating_sub(status.updated);
    let alive = age <= 5 * INTERVAL;
    if !alive {
        println!("The daemon stopped responding {age} seconds ago. Files keep");
        println!("their protection, but new files are not scanned. Last status:");
    }
    print(&status);
    Ok(if alive {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print(status: &Status) {
    let mode = match status.mode {
        Mode::Audit => "audit (nothing is blocked)",
        Mode::Enforce => "enforce",
    };
    let paths: Vec<_> = status
        .scan_paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let scan = if status.scanning { "running" } else { "idle" };
    println!("Mode:           {mode}");
    println!("Directories:    {}", paths.join(", "));
    println!("Scan:           {scan}");
    println!("Files scanned:  {}", status.scanned);
    println!("Files skipped:  {}", status.skipped);
    println!("Blocked:        {}", status.blocked);
    println!("Would block:    {}", status.would_block);
    println!("Events lost:    {}", status.lost_events);
}
