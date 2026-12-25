//! Command line tool of Coloa DLP.

mod check;
mod events;
mod labels;
mod scan;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use coloa_common::label::Level;

#[derive(Parser)]
#[command(version, about = "Coloa DLP command line tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check that the running kernel has everything Coloa needs
    Check,
    /// Scan a file or directory and show what is sensitive, without labelling it
    Scan { path: PathBuf },
    /// Show the label of a file
    Show { file: PathBuf },
    /// Set the label of a file by hand (needs root)
    Label {
        file: PathBuf,
        /// public, internal, confidential or secret
        #[arg(value_parser = labels::parse_level, required_unless_present = "auto")]
        level: Option<Level>,
        /// Drop the label and let the daemon scan the file again
        #[arg(long, conflicts_with = "level")]
        auto: bool,
    },
    /// Show what the daemon is doing
    Status,
    /// Show the event log (needs root)
    Events {
        /// Only show events from this long ago until now, such as 30m, 1h or 2d
        #[arg(long, value_parser = humantime::parse_duration)]
        since: Option<Duration>,
    },
}

fn main() -> Result<ExitCode> {
    // Exit quietly when the reader of the output goes away, as with "| head".
    // SAFETY: no other thread is running, and this only sets the default action.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    match Cli::parse().command {
        Command::Check => check::run(),
        Command::Scan { path } => scan::run(&path),
        Command::Show { file } => labels::show(&file),
        Command::Label { file, level, .. } => labels::set(&file, level),
        Command::Status => status::run(),
        Command::Events { since } => events::run(since),
    }
}
