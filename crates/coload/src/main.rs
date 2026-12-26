//! The Coloa daemon: labels files and controls the eBPF programs.

mod daemon;
mod disks;
mod enforce;
mod log;
mod scope;
mod watch;
mod worker;

use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Read};
use std::os::fd::FromRawFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;
use coloa_common::config::Config;

#[derive(Parser)]
#[command(version, about = "Coloa DLP daemon")]
struct Cli {
    /// Configuration file
    #[arg(long, default_value = coloa_common::CONFIG_PATH)]
    config: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if !rustix::process::geteuid().is_root() {
        bail!("coload must run as root");
    }
    let config = load_config(&cli.config)?;
    for (path, mode) in [
        (coloa_common::STATUS_PATH, 0o755),
        (coloa_common::LOG_PATH, 0o700),
    ] {
        let dir = Path::new(path).parent().context("no parent directory")?;
        DirBuilder::new().recursive(true).mode(mode).create(dir)?;
    }

    let lock = File::create(Path::new(coloa_common::STATUS_PATH).with_file_name("lock"))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => bail!("coload is already running"),
        Err(fs::TryLockError::Error(error)) => return Err(error).context("cannot lock"),
    }

    // Before anything is started, so that no signal is missed.
    let signals = Signals::new()?;
    daemon::Daemon::start(cli.config, config)?.run(signals)
}

/// Anyone who can change the configuration can turn off the protection.
fn load_config(path: &Path) -> Result<Config> {
    let load = || {
        enforce::check_root_owned(&path.canonicalize()?)?;
        Config::parse(&fs::read_to_string(path)?)
    };
    load().with_context(|| format!("cannot use {}", path.display()))
}

/// Delivers SIGTERM, SIGINT and SIGHUP through a file descriptor.
struct Signals(File);

impl Signals {
    fn new() -> Result<Self> {
        // SAFETY: sigset_t is plain data, and sigemptyset fills it in.
        let fd = unsafe {
            let mut set = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::sigaddset(&mut set, signal);
            }
            libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("signalfd");
        }
        // SAFETY: the descriptor is new and nothing else owns it.
        Ok(Self(unsafe { File::from_raw_fd(fd) }))
    }

    fn next(&mut self) -> Result<Option<i32>> {
        let mut info = [0; size_of::<libc::signalfd_siginfo>()];
        match self.0.read(&mut info) {
            // The signal number is the first field.
            Ok(_) => Ok(Some(i32::from_ne_bytes(info[..4].try_into()?))),
            Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}
