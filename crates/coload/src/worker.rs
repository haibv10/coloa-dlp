//! Starts `coloa-worker` and gives it files to scan.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

use anyhow::{Context, Result};
use coloa_common::config::Rule;
use coloa_scan::{Outcome, protocol};

/// The unprivileged user the worker runs as.
const USER: &str = "coloa";

pub struct Worker {
    child: Child,
    socket: OwnedFd,
}

impl Worker {
    pub fn start(rules: &[Rule]) -> Result<Self> {
        let program = std::env::current_exe()?.with_file_name("coloa-worker");
        let (uid, gid) = user_ids(USER)?;
        let (socket, theirs) = protocol::socket_pair()?;
        let child = Command::new(&program)
            .stdin(theirs)
            .env_clear()
            .current_dir("/")
            // With a new uid, this also drops the supplementary groups.
            .uid(uid)
            .gid(gid)
            .spawn()
            .with_context(|| format!("cannot start {}", program.display()))?;
        let worker = Self { child, socket };
        protocol::send_rules(&worker.socket, rules)?;
        Ok(worker)
    }

    pub fn send(&self, file: &File) -> Result<()> {
        protocol::send_file(&self.socket, file)
    }

    /// Waits for the answer. `None` means that the worker has died.
    pub fn receive(&self) -> Option<Outcome> {
        protocol::receive_outcome(&self.socket).unwrap_or(None)
    }
}

impl AsFd for Worker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Both can only fail if it is already gone.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn user_ids(name: &str) -> Result<(u32, u32)> {
    let name_c = CString::new(name)?;
    // SAFETY: the name is a valid C string. The result is used before any other
    // call that could overwrite it, and the daemon has only one thread.
    let user = unsafe { libc::getpwnam(name_c.as_ptr()).as_ref() };
    let user = user.with_context(|| {
        let error = io::Error::last_os_error();
        format!("there is no user \"{name}\" ({error})")
    })?;
    Ok((user.pw_uid, user.pw_gid))
}
