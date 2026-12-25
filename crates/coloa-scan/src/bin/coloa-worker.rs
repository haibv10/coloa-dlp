//! Scans the files it receives from the daemon, inside a sandbox.
//!
//! The daemon starts it as an unprivileged user. Before the first file, it also
//! gives up every system call it does not need: it cannot open files, start
//! programs or use the network, even if a crafted file takes control of it.

use std::io::stdin;

use anyhow::{Context, Result};
use coloa_scan::{Scanner, protocol};
use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

/// Enough for the largest file allowed, unpacked, and its text.
const MAX_MEMORY: u64 = 1024 * 1024 * 1024;

fn main() -> Result<()> {
    let socket = stdin();
    let rules = protocol::receive_rules(&socket)
        .context("coloa-worker is started by coload, not by hand")?;
    let scanner = Scanner::new(&rules)?;
    enter_sandbox().context("cannot enter the sandbox")?;

    while let Some(file) = protocol::receive_file(&socket)? {
        protocol::send_outcome(&socket, &scanner.scan(&file))?;
    }
    Ok(())
}

fn enter_sandbox() -> Result<()> {
    // Its memory holds sensitive content: no core dumps, no debugger.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let limit = |max| Rlimit {
        current: Some(max),
        maximum: Some(max),
    };
    setrlimit(Resource::Core, limit(0))?;
    setrlimit(Resource::As, limit(MAX_MEMORY))?;

    let anything = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_lseek,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_recvmsg,
        libc::SYS_sendto,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_sigaltstack,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigaction,
        libc::SYS_gettid,
        libc::SYS_getpid,
        libc::SYS_tgkill,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_restart_syscall,
    ];
    // Memory, but never executable.
    let not_executable = SeccompRule::new(vec![SeccompCondition::new(
        2,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
        0,
    )?])?;
    // Debug builds check that a file is open before they close it.
    let get_flags = SeccompRule::new(vec![SeccompCondition::new(
        1,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::Eq,
        libc::F_GETFD as u64,
    )?])?;
    let rules = anything
        .into_iter()
        .map(|call| (call, vec![]))
        .chain([(libc::SYS_fcntl, vec![get_flags])])
        .chain([libc::SYS_mmap, libc::SYS_mprotect].map(|c| (c, vec![not_executable.clone()])))
        .collect();
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    // This also sets no_new_privs.
    seccompiler::apply_filter(&filter)?;
    Ok(())
}
