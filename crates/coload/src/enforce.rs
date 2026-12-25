//! Loads the eBPF programs and keeps their settings up to date.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use anyhow::{Context, Result, ensure};
use coloa_common::config::{Action, Config, Mode};
use coloa_common::label::Level;
use libbpf_rs::skel::{OpenSkel, SkelBuilder};
use libbpf_rs::{Link, MapCore, MapFlags, RingBuffer, RingBufferBuilder};
use rustix::process::{PidfdFlags, getpid, pidfd_open};

use crate::disks;
use crate::log::{Access, Event};

#[allow(clippy::all, dead_code, unused_imports, unsafe_op_in_unsafe_fn)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/coloa.skel.rs"));
}

/// Pinned here, the programs keep running if the daemon crashes.
const PIN_DIR: &str = "/sys/fs/bpf/coloa";

const INTERPRETERS: [&str; 14] = [
    "bash", "busybox", "dash", "env", "fish", "java", "ksh", "lua", "node", "perl", "php",
    "python", "ruby", "zsh",
];

pub struct Enforcer {
    skel: skel::ColoaSkel<'static>,
    ring: RingBuffer<'static>,
    /// Filled by the callback of `ring`.
    events: Rc<RefCell<Vec<Vec<u8>>>>,
    programs: Vec<Program>,
    /// What the kernel has been told.
    internal_disks: HashSet<u64>,
}

/// One entry of `allowed_programs`.
struct Program {
    path: PathBuf,
    /// Open while the program is allowed, so that the kernel keeps its entry.
    file: Option<File>,
    /// The last problem, to report it only once.
    problem: Option<String>,
}

pub struct Counters {
    pub blocked: u64,
    pub would_block: u64,
    pub lost_events: u64,
}

impl Enforcer {
    /// Loads the programs. They do nothing until [`Enforcer::attach`].
    pub fn load() -> Result<Self> {
        // The daemon loads them once and keeps them until it exits.
        let object = Box::leak(Box::new(MaybeUninit::uninit()));
        let skel = skel::ColoaSkelBuilder::default()
            .open(object)?
            .load()
            .context("cannot load the eBPF programs; run \"coloa check\"")?;

        let events = Rc::new(RefCell::new(Vec::new()));
        let sink = events.clone();
        let mut ring = RingBufferBuilder::new();
        ring.add(&skel.maps.events, move |data| {
            sink.borrow_mut().push(data.to_vec());
            0
        })?;
        let ring = ring.build()?;

        let this = pidfd_open(getpid(), PidfdFlags::empty())?;
        skel.maps
            .exempt
            .update(&this.as_raw_fd().to_ne_bytes(), &[1], MapFlags::ANY)
            .context("cannot exempt the daemon")?;
        Ok(Self {
            skel,
            ring,
            events,
            programs: Vec::new(),
            internal_disks: HashSet::new(),
        })
    }

    /// Starts enforcement, taking over from the programs of a crashed daemon
    /// without a gap.
    pub fn attach(&self) -> Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(PIN_DIR)
            .with_context(|| format!("cannot create {PIN_DIR}"))?;
        let progs = &self.skel.progs;
        for (name, link) in [
            // First everything that spreads marks, then what creates them.
            ("fork", progs.coloa_fork.attach()),
            ("exec", progs.coloa_exec.attach()),
            ("pipe_read", progs.coloa_pipe_read.attach()),
            ("pipe_free", progs.coloa_pipe_free.attach()),
            ("fill_pipe", progs.coloa_fill_pipe.attach()),
            ("splice", progs.coloa_splice.attach()),
            ("splice_done", progs.coloa_splice_done.attach()),
            ("tee", progs.coloa_tee.attach()),
            ("tee_done", progs.coloa_tee_done.attach()),
            ("file_permission", progs.coloa_file_permission.attach()),
            ("ptrace", progs.coloa_ptrace.attach()),
            ("mmap", progs.coloa_mmap.attach()),
            ("file_open", progs.coloa_file_open.attach()),
        ] {
            let link: Result<Link, _> = link;
            let mut link = link.with_context(|| format!("cannot attach {name}"))?;
            let new = Path::new(PIN_DIR).join(format!("{name}_new"));
            if new.exists() {
                fs::remove_file(&new)?;
            }
            link.pin(&new)
                .with_context(|| format!("cannot pin {name}"))?;
            // This also removes the old program, if there is one.
            fs::rename(&new, Path::new(PIN_DIR).join(name))?;
        }
        Ok(())
    }

    /// Stops enforcement when the daemon exits.
    pub fn detach(self) -> io::Result<()> {
        fs::remove_dir_all(PIN_DIR)
    }

    pub fn set_policy(&mut self, config: &Config) -> Result<()> {
        // The order and values must match `struct policy` in the eBPF code.
        let (policy, usb) = (&config.policy, &config.usb);
        let actions = [
            policy.public,
            policy.internal,
            policy.confidential,
            policy.secret,
            Action::Allow,
            usb.internal,
            usb.confidential,
            usb.secret,
        ];
        let mut value = vec![u8::from(config.mode == Mode::Enforce)];
        value.extend(actions.map(|action| match action {
            Action::Allow => 0,
            Action::Audit => 1,
            Action::Block => 2,
        }));

        // Allow new programs before the policy can become stricter.
        let old = std::mem::take(&mut self.programs);
        for path in &policy.allowed_programs {
            self.programs.push(Program {
                path: path.clone(),
                file: None,
                problem: None,
            });
        }
        for file in old.into_iter().filter_map(|program| program.file) {
            self.disallow(&file);
        }
        self.refresh_programs();
        self.skel
            .maps
            .policy
            .update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)?;
        Ok(())
    }

    /// Finds the allowed programs again. An upgrade replaces their files.
    pub fn refresh_programs(&mut self) {
        let mut programs = std::mem::take(&mut self.programs);
        for program in &mut programs {
            let new = open_program(&program.path);
            let identity = |file: &File| file.metadata().ok().map(|m| (m.dev(), m.ino()));
            if let (Some(old), Ok(new)) = (&program.file, &new)
                && identity(old) == identity(new)
            {
                continue;
            }
            if let Some(old) = program.file.take() {
                self.disallow(&old);
            }
            match new.and_then(|file| self.allow(&file).map(|()| file)) {
                Ok(file) => {
                    program.file = Some(file);
                    program.problem = None;
                    eprintln!("allowed program: {}", program.path.display());
                    if is_interpreter(&program.path) {
                        eprintln!(
                            "warning: {} runs scripts, so any user can use it to read blocked files",
                            program.path.display()
                        );
                    }
                }
                Err(error) => {
                    let problem = format!("{error:#}");
                    if program.problem.as_ref() != Some(&problem) {
                        eprintln!("ignoring an entry of allowed_programs: {problem}");
                        program.problem = Some(problem);
                    }
                }
            }
        }
        self.programs = programs;
    }

    /// Tells the kernel which disks are not on USB. Must be called often: until
    /// then, a new disk counts as USB.
    pub fn refresh_disks(&mut self) -> Result<()> {
        let disks = disks::internal_disks(Path::new("/sys")).context("cannot list the disks")?;
        let map = &self.skel.maps.internal_disks;
        for disk in self.internal_disks.difference(&disks) {
            map.delete(&disk.to_ne_bytes())?;
        }
        for disk in disks.difference(&self.internal_disks) {
            map.update(&disk.to_ne_bytes(), &[1], MapFlags::ANY)?;
        }
        self.internal_disks = disks;
        Ok(())
    }

    fn allow(&self, file: &File) -> Result<()> {
        let key = file.as_raw_fd().to_ne_bytes();
        let map = &self.skel.maps.allowed_programs;
        Ok(map.update(&key, &[1], MapFlags::ANY)?)
    }

    fn disallow(&self, file: &File) {
        let key = file.as_raw_fd().to_ne_bytes();
        // It fails if the same program is listed twice and is already removed.
        let _ = self.skel.maps.allowed_programs.delete(&key);
    }

    /// Becomes readable when there are events.
    pub fn events_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: the ring buffer owns the descriptor and outlives the result.
        unsafe { BorrowedFd::borrow_raw(self.ring.epoll_fd()) }
    }

    pub fn events(&self) -> Result<Vec<Event<'static>>> {
        self.ring.consume()?;
        let events = self.events.take();
        Ok(events.iter().filter_map(|data| parse_event(data)).collect())
    }

    pub fn counters(&self) -> Result<Counters> {
        let get = |index: u32| -> Result<u64> {
            let map = &self.skel.maps.counters;
            let value = map.lookup(&index.to_ne_bytes(), MapFlags::ANY)?;
            let value = value.context("missing counter")?;
            Ok(u64::from_ne_bytes(value.as_slice().try_into()?))
        };
        Ok(Counters {
            blocked: get(0)?,
            would_block: get(1)?,
            lost_events: get(2)?,
        })
    }
}

/// Decodes `struct event` of the eBPF code.
fn parse_event(data: &[u8]) -> Option<Event<'static>> {
    const PATH_MAX: usize = 4096;
    let (header, strings) = data.split_at_checked(16)?;
    let text = |bytes: &[u8]| {
        let end = bytes.iter().position(|&byte| byte == 0);
        String::from_utf8_lossy(&bytes[..end.unwrap_or(bytes.len())]).into_owned()
    };
    let number = |at: usize| Some(u32::from_ne_bytes(header[at..at + 4].try_into().ok()?));
    let mut access = Access {
        pid: number(0)?,
        uid: number(4)?,
        level: match header[13] {
            0 => Level::Public,
            1 => Level::Internal,
            2 => Level::Confidential,
            _ => Level::Secret,
        },
        action: match header[14] {
            1 => "audit",
            2 => "block",
            _ => "would_block",
        },
        path: text(strings.get(..PATH_MAX)?),
        exe: text(strings.get(PATH_MAX..2 * PATH_MAX)?),
    };
    Some(match header[12] {
        0 => Event::Open(access),
        1 => {
            access.path = program_of(number(8)?);
            access.exe = program_of(access.pid);
            Event::Ptrace(access)
        }
        2 => Event::LoadCode(access),
        _ => Event::UsbWrite(access),
    })
}

/// Path of the program a process runs, or nothing if it has already exited.
fn program_of(pid: u32) -> String {
    let path = fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
    path.to_string_lossy().into_owned()
}

fn open_program(path: &Path) -> Result<File> {
    let real = path
        .canonicalize()
        .with_context(|| format!("cannot find {}", path.display()))?;
    check_root_owned(&real)?;
    let file = File::open(&real)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        "{} is not a program",
        real.display()
    );
    Ok(file)
}

/// Fails if anyone but root could replace or change this file. The path must
/// not contain symlinks.
pub fn check_root_owned(path: &Path) -> Result<()> {
    for part in path.ancestors() {
        let meta = fs::symlink_metadata(part)
            .with_context(|| format!("cannot check {}", part.display()))?;
        ensure!(meta.uid() == 0, "{} is not owned by root", part.display());
        ensure!(
            meta.permissions().mode() & 0o022 == 0,
            "{} can be changed by other users",
            part.display()
        );
    }
    Ok(())
}

fn is_interpreter(path: &Path) -> bool {
    let real = path.canonicalize();
    let name = real.as_deref().unwrap_or(path).file_name();
    let name = name.unwrap_or_default().to_string_lossy();
    // Versioned names such as python3.14 and lua5.4.
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    name == "sh" || INTERPRETERS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_decoded() {
        let mut data = vec![0; 16 + 2 * 4096];
        data[0..4].copy_from_slice(&42u32.to_ne_bytes());
        data[4..8].copy_from_slice(&1000u32.to_ne_bytes());
        data[12..15].copy_from_slice(&[0, 3, 2]);
        data[16..20].copy_from_slice(b"/a\0x");
        data[16 + 4096..][..4].copy_from_slice(b"/cat");
        let Some(Event::Open(access)) = parse_event(&data) else {
            panic!();
        };
        assert_eq!((access.pid, access.uid), (42, 1000));
        assert_eq!((access.level, access.action), (Level::Secret, "block"));
        assert_eq!((&*access.path, &*access.exe), ("/a", "/cat"));
        assert!(parse_event(&data[..data.len() - 1]).is_none());

        let this = std::process::id();
        data[8..12].copy_from_slice(&this.to_ne_bytes());
        data[12] = 1;
        let Some(Event::Ptrace(access)) = parse_event(&data) else {
            panic!();
        };
        assert_eq!(access.path, program_of(this));
        assert_ne!(access.path, "");
        assert!(parse_event(&[]).is_none());
    }

    #[test]
    fn interpreters_are_recognized() {
        for name in ["/x/sh", "/x/python3.14", "/x/lua5.4", "/x/perl"] {
            assert!(is_interpreter(Path::new(name)), "{name}");
        }
        assert!(!is_interpreter(Path::new("/x/soffice.bin")));
        assert!(!is_interpreter(Path::new("/x/shred")));
    }

    #[test]
    fn only_files_of_root_are_trusted() {
        assert!(check_root_owned(Path::new("/etc/passwd")).is_ok());
        assert!(check_root_owned(Path::new("/nonexistent")).is_err());
        // Owned by root, but /tmp can be changed by everyone.
        assert!(check_root_owned(Path::new("/tmp")).is_err());
        assert!(open_program(Path::new("/etc/passwd")).is_err());
        assert!(open_program(Path::new("/usr/bin")).is_err());
        assert!(open_program(Path::new("/usr/bin/env")).is_ok());
    }
}
