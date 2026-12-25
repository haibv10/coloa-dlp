//! Reports files that were written or moved, using fanotify.

use std::collections::{HashSet, VecDeque};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use coloa_common::file::Target;

/// Above this, events stay in the kernel's queue. When that is full too, the
/// kernel reports an overflow and everything is scanned again.
const MAX_PENDING: usize = 65536;

const EXT4: i64 = 0xef53;
const XFS: i64 = 0x5846_5342;
const BTRFS: i64 = 0x9123_683e;

type FsId = [u8; 8];

pub struct Watcher {
    fanotify: File,
    /// One directory on each watched filesystem, needed to open files on it.
    filesystems: Vec<(FsId, File)>,
    pending: VecDeque<Handle>,
    /// The same files as in `pending`, to leave out repeated events.
    known: HashSet<Handle>,
}

/// The kernel's permanent name for a file, which survives renaming.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Handle {
    fsid: FsId,
    /// A `struct file_handle`, in 32-bit units because of its alignment.
    data: Vec<u32>,
}

impl Watcher {
    pub fn new() -> Result<Self> {
        // SAFETY: no pointers are involved.
        let fd = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF
                    | libc::FAN_CLOEXEC
                    | libc::FAN_NONBLOCK
                    | libc::FAN_REPORT_DFID_NAME_TARGET,
                libc::O_RDONLY as u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("fanotify_init");
        }
        Ok(Self {
            // SAFETY: the descriptor is new and nothing else owns it.
            fanotify: unsafe { File::from_raw_fd(fd) },
            filesystems: Vec::new(),
            pending: VecDeque::new(),
            known: HashSet::new(),
        })
    }

    /// Watches the whole filesystem that holds this directory.
    pub fn watch(&mut self, dir: &Path) -> Result<()> {
        let file = File::open(dir)?;
        // SAFETY: statfs is plain data, and the call fills it in.
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } < 0 {
            return Err(io::Error::last_os_error()).context("statfs");
        }
        #[allow(clippy::unnecessary_cast)] // The type depends on the platform.
        if ![EXT4, XFS, BTRFS].contains(&(stat.f_type as i64)) {
            bail!("unsupported filesystem; use ext4, xfs or btrfs");
        }
        // SAFETY: fsid_t is eight bytes of plain data.
        let fsid: FsId = unsafe { std::mem::transmute(stat.f_fsid) };

        let path = CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: the path is a valid C string.
        let result = unsafe {
            libc::fanotify_mark(
                self.fanotify.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                libc::FAN_CLOSE_WRITE | libc::FAN_MOVED_TO | libc::FAN_ONDIR,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            // Subvolumes have their own IDs, so the kernel cannot tell which
            // files its events are about.
            if error.raw_os_error() == Some(libc::EXDEV) {
                bail!("directories in a btrfs subvolume are not supported");
            }
            return Err(error).context("cannot watch this filesystem");
        }
        if !self.filesystems.iter().any(|(id, _)| *id == fsid) {
            self.filesystems.push((fsid, file));
        }
        Ok(())
    }

    /// Whether [`Watcher::read`] should be called when events are ready.
    pub fn wants_events(&self) -> bool {
        self.pending.len() < MAX_PENDING
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Takes the waiting events from the kernel. Returns true if some were lost.
    pub fn read(&mut self) -> Result<bool> {
        let mut buffer = [0; 64 * 1024];
        let len = match self.fanotify.read(&mut buffer) {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error).context("cannot read file events"),
        };
        let mut lost = false;
        let mut events = &buffer[..len];
        while !events.is_empty() {
            let event = Event::parse(&mut events).context("malformed file event")?;
            lost |= event.mask & libc::FAN_Q_OVERFLOW != 0;
            if let Some(handle) = event.file
                && event.pid != std::process::id()
                && self.known.insert(handle.clone())
            {
                self.pending.push_back(handle);
            }
        }
        Ok(lost)
    }

    /// The next changed file or directory that still exists.
    pub fn next(&mut self) -> Option<Target> {
        while let Some(mut handle) = self.pending.pop_front() {
            self.known.remove(&handle);
            let Some((_, dir)) = self.filesystems.iter().find(|(id, _)| *id == handle.fsid) else {
                continue;
            };
            // SAFETY: the data is a complete file_handle, checked when parsed.
            let fd = unsafe {
                libc::open_by_handle_at(
                    dir.as_raw_fd(),
                    handle.data.as_mut_ptr().cast(),
                    libc::O_PATH | libc::O_CLOEXEC,
                )
            };
            // It fails when the file has been deleted.
            if fd >= 0 {
                // SAFETY: the descriptor is new and nothing else owns it.
                return Some(Target::from_fd(unsafe { OwnedFd::from_raw_fd(fd) }));
            }
        }
        None
    }
}

impl AsFd for Watcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fanotify.as_fd()
    }
}

struct Event {
    mask: u64,
    pid: u32,
    file: Option<Handle>,
}

impl Event {
    /// Takes one event off the front of `input`.
    ///
    /// Layout: `struct fanotify_event_metadata`, then information records.
    fn parse(input: &mut &[u8]) -> Option<Self> {
        let len = u32_at(input, 0)? as usize;
        let metadata_len = usize::from(u16_at(input, 6)?);
        let mask = u64::from_ne_bytes(input.get(8..16)?.try_into().ok()?);
        let pid = u32_at(input, 20)?;
        let mut records = input.get(metadata_len..len)?;
        *input = input.get(len..).filter(|_| len > 0)?;

        let mut file = None;
        while !records.is_empty() {
            let len = usize::from(u16_at(records, 2)?);
            let record = records.get(..len).filter(|_| len > 0)?;
            if record[0] == libc::FAN_EVENT_INFO_TYPE_FID {
                // Header, filesystem ID, then struct file_handle.
                let size = 8 + u32_at(record, 12)? as usize;
                let handle = record.get(12..12 + size)?;
                let mut data = vec![0; size.div_ceil(4)];
                for (unit, bytes) in data.iter_mut().zip(handle.chunks(4)) {
                    let mut unit_bytes = [0; 4];
                    unit_bytes[..bytes.len()].copy_from_slice(bytes);
                    *unit = u32::from_ne_bytes(unit_bytes);
                }
                file = Some(Handle {
                    fsid: record.get(4..12)?.try_into().ok()?,
                    data,
                });
            }
            records = &records[len..];
        }
        Some(Self { mask, pid, file })
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(mask: u64, records: &[u8]) -> Vec<u8> {
        let mut event = Vec::new();
        event.extend((24 + records.len() as u32).to_ne_bytes());
        event.extend([3, 0]);
        event.extend(24u16.to_ne_bytes());
        event.extend(mask.to_ne_bytes());
        event.extend((-1i32).to_ne_bytes());
        event.extend(77u32.to_ne_bytes());
        event.extend(records);
        event
    }

    fn record(kind: u8, handle: &[u8]) -> Vec<u8> {
        let len = (20 + handle.len()).next_multiple_of(4);
        let mut record = vec![kind, 0];
        record.extend((len as u16).to_ne_bytes());
        record.extend([9; 8]);
        record.extend((handle.len() as u32).to_ne_bytes());
        record.extend(1u32.to_ne_bytes());
        record.extend(handle);
        record.resize(len, 0);
        record
    }

    #[test]
    fn parses_events() {
        // The record of the directory (type 2) comes before that of the file.
        let records = [record(2, &[5; 8]), record(1, &[7; 6])].concat();
        let buffer = [
            event(libc::FAN_CLOSE_WRITE, &records),
            event(libc::FAN_Q_OVERFLOW, &[]),
        ]
        .concat();
        let mut input = buffer.as_slice();

        let first = Event::parse(&mut input).unwrap();
        assert_eq!((first.mask, first.pid), (libc::FAN_CLOSE_WRITE, 77));
        let file = first.file.unwrap();
        assert_eq!(file.fsid, [9; 8]);
        let sevens = u32::from_ne_bytes([7; 4]);
        let end = u32::from_ne_bytes([7, 7, 0, 0]);
        assert_eq!(file.data, [6, 1, sevens, end]);

        let second = Event::parse(&mut input).unwrap();
        assert_eq!(second.mask, libc::FAN_Q_OVERFLOW);
        assert!(second.file.is_none());
        assert!(input.is_empty());
    }

    #[test]
    fn malformed_events_are_rejected() {
        let good = event(1, &record(1, &[7; 8]));
        for len in 0..good.len() {
            assert!(Event::parse(&mut &good[..len]).is_none(), "{len}");
        }
        assert!(Event::parse(&mut [0; 64].as_slice()).is_none());
        let mut bad = good;
        bad[24 + 12] = 200; // A handle longer than its record.
        assert!(Event::parse(&mut bad.as_slice()).is_none());
    }
}
