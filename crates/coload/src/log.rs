//! The event log: one JSON object per line.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use coloa_common::label::Level;
use coloa_scan::Hit;
use serde::Serialize;

const MAX_SIZE: u64 = 10 * 1024 * 1024;
/// Older files are kept as `events.jsonl.1` (newest) to `events.jsonl.4`.
const OLD_FILES: u32 = 4;

#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event<'a> {
    /// A program opened a file for reading.
    Open(Access),
    /// A program tried to take control of an allowed program.
    Ptrace(Access),
    /// An allowed program tried to load code that is not from root.
    LoadCode(Access),
    /// A program that has read a labelled file tried to write to a USB disk.
    /// `level` is the highest level it has read.
    UsbWrite(Access),
    /// The same, for a file on a network filesystem.
    NetworkWrite(Access),
    /// The same, for a network connection.
    Network(Connection),
    /// A scan gave a file a new level.
    Label {
        level: Level,
        path: &'a Path,
        rules: &'a [Hit],
    },
    ScanSkipped {
        path: &'a Path,
        reason: &'a str,
    },
    /// The label is not valid, so the file counts as secret.
    BadLabel {
        path: &'a Path,
        reason: &'a str,
    },
}

#[derive(Debug, Serialize)]
pub struct Access {
    pub action: &'static str,
    pub level: Level,
    pub path: String,
    pub uid: u32,
    pub pid: u32,
    pub exe: String,
}

#[derive(Debug, Serialize)]
pub struct Connection {
    pub action: &'static str,
    pub level: Level,
    /// Address and port, or what is known about it.
    pub to: String,
    pub uid: u32,
    pub pid: u32,
    pub exe: String,
}

#[derive(Serialize)]
struct Entry<'a> {
    time: String,
    #[serde(flatten)]
    event: &'a Event<'a>,
}

pub struct Log {
    path: PathBuf,
    file: File,
    size: u64,
}

impl Log {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { path, file, size })
    }

    /// A full disk must not stop the daemon, so errors only go to the journal.
    pub fn write(&mut self, event: &Event) {
        if let Err(error) = self.try_write(event) {
            eprintln!("cannot write to {}: {error}", self.path.display());
        }
    }

    fn try_write(&mut self, event: &Event) -> io::Result<()> {
        if self.size >= MAX_SIZE {
            self.rotate()?;
        }
        let time = humantime::format_rfc3339_seconds(SystemTime::now()).to_string();
        let mut line = serde_json::to_vec(&Entry { time, event })?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.size += line.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        let old = |n: u32| format!("{}.{n}", self.path.display());
        for n in (1..OLD_FILES).rev() {
            match fs::rename(old(n), old(n + 1)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        fs::rename(&self.path, old(1))?;
        *self = Self::open(self.path.clone())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_look_like_the_spec() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let mut log = Log::open(path.clone()).unwrap();
        log.write(&Event::Open(Access {
            action: "block",
            level: Level::Secret,
            path: "/home/user/key.pem".into(),
            uid: 1000,
            pid: 4321,
            exe: "/usr/bin/cp".into(),
        }));
        let line = fs::read_to_string(&path).unwrap();
        let (time, rest) = line.split_once("Z\",").unwrap();
        assert!(time.starts_with("{\"time\":\"20"), "{line}");
        assert_eq!(
            rest,
            "\"event\":\"open\",\"action\":\"block\",\"level\":\"secret\",\
             \"path\":\"/home/user/key.pem\",\"uid\":1000,\"pid\":4321,\
             \"exe\":\"/usr/bin/cp\"}\n"
        );
    }

    #[test]
    fn old_files_are_rotated_and_limited() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::open(dir.path().join("log")).unwrap();
        for n in 0..8 {
            let reason = n.to_string();
            log.write(&Event::ScanSkipped {
                path: Path::new("/a"),
                reason: &reason,
            });
            log.size = MAX_SIZE; // Pretend that it is full.
        }
        let last = |name: &str| {
            let text = fs::read_to_string(dir.path().join(name)).unwrap();
            assert_eq!(text.lines().count(), 1);
            text.chars().rev().nth(3).unwrap()
        };
        assert_eq!(last("log"), '7');
        assert_eq!(last("log.1"), '6');
        assert_eq!(last("log.4"), '3');
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 5);
    }
}
