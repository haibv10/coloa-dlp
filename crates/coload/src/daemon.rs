//! The main loop.
//!
//! Everything runs in one thread. Only the scan itself happens elsewhere, in
//! the worker, so events are still handled while a large file is scanned.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use coloa_common::config::Config;
use coloa_common::file::{LabelState, Target, is_regular, mtime_ns};
use coloa_common::label::{Label, Level, Source};
use coloa_common::status::{self, Status};
use coloa_common::walk::{self, Walk};
use coloa_scan::{Outcome, rules_id};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::Stat;
use rustix::io::Errno;
use sd_notify::NotifyState;

use crate::Signals;
use crate::enforce::Enforcer;
use crate::log::{Event, Log};
use crate::scope::Scope;
use crate::watch::Watcher;
use crate::worker::Worker;

const SCAN_TIMEOUT: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(status::INTERVAL);
/// How many files to look at before checking for events again.
const BATCH: usize = 64;

pub struct Daemon {
    config_path: PathBuf,
    config: Config,
    rules_id: u32,
    scope: Rc<Scope>,
    enforcer: Enforcer,
    watcher: Watcher,
    worker: Worker,
    log: Log,
    /// Directories to go through. New changes are handled before these.
    walks: Vec<Box<dyn Iterator<Item = walk::Entry>>>,
    current: Option<Scan>,
    scanned: u64,
    skipped: u64,
}

/// The file the worker is scanning.
struct Scan {
    target: Target,
    /// From before the scan. If the file changes meanwhile, the label will not
    /// match and the file is scanned again.
    stat: Stat,
    old: Option<Label>,
    deadline: Instant,
}

impl Daemon {
    pub fn start(config_path: PathBuf, config: Config) -> Result<Self> {
        let log = Log::open(coloa_common::LOG_PATH.into()).context("cannot open the event log")?;
        let worker = Worker::start(&config.rules)?;
        let mut watcher = Watcher::new()?;
        let scope = Rc::new(Scope::new(&config.scan, |dir| watcher.watch(dir))?);
        let mut enforcer = Enforcer::load()?;
        enforcer.set_policy(&config)?;
        enforcer.refresh_disks()?;
        enforcer.attach()?;
        let mut daemon = Self {
            config_path,
            rules_id: rules_id(&config.rules),
            config,
            scope,
            enforcer,
            watcher,
            worker,
            log,
            walks: Vec::new(),
            current: None,
            scanned: 0,
            skipped: 0,
        };
        daemon.walk_everything();
        Ok(daemon)
    }

    pub fn run(mut self, mut signals: Signals) -> Result<()> {
        self.write_status()?;
        sd_notify::notify(&[NotifyState::Ready])?;
        eprintln!("started in {:?} mode", self.config.mode);
        let mut tick = Instant::now() + TICK;
        loop {
            let busy = self.start_scans();

            let now = Instant::now();
            let deadline = self.current.as_ref().map_or(tick, |s| tick.min(s.deadline));
            let timeout = if busy {
                Duration::ZERO
            } else {
                deadline.saturating_duration_since(now)
            };
            let [signal, kernel, changes, answer] = self.wait(&signals, timeout)?;

            if signal {
                match signals.next()? {
                    Some(libc::SIGHUP) => self.reload(),
                    Some(_) => break,
                    None => {}
                }
            }
            if kernel {
                self.log_events()?;
            }
            if changes && self.watcher.read()? {
                eprintln!("too many changes at once; scanning everything again");
                self.walk_everything();
            }
            // After a signal, reloading may have ended the scan that this answer
            // was for. If not, the answer is still there next time.
            if answer && !signal {
                let scan = self.current.take();
                let scan = scan.context("the scanner stopped unexpectedly")?;
                let outcome = match self.worker.receive() {
                    Some(outcome) => outcome,
                    None => {
                        self.worker = Worker::start(&self.config.rules)?;
                        Outcome::Skipped("the scanner crashed".into())
                    }
                };
                self.finish(scan, outcome)?;
            }
            let now = Instant::now();
            if let Some(scan) = self.current.take_if(|scan| scan.deadline <= now) {
                let seconds = SCAN_TIMEOUT.as_secs();
                self.worker = Worker::start(&self.config.rules)?;
                self.finish(
                    scan,
                    Outcome::Skipped(format!("took longer than {seconds} seconds")),
                )?;
            }
            if tick <= now {
                self.enforcer.refresh_programs();
                self.enforcer.refresh_disks()?;
                self.write_status()?;
                tick = now + TICK;
            }
        }
        eprintln!("stopping; files are no longer protected");
        self.log_events()?;
        fs::remove_file(coloa_common::STATUS_PATH)?;
        self.enforcer
            .detach()
            .context("cannot remove the eBPF programs")
    }

    /// Waits until something happens. Returns what is ready: a signal, an event
    /// from the eBPF programs, a changed file, an answer from the worker.
    fn wait(&self, signals: &Signals, timeout: Duration) -> Result<[bool; 4]> {
        let when = |wanted| {
            if wanted {
                PollFlags::IN
            } else {
                PollFlags::empty()
            }
        };
        let events = self.enforcer.events_fd();
        let mut fds = [
            PollFd::new(&signals.0, PollFlags::IN),
            PollFd::new(&events, PollFlags::IN),
            PollFd::new(&self.watcher, when(self.watcher.wants_events())),
            PollFd::new(&self.worker, when(self.current.is_some())),
        ];
        match poll(&mut fds, Some(&Timespec::try_from(timeout)?)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error).context("poll"),
        }
        Ok(fds.map(|fd| !fd.revents().is_empty()))
    }

    /// Gives the worker its next file. Returns true if there may be more to do
    /// right away.
    fn start_scans(&mut self) -> bool {
        for _ in 0..BATCH {
            if self.current.is_some() {
                return false;
            }
            let target = if let Some(target) = self.watcher.next() {
                target
            } else if let Some(walk) = self.walks.last_mut() {
                match walk.next() {
                    // It may have been deleted since the directory was read.
                    Some(Ok(path)) => match Target::open(&path) {
                        Ok(target) => target,
                        Err(_) => continue,
                    },
                    Some(Err((path, error))) => {
                        if error.kind() != io::ErrorKind::NotFound {
                            eprintln!("cannot read {}: {error}", path.display());
                        }
                        continue;
                    }
                    None => {
                        self.walks.pop();
                        if self.walks.is_empty() {
                            eprintln!("all files have been checked");
                        }
                        continue;
                    }
                }
            } else {
                return false;
            };
            if let Err(error) = self.consider(target) {
                eprintln!("{error:#}");
            }
        }
        true
    }

    /// Starts a scan if this file needs one.
    fn consider(&mut self, target: Target) -> Result<()> {
        let stat = target.stat()?;
        let path = target.path()?;
        if stat.st_nlink == 0 || !self.scope.contains(&path) {
            return Ok(());
        }
        if !is_regular(&stat) {
            // Directories only come from the watcher, when they are moved.
            if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir() {
                self.walk(path);
            }
            return Ok(());
        }
        let old = match target.label()? {
            LabelState::Missing => None,
            LabelState::Valid(label) => Some(label),
            LabelState::Invalid(reason) => {
                self.log.write(&Event::BadLabel {
                    path: &path,
                    reason: &reason,
                });
                return Ok(());
            }
        };
        if old.is_some_and(|label| !needs_scan(&label, &stat, self.rules_id)) {
            return Ok(());
        }
        let file = target
            .read()
            .with_context(|| format!("cannot open {}", path.display()))?;
        self.worker.send(&file)?;
        self.current = Some(Scan {
            target,
            stat,
            old,
            deadline: Instant::now() + SCAN_TIMEOUT,
        });
        Ok(())
    }

    fn finish(&mut self, scan: Scan, outcome: Outcome) -> Result<()> {
        let path = scan.target.path()?;
        match outcome {
            Outcome::Unsupported => {}
            Outcome::Skipped(reason) => {
                self.skipped += 1;
                self.log.write(&Event::ScanSkipped {
                    path: &path,
                    reason: &reason,
                });
            }
            Outcome::Report(report) => {
                self.scanned += 1;
                let level = new_level(scan.old.as_ref(), report.level);
                let label = Label {
                    level,
                    source: Source::Auto,
                    rules_id: self.rules_id,
                    mtime_ns: mtime_ns(&scan.stat),
                    size: scan.stat.st_size as u64,
                };
                // An administrator may have set a label during the scan.
                let now = match scan.target.label() {
                    Ok(LabelState::Valid(label)) => Some(label),
                    _ => None,
                };
                if now != scan.old {
                    return Ok(());
                }
                if let Err(error) = scan.target.set_label(&label) {
                    eprintln!("cannot label {}: {error}", path.display());
                } else if level != scan.old.map_or(Level::Public, |old| old.level) {
                    self.log.write(&Event::Label {
                        level,
                        path: &path,
                        rules: &report.hits,
                    });
                }
            }
        }
        Ok(())
    }

    fn log_events(&mut self) -> Result<()> {
        for event in self.enforcer.events()? {
            self.log.write(&event);
        }
        Ok(())
    }

    fn walk_everything(&mut self) {
        self.walks.clear();
        for root in self.scope.roots.clone() {
            self.walk(root);
        }
    }

    fn walk(&mut self, dir: PathBuf) {
        let scope = self.scope.clone();
        self.walks.push(Box::new(Walk::new(dir, move |path: &Path| {
            scope.is_excluded(path)
        })));
    }

    /// Applies a changed configuration, or keeps the old one if it is not valid.
    fn reload(&mut self) {
        let result = crate::load_config(&self.config_path).and_then(|config| {
            // Everything that can fail comes before the first change.
            let scope = Scope::new(&config.scan, |dir| self.watcher.watch(dir))?;
            let worker = Worker::start(&config.rules)?;
            self.enforcer.set_policy(&config)?;
            self.scope = Rc::new(scope);
            self.worker = worker;
            self.rules_id = rules_id(&config.rules);
            self.config = config;
            self.current = None;
            self.walk_everything();
            Ok(())
        });
        match result {
            Ok(()) => eprintln!("reloaded, now in {:?} mode", self.config.mode),
            Err(error) => eprintln!("keeping the old configuration: {error:#}"),
        }
    }

    fn write_status(&self) -> Result<()> {
        let counters = self.enforcer.counters()?;
        let status = Status {
            pid: std::process::id(),
            updated: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            mode: self.config.mode,
            scan_paths: self.scope.roots.clone(),
            scanning: self.current.is_some()
                || self.watcher.has_pending()
                || !self.walks.is_empty(),
            scanned: self.scanned,
            skipped: self.skipped,
            blocked: counters.blocked,
            would_block: counters.would_block,
            lost_events: counters.lost_events,
        };
        // Renamed into place, so that nobody reads half of it.
        let new = format!("{}.new", coloa_common::STATUS_PATH);
        fs::write(&new, serde_json::to_vec(&status)?)
            .and_then(|()| fs::rename(&new, coloa_common::STATUS_PATH))
            .context("cannot write the status file")
    }
}

fn needs_scan(label: &Label, stat: &Stat, rules_id: u32) -> bool {
    if label.source == Source::Manual {
        return false;
    }
    let outdated = label.rules_id != rules_id
        || label.mtime_ns != mtime_ns(stat)
        || label.size != stat.st_size as u64;
    // A scan cannot raise the highest level.
    label.rules_id == 0 || (outdated && label.level != Level::Secret)
}

/// A scan can only raise the level, except when `coloa label --auto` asked for a
/// fresh start by setting `rules_id` to 0.
fn new_level(old: Option<&Label>, found: Level) -> Level {
    match old {
        Some(old) if old.rules_id != 0 => found.max(old.level),
        _ => found,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(level: Level, source: Source, rules_id: u32) -> Label {
        let stat = stat();
        Label {
            level,
            source,
            rules_id,
            mtime_ns: mtime_ns(&stat),
            size: stat.st_size as u64,
        }
    }

    /// Of some file that does not change.
    fn stat() -> Stat {
        rustix::fs::stat("/proc/self/exe").unwrap()
    }

    #[test]
    fn only_outdated_automatic_labels_need_a_scan() {
        let fresh = label(Level::Public, Source::Auto, 7);
        assert!(!needs_scan(&fresh, &stat(), 7));
        assert!(needs_scan(&fresh, &stat(), 8));
        let changed = Label { size: 1, ..fresh };
        assert!(needs_scan(&changed, &stat(), 7));
        let changed = Label {
            mtime_ns: 1,
            ..fresh
        };
        assert!(needs_scan(&changed, &stat(), 7));

        assert!(!needs_scan(
            &label(Level::Public, Source::Manual, 8),
            &stat(),
            7
        ));
        assert!(!needs_scan(
            &label(Level::Public, Source::Manual, 0),
            &stat(),
            7
        ));
        assert!(!needs_scan(
            &label(Level::Secret, Source::Auto, 8),
            &stat(),
            7
        ));
        assert!(needs_scan(
            &label(Level::Secret, Source::Auto, 0),
            &stat(),
            7
        ));
    }

    #[test]
    fn scans_only_raise_the_level_unless_reset() {
        let old = label(Level::Confidential, Source::Auto, 7);
        assert_eq!(new_level(Some(&old), Level::Public), Level::Confidential);
        assert_eq!(new_level(Some(&old), Level::Secret), Level::Secret);
        assert_eq!(new_level(None, Level::Internal), Level::Internal);
        let reset = Label { rules_id: 0, ..old };
        assert_eq!(new_level(Some(&reset), Level::Public), Level::Public);
    }
}
