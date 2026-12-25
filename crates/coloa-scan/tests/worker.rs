//! Runs the real worker and talks to it the way the daemon does.

use std::fs::{self, File};
use std::io::{Seek, Write};
use std::os::fd::OwnedFd;
use std::process::{Child, Command};

use coloa_common::label::Level;
use coloa_scan::{Outcome, protocol};

struct Worker {
    child: Child,
    socket: OwnedFd,
}

impl Worker {
    fn start() -> Self {
        let (socket, theirs) = protocol::socket_pair().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_coloa-worker"))
            .stdin(theirs)
            .spawn()
            .unwrap();
        let rule =
            "scan.paths = ['/home']\n[[rule]]\nname = 'word'\nregex = 'xyz'\nlevel = 'internal'";
        let config = coloa_common::config::Config::parse(rule).unwrap();
        protocol::send_rules(&socket, &config.rules).unwrap();
        Self { child, socket }
    }

    fn scan(&self, data: &[u8]) -> Outcome {
        let mut file: File = tempfile::tempfile().unwrap();
        file.write_all(data).unwrap();
        file.rewind().unwrap();
        protocol::send_file(&self.socket, &file).unwrap();
        protocol::receive_outcome(&self.socket)
            .unwrap()
            .expect("the worker died")
    }
}

#[test]
fn scans_many_files_inside_the_sandbox() {
    let mut worker = Worker::start();
    let level = |outcome| match outcome {
        Outcome::Report(report) => report.level,
        other => panic!("{other:?}"),
    };
    assert_eq!(level(worker.scan(b"hello")), Level::Public);
    assert_eq!(level(worker.scan(b"xyz")), Level::Internal);
    assert_eq!(level(worker.scan(b"4111111111111111")), Level::Confidential);
    assert_eq!(worker.scan(b"\0\0"), Outcome::Unsupported);
    assert!(matches!(worker.scan(b"PK\x03\x04"), Outcome::Skipped(_)));
    // The largest file allowed fits in the memory limit.
    let large = "ố 0123 ".repeat(64 * 1024 * 1024 / 9);
    assert_eq!(level(worker.scan(large.as_bytes())), Level::Public);

    let status = fs::read_to_string(format!("/proc/{}/status", worker.child.id())).unwrap();
    assert!(status.contains("Seccomp:\t2"), "{status}");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");

    // It exits on its own when the daemon goes away.
    drop(worker.socket);
    assert!(worker.child.wait().unwrap().success());
}
