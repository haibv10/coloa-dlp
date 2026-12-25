//! `coloa events`: prints the event log, oldest first.

use std::fs::File;
use std::io::{self, BufRead, BufReader, ErrorKind, Write};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use anyhow::{Result, bail};
use coloa_common::LOG_PATH;

pub fn run(since: Option<Duration>) -> Result<ExitCode> {
    // Times in the log all have the same format, so they sort as text.
    let start = since
        .and_then(|since| SystemTime::now().checked_sub(since))
        .map(|start| humantime::format_rfc3339_seconds(start).to_string());
    let old_files = (1..=4).rev().map(|n| format!("{LOG_PATH}.{n}"));
    let mut out = io::stdout().lock();
    for path in old_files.chain([LOG_PATH.to_owned()]) {
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                bail!("only root can read the event log")
            }
            Err(error) => return Err(error.into()),
        };
        print(BufReader::new(file), start.as_deref(), &mut out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn print(log: impl BufRead, start: Option<&str>, out: &mut impl Write) -> io::Result<()> {
    for line in log.split(b'\n') {
        let line = line?;
        if let Some(start) = start {
            let time = line.strip_prefix(b"{\"time\":\"").unwrap_or_default();
            if time.get(..start.len()) < Some(start.as_bytes()) {
                continue;
            }
        }
        out.write_all(&line)?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_leaves_out_older_events() {
        let log = "{\"time\":\"2026-01-01T09:59:59Z\",\"a\":1}\n\
                   {\"time\":\"2026-01-01T10:00:00Z\",\"a\":2}\n\
                   broken\n\
                   {\"time\":\"2026-01-02T00:00:00Z\",\"a\":3}\n";
        let filter = |start| {
            let mut out = Vec::new();
            print(log.as_bytes(), start, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(filter(None), log);
        let recent = filter(Some("2026-01-01T10:00:00Z"));
        assert_eq!(recent.lines().count(), 2);
        assert!(recent.contains("\"a\":2") && recent.contains("\"a\":3"));
    }
}
