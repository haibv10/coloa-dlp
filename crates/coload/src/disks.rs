//! Finds out which disks are connected by USB.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{major, minor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Connection {
    Internal,
    Usb,
    /// Cannot tell, for example because a device is still being set up.
    Unknown,
}

/// Sequence numbers of the disks that are certainly not connected by USB.
pub fn internal_disks(sys: &Path) -> io::Result<HashSet<u64>> {
    let mut disks = HashSet::new();
    for entry in fs::read_dir(sys.join("block"))? {
        let disk = entry?.path();
        if connection(sys, &disk) != Connection::Internal {
            continue;
        }
        // Read last: if the disk was replaced meanwhile, it has a new number,
        // which the next round will judge.
        if let Some(sequence) = read(&disk.join("diskseq")).and_then(|text| text.parse().ok()) {
            disks.insert(sequence);
        }
    }
    Ok(disks)
}

/// `disk` is a directory such as `/sys/block/sda`.
fn connection(sys: &Path, disk: &Path) -> Connection {
    let Ok(real) = disk.canonicalize() else {
        return Connection::Unknown;
    };
    if real.iter().any(|part| is_usb_bus(&part.to_string_lossy())) {
        return Connection::Usb;
    }
    // Encrypted, RAID and loop devices are on USB if anything below them is.
    let name = real.file_name().unwrap_or_default().to_string_lossy();
    let below: Vec<Option<PathBuf>> = if name.starts_with("loop") {
        vec![read(&real.join("loop/backing_file")).and_then(|file| disk_of(sys, Path::new(&file)))]
    } else if name.starts_with("dm-") || name.starts_with("md") {
        match fs::read_dir(real.join("slaves")) {
            Ok(entries) => entries
                .map(|entry| entry.ok().and_then(|entry| whole_disk(&entry.path())))
                .collect(),
            Err(_) => return Connection::Unknown,
        }
    } else {
        return Connection::Internal;
    };
    let below: Vec<_> = below
        .iter()
        .map(|disk| {
            disk.as_deref()
                .map_or(Connection::Unknown, |disk| connection(sys, disk))
        })
        .collect();
    if below.contains(&Connection::Usb) {
        Connection::Usb
    } else if below.is_empty() || below.contains(&Connection::Unknown) {
        Connection::Unknown
    } else {
        Connection::Internal
    }
}

/// Whether this is the name of a USB bus, such as `usb4`.
fn is_usb_bus(name: &str) -> bool {
    name.strip_prefix("usb")
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// The disk that holds a file.
fn disk_of(sys: &Path, file: &Path) -> Option<PathBuf> {
    let device = fs::metadata(file).ok()?.dev();
    let link = format!("dev/block/{}:{}", major(device), minor(device));
    whole_disk(&sys.join(link))
}

/// The disk of a partition, or the disk itself.
fn whole_disk(device: &Path) -> Option<PathBuf> {
    let real = device.canonicalize().ok()?;
    if real.join("partition").exists() {
        real.parent().map(Path::to_owned)
    } else {
        Some(real)
    }
}

fn read(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    Some(text.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A copy of the parts of /sys that matter.
    struct Sys(tempfile::TempDir);

    impl Sys {
        fn new() -> Self {
            let sys = Self(tempfile::tempdir().unwrap());
            fs::create_dir(sys.path().join("block")).unwrap();
            fs::create_dir_all(sys.path().join("dev/block")).unwrap();
            sys
        }

        fn path(&self) -> &Path {
            self.0.path()
        }

        fn disk(&self, device: &str, sequence: u64, below: &[&str]) {
            let dir = self.path().join("devices").join(device);
            fs::create_dir_all(dir.join("slaves")).unwrap();
            fs::write(dir.join("diskseq"), format!("{sequence}\n")).unwrap();
            for name in below {
                let target = self.path().join("devices").join(name);
                let name = target.file_name().unwrap();
                symlink(&target, dir.join("slaves").join(name)).unwrap();
            }
            let name = dir.file_name().unwrap();
            symlink(&dir, self.path().join("block").join(name)).unwrap();
        }

        fn partition(&self, device: &str) {
            let dir = self.path().join("devices").join(device);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("partition"), "1\n").unwrap();
        }

        fn internal(&self) -> Vec<u64> {
            let mut disks: Vec<_> = internal_disks(self.path()).unwrap().into_iter().collect();
            disks.sort();
            disks
        }
    }

    #[test]
    fn usb_disks_are_found_through_the_layers_above_them() {
        let sys = Sys::new();
        sys.disk("pci0/nvme/nvme0n1", 1, &[]);
        sys.partition("pci0/nvme/nvme0n1/nvme0n1p2");
        sys.disk("pci0/usb4/4-1/host2/block/sda", 2, &[]);
        sys.partition("pci0/usb4/4-1/host2/block/sda/sda1");
        sys.disk("virtual/dm-0", 3, &["pci0/nvme/nvme0n1/nvme0n1p2"]);
        sys.disk("virtual/dm-1", 4, &["pci0/usb4/4-1/host2/block/sda/sda1"]);
        sys.disk("virtual/dm-2", 5, &["virtual/dm-1"]);
        sys.disk("virtual/md0", 6, &["virtual/dm-0", "virtual/dm-1"]);
        assert_eq!(sys.internal(), [1, 3]);
    }

    #[test]
    fn devices_that_are_not_set_up_are_not_internal() {
        let sys = Sys::new();
        sys.disk("virtual/dm-0", 1, &[]);
        sys.disk("virtual/loop0", 2, &[]);
        sys.disk("virtual/dm-1", 3, &["virtual/dm-0"]);
        assert_eq!(sys.internal(), [0u64; 0]);
    }

    #[test]
    fn loop_devices_follow_their_file() {
        let sys = Sys::new();
        sys.disk("pci0/usb1/block/sdb", 1, &[]);
        sys.disk("virtual/loop0", 2, &[]);
        let file = sys.path().join("image");
        fs::write(&file, "").unwrap();
        let backing = sys.path().join("devices/virtual/loop0/loop");
        fs::create_dir(&backing).unwrap();
        fs::write(
            backing.join("backing_file"),
            format!("{}\n", file.display()),
        )
        .unwrap();
        // The file is on a device that is not in this /sys.
        assert_eq!(sys.internal(), [0u64; 0]);

        let device = fs::metadata(&file).unwrap().dev();
        let number = format!("{}:{}", major(device), minor(device));
        let link = sys.path().join("dev/block").join(number);
        symlink(sys.path().join("devices/pci0/usb1/block/sdb"), &link).unwrap();
        assert_eq!(sys.internal(), [0u64; 0]);

        sys.disk("pci0/ata1/block/sdc", 3, &[]);
        fs::remove_file(&link).unwrap();
        symlink(sys.path().join("devices/pci0/ata1/block/sdc"), &link).unwrap();
        assert_eq!(sys.internal(), [2, 3]);
    }

    #[test]
    fn only_bus_names_mean_usb() {
        assert!(is_usb_bus("usb4") && is_usb_bus("usb10"));
        assert!(!is_usb_bus("usb") && !is_usb_bus("usbmon1") && !is_usb_bus("my-usb1"));
    }
}
