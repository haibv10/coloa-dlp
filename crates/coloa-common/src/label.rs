//! The file label and its on-disk format, stored in the [`XATTR_NAME`] xattr.
//!
//! The eBPF programs read the same bytes, so any change here must be made
//! there too, together with a new [`VERSION`].

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

pub const XATTR_NAME: &str = "security.bpf.coloa";
pub const VERSION: u8 = 1;
pub const LEN: usize = 24;

/// Sensitivity level, from least to most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Level {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Secret = 3,
}

/// Who set the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    Auto = 0,
    Manual = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    pub level: Level,
    pub source: Source,
    /// Identifies the rule set used for the scan.
    pub rules_id: u32,
    /// Modification time of the file when it was scanned.
    pub mtime_ns: u64,
    /// Size of the file when it was scanned.
    pub size: u64,
}

impl Label {
    pub fn to_bytes(&self) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        bytes[0] = VERSION;
        bytes[1] = self.level as u8;
        bytes[2] = self.source as u8;
        bytes[4..8].copy_from_slice(&self.rules_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.mtime_ns.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.size.to_le_bytes());
        bytes
    }

    /// Fails on anything [`Label::to_bytes`] cannot produce. Callers must
    /// treat a file with such a label as [`Level::Secret`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let Ok(bytes) = <&[u8; LEN]>::try_from(bytes) else {
            bail!("label is {} bytes long, expected {LEN}", bytes.len());
        };
        let [version, level, source, reserved, r0, r1, r2, r3, rest @ ..] = *bytes;
        ensure!(version == VERSION, "unknown label version {version}");
        ensure!(
            reserved == 0,
            "reserved label byte is {reserved}, expected 0"
        );
        let [m0, m1, m2, m3, m4, m5, m6, m7, size @ ..] = rest;
        Ok(Self {
            level: match level {
                0 => Level::Public,
                1 => Level::Internal,
                2 => Level::Confidential,
                3 => Level::Secret,
                _ => bail!("unknown label level {level}"),
            },
            source: match source {
                0 => Source::Auto,
                1 => Source::Manual,
                _ => bail!("unknown label source {source}"),
            },
            rules_id: u32::from_le_bytes([r0, r1, r2, r3]),
            mtime_ns: u64::from_le_bytes([m0, m1, m2, m3, m4, m5, m6, m7]),
            size: u64::from_le_bytes(size),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: Label = Label {
        level: Level::Secret,
        source: Source::Manual,
        rules_id: 0x0403_0201,
        mtime_ns: 0x1817_1615_1413_1211,
        size: 0x2827_2625_2423_2221,
    };

    // Written out by hand, so that a layout change cannot go unnoticed.
    const BYTES: [u8; LEN] = [
        1, 3, 1, 0, 0x01, 0x02, 0x03, 0x04, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x21,
        0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    ];

    #[test]
    fn layout_matches_the_spec() {
        assert_eq!(LABEL.to_bytes(), BYTES);
        assert_eq!(Label::from_bytes(&BYTES).unwrap(), LABEL);
    }

    #[test]
    fn every_level_and_source_round_trips() {
        for level in [
            Level::Public,
            Level::Internal,
            Level::Confidential,
            Level::Secret,
        ] {
            for source in [Source::Auto, Source::Manual] {
                let label = Label {
                    level,
                    source,
                    ..LABEL
                };
                assert_eq!(Label::from_bytes(&label.to_bytes()).unwrap(), label);
            }
        }
    }

    #[test]
    fn levels_are_ordered() {
        assert!(Level::Public < Level::Internal);
        assert!(Level::Internal < Level::Confidential);
        assert!(Level::Confidential < Level::Secret);
    }

    #[test]
    fn malformed_labels_are_rejected() {
        assert!(Label::from_bytes(&[]).is_err());
        assert!(Label::from_bytes(&BYTES[..LEN - 1]).is_err());
        assert!(Label::from_bytes(&[BYTES.as_slice(), &[0]].concat()).is_err());
        // Byte index, bad value: version, level, source, reserved.
        for (index, value) in [(0, 0), (0, 2), (1, 4), (2, 2), (3, 1)] {
            let mut bytes = BYTES;
            bytes[index] = value;
            assert!(Label::from_bytes(&bytes).is_err(), "byte {index} = {value}");
        }
    }
}
