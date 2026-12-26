//! A range of network addresses, such as `10.0.0.0/8`.

use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, de};

/// IPv4 ranges are stored as the matching part of IPv6, `::ffff:0:0/96`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subnet {
    pub address: Ipv6Addr,
    pub prefix: u8,
}

impl FromStr for Subnet {
    type Err = anyhow::Error;

    /// Accepts a range or a single address.
    fn from_str(text: &str) -> Result<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let invalid = || format!("{text:?} is not a network such as 10.0.0.0/8");
        let address: IpAddr = address.parse().with_context(invalid)?;
        let (address, bits) = match address {
            IpAddr::V4(v4) => (v4.to_ipv6_mapped(), 32),
            IpAddr::V6(v6) => (v6, 128),
        };
        let prefix = match prefix {
            Some(prefix) => prefix.parse().with_context(invalid)?,
            None => bits,
        };
        ensure!(prefix <= bits, invalid());
        let prefix = 128 - bits + prefix;
        // Most likely a mistake: 10.1.0.0/8 covers much more than 10.1.
        let rest = u128::MAX.checked_shr(prefix.into()).unwrap_or(0);
        ensure!(
            address.to_bits() & rest == 0,
            "{text:?} has a longer address than its prefix covers"
        );
        Ok(Self { address, prefix })
    }
}

impl<'de> Deserialize<'de> for Subnet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_are_parsed() {
        for (text, address, prefix) in [
            ("10.0.0.0/8", "::ffff:10.0.0.0", 104),
            ("192.0.2.7", "::ffff:192.0.2.7", 128),
            ("0.0.0.0/0", "::ffff:0.0.0.0", 96),
            ("2001:db8::/32", "2001:db8::", 32),
            ("::1", "::1", 128),
            ("::/0", "::", 0),
        ] {
            let subnet: Subnet = text.parse().unwrap();
            assert_eq!(subnet.address, address.parse::<Ipv6Addr>().unwrap());
            assert_eq!(subnet.prefix, prefix, "{text}");
        }
    }

    #[test]
    fn mistakes_are_rejected() {
        for text in [
            "",
            "10.0.0/8",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.1.0.0/8",
            "::1/64",
            "::/129",
            "example.com",
        ] {
            assert!(text.parse::<Subnet>().is_err(), "{text}");
        }
    }
}
