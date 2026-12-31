// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Validation helpers, traffic-control / nftables environment setup, and the
// BitRate / ByteValue formatting types from networking/utils.py.

use crate::console::shell;
use crate::errors::{Error, Result};
use crate::globals::{BIN_NFT, BIN_SYSCTL, BIN_TC, IP_FORWARD_LOC};
use pnet::datalink;

/// Whether a network interface with the given name exists.
pub fn exists_interface(interface: &str) -> bool {
    datalink::interfaces().iter().any(|i| i.name == interface)
}

/// Delete the `eng` nftables table and the root qdisc for `interface`.
pub fn flush_network_settings(interface: &str) {
    shell::execute_suppressed(&[BIN_NFT, "delete", "table", "inet", "eng"]);
    shell::execute_suppressed(&[BIN_TC, "qdisc", "del", "dev", interface, "root"]);
}

/// Loose dotted-quad check, matching the project's permissive regex.
pub fn validate_ip_address(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

/// `aa:bb:cc:dd:ee:ff` style MAC check.
pub fn validate_mac_address(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    parts
        .iter()
        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Create the root HTB qdisc and the nftables `eng` table with the three
/// hook chains. Returns true only if every step succeeded.
pub fn network_settings(interface: &str) -> bool {
    shell::execute_suppressed(&[
        BIN_TC, "qdisc", "add", "dev", interface, "root", "handle", "1:0", "htb",
    ]) == 0
        && shell::execute_suppressed(&[BIN_NFT, "add", "table", "inet", "eng"]) == 0
        && shell::execute_suppressed(&[
            BIN_NFT,
            "add",
            "chain",
            "inet",
            "eng",
            "FORWARD",
            "{ type filter hook forward priority filter; policy accept; }",
        ]) == 0
        && shell::execute_suppressed(&[
            BIN_NFT,
            "add",
            "chain",
            "inet",
            "eng",
            "POSTROUTING",
            "{ type filter hook postrouting priority mangle; policy accept; }",
        ]) == 0
        && shell::execute_suppressed(&[
            BIN_NFT,
            "add",
            "chain",
            "inet",
            "eng",
            "PREROUTING",
            "{ type filter hook prerouting priority mangle; policy accept; }",
        ]) == 0
}

/// Enable IPv4 forwarding via sysctl.
pub fn enable_ip_forwarding() -> bool {
    shell::execute_suppressed(&[BIN_SYSCTL, "-w", &format!("{IP_FORWARD_LOC}=1")]) == 0
}

/// Convert a byte count to a bit count.
pub fn byte_to_bit(v: u64) -> u64 {
    v * 8
}

/// A bitrate, formatted like `tc` expects (`bit`, `kbit`, `mbit`, `gbit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitRate {
    pub rate: u64,
}

impl BitRate {
    pub fn new(rate: u64) -> BitRate {
        BitRate { rate }
    }

    /// Multiply the rate by a scalar (used for the HTB burst = rate * 1.1).
    pub fn scale(&self, factor: f64) -> BitRate {
        BitRate::new((self.rate as f64 * factor) as u64)
    }

    /// Parse a string such as `100kbit`, `1gbit`, `512bit`.
    pub fn from_rate_string(rate_string: &str) -> Result<BitRate> {
        Ok(BitRate::new(Self::bit_value(rate_string)?))
    }

    fn bit_value(rate_string: &str) -> Result<u64> {
        let mut number: u64 = 0;
        let mut offset = 0usize;
        for c in rate_string.chars() {
            if c.is_ascii_digit() {
                number = number * 10 + c.to_digit(10).unwrap() as u64;
                offset += c.len_utf8();
            } else {
                break;
            }
        }
        let unit = rate_string[offset..].to_lowercase();
        match unit.as_str() {
            "bit" => Ok(number),
            "kbit" => Ok(number * 1000),
            "mbit" => Ok(number * 1000u64.pow(2)),
            "gbit" => Ok(number * 1000u64.pow(3)),
            _ => Err(Error::Bit("Invalid bitrate".into())),
        }
    }
}

impl std::fmt::Display for BitRate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut counter = 0;
        let mut r = self.rate as f64;
        loop {
            if r >= 1000.0 {
                r /= 1000.0;
                counter += 1;
                if counter > 3 {
                    // Mirror BitError by falling back to gbit representation.
                    return write!(f, "{}gbit", r as u64);
                }
            } else {
                let unit = match counter {
                    0 => "bit",
                    1 => "kbit",
                    2 => "mbit",
                    _ => "gbit",
                };
                return write!(f, "{}{}", r as u64, unit);
            }
        }
    }
}

/// A byte count, formatted as `b`, `kb`, `mb`, `gb`, `tb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteValue {
    pub value: u64,
}

impl ByteValue {
    pub fn new(value: u64) -> ByteValue {
        ByteValue { value }
    }
}

impl std::ops::Add for ByteValue {
    type Output = ByteValue;
    fn add(self, other: ByteValue) -> ByteValue {
        ByteValue::new(self.value + other.value)
    }
}

impl std::ops::Sub for ByteValue {
    type Output = ByteValue;
    fn sub(self, other: ByteValue) -> ByteValue {
        ByteValue::new(self.value.saturating_sub(other.value))
    }
}

impl std::fmt::Display for ByteValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut counter = 0;
        let mut v = self.value as f64;
        loop {
            if v >= 1024.0 {
                v /= 1024.0;
                counter += 1;
                if counter > 4 {
                    return write!(f, "{}tb", v as u64);
                }
            } else {
                let unit = match counter {
                    0 => "b",
                    1 => "kb",
                    2 => "mb",
                    3 => "gb",
                    _ => "tb",
                };
                return write!(f, "{}{}", v as u64, unit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitrate_parse_roundtrip() {
        assert_eq!(BitRate::from_rate_string("100kbit").unwrap().rate, 100_000);
        assert_eq!(BitRate::from_rate_string("1gbit").unwrap().rate, 1_000_000_000);
        assert_eq!(BitRate::from_rate_string("512bit").unwrap().rate, 512);
        assert_eq!(BitRate::from_rate_string("2mbit").unwrap().rate, 2_000_000);
        assert!(BitRate::from_rate_string("5kb").is_err());
        assert!(BitRate::from_rate_string("abc").is_err());
    }

    #[test]
    fn bitrate_display() {
        assert_eq!(BitRate::new(100_000).to_string(), "100kbit");
        assert_eq!(BitRate::new(999).to_string(), "999bit");
        assert_eq!(BitRate::new(1_000_000).to_string(), "1mbit");
        assert_eq!(BitRate::new(1_500_000_000).to_string(), "1gbit");
    }

    #[test]
    fn bitrate_burst_scale() {
        // burst = rate * 1.1 (matches the Python limiter)
        assert_eq!(BitRate::new(100_000).scale(1.1).rate, 110_000);
    }

    #[test]
    fn bytevalue_display() {
        assert_eq!(ByteValue::new(0).to_string(), "0b");
        assert_eq!(ByteValue::new(1024).to_string(), "1kb");
        assert_eq!(ByteValue::new(1024 * 1024).to_string(), "1mb");
        assert_eq!(ByteValue::new(5 * 1024 * 1024 * 1024).to_string(), "5gb");
    }

    #[test]
    fn ip_validation() {
        assert!(validate_ip_address("192.168.1.1"));
        assert!(validate_ip_address("10.0.0.254"));
        assert!(!validate_ip_address("192.168.1"));
        assert!(!validate_ip_address("192.168.1.1.1"));
        assert!(!validate_ip_address("hello"));
        assert!(!validate_ip_address("1234.1.1.1"));
    }

    #[test]
    fn mac_validation() {
        assert!(validate_mac_address("1c:fc:bc:2d:a6:37"));
        assert!(validate_mac_address("AA:BB:CC:DD:EE:FF"));
        assert!(!validate_mac_address("1c:fc:bc:2d:a6"));
        assert!(!validate_mac_address("1cfcbc2da637"));
        assert!(!validate_mac_address("zz:fc:bc:2d:a6:37"));
    }

    #[test]
    fn byte_to_bit_conv() {
        assert_eq!(byte_to_bit(10), 80);
    }
}
