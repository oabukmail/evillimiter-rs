// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only

use pnet::util::MacAddr;

/// Broadcast MAC address (ff:ff:ff:ff:ff:ff).
pub const BROADCAST: MacAddr = MacAddr(0xff, 0xff, 0xff, 0xff, 0xff, 0xff);

/// External binaries invoked via `std::process::Command`. Resolved through PATH.
pub const BIN_TC: &str = "tc";
pub const BIN_NFT: &str = "nft";
pub const BIN_SYSCTL: &str = "sysctl";

/// sysctl key controlling IPv4 forwarding.
pub const IP_FORWARD_LOC: &str = "net.ipv4.ip_forward";

pub const VERSION: &str = "3.1.0";
pub const DESCRIPTION: &str =
    "Monitors, analyzes and limits the bandwidth of devices on the local network (Rust port).";
