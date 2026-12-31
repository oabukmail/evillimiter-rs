// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Environment and network resolution: privilege/OS checks, default
// interface/gateway/netmask discovery, ARP MAC resolution, and tc/nftables
// setup and teardown. Replaces lib/envnet.py.

use crate::console::io;
use crate::console::shell;
use crate::errors::{Error, Result};
use crate::globals::{BIN_NFT, BIN_SYSCTL, BIN_TC, BROADCAST, IP_FORWARD_LOC};
use crate::net::arp;
use crate::net::scan::format_mac;
use crate::net::utils;
use pnet::packet::arp::ArpOperations;
use pnet::util::MacAddr;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Resolved startup parameters (mirrors `InitialArguments`).
#[derive(Debug, Clone)]
pub struct InitialArguments {
    pub interface: String,
    pub gateway_ip: String,
    pub gateway_mac: String,
    pub netmask: String,
}

/// Raw, possibly-unset CLI arguments.
#[derive(Debug, Clone, Default)]
pub struct RawArgs {
    pub interface: Option<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub netmask: Option<String>,
}

/// Verify the program runs as root under Linux.
pub fn check_env() -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Err(Error::UnsupportedSystem(
            "This program only supports Linux systems.".into(),
        ));
    }
    // Safe: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Permission("This program requires root access.".into()));
    }
    Ok(())
}

/// First non-loopback, up interface carrying an IPv4 address.
pub fn get_default_interface() -> Result<String> {
    for iface in pnet::datalink::interfaces() {
        if iface.name == "lo" || iface.is_loopback() || !iface.is_up() {
            continue;
        }
        if arp::interface_ipv4(&iface).is_some() {
            return Ok(iface.name);
        }
    }
    Err(Error::Envnet("The default interface could not be resolved.".into()))
}

/// Set up IP forwarding and the tc/nftables scaffolding.
pub fn initialize(interface: &str, show_io: bool) -> Result<bool> {
    if !utils::network_settings(interface) {
        if show_io {
            io::error("qdisc root handle could not be created.");
        }
        utils::flush_network_settings(interface);
        if show_io {
            io::ok("Flushed network settings\n");
        }
        if !utils::network_settings(interface) {
            return Err(Error::Envnet(
                "The qdisc root handle could not be created even after the flush; a reboot may be required."
                    .into(),
            ));
        }
    }

    if !utils::enable_ip_forwarding() {
        if show_io {
            io::newline();
            io::error("IP forwarding could not be enabled.");
        }
        return Ok(false);
    }

    Ok(true)
}

/// Default IPv4 gateway, parsed from `/proc/net/route`.
pub fn get_default_gateway() -> Result<String> {
    let content = std::fs::read_to_string("/proc/net/route")
        .map_err(|_| Error::Envnet("The default gateway could not be resolved.".into()))?;

    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        // Default route: destination 00000000, flags with RTF_GATEWAY (0x2).
        if fields[1] == "00000000" {
            if let Ok(gw) = u32::from_str_radix(fields[2], 16) {
                // The value is little-endian in /proc/net/route.
                let ip = Ipv4Addr::from(gw.to_le_bytes());
                return Ok(ip.to_string());
            }
        }
    }
    Err(Error::Envnet("The default gateway could not be resolved.".into()))
}

/// Default netmask associated with an interface.
pub fn get_default_netmask(interface: &str) -> Result<String> {
    let iface = arp::interface_by_name(interface)?;
    for ip in &iface.ips {
        if let ipnetwork::IpNetwork::V4(v4) = ip {
            return Ok(v4.mask().to_string());
        }
    }
    Err(Error::Envnet("The default netmask could not be resolved.".into()))
}

/// Resolve a MAC address from an IP via a single ARP request/reply exchange.
pub fn get_mac_by_ip(interface: &str, address: &str) -> Result<String> {
    let target: Ipv4Addr = address
        .parse()
        .map_err(|_| Error::Envnet(format!("Invalid IP address {address}.")))?;
    let iface = arp::interface_by_name(interface)?;
    let src_mac = iface.mac.unwrap_or(MacAddr::zero());
    let src_ip = arp::interface_ipv4(&iface).unwrap_or(Ipv4Addr::UNSPECIFIED);

    let (mut tx, mut rx) = arp::open_channel(&iface, Some(Duration::from_millis(100)))?;
    let request = arp::build_arp(
        BROADCAST,
        src_mac,
        ArpOperations::Request,
        src_mac,
        src_ip,
        MacAddr::zero(),
        target,
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    // Send once up front, then keep listening (resending periodically).
    let _ = tx.send_to(&request, None);
    let mut last_send = Instant::now();
    while Instant::now() < deadline {
        if last_send.elapsed() >= Duration::from_millis(500) {
            let _ = tx.send_to(&request, None);
            last_send = Instant::now();
        }
        match rx.next() {
            Ok(frame) => {
                if let Some((ip, mac)) = arp::parse_arp_reply(frame) {
                    if ip == target {
                        return Ok(format_mac(mac));
                    }
                }
            }
            Err(_) => continue,
        }
    }
    Err(Error::Envnet(format!(
        "Mac for IP address {address} could not be resolved."
    )))
}

/// Delete the tc qdisc and nftables table created for a run.
pub fn delete_network_settings(interface: &str) -> bool {
    shell::execute_suppressed(&[
        BIN_TC, "qdisc", "del", "dev", interface, "root", "handle", "1:0", "htb",
    ]) == 0
        && shell::execute_suppressed(&[BIN_NFT, "delete", "table", "inet", "eng"]) == 0
}

pub fn disable_ip_forwarding() -> bool {
    shell::execute_suppressed(&[BIN_SYSCTL, "-w", &format!("{IP_FORWARD_LOC}=0")]) == 0
}

/// Tear down everything the engine created.
pub fn stop_eng(interface: &str) {
    delete_network_settings(interface);
    disable_ip_forwarding();
}

/// Resolve any unset arguments, printing progress when `show_io` is set.
/// Returns the resolved arguments or a user-facing error string.
pub fn process_arguments(
    args: &RawArgs,
    show_io: bool,
) -> std::result::Result<InitialArguments, String> {
    // Interface
    let interface = match &args.interface {
        None => get_default_interface()
            .map_err(|_| "default interface could not be resolved. specify manually (-i).".to_string())?,
        Some(i) => {
            if !utils::exists_interface(i) {
                return Err(format!("interface {} does not exist.", io::lightyellow(i)));
            }
            i.clone()
        }
    };
    if show_io {
        io::ok(format!("interface: {}", io::lightyellow(&interface)));
    }

    // Gateway IP
    let gateway_ip = match &args.gateway_ip {
        None => get_default_gateway()
            .map_err(|_| "default gateway address could not be resolved. specify manually (-g).".to_string())?,
        Some(g) => g.clone(),
    };
    if show_io {
        io::ok(format!("Gateway ip: {}", io::lightyellow(&gateway_ip)));
    }

    // Gateway MAC
    let gateway_mac = match &args.gateway_mac {
        None => get_mac_by_ip(&interface, &gateway_ip)
            .map_err(|_| "Gateway mac address could not be resolved.".to_string())?,
        Some(m) => {
            if utils::validate_mac_address(m) {
                m.to_lowercase()
            } else {
                return Err("Gateway mac is invalid.".to_string());
            }
        }
    };
    if show_io {
        io::ok(format!("Gateway mac: {}", io::lightyellow(&gateway_mac)));
    }

    // Netmask
    let netmask = match &args.netmask {
        None => get_default_netmask(&interface)
            .map_err(|_| "Netmask could not be resolved. specify manually (-n).".to_string())?,
        Some(n) => n.clone(),
    };
    if show_io {
        io::ok(format!("Netmask: {}", io::lightyellow(&netmask)));
    }

    Ok(InitialArguments {
        interface,
        gateway_ip,
        gateway_mac,
        netmask,
    })
}
