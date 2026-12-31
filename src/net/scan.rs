// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Host discovery via ARP sweeping. Replaces networking/scan.py. Rather than one
// thread per address (scapy `srp1`), this opens a single datalink channel,
// broadcasts ARP requests for every address, then collects replies until the
// timeout elapses — the same result, far fewer sockets.

use crate::console::io;
use crate::net::arp;
use crate::net::host::Host;
use pnet::packet::arp::ArpOperations;
use pnet::util::MacAddr;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanIntensity {
    Quick = 1,
    Normal = 2,
    Intense = 3,
}

impl ScanIntensity {
    pub fn from_value(value: u8) -> ScanIntensity {
        match value {
            1 => ScanIntensity::Quick,
            3 => ScanIntensity::Intense,
            _ => ScanIntensity::Normal,
        }
    }

    fn settings(&self) -> Settings {
        match self {
            ScanIntensity::Quick => Settings { retries: 0, timeout: 2 },
            ScanIntensity::Normal => Settings { retries: 1, timeout: 3 },
            ScanIntensity::Intense => Settings { retries: 5, timeout: 10 },
        }
    }
}

impl std::fmt::Display for ScanIntensity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", *self as u8)
    }
}

#[derive(Debug, Clone, Copy)]
struct Settings {
    retries: u32,
    timeout: u64,
}

pub struct HostScanner {
    interface: String,
    iprange: Vec<Ipv4Addr>,
    intensity: AtomicU8,
}

impl HostScanner {
    pub fn new(interface: &str, iprange: Vec<Ipv4Addr>) -> HostScanner {
        HostScanner {
            interface: interface.to_string(),
            iprange,
            intensity: AtomicU8::new(ScanIntensity::Normal as u8),
        }
    }

    pub fn set_intensity(&self, intensity: ScanIntensity) {
        self.intensity.store(intensity as u8, Ordering::SeqCst);
    }

    fn settings(&self) -> Settings {
        ScanIntensity::from_value(self.intensity.load(Ordering::SeqCst)).settings()
    }

    /// Scan for online hosts. `iprange` overrides the default range if given.
    /// `transient` controls whether progress output is cleared afterwards
    /// (kept for API parity; here it only affects the final newline).
    pub fn scan(&self, iprange: Option<Vec<Ipv4Addr>>, _transient: bool) -> Vec<Arc<Host>> {
        let range = iprange.unwrap_or_else(|| self.iprange.clone());
        io::print_inline(format!("Scanning {} addresses... ", range.len()));
        let responders = self.sweep_all(&range);

        let mut hosts = Vec::new();
        for (ip, mac) in responders {
            let ip_str = ip.to_string();
            let name = dns_lookup::lookup_addr(&ip.into()).ok();
            hosts.push(Arc::new(Host::new(ip_str, format_mac(mac), name)));
        }
        io::print_line("done.");
        hosts
    }

    /// Scan and return, for each supplied host whose MAC reappears under a
    /// different IP, a `(old, new)` pair describing the reconnect.
    pub fn scan_for_reconnects(
        &self,
        hosts: &[Arc<Host>],
        iprange: Option<Vec<Ipv4Addr>>,
    ) -> Vec<(Arc<Host>, Arc<Host>)> {
        let range = iprange.unwrap_or_else(|| self.iprange.clone());
        let responders = self.sweep_all(&range);

        let scanned: Vec<(String, String)> = responders
            .into_iter()
            .map(|(ip, mac)| (ip.to_string(), format_mac(mac)))
            .collect();

        let mut reconnected = Vec::new();
        for host in hosts {
            for (s_ip, s_mac) in &scanned {
                if host.mac == *s_mac && host.ip != *s_ip {
                    let new_host = Arc::new(Host::new(s_ip.clone(), s_mac.clone(), host.name()));
                    reconnected.push((Arc::clone(host), new_host));
                }
            }
        }
        reconnected
    }

    /// Broadcast ARP requests for every address in `range` and gather replies.
    fn sweep_all(&self, range: &[Ipv4Addr]) -> HashMap<Ipv4Addr, MacAddr> {
        let mut result = HashMap::new();
        let settings = self.settings();

        let iface = match arp::interface_by_name(&self.interface) {
            Ok(i) => i,
            Err(_) => return result,
        };
        let src_mac = iface.mac.unwrap_or(MacAddr::zero());
        let src_ip = arp::interface_ipv4(&iface).unwrap_or(Ipv4Addr::UNSPECIFIED);

        let (mut tx, mut rx) = match arp::open_channel(&iface, Some(Duration::from_millis(100))) {
            Ok(c) => c,
            Err(_) => return result,
        };

        let targets: std::collections::HashSet<Ipv4Addr> = range.iter().copied().collect();

        // Send (with retries) all requests.
        for _ in 0..=settings.retries {
            for ip in range {
                let frame = arp::build_arp(
                    crate::globals::BROADCAST,
                    src_mac,
                    ArpOperations::Request,
                    src_mac,
                    src_ip,
                    MacAddr::zero(),
                    *ip,
                );
                let _ = tx.send_to(&frame, None);
            }
        }

        // Collect replies until the timeout window elapses.
        let deadline = Instant::now() + Duration::from_secs(settings.timeout);
        while Instant::now() < deadline {
            match rx.next() {
                Ok(frame) => {
                    if let Some((ip, mac)) = arp::parse_arp_reply(frame) {
                        if targets.contains(&ip) {
                            result.insert(ip, mac);
                        }
                    }
                }
                Err(_) => continue, // read timeout; keep waiting until deadline
            }
        }
        result
    }
}

/// Format a pnet MacAddr as lower-case colon-separated hex.
pub fn format_mac(mac: MacAddr) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac.0, mac.1, mac.2, mac.3, mac.4, mac.5
    )
}
