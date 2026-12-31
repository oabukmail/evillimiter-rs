// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// CoreLimiter: wires the scanner, spoofer, limiter, monitor and watcher
// together and exposes the high-level operations the menu drives. Replaces
// lib/manager.py.

use crate::console::io;
use crate::envnet::{self, RawArgs};
use crate::errors::{Error, Result};
use crate::net::host::Host;
use crate::net::limit::{direction, Limiter};
use crate::net::monitor::BandwidthMonitor;
use crate::net::scan::{HostScanner, ScanIntensity};
use crate::net::spoof::ArpSpoofer;
use crate::net::utils::{self, BitRate};
use crate::net::watch::HostWatcher;
use ipnetwork::Ipv4Network;
use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;

pub struct CoreLimiter {
    pub interface: String,
    #[allow(dead_code)]
    pub gateway_ip: String,
    #[allow(dead_code)]
    pub gateway_mac: String,
    #[allow(dead_code)]
    pub netmask: String,
    auto_stop: bool,
    pub show_io: bool,

    pub host_scanner: HostScanner,
    pub arp_spoofer: Arc<ArpSpoofer>,
    pub limiter: Arc<Limiter>,
    pub bandwidth_monitor: Arc<BandwidthMonitor>,
    pub host_watcher: Arc<HostWatcher>,

    pub hosts: Arc<Mutex<Vec<Arc<Host>>>>,
}

impl CoreLimiter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        interface: Option<String>,
        gateway_ip: Option<String>,
        gateway_mac: Option<String>,
        netmask: Option<String>,
        verify_vars: bool,
        auto_initialize: bool,
        auto_stop: bool,
        show_io: bool,
    ) -> Result<CoreLimiter> {
        let raw = RawArgs {
            interface,
            gateway_ip,
            gateway_mac,
            netmask,
        };

        let args = if verify_vars {
            envnet::process_arguments(&raw, false)
                .map_err(|e| Error::Envnet(e.split('.').next().unwrap_or(&e).to_string()))?
        } else {
            envnet::InitialArguments {
                interface: raw.interface.unwrap_or_default(),
                gateway_ip: raw.gateway_ip.unwrap_or_default(),
                gateway_mac: raw.gateway_mac.unwrap_or_default(),
                netmask: raw.netmask.unwrap_or_default(),
            }
        };

        if auto_initialize {
            envnet::initialize(&args.interface, show_io)?;
        }

        let iprange = Self::compute_iprange(&args.gateway_ip, &args.netmask)?;

        let host_scanner = HostScanner::new(&args.interface, iprange.clone());
        let arp_spoofer = Arc::new(ArpSpoofer::new(
            &args.interface,
            &args.gateway_ip,
            &args.gateway_mac,
        ));
        let limiter = Arc::new(Limiter::new(&args.interface));
        let bandwidth_monitor = Arc::new(BandwidthMonitor::new(&args.interface));

        let (tx, rx) = mpsc::channel();
        let host_watcher = Arc::new(HostWatcher::new(&args.interface, iprange.clone(), tx));

        let hosts: Arc<Mutex<Vec<Arc<Host>>>> = Arc::new(Mutex::new(Vec::new()));

        // Start background threads.
        arp_spoofer.start();
        bandwidth_monitor.start();
        host_watcher.start();

        // Reconnect handler: apply reconnects emitted by the watcher.
        {
            let spoofer = Arc::clone(&arp_spoofer);
            let limiter = Arc::clone(&limiter);
            let monitor = Arc::clone(&bandwidth_monitor);
            let watcher = Arc::clone(&host_watcher);
            let hosts = Arc::clone(&hosts);
            thread::Builder::new()
                .name("reconnect-handler".into())
                .spawn(move || {
                    for (old_host, new_host) in rx {
                        {
                            let mut list = hosts.lock().unwrap();
                            match list.iter().position(|h| h.ip == old_host.ip) {
                                Some(pos) => list[pos] = Arc::clone(&new_host),
                                None => continue,
                            }
                        }
                        spoofer.remove(&old_host, false);
                        spoofer.add(&new_host);
                        watcher.remove(&old_host);
                        watcher.add(&new_host);
                        limiter.replace(&old_host, &new_host);
                        monitor.replace(&old_host, &new_host);
                    }
                })
                .expect("spawn reconnect handler");
        }

        Ok(CoreLimiter {
            interface: args.interface,
            gateway_ip: args.gateway_ip,
            gateway_mac: args.gateway_mac,
            netmask: args.netmask,
            auto_stop,
            show_io,
            host_scanner,
            arp_spoofer,
            limiter,
            bandwidth_monitor,
            host_watcher,
            hosts,
        })
    }

    fn compute_iprange(gateway_ip: &str, netmask: &str) -> Result<Vec<Ipv4Addr>> {
        let ip: Ipv4Addr = gateway_ip
            .parse()
            .map_err(|_| Error::Envnet("invalid gateway ip.".into()))?;
        let mask: Ipv4Addr = netmask
            .parse()
            .map_err(|_| Error::Envnet("invalid netmask.".into()))?;
        let net = Ipv4Network::with_netmask(ip, mask)
            .map_err(|_| Error::Envnet("invalid network range.".into()))?;
        Ok(net.iter().collect())
    }

    /// (Re)scan the network, freeing any previously limited hosts first.
    pub fn scan(
        &mut self,
        ip_range: Option<&str>,
        intensity: Option<&str>,
        transient: bool,
    ) -> Option<Vec<Arc<Host>>> {
        let iprange = match ip_range {
            Some(r) => match self.parse_iprange(r) {
                Some(range) => Some(range),
                None => {
                    if self.show_io {
                        io::error("invalid ip range.");
                    }
                    return None;
                }
            },
            None => None,
        };

        let new_intensity = match intensity {
            Some(i) => self.parse_scan_intensity(i),
            None => ScanIntensity::Normal,
        };
        self.host_scanner.set_intensity(new_intensity);

        // Free currently tracked hosts.
        let current: Vec<Arc<Host>> = self.hosts.lock().unwrap().clone();
        for host in &current {
            self.free_host(host);
        }

        let hosts = self.host_scanner.scan(iprange, transient);
        *self.hosts.lock().unwrap() = hosts.clone();
        Some(hosts)
    }

    pub fn block(&self, hid: &str, upload: bool, download: bool) -> bool {
        let hosts = match self.get_hosts_by_ids(hid) {
            Some(h) if !h.is_empty() => h,
            _ => return false,
        };
        let dir = self.parse_direction(upload, download);

        for host in &hosts {
            if !host.spoofed() {
                self.arp_spoofer.add(host);
            }
            self.limiter.block(host, dir);
            self.bandwidth_monitor.add(host);
            if self.show_io {
                io::ok(format!(
                    "{} {} {}.",
                    io::lightyellow(&host.ip),
                    direction::pretty(dir),
                    io::bold_lightred("blocked")
                ));
            }
        }
        true
    }

    pub fn free(&self, hid: &str) -> bool {
        let hosts = match self.get_hosts_by_ids(hid) {
            Some(h) if !h.is_empty() => h,
            _ => return false,
        };
        for host in &hosts {
            self.free_host(host);
        }
        true
    }

    pub fn limit(&self, hid: &str, rate: &str, upload: bool, download: bool) -> bool {
        let hosts = match self.get_hosts_by_ids(hid) {
            Some(h) if !h.is_empty() => h,
            _ => return false,
        };

        let rate = match BitRate::from_rate_string(rate) {
            Ok(r) => r,
            Err(_) => {
                if self.show_io {
                    io::error("Limit rate is invalid.");
                }
                return false;
            }
        };
        let dir = self.parse_direction(upload, download);

        for host in &hosts {
            self.arp_spoofer.add(host);
            self.limiter.limit(host, dir, rate);
            self.bandwidth_monitor.add(host);
            if self.show_io {
                io::ok(format!(
                    "{} {} {} to {}.",
                    io::lightyellow(&host.ip),
                    direction::pretty(dir),
                    io::bold_lightred("limited"),
                    rate
                ));
            }
        }
        true
    }

    pub fn add(&self, ip: &str, mac: Option<&str>, name: Option<&str>) -> bool {
        if !utils::validate_ip_address(ip) {
            if self.show_io {
                io::error("Invalid ip address.");
            }
            return false;
        }

        let mac = match mac {
            Some(m) => {
                if !utils::validate_mac_address(m) {
                    if self.show_io {
                        io::error("Invalid mac address.");
                    }
                    return false;
                }
                m.to_string()
            }
            None => match envnet::get_mac_by_ip(&self.interface, ip) {
                Ok(m) => m,
                Err(_) => {
                    if self.show_io {
                        io::error("Unable to resolve mac address. Specify manually (--mac).");
                    }
                    return false;
                }
            },
        };

        let name = match name {
            Some(n) => Some(n.to_string()),
            None => ip.parse().ok().and_then(|addr| dns_lookup::lookup_addr(&addr).ok()),
        };

        let host = Arc::new(Host::new(ip, mac, name));

        {
            let mut hosts = self.hosts.lock().unwrap();
            if hosts.iter().any(|h| h.ip == host.ip) {
                if self.show_io {
                    io::error("Host does already exist.");
                }
                return false;
            }
            hosts.push(host);
        }

        if self.show_io {
            io::ok("Host added.");
        }
        true
    }

    pub fn export_json(&self, json_path: &str) -> bool {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        if std::path::Path::new(json_path).exists() && !confirm_overwrite() {
            if self.show_io {
                io::error("The file could not be written.");
            }
            return false;
        }

        // Build a Python-dict repr so files interoperate with evillimiter-ng.
        let hosts = self.hosts.lock().unwrap();
        let mut entries = Vec::new();
        for host in hosts.iter() {
            entries.push(format!(
                "'{}': {{'mac': '{}', 'hostname': '{}'}}",
                host.ip,
                host.mac,
                host.name_display()
            ));
        }
        let repr = format!("{{{}}}", entries.join(", "));
        let encoded = base64_encode(repr.as_bytes());

        match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(json_path)
        {
            Ok(mut f) => f.write_all(encoded.as_bytes()).is_ok(),
            Err(e) => {
                if self.show_io {
                    io::error(e.to_string());
                }
                false
            }
        }
    }

    pub fn import_json(&self, json_path: &str) -> bool {
        let content = match std::fs::read_to_string(json_path) {
            Ok(c) => c,
            Err(e) => {
                if self.show_io {
                    io::error(e.to_string());
                }
                return false;
            }
        };

        let decoded = match base64_decode(content.trim()) {
            Some(d) => d,
            None => {
                if self.show_io {
                    io::error("The Base64 encoding of the JSON appears to be corrupted.");
                }
                return false;
            }
        };

        let json_str = String::from_utf8_lossy(&decoded).replace('\'', "\"");
        let parsed: serde_json::Value = match serde_json::from_str(&json_str) {
            Ok(v) => v,
            Err(_) => {
                if self.show_io {
                    io::error("The JSON could not be parsed.");
                }
                return false;
            }
        };

        if let Some(map) = parsed.as_object() {
            for (ip, sub) in map {
                if self.show_io {
                    io::print_line(format!("adding host {ip}"));
                }
                let mac = sub.get("mac").and_then(|v| v.as_str());
                let hostname = sub.get("hostname").and_then(|v| v.as_str());
                self.add(ip, mac, hostname);
            }
            true
        } else {
            false
        }
    }

    pub fn interrupt(&self) {
        if self.show_io {
            io::ok("Cleaning up... stand by...");
        }
        self.arp_spoofer.stop();
        self.bandwidth_monitor.stop();

        let hosts: Vec<Arc<Host>> = self.hosts.lock().unwrap().clone();
        for host in &hosts {
            self.free_host(host);
        }

        if self.auto_stop {
            envnet::stop_eng(&self.interface);
        }
    }

    /// Stop spoofing and remove all limits for a host.
    pub fn free_host(&self, host: &Arc<Host>) {
        if host.spoofed() {
            self.arp_spoofer.remove(host, true);
            self.limiter.unlimit(host, direction::BOTH);
            self.bandwidth_monitor.remove(host);
            self.host_watcher.remove(host);
        }
    }

    pub fn parse_direction(&self, upload: bool, download: bool) -> u8 {
        let mut dir = direction::NONE;
        if upload {
            dir |= direction::OUTGOING;
        }
        if download {
            dir |= direction::INCOMING;
        }
        if dir == direction::NONE {
            direction::BOTH
        } else {
            dir
        }
    }

    pub fn parse_iprange(&self, ip_range: &str) -> Option<Vec<Ipv4Addr>> {
        if let Some((a, b)) = ip_range.split_once('-') {
            let start: Ipv4Addr = a.trim().parse().ok()?;
            let end: Ipv4Addr = b.trim().parse().ok()?;
            let (s, e) = (u32::from(start), u32::from(end));
            if s > e {
                return None;
            }
            Some((s..=e).map(Ipv4Addr::from).collect())
        } else {
            let net: Ipv4Network = ip_range.parse().ok()?;
            Some(net.iter().collect())
        }
    }

    pub fn parse_scan_intensity(&self, value: &str) -> ScanIntensity {
        if let Ok(v) = value.parse::<u8>() {
            if (1..=3).contains(&v) {
                return ScanIntensity::from_value(v);
            }
        }
        ScanIntensity::Normal
    }

    /// Resolve an identifier string ("all", or comma-separated ids/ips/macs)
    /// to the matching hosts. Returns None on any invalid/unknown identifier.
    pub fn get_hosts_by_ids(&self, ids_string: &str) -> Option<Vec<Arc<Host>>> {
        if ids_string == "all" {
            return Some(self.hosts.lock().unwrap().clone());
        }

        let hosts = self.hosts.lock().unwrap();
        let mut result: Vec<Arc<Host>> = Vec::new();

        for id in ids_string.split(',') {
            let is_mac = utils::validate_mac_address(id);
            let is_ip = utils::validate_ip_address(id);
            let is_index = id.chars().all(|c| c.is_ascii_digit()) && !id.is_empty();

            if !is_mac && !is_ip && !is_index {
                if self.show_io {
                    io::error(format!("Invalid identifier(s): '{ids_string}'."));
                }
                return None;
            }

            if is_mac || is_ip {
                let needle = id.to_lowercase();
                match hosts.iter().find(|h| h.mac == needle || h.ip == id) {
                    Some(h) => {
                        if !result.iter().any(|x| x.ip == h.ip) {
                            result.push(Arc::clone(h));
                        }
                    }
                    None => {
                        if self.show_io {
                            io::error(format!("No host matching {}.", io::lightyellow(id)));
                        }
                        return None;
                    }
                }
            } else {
                let index: usize = id.parse().unwrap();
                if index >= hosts.len() {
                    if self.show_io {
                        io::error(format!(
                            "No host with id {}.",
                            io::lightyellow(index.to_string())
                        ));
                    }
                    return None;
                }
                let h = &hosts[index];
                if !result.iter().any(|x| x.ip == h.ip) {
                    result.push(Arc::clone(h));
                }
            }
        }
        Some(result)
    }

    pub fn get_host_id(&self, host: &Arc<Host>) -> Option<usize> {
        self.hosts.lock().unwrap().iter().position(|h| h.ip == host.ip)
    }
}

/// Prompt on stdin whether to overwrite an existing export file.
fn confirm_overwrite() -> bool {
    use std::io::Write;
    print!("File already exists. Overwrite? [y/N]: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

fn base64_decode(data: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(data).ok()
}
