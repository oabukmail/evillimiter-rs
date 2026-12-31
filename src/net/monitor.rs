// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Passive bandwidth accounting. A background thread sniffs IPv4 traffic on the
// interface and attributes packet sizes/counts to monitored hosts. Replaces
// networking/monitor.py.

use crate::net::arp;
use crate::net::host::Host;
use crate::net::utils::{byte_to_bit, BitRate, ByteValue};
use pnet::datalink::{self, Channel};
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::Packet;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct MonitorResult {
    pub upload_rate: BitRate,
    pub upload_total_size: ByteValue,
    pub upload_total_count: u64,
    pub download_rate: BitRate,
    pub download_total_size: ByteValue,
    pub download_total_count: u64,
    upload_temp: ByteValue,
    download_temp: ByteValue,
}

impl MonitorResult {
    fn new() -> MonitorResult {
        MonitorResult {
            upload_rate: BitRate::new(0),
            upload_total_size: ByteValue::new(0),
            upload_total_count: 0,
            download_rate: BitRate::new(0),
            download_total_size: ByteValue::new(0),
            download_total_count: 0,
            upload_temp: ByteValue::new(0),
            download_temp: ByteValue::new(0),
        }
    }
}

struct Record {
    result: MonitorResult,
    last_now: Instant,
}

struct Shared {
    host_results: Mutex<HashMap<String, Record>>,
    running: AtomicBool,
    interface: String,
}

pub struct BandwidthMonitor {
    shared: Arc<Shared>,
}

impl BandwidthMonitor {
    pub fn new(interface: &str) -> BandwidthMonitor {
        BandwidthMonitor {
            shared: Arc::new(Shared {
                host_results: Mutex::new(HashMap::new()),
                running: AtomicBool::new(false),
                interface: interface.to_string(),
            }),
        }
    }

    pub fn add(&self, host: &Arc<Host>) {
        let mut map = self.shared.host_results.lock().unwrap();
        map.entry(host.ip.clone()).or_insert_with(|| Record {
            result: MonitorResult::new(),
            last_now: Instant::now(),
        });
    }

    pub fn remove(&self, host: &Arc<Host>) {
        self.shared.host_results.lock().unwrap().remove(&host.ip);
    }

    pub fn replace(&self, old_host: &Arc<Host>, new_host: &Arc<Host>) {
        let mut map = self.shared.host_results.lock().unwrap();
        if let Some(record) = map.remove(&old_host.ip) {
            map.insert(new_host.ip.clone(), record);
        }
    }

    pub fn start(&self) {
        if self.shared.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("bw-monitor".into())
            .spawn(move || Self::sniff_loop(shared))
            .expect("spawn monitor thread");
    }

    pub fn stop(&self) {
        self.shared.running.store(false, Ordering::SeqCst);
    }

    /// Fetch and reset the per-interval rate for a host, returning a snapshot.
    pub fn get(&self, host: &Arc<Host>) -> Option<MonitorResult> {
        let mut map = self.shared.host_results.lock().unwrap();
        let record = map.get_mut(&host.ip)?;

        let mut time_passed = record.last_now.elapsed().as_secs_f64();
        if time_passed <= f64::EPSILON {
            time_passed = f64::EPSILON;
        }

        record.result.upload_rate =
            BitRate::new((byte_to_bit(record.result.upload_temp.value) as f64 / time_passed) as u64);
        record.result.download_rate = BitRate::new(
            (byte_to_bit(record.result.download_temp.value) as f64 / time_passed) as u64,
        );

        record.result.upload_temp = ByteValue::new(0);
        record.result.download_temp = ByteValue::new(0);
        record.last_now = Instant::now();

        Some(record.result)
    }

    #[allow(clippy::field_reassign_with_default)]
    fn sniff_loop(shared: Arc<Shared>) {
        let iface = match arp::interface_by_name(&shared.interface) {
            Ok(i) => i,
            Err(_) => return,
        };
        let mut config = datalink::Config::default();
        config.read_timeout = Some(Duration::from_millis(200));
        config.promiscuous = true;
        let mut rx = match datalink::channel(&iface, config) {
            Ok(Channel::Ethernet(_tx, rx)) => rx,
            _ => return,
        };

        while shared.running.load(Ordering::SeqCst) {
            let frame = match rx.next() {
                Ok(f) => f,
                Err(_) => continue,
            };
            let eth = match EthernetPacket::new(frame) {
                Some(e) => e,
                None => continue,
            };
            if eth.get_ethertype() != EtherTypes::Ipv4 {
                continue;
            }
            let ip = match Ipv4Packet::new(eth.payload()) {
                Some(p) => p,
                None => continue,
            };
            let src = ip.get_source().to_string();
            let dst = ip.get_destination().to_string();
            let size = frame.len() as u64;

            let mut map = shared.host_results.lock().unwrap();
            for (host_ip, record) in map.iter_mut() {
                if *host_ip == src {
                    record.result.upload_total_size = record.result.upload_total_size + ByteValue::new(size);
                    record.result.upload_total_count += 1;
                    record.result.upload_temp = record.result.upload_temp + ByteValue::new(size);
                } else if *host_ip == dst {
                    record.result.download_total_size = record.result.download_total_size + ByteValue::new(size);
                    record.result.download_total_count += 1;
                    record.result.download_temp = record.result.download_temp + ByteValue::new(size);
                }
            }
        }
    }
}
