// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Reconnect detection: periodically rescans the network and, when a watched
// host's MAC reappears under a new IP, reports the reconnect. Replaces
// networking/watch.py. Reconnect events are sent over a channel; the manager
// applies them (re-spoof, re-limit, …) in a dedicated handler thread.

use crate::net::host::Host;
use crate::net::scan::{HostScanner, ScanIntensity};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub type ReconnectTx = Sender<(Arc<Host>, Arc<Host>)>;

#[derive(Clone)]
pub struct LogEntry {
    pub old: Arc<Host>,
    pub new: Arc<Host>,
    pub time: String,
}

struct Shared {
    scanner: HostScanner,
    hosts: Mutex<Vec<Arc<Host>>>,
    interval: Mutex<u64>,
    iprange: Mutex<Vec<Ipv4Addr>>,
    intensity: Mutex<ScanIntensity>,
    log_list: Mutex<Vec<LogEntry>>,
    running: AtomicBool,
    tx: ReconnectTx,
}

pub struct HostWatcher {
    shared: Arc<Shared>,
}

impl HostWatcher {
    pub fn new(interface: &str, iprange: Vec<Ipv4Addr>, tx: ReconnectTx) -> HostWatcher {
        HostWatcher {
            shared: Arc::new(Shared {
                scanner: HostScanner::new(interface, iprange.clone()),
                hosts: Mutex::new(Vec::new()),
                interval: Mutex::new(45),
                iprange: Mutex::new(iprange),
                intensity: Mutex::new(ScanIntensity::Normal),
                log_list: Mutex::new(Vec::new()),
                running: AtomicBool::new(false),
                tx,
            }),
        }
    }

    pub fn interval(&self) -> u64 {
        *self.shared.interval.lock().unwrap()
    }
    pub fn set_interval(&self, value: u64) {
        *self.shared.interval.lock().unwrap() = value;
    }

    pub fn iprange(&self) -> Vec<Ipv4Addr> {
        self.shared.iprange.lock().unwrap().clone()
    }
    pub fn set_iprange(&self, value: Vec<Ipv4Addr>) {
        *self.shared.iprange.lock().unwrap() = value;
    }

    pub fn intensity(&self) -> ScanIntensity {
        *self.shared.intensity.lock().unwrap()
    }
    pub fn set_intensity(&self, value: ScanIntensity) {
        self.shared.scanner.set_intensity(value);
        *self.shared.intensity.lock().unwrap() = value;
    }

    pub fn hosts(&self) -> Vec<Arc<Host>> {
        self.shared.hosts.lock().unwrap().clone()
    }

    pub fn log_list(&self) -> Vec<LogEntry> {
        self.shared.log_list.lock().unwrap().clone()
    }

    pub fn add(&self, host: &Arc<Host>) {
        {
            let mut hosts = self.shared.hosts.lock().unwrap();
            if !hosts.iter().any(|h| h.ip == host.ip) {
                hosts.push(Arc::clone(host));
            }
        }
        host.set_watched(true);
    }

    pub fn remove(&self, host: &Arc<Host>) {
        self.shared.hosts.lock().unwrap().retain(|h| h.ip != host.ip);
        host.set_watched(false);
    }

    pub fn start(&self) {
        self.shared.running.store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("host-watcher".into())
            .spawn(move || Self::watch_loop(shared))
            .expect("spawn watcher thread");
    }

    #[allow(dead_code)]
    pub fn stop(&self) {
        self.shared.running.store(false, Ordering::SeqCst);
    }

    fn watch_loop(shared: Arc<Shared>) {
        while shared.running.load(Ordering::SeqCst) {
            let hosts: Vec<Arc<Host>> = shared.hosts.lock().unwrap().clone();

            if !hosts.is_empty() {
                let range = shared.iprange.lock().unwrap().clone();
                let reconnects = shared.scanner.scan_for_reconnects(&hosts, Some(range));
                for (old_host, new_host) in reconnects {
                    shared.log_list.lock().unwrap().push(LogEntry {
                        old: Arc::clone(&old_host),
                        new: Arc::clone(&new_host),
                        time: now_string(),
                    });
                    let _ = shared.tx.send((old_host, new_host));
                }
            }

            let interval = *shared.interval.lock().unwrap();
            thread::sleep(Duration::from_secs(interval));
        }
    }
}

/// Current local time formatted as `YYYY-MM-DD HH:MM`.
fn now_string() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        let mut buf = [0u8; 64];
        let fmt = b"%Y-%m-%d %H:%M\0";
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr() as *const libc::c_char,
            &tm,
        );
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}
