// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// A discovered network host.
///
/// Hosts are shared across the spoofer, limiter, monitor and watcher threads,
/// so they are always handled behind an `Arc`. Mutable flags are atomics and
/// the (occasionally updated) hostname lives behind a `Mutex`, mirroring the
/// shared-reference semantics of the original Python objects.
///
/// Equality/identity is defined by IP address, exactly as `Host.__eq__`.
#[derive(Debug)]
pub struct Host {
    pub ip: String,
    pub mac: String,
    name: Mutex<Option<String>>,
    pub spoofed: AtomicBool,
    pub limited: AtomicBool,
    pub blocked: AtomicBool,
    pub watched: AtomicBool,
}

impl Host {
    pub fn new(ip: impl Into<String>, mac: impl Into<String>, name: Option<String>) -> Host {
        Host {
            ip: ip.into(),
            mac: mac.into(),
            name: Mutex::new(name),
            spoofed: AtomicBool::new(false),
            limited: AtomicBool::new(false),
            blocked: AtomicBool::new(false),
            watched: AtomicBool::new(false),
        }
    }

    pub fn name(&self) -> Option<String> {
        self.name.lock().unwrap().clone()
    }

    /// Hostname for display: the resolved name, or empty string if unknown.
    pub fn name_display(&self) -> String {
        self.name.lock().unwrap().clone().unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn set_name(&self, name: Option<String>) {
        *self.name.lock().unwrap() = name;
    }

    pub fn spoofed(&self) -> bool {
        self.spoofed.load(Ordering::SeqCst)
    }
    pub fn set_spoofed(&self, v: bool) {
        self.spoofed.store(v, Ordering::SeqCst);
    }
    pub fn limited(&self) -> bool {
        self.limited.load(Ordering::SeqCst)
    }
    pub fn set_limited(&self, v: bool) {
        self.limited.store(v, Ordering::SeqCst);
    }
    pub fn blocked(&self) -> bool {
        self.blocked.load(Ordering::SeqCst)
    }
    pub fn set_blocked(&self, v: bool) {
        self.blocked.store(v, Ordering::SeqCst);
    }
    #[allow(dead_code)]
    pub fn watched(&self) -> bool {
        self.watched.load(Ordering::SeqCst)
    }
    pub fn set_watched(&self, v: bool) {
        self.watched.store(v, Ordering::SeqCst);
    }
}

impl PartialEq for Host {
    fn eq(&self, other: &Self) -> bool {
        self.ip == other.ip
    }
}
impl Eq for Host {}
