// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Bandwidth limiting / blocking via Linux traffic control (`tc` HTB classes +
// fw filters) and packet marking / dropping via `nftables`. Replaces
// networking/limit.py.

use crate::console::io;
use crate::console::shell;
use crate::globals::{BIN_NFT, BIN_TC};
use crate::net::host::Host;
use crate::net::utils::BitRate;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Traffic direction, used as a small bitflag set.
pub mod direction {
    pub const NONE: u8 = 0;
    pub const OUTGOING: u8 = 1;
    pub const INCOMING: u8 = 2;
    pub const BOTH: u8 = 3;

    pub fn pretty(direction: u8) -> &'static str {
        match direction {
            OUTGOING => "upload",
            INCOMING => "download",
            BOTH => "upload / download",
            _ => "-",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HostLimitIds {
    upload_id: u32,
    download_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    ids: HostLimitIds,
    rate: Option<BitRate>,
    direction: u8,
}

pub struct Limiter {
    interface: String,
    host_dict: Mutex<HashMap<String, Entry>>,
}

impl Limiter {
    pub fn new(interface: &str) -> Limiter {
        Limiter {
            interface: interface.to_string(),
            host_dict: Mutex::new(HashMap::new()),
        }
    }

    /// Limit a host's upload/download traffic to `rate`.
    pub fn limit(&self, host: &Arc<Host>, direction: u8, rate: BitRate) {
        let ids = self.new_host_limit_ids(host, direction);
        let rate_s = rate.to_string();
        let burst_s = rate.scale(1.1).to_string();

        if direction & direction::OUTGOING == direction::OUTGOING {
            self.tc_add_class(ids.upload_id, &rate_s, &burst_s);
            self.tc_add_filter(ids.upload_id);
            shell::execute_suppressed(&[
                BIN_NFT, "add", "rule", "inet", "eng", "POSTROUTING", "ip", "saddr", &host.ip,
                "counter", "meta", "mark", "set", &format!("{:#x}", ids.upload_id),
            ]);
        }
        if direction & direction::INCOMING == direction::INCOMING {
            self.tc_add_class(ids.download_id, &rate_s, &burst_s);
            self.tc_add_filter(ids.download_id);
            shell::execute_suppressed(&[
                BIN_NFT, "add", "rule", "inet", "eng", "PREROUTING", "ip", "daddr", &host.ip,
                "counter", "meta", "mark", "set", &format!("{:#x}", ids.download_id),
            ]);
        }

        host.set_limited(true);
        self.host_dict.lock().unwrap().insert(
            host.ip.clone(),
            Entry { ids, rate: Some(rate), direction },
        );
    }

    /// Block a host's internet access by dropping forwarded packets.
    pub fn block(&self, host: &Arc<Host>, direction: u8) {
        let ids = self.new_host_limit_ids(host, direction);

        if direction & direction::OUTGOING == direction::OUTGOING {
            shell::execute_suppressed(&[
                BIN_NFT, "add", "rule", "inet", "eng", "FORWARD", "ip", "saddr", &host.ip,
                "counter", "drop",
            ]);
        }
        if direction & direction::INCOMING == direction::INCOMING {
            shell::execute_suppressed(&[
                BIN_NFT, "add", "rule", "inet", "eng", "FORWARD", "ip", "daddr", &host.ip,
                "counter", "drop",
            ]);
        }

        host.set_blocked(true);
        self.host_dict.lock().unwrap().insert(
            host.ip.clone(),
            Entry { ids, rate: None, direction },
        );
    }

    /// Remove all limiting/blocking for a host in the given direction(s).
    pub fn unlimit(&self, host: &Arc<Host>, direction: u8) {
        if !host.limited() && !host.blocked() {
            return;
        }

        let ids = {
            let dict = self.host_dict.lock().unwrap();
            match dict.get(&host.ip) {
                Some(e) => e.ids,
                None => return,
            }
        };

        if direction & direction::OUTGOING == direction::OUTGOING {
            self.delete_tc_class(ids.upload_id);
            self.delete_nftables_entries(host, direction);
        }
        if direction & direction::INCOMING == direction::INCOMING {
            self.delete_tc_class(ids.download_id);
            self.delete_nftables_entries(host, direction);
        }

        self.host_dict.lock().unwrap().remove(&host.ip);
        host.set_limited(false);
        host.set_blocked(false);
    }

    /// Re-apply an old host's limit/block to its reconnected replacement.
    pub fn replace(&self, old_host: &Arc<Host>, new_host: &Arc<Host>) {
        let info = self.host_dict.lock().unwrap().get(&old_host.ip).copied();
        if let Some(info) = info {
            self.unlimit(old_host, direction::BOTH);
            match info.rate {
                None => self.block(new_host, info.direction),
                Some(rate) => self.limit(new_host, info.direction, rate),
            }
        }
    }

    /// Colored, human-readable limitation status for a host.
    pub fn pretty_status(&self, host: &Host) -> String {
        let dict = self.host_dict.lock().unwrap();
        if let Some(entry) = dict.get(&host.ip) {
            let rate_str = match entry.rate {
                Some(r) => r.to_string(),
                None => "0bit".to_string(),
            };
            let mut final_s = String::new();
            if entry.direction == direction::BOTH || entry.direction == direction::OUTGOING {
                final_s.push_str(&format!("{rate_str}\u{2191}"));
            }
            if entry.direction == direction::BOTH || entry.direction == direction::INCOMING {
                final_s.push_str(&format!(" {rate_str}\u{2193}"));
            }
            io::lightyellow(final_s.trim())
        } else {
            io::bold_lightblue("Free")
        }
    }

    // --- internal helpers -------------------------------------------------

    fn tc_add_class(&self, id: u32, rate: &str, burst: &str) {
        shell::execute_suppressed(&[
            BIN_TC, "class", "add", "dev", &self.interface, "parent", "1:0", "classid",
            &format!("1:{id}"), "htb", "rate", rate, "burst", burst,
        ]);
    }

    fn tc_add_filter(&self, id: u32) {
        let id_s = id.to_string();
        shell::execute_suppressed(&[
            BIN_TC, "filter", "add", "dev", &self.interface, "parent", "1:0", "protocol",
            "all", "prio", &id_s, "handle", &id_s, "fw", "flowid", &format!("1:{id}"),
        ]);
    }

    /// Get the limit IDs for a host, creating fresh ones if it is new. If the
    /// host already has an entry, it is first unlimited and its IDs reused.
    fn new_host_limit_ids(&self, host: &Arc<Host>, direction: u8) -> HostLimitIds {
        let existing = self.host_dict.lock().unwrap().get(&host.ip).map(|e| e.ids);
        match existing {
            Some(ids) => {
                self.unlimit(host, direction);
                ids
            }
            None => self.create_ids(),
        }
    }

    /// Two unique IDs not currently in use by any host.
    fn create_ids(&self) -> HostLimitIds {
        let dict = self.host_dict.lock().unwrap();
        let used: std::collections::HashSet<u32> = dict
            .values()
            .flat_map(|e| [e.ids.upload_id, e.ids.download_id])
            .collect();

        let gen_id = |exclude: Option<u32>| -> u32 {
            let mut id = 1u32;
            loop {
                if Some(id) != exclude && !used.contains(&id) {
                    return id;
                }
                id += 1;
            }
        };
        let id1 = gen_id(None);
        let id2 = gen_id(Some(id1));
        HostLimitIds { upload_id: id1, download_id: id2 }
    }

    fn delete_tc_class(&self, id: u32) {
        let id_s = id.to_string();
        shell::execute_suppressed(&[
            BIN_TC, "filter", "del", "dev", &self.interface, "parent", "1:0", "prio", &id_s,
        ]);
        shell::execute_suppressed(&[
            BIN_TC, "class", "del", "dev", &self.interface, "parent", "1:0", "classid",
            &format!("1:{id}"),
        ]);
    }

    /// Parse the current nftables ruleset and delete the rules matching this
    /// host in the requested direction(s).
    fn delete_nftables_entries(&self, host: &Host, direction: u8) {
        let output = shell::execute_output(&[
            BIN_NFT, "-j", "-a", "list", "table", "inet", "eng",
        ]);
        let parsed: serde_json::Value = match serde_json::from_str(&output) {
            Ok(v) => v,
            Err(_) => return,
        };
        let rules = match parsed.get("nftables").and_then(|v| v.as_array()) {
            Some(r) => r,
            None => return,
        };

        let handle_for = |addr: &str, chain: &str| -> Option<i64> {
            for item in rules {
                let rule = match item.get("rule") {
                    Some(r) => r,
                    None => continue,
                };
                let expr0 = rule.get("expr").and_then(|e| e.get(0));
                let m = match expr0.and_then(|e| e.get("match")) {
                    Some(m) => m,
                    None => continue,
                };
                let right = m.get("right").and_then(|r| r.as_str());
                let field = m
                    .get("left")
                    .and_then(|l| l.get("payload"))
                    .and_then(|p| p.get("field"))
                    .and_then(|f| f.as_str());
                let rule_chain = rule.get("chain").and_then(|c| c.as_str());

                if right == Some(host.ip.as_str())
                    && field == Some(addr)
                    && rule_chain == Some(chain)
                {
                    return rule.get("handle").and_then(|h| h.as_i64());
                }
            }
            None
        };

        if direction & direction::OUTGOING == direction::OUTGOING {
            if let Some(h) = handle_for("saddr", "POSTROUTING") {
                shell::execute_suppressed(&[
                    BIN_NFT, "delete", "rule", "inet", "eng", "POSTROUTING", "handle",
                    &h.to_string(),
                ]);
            }
            if let Some(h) = handle_for("saddr", "FORWARD") {
                shell::execute_suppressed(&[
                    BIN_NFT, "delete", "rule", "inet", "eng", "FORWARD", "handle",
                    &h.to_string(),
                ]);
            }
        }
        if direction & direction::INCOMING == direction::INCOMING {
            if let Some(h) = handle_for("daddr", "PREROUTING") {
                shell::execute_suppressed(&[
                    BIN_NFT, "delete", "rule", "inet", "eng", "PREROUTING", "handle",
                    &h.to_string(),
                ]);
            }
            if let Some(h) = handle_for("daddr", "FORWARD") {
                shell::execute_suppressed(&[
                    BIN_NFT, "delete", "rule", "inet", "eng", "FORWARD", "handle",
                    &h.to_string(),
                ]);
            }
        }
    }
}
