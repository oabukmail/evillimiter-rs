// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// Interactive command menu (REPL). Replaces menus/main_menu.py. Uses rustyline
// for line editing/history and comfy-table for tabular output.

use crate::console::banner::main_banner;
use crate::console::io;
use crate::manager::CoreLimiter;
use crate::net::host::Host;
use crate::net::scan::ScanIntensity;
use crate::net::utils::ByteValue;
use comfy_table::{Cell, Table};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use rustyline::error::ReadlineError;
use rustyline::DefaultEditor;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct MainMenu {
    core: CoreLimiter,
    sh_mode: bool,
    prompt: String,
    active: bool,
}

impl MainMenu {
    pub fn new(core: CoreLimiter, sh_mode: bool) -> MainMenu {
        let prompt = if sh_mode {
            let host = hostname::get()
                .ok()
                .and_then(|h| h.into_string().ok())
                .unwrap_or_else(|| "localhost".into());
            let cwd = std::env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "/".into());
            format!("root@{host}:{cwd} # ")
        } else {
            ">>> ".to_string()
        };

        let menu = MainMenu {
            core,
            sh_mode,
            prompt,
            active: false,
        };
        if !menu.sh_mode {
            menu.print_help_reminder();
        }
        menu
    }

    fn print_help_reminder(&self) {
        io::print_line(format!(
            "Type {} or {} to show command information.",
            io::lightyellow("help"),
            io::lightyellow("-h")
        ));
    }

    /// Execute a single command line, honoring `#` comments and `&&` chaining.
    pub fn runcom(&mut self, command: &str) {
        if command.trim_start().starts_with('#') {
            return;
        }
        for subcommand in command.split("&&") {
            let sub = subcommand.trim();
            if sub.is_empty() {
                continue;
            }
            let tokens = match shlex::split(sub) {
                Some(t) if !t.is_empty() => t,
                _ => continue,
            };
            self.dispatch(&tokens, sub);
        }
    }

    fn dispatch(&mut self, tokens: &[String], raw: &str) {
        let cmd = tokens[0].as_str();
        let rest = &tokens[1..];
        match cmd {
            "scan" => self.handle_scan(rest),
            "hosts" => self.handle_hosts(),
            "limit" => self.handle_limit(rest),
            "block" => self.handle_block(rest),
            "free" => self.handle_free(rest),
            "add" => self.handle_add(rest),
            "monitor" => self.handle_monitor(rest),
            "analyze" => self.handle_analyze(rest),
            "watch" => self.handle_watch(rest),
            "sleep" => self.handle_sleep(rest),
            "clear" => self.handle_clear(),
            "export-json" => self.handle_export(rest),
            "import-json" => self.handle_import(rest),
            "help" | "--help" | "-h" => self.handle_help(),
            "exit" => self.handle_exit(),
            _ => {
                if self.sh_mode {
                    // Fall through to the system shell, like the original.
                    let _ = std::process::Command::new(&tokens[0])
                        .args(&tokens[1..])
                        .status();
                } else {
                    io::error("Invalid command.");
                    self.handle_help();
                }
                let _ = raw;
            }
        }
    }

    pub fn start(&mut self, init_commands: Option<Vec<String>>) {
        self.active = true;

        if let Some(cmds) = init_commands {
            for command in cmds {
                self.runcom(&command);
            }
        }

        let mut editor = match DefaultEditor::new() {
            Ok(e) => e,
            Err(_) => return,
        };

        while self.active {
            match editor.readline(&self.prompt) {
                Ok(line) => {
                    let _ = editor.add_history_entry(line.as_str());
                    self.runcom(&line);
                }
                Err(ReadlineError::Interrupted) => {
                    // Ctrl-C
                    self.core.interrupt();
                    break;
                }
                Err(ReadlineError::Eof) => {
                    self.runcom("exit");
                }
                Err(_) => break,
            }
        }
    }

    // --- handlers ---------------------------------------------------------

    fn handle_scan(&mut self, args: &[String]) {
        let range = flag_value(args, "-r", "--range");
        let intensity = flag_value(args, "-i", "--intensity");
        let hosts = self.core.scan(range.as_deref(), intensity.as_deref(), false);
        if let Some(hosts) = hosts {
            if !hosts.is_empty() {
                io::ok(format!(
                    "{} hosts discovered.",
                    io::lightyellow(hosts.len().to_string())
                ));
            }
        }
        io::newline();
    }

    fn handle_hosts(&mut self) {
        let mut table = Table::new();
        table.set_header(vec![
            Cell::new("ID"),
            Cell::new("IP address"),
            Cell::new("MAC address"),
            Cell::new("Hostname"),
            Cell::new("Status"),
        ]);

        let hosts = self.core.hosts.lock().unwrap().clone();
        for (idx, host) in hosts.iter().enumerate() {
            table.add_row(vec![
                Cell::new(idx.to_string()),
                Cell::new(&host.ip),
                Cell::new(&host.mac),
                Cell::new(host.name_display()),
                Cell::new(strip_ansi(&self.core.limiter.pretty_status(host))),
            ]);
        }

        io::newline();
        println!("{table}");
        io::newline();
    }

    fn handle_limit(&mut self, args: &[String]) {
        let pos = positionals(args, &[("-u", "--upload"), ("-d", "--download")], true);
        if pos.len() < 2 {
            io::error("usage: limit <id> <rate> [--upload] [--download]");
            return;
        }
        let upload = flag_present(args, "-u", "--upload");
        let download = flag_present(args, "-d", "--download");
        self.core.limit(&pos[0], &pos[1], upload, download);
    }

    fn handle_block(&mut self, args: &[String]) {
        let pos = positionals(args, &[("-u", "--upload"), ("-d", "--download")], true);
        if pos.is_empty() {
            io::error("usage: block <id> [--upload] [--download]");
            return;
        }
        let upload = flag_present(args, "-u", "--upload");
        let download = flag_present(args, "-d", "--download");
        self.core.block(&pos[0], upload, download);
    }

    fn handle_free(&mut self, args: &[String]) {
        let pos = positionals(args, &[], true);
        if pos.is_empty() {
            io::error("usage: free <id>");
            return;
        }
        self.core.free(&pos[0]);
    }

    fn handle_add(&mut self, args: &[String]) {
        let pos = positionals(args, &[("-m", "--mac"), ("-n", "--name")], false);
        if pos.is_empty() {
            io::error("usage: add <ip> [--mac <mac>] [--name <name>]");
            return;
        }
        let mac = flag_value(args, "-m", "--mac");
        let name = flag_value(args, "-n", "--name");
        self.core.add(&pos[0], mac.as_deref(), name.as_deref());
    }

    fn handle_sleep(&mut self, args: &[String]) {
        let pos = positionals(args, &[], false);
        if pos.is_empty() {
            io::error("usage: sleep <seconds>");
            return;
        }
        match pos[0].parse::<f64>() {
            Ok(secs) => std::thread::sleep(Duration::from_secs_f64(secs)),
            Err(_) => io::error("Seconds must be an int or float"),
        }
    }

    fn handle_export(&mut self, args: &[String]) {
        let pos = positionals(args, &[], false);
        if pos.is_empty() {
            io::error("usage: export-json <path>");
            return;
        }
        self.core.export_json(&pos[0]);
    }

    fn handle_import(&mut self, args: &[String]) {
        let pos = positionals(args, &[], false);
        if pos.is_empty() {
            io::error("usage: import-json <path>");
            return;
        }
        self.core.import_json(&pos[0]);
    }

    fn handle_clear(&mut self) {
        print!("\x1B[2J\x1B[H");
        let _ = std::io::stdout().flush();
        if !self.sh_mode {
            io::print_line(main_banner());
            self.print_help_reminder();
        }
    }

    fn handle_exit(&mut self) {
        self.core.interrupt();
        self.active = false;
    }

    fn handle_monitor(&mut self, args: &[String]) {
        let with_id = flag_value(args, "-w", "--with-id");
        let interval_arg = flag_value(args, "-i", "--interval");

        let mut interval = Duration::from_millis(500);
        if let Some(iv) = &interval_arg {
            match iv.parse::<u64>() {
                Ok(ms) => interval = Duration::from_millis(ms),
                Err(_) => {
                    io::error("Invalid interval.");
                    return;
                }
            }
        }

        let mut hosts_to_free: Vec<Arc<Host>> = Vec::new();
        if let Some(id) = &with_id {
            match self.core.get_hosts_by_ids(id) {
                Some(hosts) => {
                    for host in &hosts {
                        if !host.spoofed() {
                            hosts_to_free.push(Arc::clone(host));
                        }
                        self.core.arp_spoofer.add(host);
                        self.core.bandwidth_monitor.add(host);
                    }
                }
                None => {
                    io::error("Host not found.");
                }
            }
        }

        if self.collect_results().is_empty() {
            io::error("No hosts to be monitored.");
            return;
        }

        let _ = self.monitor_loop(interval);

        for host in &hosts_to_free {
            self.core.free_host(host);
        }
    }

    /// Full-screen refresh loop; exits on q / Esc / Ctrl-C.
    fn monitor_loop(&mut self, interval: Duration) -> std::io::Result<()> {
        enable_raw_mode()?;
        let result = (|| -> std::io::Result<()> {
            loop {
                let table = self.gen_monitor_table();
                print!("\x1B[2J\x1B[H");
                for line in table.lines() {
                    print!("{line}\r\n");
                }
                print!("\r\nPress q or Ctrl-C to stop.\r\n");
                std::io::stdout().flush()?;

                if event::poll(interval)? {
                    if let Event::Key(key) = event::read()? {
                        let ctrl_c = key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL);
                        if ctrl_c || key.code == KeyCode::Char('q') || key.code == KeyCode::Esc {
                            break;
                        }
                    }
                }
            }
            Ok(())
        })();
        disable_raw_mode()?;
        print!("\x1B[2J\x1B[H");
        let _ = std::io::stdout().flush();
        result
    }

    fn collect_results(&self) -> Vec<(Arc<Host>, crate::net::monitor::MonitorResult)> {
        let hosts = self.core.hosts.lock().unwrap().clone();
        let mut results: Vec<_> = hosts
            .into_iter()
            .filter_map(|h| self.core.bandwidth_monitor.get(&h).map(|r| (h, r)))
            .collect();
        // Limited/blocked hosts first.
        results.sort_by_key(|(h, _)| !(h.limited() || h.blocked()));
        results
    }

    fn gen_monitor_table(&self) -> String {
        let mut table = Table::new();
        table.set_header(vec![
            "ID",
            "IP address",
            "Hostname",
            "Current (per s)",
            "total",
            "Packets",
        ]);

        for (host, result) in self.collect_results() {
            let id = self
                .core
                .get_host_id(&host)
                .map(|i| i.to_string())
                .unwrap_or_default();
            table.add_row(vec![
                id,
                host.ip.clone(),
                host.name_display(),
                format!("{}\u{2191} {}\u{2193}", result.upload_rate, result.download_rate),
                format!(
                    "{}\u{2191} {}\u{2193}",
                    result.upload_total_size, result.download_total_size
                ),
                format!(
                    "{}\u{2191} {}\u{2193}",
                    result.upload_total_count, result.download_total_count
                ),
            ]);
        }
        table.to_string()
    }

    fn handle_analyze(&mut self, args: &[String]) {
        let pos = positionals(args, &[("-d", "--duration")], false);
        if pos.is_empty() {
            io::error("usage: analyze <id> [--duration <seconds>]");
            return;
        }
        let hosts = match self.core.get_hosts_by_ids(&pos[0]) {
            Some(h) if !h.is_empty() => h,
            _ => {
                io::error("No hosts to be analyzed.");
                return;
            }
        };

        let mut duration = 30u64;
        if let Some(d) = flag_value(args, "-d", "--duration") {
            match d.parse::<u64>() {
                Ok(v) => duration = v,
                Err(_) => {
                    io::error("Invalid duration.");
                    return;
                }
            }
        }

        let mut hosts_to_free: Vec<Arc<Host>> = Vec::new();
        let mut prev: Vec<(Arc<Host>, ByteValue, ByteValue)> = Vec::new();

        for host in &hosts {
            if !host.spoofed() {
                hosts_to_free.push(Arc::clone(host));
            }
            self.core.arp_spoofer.add(host);
            self.core.bandwidth_monitor.add(host);
            if let Some(r) = self.core.bandwidth_monitor.get(host) {
                prev.push((Arc::clone(host), r.upload_total_size, r.download_total_size));
            }
        }

        io::ok(format!("Analyzing traffic for {duration}s."));
        std::thread::sleep(Duration::from_secs(duration));

        let mut error_occurred = false;
        let mut current: std::collections::HashMap<String, (ByteValue, ByteValue)> =
            std::collections::HashMap::new();
        for host in &hosts {
            match self.core.bandwidth_monitor.get(host) {
                Some(r) => {
                    current.insert(host.ip.clone(), (r.upload_total_size, r.download_total_size));
                }
                None => {
                    io::error("Host reconnected during analysis.");
                    error_occurred = true;
                }
            }
        }

        io::ok("Cleaning up...");
        for host in &hosts_to_free {
            self.core.free_host(host);
        }
        if error_occurred {
            return;
        }

        // Compute per-host deltas.
        let mut rows: Vec<(String, String, String, u64, u64)> = Vec::new();
        let mut max_up = 1u64;
        let mut max_down = 1u64;
        for (host, prev_up, prev_down) in &prev {
            if let Some((cur_up, cur_down)) = current.get(&host.ip) {
                let up = cur_up.value.saturating_sub(prev_up.value);
                let down = cur_down.value.saturating_sub(prev_down.value);
                max_up = max_up.max(up);
                max_down = max_down.max(down);
                let id = self
                    .core
                    .get_host_id(host)
                    .map(|i| i.to_string())
                    .unwrap_or_default();
                rows.push((id, host.ip.clone(), host.name_display(), up, down));
            }
        }

        let mut up_table = Table::new();
        up_table.set_header(vec!["Id", "Ip", "Hostname", "Upload"]);
        let mut down_table = Table::new();
        down_table.set_header(vec!["Id", "Ip", "Hostname", "Download"]);

        for (id, ip, name, up, down) in &rows {
            up_table.add_row(vec![
                id.clone(),
                ip.clone(),
                name.clone(),
                format!("{} {}", bar(*up, max_up), ByteValue::new(*up)),
            ]);
            down_table.add_row(vec![
                id.clone(),
                ip.clone(),
                name.clone(),
                format!("{} {}", bar(*down, max_down), ByteValue::new(*down)),
            ]);
        }

        io::newline();
        println!("{up_table}");
        println!("{down_table}");
        io::newline();
    }

    fn handle_watch(&mut self, args: &[String]) {
        if args.is_empty() {
            self.watch_overview();
            return;
        }
        match args[0].as_str() {
            "add" => {
                let pos = positionals(&args[1..], &[], false);
                if pos.is_empty() {
                    io::error("usage: watch add <id>");
                    return;
                }
                if let Some(hosts) = self.core.get_hosts_by_ids(&pos[0]) {
                    for host in &hosts {
                        self.core.host_watcher.add(host);
                    }
                }
            }
            "remove" => {
                let pos = positionals(&args[1..], &[], false);
                if pos.is_empty() {
                    io::error("usage: watch remove <id>");
                    return;
                }
                if let Some(hosts) = self.core.get_hosts_by_ids(&pos[0]) {
                    for host in &hosts {
                        self.core.host_watcher.remove(host);
                    }
                }
            }
            "set" => {
                let pos = positionals(&args[1..], &[], false);
                if pos.len() < 2 {
                    io::error("usage: watch set <attribute> <value>");
                    return;
                }
                self.watch_set(&pos[0], &pos[1]);
            }
            _ => io::error("Invalid watch subcommand (add, remove, set)."),
        }
    }

    fn watch_set(&mut self, attribute: &str, value: &str) {
        match attribute.to_lowercase().as_str() {
            "range" | "iprange" | "ip_range" => match self.core.parse_iprange(value) {
                Some(range) => self.core.host_watcher.set_iprange(range),
                None => io::error("Invalid IP range."),
            },
            "interval" => match value.parse::<u64>() {
                Ok(v) => self.core.host_watcher.set_interval(v),
                Err(_) => io::error("Invalid interval."),
            },
            "intensity" | "scan_intensity" => {
                self.core
                    .host_watcher
                    .set_intensity(self.core.parse_scan_intensity(value));
            }
            _ => io::error(format!(
                "{} is an invalid settings attribute.",
                io::lightyellow(attribute)
            )),
        }
    }

    fn watch_overview(&mut self) {
        let mut watch_table = Table::new();
        watch_table.set_header(vec!["ID", "IP address", "MAC address"]);
        let mut set_table = Table::new();
        set_table.set_header(vec!["Attribute", "Value"]);
        let mut hist_table = Table::new();
        hist_table.set_header(vec!["ID", "Old IP address", "New IP address", "Time"]);

        let iprange = self.core.host_watcher.iprange();
        set_table.add_row(vec![
            "range".to_string(),
            format!("{} addresses", iprange.len()),
        ]);
        set_table.add_row(vec![
            "interval".to_string(),
            format!("{}s", self.core.host_watcher.interval()),
        ]);
        set_table.add_row(vec![
            "intensity".to_string(),
            self.core.host_watcher.intensity().to_string(),
        ]);

        for host in self.core.host_watcher.hosts() {
            let id = self
                .core
                .get_host_id(&host)
                .map(|i| i.to_string())
                .unwrap_or_default();
            watch_table.add_row(vec![id, host.ip.clone(), host.mac.clone()]);
        }

        for recon in self.core.host_watcher.log_list() {
            hist_table.add_row(vec![
                recon.old.mac.clone(),
                recon.old.ip.clone(),
                recon.new.ip.clone(),
                recon.time.clone(),
            ]);
        }

        io::newline();
        println!("{watch_table}");
        io::newline();
        println!("{set_table}");
        io::newline();
        println!("{hist_table}");
        io::newline();
    }

    fn handle_help(&self) {
        let _ = ScanIntensity::Normal; // keep import used across configs
        let help = r#"
Commands:
  scan [-r/--range <range>] [-i/--intensity <1|2|3>]   Scan for online hosts.
  hosts                                                List discovered hosts.
  add <ip> [-m/--mac <mac>] [-n/--name <name>]         Add a custom host.
  limit <id> <rate> [-u/--upload] [-d/--download]      Limit host bandwidth (e.g. limit 4 100kbit).
  block <id> [-u/--upload] [-d/--download]             Block host internet access.
  free <id>                                            Unlimit/unblock host(s).
  monitor [-w/--with-id <id>] [-i/--interval <ms>]     Live bandwidth monitor.
  analyze <id> [-d/--duration <seconds>]               Analyze traffic without limiting.
  watch [add <id> | remove <id> | set <attr> <value>]  Reconnect detection.
  export-json <path>                                   Export hosts (base64).
  import-json <path>                                   Import hosts (base64).
  sleep <seconds>                                      Wait for n seconds.
  clear                                                Clear the screen.
  help                                                 Show this help.
  exit                                                 Quit the application.

Identifiers may be a host id, an IP, a MAC, a comma-separated list, or "all".
"#;
        io::print_line(help);
    }
}

// --- small argument helpers ----------------------------------------------

/// Value of a `-x <v>` / `--long <v>` flag, if present.
fn flag_value(tokens: &[String], short: &str, long: &str) -> Option<String> {
    let mut iter = tokens.iter();
    while let Some(tok) = iter.next() {
        if tok == short || tok == long {
            return iter.next().cloned();
        }
    }
    None
}

/// Whether a boolean flag is present.
fn flag_present(tokens: &[String], short: &str, long: &str) -> bool {
    tokens.iter().any(|t| t == short || t == long)
}

/// Positional (non-flag) arguments.
///
/// `value_flags` are flags that consume a following value (so that value is not
/// mistaken for a positional). `has_bool_flags` indicates whether unrecognized
/// `-x` tokens should simply be skipped as boolean flags.
fn positionals(
    tokens: &[String],
    value_flags: &[(&str, &str)],
    _has_bool_flags: bool,
) -> Vec<String> {
    let mut result = Vec::new();
    let mut skip_next = false;
    for (i, tok) in tokens.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if tok.starts_with('-') {
            // If it is a value-taking flag, skip its value too.
            if value_flags.iter().any(|(s, l)| tok == s || tok == l) {
                skip_next = i + 1 < tokens.len();
            }
            continue;
        }
        result.push(tok.clone());
    }
    result
}

/// Remove ANSI color codes for embedding colored text inside a table cell.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip until 'm'
            for n in chars.by_ref() {
                if n == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A simple proportional text bar of fixed width.
fn bar(value: u64, max: u64) -> String {
    const WIDTH: usize = 30;
    let filled = if max == 0 {
        0
    } else {
        ((value as f64 / max as f64) * WIDTH as f64) as usize
    };
    let filled = filled.min(WIDTH);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(WIDTH - filled))
}

/// Start time helper kept for potential timing diagnostics.
#[allow(dead_code)]
fn _now() -> Instant {
    Instant::now()
}
