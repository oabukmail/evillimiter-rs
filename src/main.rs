// Rust port of evillimiter-ng
// SPDX-License-Identifier: GPL-2.0-only
//
// evillimiter-rs — monitors, analyzes and limits the bandwidth of devices on a
// local network you administer. Faithful Rust port of evillimiter-ng.
//
// Requires root and Linux (uses raw sockets, tc and nftables).

mod console;
mod envnet;
mod errors;
mod globals;
mod manager;
mod menu;
mod net;

use clap::Parser;
use console::banner::main_banner;
use console::io;
use envnet::RawArgs;
use errors::Error;
use globals::{DESCRIPTION, VERSION};
use manager::CoreLimiter;
use menu::MainMenu;

#[derive(Parser, Debug)]
#[command(name = "evillimiter-rs", about = DESCRIPTION, disable_version_flag = true)]
struct Cli {
    /// Network interface connected to the target network. Auto-resolved if unset.
    #[arg(short = 'i', long = "interface")]
    interface: Option<String>,

    /// Default gateway IP address. Auto-resolved if unset.
    #[arg(short = 'g', long = "gateway-ip")]
    gateway_ip: Option<String>,

    /// Gateway MAC address. Auto-resolved if unset.
    #[arg(short = 'm', long = "gateway-mac")]
    gateway_mac: Option<String>,

    /// Netmask for the network. Auto-resolved if unset.
    #[arg(short = 'n', long = "netmask")]
    netmask: Option<String>,

    /// Display the program version and exit.
    #[arg(short = 'v', long = "version")]
    version: bool,

    /// Shell mode: type commands, hide banners and flashy elements.
    #[arg(short = 's', long = "shh")]
    shh: bool,
}

/// Read optional init commands from `/etc/evillimiter_ng`.
fn load(init_file: &str) -> Option<Vec<String>> {
    let content = std::fs::read_to_string(init_file).ok()?;
    let commands: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if commands.is_empty() {
        None
    } else {
        Some(commands)
    }
}

fn main() {
    // Environment / privilege checks.
    if let Err(e) = envnet::check_env() {
        match e {
            Error::Permission(_) => io::error("Run as root."),
            Error::UnsupportedSystem(_) => io::error("Run under Linux"),
            other => io::error(other.to_string()),
        }
        std::process::exit(1);
    }

    let cli = Cli::parse();

    if cli.version {
        io::print_line(format!(
            "EvilLimiter Rust Edition Version {}",
            io::bold_lightblue(VERSION)
        ));
        return;
    }

    let shh = cli.shh;
    let raw = RawArgs {
        interface: cli.interface,
        gateway_ip: cli.gateway_ip,
        gateway_mac: cli.gateway_mac,
        netmask: cli.netmask,
    };

    let args = match envnet::process_arguments(&raw, !shh) {
        Ok(a) => a,
        Err(msg) => {
            io::error(msg);
            std::process::exit(1);
        }
    };

    if !shh {
        io::print_line(main_banner());
    }

    if let Err(e) = envnet::initialize(&args.interface, !shh) {
        io::error(e.to_string());
        std::process::exit(1);
    }

    let core = match CoreLimiter::new(
        Some(args.interface.clone()),
        Some(args.gateway_ip.clone()),
        Some(args.gateway_mac.clone()),
        Some(args.netmask.clone()),
        true,  // verify_vars
        false, // auto_initialize (already initialized above)
        false, // auto_stop (teardown handled below)
        !shh,  // show_io
    ) {
        Ok(c) => c,
        Err(e) => {
            io::error(e.to_string());
            std::process::exit(1);
        }
    };

    let mut menu = MainMenu::new(core, shh);
    menu.start(load("/etc/evillimiter_ng"));

    envnet::stop_eng(&args.interface);
}
