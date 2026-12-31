# evillimiter-rs

A Rust port of [evillimiter-ng](https://github.com/KevinCrrl/evillimiter-ng) —
monitors, analyzes and limits the bandwidth of devices on a **local network you
administer**.

It positions the machine as a man-in-the-middle via ARP spoofing, then uses
Linux traffic control (`tc` HTB) and `nftables` to rate-limit, block, monitor
and analyze per-host traffic.

> **Legal / intended use.** Use this only on networks you own or are explicitly
> authorized to administer. ARP spoofing a network without permission is illegal
> in many jurisdictions. See the upstream project's `LEGAL.md`.

## Requirements

- Linux
- root privileges (raw sockets, `tc`, `nftables`, `sysctl`)
- `tc` (iproute2), `nft` (nftables) and `sysctl` available on `PATH`

## Build

```sh
cargo build --release
# binary: target/release/evillimiter-rs
```

## Run

```sh
sudo ./target/release/evillimiter-rs                 # auto-resolve everything
sudo ./target/release/evillimiter-rs -i eth0 -g 192.168.1.1
sudo ./target/release/evillimiter-rs --shh           # shell mode (no banner)
```

### CLI flags

| Flag | Description |
|------|-------------|
| `-i, --interface`   | Network interface (auto-resolved if unset) |
| `-g, --gateway-ip`  | Gateway IP (auto-resolved if unset) |
| `-m, --gateway-mac` | Gateway MAC (auto-resolved if unset) |
| `-n, --netmask`     | Netmask (auto-resolved if unset) |
| `-s, --shh`         | Shell mode: hide banners, allow system commands |
| `-v, --version`     | Print version and exit |

### Interactive commands

```
scan [-r <range>] [-i <1|2|3>]        Scan for online hosts
hosts                                 List discovered hosts
add <ip> [-m <mac>] [-n <name>]       Add a custom host
limit <id> <rate> [-u] [-d]           Limit bandwidth (e.g. limit 4 100kbit)
block <id> [-u] [-d]                  Block internet access
free <id>                             Remove limits/blocks
monitor [-w <id>] [-i <ms>]           Live bandwidth monitor (q/Ctrl-C to quit)
analyze <id> [-d <seconds>]           Analyze traffic without limiting
watch [add|remove|set] ...            Reconnect detection
export-json <path> / import-json <p>  Persist hosts (base64, interoperable)
sleep <seconds> / clear / help / exit
```

Identifiers accept a host id, IP, MAC, comma-separated list, or `all`.
Commands can be chained with `&&`; lines starting with `#` are comments.
On startup, commands in `/etc/evillimiter_ng` are executed if present.

## Architecture

The crate mirrors the upstream Python layout module-for-module:

| Module | Role |
|--------|------|
| `console` | ANSI output, banner, external-command runners |
| `net::arp` | ARP packet build/send/receive (via `pnet`, replacing scapy) |
| `net::scan` | ARP sweep host discovery + reconnect detection |
| `net::spoof` | Periodic ARP spoofing (MITM) |
| `net::limit` | `tc` HTB classes + `nftables` marking/dropping |
| `net::monitor` | Passive per-host traffic accounting (packet sniff) |
| `net::watch` | Periodic rescans, emits reconnect events |
| `envnet` | Root/OS checks, interface/gateway/netmask/MAC resolution, setup/teardown |
| `manager` | `CoreLimiter` — orchestrates all subsystems |
| `menu` | Interactive REPL |

## License

GPL-2.0-only, matching the upstream project.
