# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What This Is

`lazyarp` is a Rust TUI that finds the devices on the local network by ARP and works out what they are: name, type, model, system, open ports. It runs on Linux and macOS, with or without root.

## Common Commands

```bash
cargo build                # debug build; the release build uses LTO and is slow
cargo test
cargo test selection       # tests whose name contains "selection"
cargo clippy --all-targets -- -D warnings
cargo fmt

# End-to-end: scans a simulated network in namespaces. A minute, Linux only.
# Add sudo where unprivileged user namespaces are disabled.
python3 tests/network.py target/debug/lazyarp

# Does it still compile for macOS? (after `rustup target add aarch64-apple-darwin`)
cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings

# Try it without touching the real list of known devices
XDG_STATE_HOME=/tmp/lazyarp-test target/debug/lazyarp --json
```

There are no system dependencies. `assets/oui.csv` is the IEEE vendor table, embedded at compile time; the README says how to update it.

## Architecture

Concurrent tasks share `SharedState` (`app.rs`), a mutex around `AppState` plus notifications:

- `update()` changes the state and wakes everyone who waits with `subscribe()`; `lock()` is for reading.
- The lock is only held for short synchronous sections, never across an await.

`main.rs` picks the interface and the mode, loads what earlier runs saved, and starts these tasks:

| Task | File | What it does |
|------|------|--------------|
| Scanner | `network/scanner.rs` | Sweeps every 30 s or on `r`. Active mode sends ARP requests over a raw socket. Passive mode sends UDP to every address and reads the kernel's neighbour table (`neighbors.rs`). |
| mDNS | `network/mdns.rs` | Multicast questions with growing pauses, direct questions to each device, follow-ups for the services it lists |
| UPnP | `network/ssdp.rs` | Searches directly and by multicast, then fetches the descriptions over HTTP |
| Reverse DNS | `network/rdns.rs` | Asks the router for the names it knows from DHCP |
| Port scans | `network/port_scanner.rs` | 30 ports, 4 devices at a time: requested ones first, then the selected one, then the rest |
| Saving | `main.rs`, `memory.rs` | Every 5 minutes, after renaming or clearing, and at the end |
| TUI | `tui.rs`, `ui/` | Draws only when something changed. With `--json`, `json.rs` takes its place. |

Shared parts: `schedule.rs` decides which devices to ask and when to ask again, `dns.rs` reads and writes DNS packets, `http.rs` does one small GET, `udp.rs` opens sockets, `interface.rs` finds the interface, its subnet and the gateway.

### Devices

- `AppState::devices` is keyed by MAC address. The selection is a MAC address, too, not a row.
- A device that misses two sweeps becomes `Inactive`. It stays in the list, sorted last.
- Listeners report what they learn by IP address with `record_finding()`. Findings that arrive before the scanner has seen the device wait for it.
- A network is recognised by its router's MAC address. Only then do its known devices appear, and devices that joined later than an hour after the network's first scan count as new for a day.
- Names from the user are stored apart from the networks and apply everywhere.

### Identification

`identify.rs` holds the rules. Each one turns something we saw (vendor, name, model, service, port, UPnP type) into `Evidence`: a type, a weight in percent and a reason that the user gets to see. `weigh()` in `device.rs` combines them. Independent hints add up, a weight of 100 settles it, and an exact tie means unknown.

- Names work the same way: each source has a worth, the best one wins, and machine-made names count for nothing.
- A test makes sure that every vendor rule matches at least one vendor in the OUI table.
- Weights are for hints *on their own*. A vendor that makes everything gets a low one.

## Tests

Unit tests sit next to the code. `app::testing` builds states, `dns::testing` builds packets, `Device::example()` is a device without any hints. Screens are tested with ratatui's `TestBackend`.

Test data is made up, or recorded from software running in a namespace. Packets from a real network contain people's names and addresses.

## Known Gotchas

- **ARP replies are read in a thread that does nothing else.** The socket's buffer holds less than one round of a /24, so any delay there loses devices.
- **Firewalls** (ufw, for example) drop answers to multicast questions. A packet sent directly to a device first lets its answers in, but only on the same socket.
- `/proc/net/arp` keeps devices that left long ago. On Linux the neighbour table is read over netlink, which says when an entry was last confirmed.
- `dns.rs` is lenient on purpose. Devices send names with apostrophes, spaces and emoji, and broken records next to good ones.
- `socket2` needs its `all` feature for `set_reuse_port`, which macOS needs to share port 5353.
- Avahi and systemd-resolved may both use port 5353. We share it with `SO_REUSEADDR`.
- `COMMON_PORTS` must stay sorted by port number (`common_ports_sorted` checks it).
- `wl-copy` must **not** be waited on: it stays alive to serve the clipboard.
- The version in `Cargo.toml`, `packaging/aur/PKGBUILD` and `packaging/homebrew/lazyarp.rb` must match the release tag. Pushing a `v*` tag publishes a release.
