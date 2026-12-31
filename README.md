# lazyarp

ARP-based network scanner with a terminal UI. Think Fing, but keyboard-driven and fast.

```
┌ Devices: 8 online ──────────────────┐┌ Details ────────────────────────────────────────────┐
│  ● 🌐 192.168.1.1  Archer AX55 (gw) ││ Name       Office Printer                           │
│> ● 🖨  192.168.1.10 Office Printer   ││ Type       Printer                                  │
│  ● 📱 192.168.1.12 Pixel-8          ││ Why        vendor Brother industries, LTD., called  │
│  ● 🗄  192.168.1.20 attic            ││            "Office Printer", announces printing     │
│  ● 📺 192.168.1.21 Living Room TV   ││            (IPP), port 9100 open, and 1 more        │
│  ● 💻 192.168.1.34 raspberrypi      ││ Model      HL-L2350DW                               │
│  ● 💻 192.168.1.42 laptop (you)     ││ IP         192.168.1.10                             │
│  ● 💡 192.168.1.57 Espressif Inc.   ││ MAC        00:1B:A9:12:34:56                        │
│                                     ││ Vendor     Brother industries, LTD.                 │
│                                     ││ Online     01:10:23                                 │
│                                     ││ First seen 01:10:23                                 │
│                                     ││ Open ports 80 HTTP, 631 IPP printing, 9100 Raw      │
│                                     ││            printing                                 │
│                                     ││ Services   ipp                                      │
└─────────────────────────────────────┘└─────────────────────────────────────────────────────┘
┌ lazyarp DONE wlan0 (passive) ──────────────────────────────────────────────────────────────┐
│01:10:23 Sweep #1 complete: 8 devices online                                                │
└────────────────────────────────────────────────────────────────── ? help  / filter  q quit ┘
```

## Features

- Finds every device that answers ARP, including those that ignore pings. Root is optional.
- Works out what a device is by asking it (mDNS, UPnP), by asking the router for its name, and from its vendor and open ports. The details show the reasons.
- Remembers devices between runs, marks new ones, and lets you give them names.
- Scans 30 common TCP ports of each device in the background.
- Filters by name, type, vendor, address or `new`, and copies addresses to the clipboard.
- Prints a single scan as JSON for scripts.

## Install

Download the file for your system from the [latest release](https://github.com/estebankt/lazyarp/releases/latest), then:

```bash
# Debian 13, Ubuntu 24.04 or newer
sudo apt install ./lazyarp_*_amd64.deb

# Fedora
sudo dnf install ./lazyarp-*.x86_64.rpm

# other Linux systems and macOS
tar xzf lazyarp-v*.tar.gz lazyarp
sudo mkdir -p /usr/local/bin
sudo install lazyarp /usr/local/bin/
```

- The Linux files are for x86_64. On systems such as Debian 12 and Ubuntu 22.04, use the archive. It prints a warning about `GLIBC_2.39` there, which you can ignore.
- On Arch Linux, you can also run `makepkg -si` in `packaging/aur`, which makes a package out of the archive.
- macOS may block the program if you downloaded it with a browser, because it isn't signed with an Apple certificate. Building it yourself avoids that.

Copying to the clipboard needs `wl-clipboard` on Wayland, and `xclip` or `xsel` on X11.

## Build

You need [Rust](https://rustup.rs) 1.88 or newer and nothing else.

```bash
cargo install --path .     # puts lazyarp into ~/.cargo/bin

# or without installing it
cargo build --release
./target/release/lazyarp
```

## Run

```bash
lazyarp                    # scan the network you are connected to
lazyarp -i eth0            # use another interface (see --list-interfaces)
lazyarp --no-port-scan     # scan a device's ports only when you press Enter
lazyarp --json             # scan once, print JSON and exit

# for example, everything that joined in the last 24 hours
lazyarp --json | jq '.devices[] | select(.is_new)'
```

### With or without root

Without privileges, lazyarp runs in passive mode. It sends a small UDP packet to every address, which makes the kernel look for the device, and reads the result from the kernel's neighbour table.

As root it switches to active mode and sends the ARP requests itself. That is faster on large networks and works for subnets up to /16 instead of /20. On Linux, one capability is enough:

```bash
sudo setcap cap_net_raw+ep "$(command -v lazyarp)"
```

With `sudo`, the list of known devices ends up in root's home directory instead of yours. The status line at the bottom shows which mode is in use.

## Keys

| key | action |
|-----|--------|
| `j` / `k`, arrows | move |
| `g` / `G` | first / last device |
| `/` | filter by name, type, vendor, address, or `new` |
| `Esc` | clear the filter |
| `Enter` | scan the device's ports again |
| `n` | give the device a name |
| `y` | copy its IP address |
| `r` | scan the network again |
| `p` | switch port scans of all devices on or off |
| `l` | log |
| `C` | forget all devices on this network |
| `?` | help |
| `q` / `Ctrl+C` | quit |

`●` is online, `○` was here before. A device counts as gone after it misses two sweeps, about a minute.

## How it works

- **Scanner**: sweeps the subnet every 30 seconds.
- **mDNS**: asks everyone at once and each device directly which services it offers, and reads names and models from the answers.
- **UPnP**: searches for devices and fetches their descriptions, which contain names and models.
- **Reverse DNS**: asks the router for the names it knows from DHCP.
- **Port scans**: try to connect to 30 ports, four devices at a time.

Each finding is a piece of evidence with a weight. The type is whatever the evidence adds up to, and stays unknown if there is too little.

Vendors come from the IEEE's table in `assets/oui.csv`, which is built into the program. To update it:

```bash
curl -L -o assets/oui.csv https://standards-oui.ieee.org/oui/oui.csv
```

### What it remembers

Devices and names are kept in `~/.local/state/lazyarp/devices.json` (on macOS in `~/Library/Application Support/lazyarp`), readable only by you. Networks are told apart by the MAC address of their router. Devices that stay away for 30 days are forgotten unless you named them.

## Good to know

- Port scans are noticeable. On a network that isn't yours, use `--no-port-scan`.
- Phones often use a random MAC address, shown as "Private address". When it changes, the phone looks like a new device.
- Some devices say nothing about themselves and stay `❓`. Give them a name with `n`.
- It scans one IPv4 network at a time. Restart it after switching networks.
- macOS is supported but less tested than Linux.

## Development

```bash
cargo test

# Scans a simulated network and checks the result. Takes a minute, Linux only.
# Add sudo where unprivileged user namespaces are disabled.
python3 tests/network.py target/debug/lazyarp
```
