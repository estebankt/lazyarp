//! Finding the network interface to scan.

use crate::device::{format_mac, Mac};
use anyhow::{bail, Context, Result};
use ipnetwork::IpNetwork;
use pnet_datalink::NetworkInterface;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq)]
pub struct SelectedInterface {
    pub name: String,
    pub index: u32,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    /// The router that leads out of this network.
    pub gateway: Option<Ipv4Addr>,
}

/// An interface that could be scanned: it is up and has a MAC and an IPv4 address.
#[derive(Debug, Clone, PartialEq)]
struct Candidate {
    interface: SelectedInterface,
    /// Metric of the default route through this interface, if there is one.
    default_metric: Option<u32>,
    /// Bridges, containers and tunnels, as opposed to real network hardware.
    is_virtual: bool,
    has_link: bool,
}

struct DefaultRoute {
    interface: String,
    gateway: Ipv4Addr,
    metric: u32,
}

/// Pick the interface called `wanted`, or the best one if no name is given.
pub fn select_interface(wanted: Option<&str>) -> Result<SelectedInterface> {
    let candidates = candidates();
    if let Some(name) = wanted {
        return candidates
            .into_iter()
            .find(|c| c.interface.name == name)
            .map(|c| c.interface)
            .with_context(|| {
                format!(
                    "interface '{name}' can't be scanned: it doesn't exist, is down, or has no \
                     MAC or IPv4 address. See --list-interfaces."
                )
            });
    }
    match best(&candidates) {
        Some(candidate) => Ok(candidate.interface.clone()),
        None if candidates.is_empty() => {
            bail!("no network interface is up with an IPv4 address. Are you connected?")
        }
        None => bail!(
            "only virtual or disconnected interfaces found. Choose one with --interface; \
             see --list-interfaces."
        ),
    }
}

/// The interface that carries the default route, else any real hardware.
/// Virtual interfaces are only picked if traffic actually leaves through them.
fn best(candidates: &[Candidate]) -> Option<&Candidate> {
    candidates
        .iter()
        .filter(|c| c.has_link && (c.default_metric.is_some() || !c.is_virtual))
        .min_by_key(|c| {
            (
                c.default_metric.is_none(),
                c.default_metric,
                c.interface.index,
            )
        })
}

/// Human-readable table for `--list-interfaces`; `*` marks the automatic choice.
pub fn describe_interfaces() -> String {
    let candidates = candidates();
    if candidates.is_empty() {
        return "No interface is up with a MAC and an IPv4 address.\n".to_string();
    }
    let chosen = best(&candidates).map(|c| c.interface.index);
    let mut table = String::new();
    for c in &candidates {
        let marker = if chosen == Some(c.interface.index) {
            '*'
        } else {
            ' '
        };
        let mut notes = Vec::new();
        if c.default_metric.is_some() {
            notes.push("default route");
        }
        if c.is_virtual {
            notes.push("virtual");
        }
        if !c.has_link {
            notes.push("no link");
        }
        let address = format!("{}/{}", c.interface.ip, c.interface.prefix_len);
        let line = format!(
            "{marker} {:<16} {address:<19} {}  {}",
            c.interface.name,
            format_mac(&c.interface.mac),
            notes.join(", ")
        );
        table.push_str(line.trim_end());
        table.push('\n');
    }
    table
}

fn candidates() -> Vec<Candidate> {
    let routes = default_routes();
    pnet_datalink::interfaces()
        .iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .filter_map(|i| candidate(i, &routes))
        .collect()
}

fn candidate(iface: &NetworkInterface, routes: &[DefaultRoute]) -> Option<Candidate> {
    let mac = iface.mac.filter(|m| !m.is_zero())?.octets();
    let route = routes
        .iter()
        .filter(|r| r.interface == iface.name)
        .min_by_key(|r| r.metric);

    let networks: Vec<_> = iface
        .ips
        .iter()
        .filter_map(|network| match network {
            IpNetwork::V4(v4) if !v4.ip().is_loopback() && !v4.ip().is_unspecified() => Some(*v4),
            _ => None,
        })
        .collect();
    // With several addresses, use the one in the router's subnet.
    let network = networks
        .iter()
        .find(|n| route.is_some_and(|r| n.contains(r.gateway)))
        .or_else(|| networks.iter().find(|n| !n.ip().is_link_local()))
        .or(networks.first())?;

    Some(Candidate {
        interface: SelectedInterface {
            name: iface.name.clone(),
            index: iface.index,
            mac,
            ip: network.ip(),
            prefix_len: network.prefix(),
            gateway: route.map(|r| r.gateway).filter(|g| !g.is_unspecified()),
        },
        default_metric: route.map(|r| r.metric),
        is_virtual: is_virtual(&iface.name),
        has_link: iface.is_running(),
    })
}

/// Real network hardware has a `device` link in sysfs; bridges, veths and
/// tunnels don't.
#[cfg(target_os = "linux")]
fn is_virtual(name: &str) -> bool {
    !std::path::Path::new("/sys/class/net")
        .join(name)
        .join("device")
        .exists()
}

#[cfg(not(target_os = "linux"))]
fn is_virtual(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "utun", "awdl", "llw", "bridge", "vmnet", "ap", "anpi", "gif", "stf", "feth",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

#[cfg(target_os = "linux")]
fn default_routes() -> Vec<DefaultRoute> {
    std::fs::read_to_string("/proc/net/route")
        .map(|table| parse_proc_net_route(&table))
        .unwrap_or_default()
}

/// Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
/// Addresses are hexadecimal in the machine's byte order.
#[cfg(target_os = "linux")]
fn parse_proc_net_route(table: &str) -> Vec<DefaultRoute> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;

    let parse = |line: &str| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let hex = |i: usize| u32::from_str_radix(fields.get(i)?, 16).ok();
        let (destination, gateway, flags, mask) = (hex(1)?, hex(2)?, hex(3)?, hex(7)?);
        let is_default = destination == 0 && mask == 0 && flags & (RTF_UP | RTF_REJECT) == RTF_UP;
        is_default.then_some(DefaultRoute {
            interface: fields[0].to_string(),
            gateway: Ipv4Addr::from(gateway.to_ne_bytes()),
            metric: fields.get(6)?.parse().ok()?,
        })
    };
    table.lines().skip(1).filter_map(parse).collect()
}

#[cfg(target_os = "macos")]
fn default_routes() -> Vec<DefaultRoute> {
    std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()
        .and_then(|output| parse_route_get(&String::from_utf8_lossy(&output.stdout)))
        .into_iter()
        .collect()
}

/// Parses `route -n get default`, which prints "key: value" lines.
#[cfg(any(target_os = "macos", test))]
fn parse_route_get(output: &str) -> Option<DefaultRoute> {
    let value = |key: &str| {
        output
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(k, _)| k.trim() == key)
            .map(|(_, v)| v.trim())
    };
    Some(DefaultRoute {
        interface: value("interface")?.to_string(),
        gateway: value("gateway")?.parse().ok()?,
        metric: 0,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn default_routes() -> Vec<DefaultRoute> {
    Vec::new()
}

/// The name of this machine.
pub fn own_hostname() -> Option<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").or_else(|_| {
        let output = std::process::Command::new("hostname").output()?;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&output.stdout).into_owned())
    });
    name.ok().map(|n| n.trim().to_string())
}

/// Whether we may open a raw socket (needs root or cap_net_raw on Linux).
pub fn can_open_raw_socket(name: &str) -> Result<bool> {
    use std::io::ErrorKind::{NotFound, PermissionDenied};

    let iface = pnet_interface(name).context("the interface disappeared")?;
    match pnet_datalink::channel(&iface, pnet_datalink::Config::default()) {
        Ok(_) => Ok(true),
        // macOS reports missing access to /dev/bpf as "not found".
        Err(e) if matches!(e.kind(), PermissionDenied | NotFound) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("can't open a raw socket on {name}")),
    }
}

pub fn pnet_interface(name: &str) -> Option<NetworkInterface> {
    pnet_datalink::interfaces()
        .into_iter()
        .find(|i| i.name == name)
}

impl SelectedInterface {
    /// Whether an address belongs to this network.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = subnet_mask(self.prefix_len);
        u32::from(ip) & mask == u32::from(self.ip) & mask
    }

    /// The subnet as text, such as "192.168.1.0/24".
    pub fn subnet(&self) -> String {
        let network = u32::from(self.ip) & subnet_mask(self.prefix_len);
        format!("{}/{}", Ipv4Addr::from(network), self.prefix_len)
    }

    /// Every other address in the subnet of the given size around our own.
    pub fn neighbours(&self, prefix_len: u8) -> Vec<Ipv4Addr> {
        subnet_hosts(self.ip, prefix_len)
            .into_iter()
            .filter(|ip| *ip != self.ip)
            .collect()
    }
}

fn subnet_mask(prefix_len: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix_len.min(32)))
        .unwrap_or(0)
}

/// All host addresses in a subnet, without the network and broadcast address.
fn subnet_hosts(ip: Ipv4Addr, prefix_len: u8) -> Vec<Ipv4Addr> {
    let mask = subnet_mask(prefix_len);
    let first = u32::from(ip) & mask;
    let last = first | !mask;
    match prefix_len {
        32.. => Vec::new(),
        // A /31 link has two hosts and no network or broadcast address.
        31 => vec![first.into(), last.into()],
        _ => (first + 1..last).map(Ipv4Addr::from).collect(),
    }
}

#[cfg(test)]
impl SelectedInterface {
    pub fn example() -> Self {
        SelectedInterface {
            name: "eth0".to_string(),
            index: 1,
            mac: [2, 0, 0, 0, 0, 5],
            ip: Ipv4Addr::new(192, 168, 1, 5),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, index: u32, ip: &str, prefix_len: u8) -> SelectedInterface {
        SelectedInterface {
            name: name.to_string(),
            index,
            ip: ip.parse().unwrap(),
            prefix_len,
            ..SelectedInterface::example()
        }
    }

    fn make_candidate(name: &str, index: u32, metric: Option<u32>, is_virtual: bool) -> Candidate {
        Candidate {
            interface: iface(name, index, "192.168.1.5", 24),
            default_metric: metric,
            is_virtual,
            has_link: true,
        }
    }

    fn best_name(candidates: &[Candidate]) -> Option<&str> {
        best(candidates).map(|c| c.interface.name.as_str())
    }

    #[test]
    fn prefers_the_default_route_with_the_lowest_metric() {
        let candidates = [
            make_candidate("eth0", 2, None, false),
            make_candidate("wlan0", 3, Some(600), false),
            make_candidate("eth1", 4, Some(100), false),
        ];
        assert_eq!(best_name(&candidates), Some("eth1"));
    }

    #[test]
    fn picks_a_bridge_only_if_it_carries_the_default_route() {
        let docker = make_candidate("br-1234", 2, None, true);
        assert_eq!(best_name(std::slice::from_ref(&docker)), None);
        assert_eq!(
            best_name(&[docker, make_candidate("eth0", 9, None, false)]),
            Some("eth0")
        );
        assert_eq!(
            best_name(&[make_candidate("br0", 5, Some(0), true)]),
            Some("br0")
        );
    }

    #[test]
    fn skips_unplugged_interfaces() {
        let mut unplugged = make_candidate("eth0", 2, None, false);
        unplugged.has_link = false;
        assert_eq!(best_name(&[unplugged]), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_the_linux_route_table() {
        let gateway = u32::from_ne_bytes([192, 168, 1, 1]);
        let table = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             wlan0\t00000000\t{gateway:08X}\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{gateway:08X}\t0203\t0\t0\t50\t00000000\t0\t0\t0\n\
             docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
        );
        let routes = parse_proc_net_route(&table);
        assert_eq!(
            routes.len(),
            1,
            "rejected and non-default routes don't count"
        );
        assert_eq!(routes[0].interface, "wlan0");
        assert_eq!(routes[0].gateway.to_string(), "192.168.1.1");
        assert_eq!(routes[0].metric, 600);
    }

    #[test]
    fn parses_the_macos_default_route() {
        let output = "   route to: default\ndestination: default\n       mask: default\n    \
                      gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE>\n";
        let route = parse_route_get(output).unwrap();
        assert_eq!(route.interface, "en0");
        assert_eq!(route.gateway.to_string(), "192.168.1.1");
        assert!(parse_route_get("route: writing to routing socket: not in table").is_none());
    }

    #[test]
    fn subnet_hosts_slash24() {
        let hosts = subnet_hosts("192.168.1.77".parse().unwrap(), 24);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0].to_string(), "192.168.1.1");
        assert_eq!(hosts[253].to_string(), "192.168.1.254");
    }

    #[test]
    fn subnet_hosts_of_tiny_subnets() {
        let count = |prefix| subnet_hosts("10.0.0.0".parse().unwrap(), prefix).len();
        assert_eq!(count(30), 2);
        assert_eq!(count(31), 2);
        assert_eq!(count(32), 0);
    }

    #[test]
    fn neighbours_leave_out_our_own_address() {
        let hosts = iface("eth0", 1, "192.168.1.77", 24).neighbours(24);
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&"192.168.1.77".parse().unwrap()));
    }

    #[test]
    fn contains_only_its_own_subnet() {
        let contains =
            |prefix, ip: &str| iface("eth0", 1, "10.1.2.3", prefix).contains(ip.parse().unwrap());
        assert!(contains(24, "10.1.2.254"));
        assert!(!contains(24, "10.1.3.1"));
        assert!(contains(8, "10.200.0.1"));
        assert!(contains(0, "8.8.8.8"));
        assert!(!contains(32, "10.1.2.4"));
    }

    #[test]
    fn neighbours_in_part_of_a_big_subnet() {
        let hosts = iface("eth0", 1, "10.1.2.3", 8).neighbours(20);
        assert_eq!(hosts.len(), 4093);
        assert_eq!(hosts[0].to_string(), "10.1.0.1");
    }
}
