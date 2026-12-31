//! The kernel's neighbour (ARP) table, readable without privileges.
//!
//! On Linux it is read over netlink instead of from /proc/net/arp: that file
//! also lists devices that left long ago, and doesn't say which ones those are.

use crate::device::Mac;
use crate::network::interface::SelectedInterface;
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

/// An entry confirmed this recently counts, whatever state it is in now.
const FRESH: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Neighbor {
    /// The device answered `age` ago.
    Confirmed { mac: Mac, age: Duration },
    /// No proof yet. The kernel is asking, or will once we send something.
    Pending,
    /// The kernel asked and got no answer.
    Unreachable,
}

#[cfg(target_os = "linux")]
pub use linux::read_neighbors;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::Read;

    // From linux/netlink.h, linux/rtnetlink.h and linux/neighbour.h.
    const AF_NETLINK: i32 = 16;
    const NETLINK_ROUTE: i32 = 0;
    const SOCK_RAW: i32 = 3;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const RTM_NEWNEIGH: u16 = 28;
    const RTM_GETNEIGH: u16 = 30;
    const AF_INET: u8 = 2;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const NDA_CACHEINFO: u16 = 3;
    const NUD_REACHABLE: u16 = 0x02;
    const NUD_FAILED: u16 = 0x20;
    const NUD_NOARP: u16 = 0x40;
    const NUD_PERMANENT: u16 = 0x80;
    /// Kernel timestamps count in units of 1/100 s (USER_HZ).
    const TICK: Duration = Duration::from_millis(10);

    const HEADER_LEN: usize = 16;
    const NDMSG_LEN: usize = 12;

    /// The IPv4 neighbours the kernel knows on one interface.
    pub fn read_neighbors(iface: &SelectedInterface) -> io::Result<Vec<(Ipv4Addr, Neighbor)>> {
        let mut socket = Socket::new(
            Domain::from(AF_NETLINK),
            Type::from(SOCK_RAW),
            Some(Protocol::from(NETLINK_ROUTE)),
        )?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        socket.send(&dump_request())?;

        let mut neighbors = Vec::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let len = socket.read(&mut buffer)?;
            if len == 0 || parse_dump(&buffer[..len], iface.index, &mut neighbors)? {
                return Ok(neighbors);
            }
        }
    }

    fn dump_request() -> Vec<u8> {
        let mut request = Vec::with_capacity(HEADER_LEN + NDMSG_LEN);
        request.extend(((HEADER_LEN + NDMSG_LEN) as u32).to_ne_bytes());
        request.extend(RTM_GETNEIGH.to_ne_bytes());
        request.extend((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request.extend(1u32.to_ne_bytes()); // sequence number
        request.extend(0u32.to_ne_bytes()); // port id: the kernel fills it in
        request.push(AF_INET);
        request.resize(HEADER_LEN + NDMSG_LEN, 0);
        request
    }

    fn u16_at(data: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_ne_bytes(data.get(at..at + 2)?.try_into().ok()?))
    }

    fn u32_at(data: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?))
    }

    /// Adds the neighbours in one netlink datagram to `out`. Returns true once
    /// the dump is complete.
    pub(super) fn parse_dump(
        mut data: &[u8],
        ifindex: u32,
        out: &mut Vec<(Ipv4Addr, Neighbor)>,
    ) -> io::Result<bool> {
        while let (Some(len), Some(kind)) = (u32_at(data, 0), u16_at(data, 4)) {
            let len = len as usize;
            let Some(payload) = data.get(HEADER_LEN..len) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed netlink message",
                ));
            };
            match kind {
                NLMSG_DONE => return Ok(true),
                NLMSG_ERROR => {
                    let errno = u32_at(payload, 0).unwrap_or(0) as i32;
                    return Err(io::Error::from_raw_os_error(-errno));
                }
                RTM_NEWNEIGH if u32_at(payload, 4) == Some(ifindex) => {
                    out.extend(parse_neighbor(payload));
                }
                _ => {}
            }
            data = data.get(len.next_multiple_of(4)..).unwrap_or_default();
        }
        Ok(false)
    }

    fn parse_neighbor(message: &[u8]) -> Option<(Ipv4Addr, Neighbor)> {
        if message.first() != Some(&AF_INET) {
            return None;
        }
        let state = u16_at(message, 8)?;
        if state & NUD_NOARP != 0 {
            return None; // multicast and the like, not devices
        }

        let (mut ip, mut mac, mut age) = (None, None, None);
        let mut attributes = message.get(NDMSG_LEN..)?;
        while let (Some(len), Some(kind)) = (u16_at(attributes, 0), u16_at(attributes, 2)) {
            let len = len as usize;
            let value = attributes.get(4..len)?;
            match kind {
                NDA_DST => ip = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from),
                NDA_LLADDR => mac = Mac::try_from(value).ok(),
                NDA_CACHEINFO => age = u32_at(value, 0).map(|ticks| TICK * ticks),
                _ => {}
            }
            attributes = attributes
                .get(len.next_multiple_of(4)..)
                .unwrap_or_default();
        }

        let age = age.unwrap_or(Duration::MAX);
        let neighbor = match mac {
            _ if state & NUD_FAILED != 0 => Neighbor::Unreachable,
            // Pinned by the administrator; the kernel never checks these.
            Some(mac) if state & NUD_PERMANENT != 0 => Neighbor::Confirmed {
                mac,
                age: Duration::ZERO,
            },
            Some(mac) if state & NUD_REACHABLE != 0 || age <= FRESH => {
                Neighbor::Confirmed { mac, age }
            }
            _ => Neighbor::Pending,
        };
        Some((ip?, neighbor))
    }
}

/// macOS doesn't say when an entry was last confirmed, so a complete entry has
/// to do as proof.
#[cfg(target_os = "macos")]
pub fn read_neighbors(iface: &SelectedInterface) -> io::Result<Vec<(Ipv4Addr, Neighbor)>> {
    let output = std::process::Command::new("arp").arg("-an").output()?;
    Ok(parse_arp_an(
        &String::from_utf8_lossy(&output.stdout),
        &iface.name,
    ))
}

/// Lines look like `? (192.168.1.1) at a:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`,
/// with `(incomplete)` for the MAC while the device hasn't answered.
#[cfg(any(target_os = "macos", test))]
fn parse_arp_an(output: &str, ifname: &str) -> Vec<(Ipv4Addr, Neighbor)> {
    let parse = |line: &str| {
        let mut words = line.split_whitespace().skip(1);
        let ip = words.next()?.trim_matches(['(', ')']).parse().ok()?;
        let mac = words.nth(1)?;
        if words.nth(1)? != ifname {
            return None;
        }
        let neighbor = match parse_mac(mac) {
            Some(mac) => Neighbor::Confirmed {
                mac,
                age: Duration::ZERO,
            },
            None => Neighbor::Pending,
        };
        Some((ip, neighbor))
    };
    output.lines().filter_map(parse).collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_mac(text: &str) -> Option<Mac> {
    let octets: Vec<u8> = text
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<_>>()?;
    octets.try_into().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn read_neighbors(_: &SelectedInterface) -> io::Result<Vec<(Ipv4Addr, Neighbor)>> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [0x02, 0, 0, 0, 0, 0x2a];

    #[test]
    fn parses_arp_an_output() {
        let output = "? (192.168.1.1) at 2:0:0:0:0:2a on en0 ifscope [ethernet]\n\
                      ? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]\n\
                      ? (10.0.0.1) at 2:0:0:0:0:2b on en1 ifscope [ethernet]\n\
                      garbage\n";
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            parse_arp_an(output, "en0"),
            [
                (
                    ip("192.168.1.1"),
                    Neighbor::Confirmed {
                        mac: MAC,
                        age: Duration::ZERO
                    }
                ),
                (ip("192.168.1.7"), Neighbor::Pending),
            ]
        );
    }

    #[test]
    fn parse_mac_rejects_other_text() {
        assert_eq!(parse_mac("aa:BB:0:1:2:3"), Some([0xaa, 0xbb, 0, 1, 2, 3]));
        assert_eq!(parse_mac("aa:bb:cc"), None);
        assert_eq!(parse_mac("xx:bb:cc:dd:ee:ff"), None);
        assert_eq!(parse_mac("(incomplete)"), None);
    }

    #[cfg(target_os = "linux")]
    mod netlink {
        use super::super::linux::{parse_dump, read_neighbors};
        use super::*;

        const IFINDEX: u32 = 3;

        fn message(kind: u16, payload: &[u8]) -> Vec<u8> {
            let mut m = ((16 + payload.len()) as u32).to_ne_bytes().to_vec();
            m.extend(kind.to_ne_bytes());
            m.extend([0; 10]);
            m.extend(payload);
            m.resize(m.len().next_multiple_of(4), 0);
            m
        }

        fn neighbor(ifindex: u32, state: u16, last: u8, mac: Option<Mac>, age_s: u32) -> Vec<u8> {
            let mut p = vec![2, 0, 0, 0];
            p.extend(ifindex.to_ne_bytes());
            p.extend(state.to_ne_bytes());
            p.extend([0, 1]);
            let mut attribute = |kind: u16, value: &[u8]| {
                p.extend(((4 + value.len()) as u16).to_ne_bytes());
                p.extend(kind.to_ne_bytes());
                p.extend(value);
                p.resize(p.len().next_multiple_of(4), 0);
            };
            attribute(1, &[192, 168, 1, last]);
            if let Some(mac) = mac {
                attribute(2, &mac);
            }
            let mut cacheinfo = (age_s * 100).to_ne_bytes().to_vec();
            cacheinfo.extend([0; 12]);
            attribute(3, &cacheinfo);
            message(28, &p)
        }

        fn parse(messages: &[Vec<u8>]) -> Vec<(u8, Neighbor)> {
            let mut out = Vec::new();
            assert!(!parse_dump(&messages.concat(), IFINDEX, &mut out).unwrap());
            out.into_iter().map(|(ip, n)| (ip.octets()[3], n)).collect()
        }

        #[test]
        fn only_recent_proof_counts_as_confirmed() {
            let (reachable, stale, probe, failed) = (0x02, 0x04, 0x10, 0x20);
            let confirmed = |secs| Neighbor::Confirmed {
                mac: MAC,
                age: Duration::from_secs(secs),
            };
            let parsed = parse(&[
                neighbor(IFINDEX, reachable, 1, Some(MAC), 40),
                neighbor(IFINDEX, stale, 2, Some(MAC), 10),
                neighbor(IFINDEX, stale, 3, Some(MAC), 3600),
                neighbor(IFINDEX, probe, 4, Some(MAC), 3600),
                neighbor(IFINDEX, failed, 5, None, 5),
                neighbor(IFINDEX, failed, 6, Some(MAC), 5),
            ]);
            assert_eq!(
                parsed,
                [
                    (1, confirmed(40)),
                    (2, confirmed(10)),
                    (3, Neighbor::Pending),
                    (4, Neighbor::Pending),
                    (5, Neighbor::Unreachable),
                    (6, Neighbor::Unreachable),
                ]
            );
        }

        #[test]
        fn skips_other_interfaces_and_multicast() {
            let parsed = parse(&[
                neighbor(IFINDEX + 1, 2, 1, Some(MAC), 0),
                neighbor(IFINDEX, 0x40, 2, Some(MAC), 0),
            ]);
            assert_eq!(parsed, []);
        }

        #[test]
        fn stops_at_the_end_marker_and_reports_errors() {
            let mut out = Vec::new();
            assert!(parse_dump(&message(3, &[0; 4]), IFINDEX, &mut out).unwrap());

            let denied = message(2, &(-13i32).to_ne_bytes());
            let error = parse_dump(&denied, IFINDEX, &mut out).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

            let mut truncated = neighbor(IFINDEX, 2, 1, Some(MAC), 0);
            truncated.truncate(30);
            assert!(parse_dump(&truncated, IFINDEX, &mut out).is_err());
        }

        #[test]
        fn reads_the_real_table() {
            let loopback = SelectedInterface {
                name: "lo".to_string(),
                index: 1,
                mac: [0; 6],
                ip: Ipv4Addr::LOCALHOST,
                prefix_len: 8,
                gateway: None,
            };
            assert_eq!(read_neighbors(&loopback).unwrap(), []);
        }
    }
}
