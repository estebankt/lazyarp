//! Finding the devices on the subnet, over and over.

use crate::app::{SharedState, Sighting};
use crate::device::Mac;
use crate::network::interface::{pnet_interface, SelectedInterface};
use crate::network::neighbors::{read_neighbors, Neighbor};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use pnet_datalink::{Channel, Config, DataLinkSender, MacAddr};
use pnet_packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet_packet::ethernet::{EtherTypes, EthernetPacket, MutableEthernetPacket};
use pnet_packet::Packet;
use std::collections::HashSet;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Send this many packets, then pause: a burst of broadcasts gets lost on Wi-Fi.
const BURST: usize = 32;
const BURST_PAUSE: Duration = Duration::from_millis(10);

/// Largest subnet for each mode. The kernel's neighbour table holds about a
/// thousand entries, so passive sweeps go in batches and take much longer.
const ACTIVE_MIN_PREFIX: u8 = 16;
const PASSIVE_MIN_PREFIX: u8 = 20;
const PASSIVE_BATCH: usize = 256;

/// Dozing phones often miss the first request, so ask twice.
const ARP_ROUNDS: usize = 2;
const ARP_ROUND_WAIT: Duration = Duration::from_millis(1500);

/// The kernel waits 5 s before it re-checks an old entry and then asks for up
/// to 3 s, so give it that long to make up its mind.
#[cfg(target_os = "linux")]
const PASSIVE_TIMEOUT: Duration = Duration::from_secs(9);
#[cfg(not(target_os = "linux"))]
const PASSIVE_TIMEOUT: Duration = Duration::from_secs(3);
const PASSIVE_POLL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScanMode {
    /// Send ARP requests ourselves. Needs a raw socket.
    Active,
    /// Make the kernel send them, by sending UDP to every address.
    Passive,
}

/// Sweeps the subnet until the app exits.
pub async fn run_scanner(iface: SelectedInterface, shared: SharedState, mode: ScanMode) {
    let min_prefix = match mode {
        ScanMode::Active => ACTIVE_MIN_PREFIX,
        ScanMode::Passive => PASSIVE_MIN_PREFIX,
    };
    let prefix = iface.prefix_len.max(min_prefix);
    if prefix != iface.prefix_len {
        shared.log(format!(
            "The /{} subnet is too big to sweep; scanning the /{prefix} around {}",
            iface.prefix_len, iface.ip
        ));
    }
    let hosts = iface.neighbours(prefix);

    loop {
        let sweep = shared.update(|s| s.begin_sweep());

        let result = match mode {
            ScanMode::Active => {
                let (iface, shared, hosts) = (iface.clone(), shared.clone(), hosts.clone());
                tokio::task::spawn_blocking(move || active_sweep(&iface, &shared, &hosts))
                    .await
                    .unwrap_or_else(|e| Err(e.into()))
            }
            ScanMode::Passive => passive_sweep(&iface, &shared, &hosts).await,
        };

        shared.update(|s| match result {
            Ok(()) => {
                // Show at least ourselves on an empty network.
                s.record_sightings(&[this_machine(&iface)]);
                s.finish_sweep();
                let active = s.active_count();
                s.push_routine_log(format!("Sweep #{sweep} complete: {active} devices online"));
            }
            Err(e) => {
                s.abandon_sweep();
                s.push_log(format!("Sweep #{sweep} failed: {e:#}"));
            }
        });

        tokio::select! {
            _ = tokio::time::sleep(SWEEP_INTERVAL) => {}
            _ = shared.rescan_requested() => {}
        }
    }
}

/// We don't answer our own requests, but we are on the network, too.
fn this_machine(iface: &SelectedInterface) -> Sighting {
    Sighting {
        ip: iface.ip,
        mac: iface.mac,
        at: Utc::now(),
    }
}

/// Passes on what one sweep finds, each device once.
struct Reporter<'a> {
    iface: &'a SelectedInterface,
    shared: &'a SharedState,
    round: u64,
    reported: HashSet<(Ipv4Addr, Mac)>,
}

impl<'a> Reporter<'a> {
    fn new(iface: &'a SelectedInterface, shared: &'a SharedState) -> Self {
        Reporter {
            iface,
            shared,
            round: 0,
            reported: HashSet::new(),
        }
    }

    fn report(&mut self, mut sightings: Vec<Sighting>) {
        // The list may have been cleared in the middle of the sweep.
        let round = self.shared.lock().identify_round;
        if self.round != round {
            self.round = round;
            self.reported.clear();
        }
        let is_first = self.reported.is_empty();
        sightings.retain(|s| self.reported.insert((s.ip, s.mac)));
        if sightings.is_empty() {
            return;
        }
        // Not earlier: the first device in the list gets selected, and that
        // should be the one at the top.
        if is_first {
            sightings.push(this_machine(self.iface));
        }
        self.shared.update(|s| s.record_sightings(&sightings));
    }
}

async fn passive_sweep(
    iface: &SelectedInterface,
    shared: &SharedState,
    hosts: &[Ipv4Addr],
) -> Result<()> {
    let mut reporter = Reporter::new(iface, shared);

    for batch in hosts.chunks(PASSIVE_BATCH) {
        for burst in batch.chunks(BURST) {
            // A packet stays in the socket's send buffer until ARP settles.
            // One socket for all would fill up and stall for seconds.
            let socket = UdpSocket::bind((iface.ip, 0))
                .await
                .context("can't open a UDP socket")?;
            for host in burst {
                // The packet doesn't matter, only the ARP request it triggers.
                let _ = socket.send_to(&[0], (*host, 1)).await;
            }
            tokio::time::sleep(BURST_PAUSE).await;
        }

        let deadline = Instant::now() + PASSIVE_TIMEOUT;
        loop {
            let neighbors = read_neighbors(iface).context("can't read the neighbour table")?;
            let mut waiting = false;
            let mut sightings = Vec::new();
            for (ip, neighbor) in neighbors {
                if batch.binary_search(&ip).is_err() {
                    continue;
                }
                match neighbor {
                    Neighbor::Confirmed { mac, age } => {
                        let at = Utc::now() - age;
                        sightings.push(Sighting { ip, mac, at });
                    }
                    Neighbor::Pending => waiting = true,
                    Neighbor::Unreachable => {}
                }
            }
            reporter.report(sightings);
            if !waiting || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(PASSIVE_POLL).await;
        }
    }
    Ok(())
}

fn active_sweep(iface: &SelectedInterface, shared: &SharedState, hosts: &[Ipv4Addr]) -> Result<()> {
    let net_iface = pnet_interface(&iface.name).context("the interface disappeared")?;
    let config = Config {
        read_timeout: Some(Duration::from_millis(100)),
        promiscuous: false,
        ..Config::default()
    };
    let (mut tx, mut rx) = match pnet_datalink::channel(&net_iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => bail!("unsupported interface type"),
        Err(e) => return Err(e).context("can't open a raw socket"),
    };

    // Sending, receiving and recording each have a thread. The socket's buffer
    // holds less than one round of a /24, so whoever empties it can't wait for
    // the others, or replies get lost.
    let answered = Mutex::new(HashSet::new());
    let sending = AtomicBool::new(true);
    let (found, sightings) = mpsc::channel();
    std::thread::scope(|scope| {
        let sender = scope.spawn(|| {
            let result = send_requests(tx.as_mut(), iface, hosts, &answered);
            sending.store(false, Ordering::Release);
            result.context("can't send ARP requests")
        });
        let receiver = scope.spawn(|| {
            // Owned by this thread, so that the channel closes when it ends.
            let found = found;
            while sending.load(Ordering::Acquire) {
                match rx.next() {
                    Ok(frame) => {
                        let sender = parse_arp_sender(frame, iface);
                        let Some((ip, mac)) =
                            sender.filter(|(ip, _)| hosts.binary_search(ip).is_ok())
                        else {
                            continue;
                        };
                        answered.lock().unwrap().insert(ip);
                        let at = Utc::now();
                        let _ = found.send(Sighting { ip, mac, at });
                    }
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                    Err(e) => return Err(e).context("can't receive"),
                }
            }
            Ok(())
        });

        let mut reporter = Reporter::new(iface, shared);
        while let Ok(first) = sightings.recv() {
            reporter.report(std::iter::once(first).chain(sightings.try_iter()).collect());
        }
        let received = receiver.join().expect("ARP receiver panicked");
        received.and(sender.join().expect("ARP sender panicked"))
    })
}

fn send_requests(
    tx: &mut dyn DataLinkSender,
    iface: &SelectedInterface,
    hosts: &[Ipv4Addr],
    answered: &Mutex<HashSet<Ipv4Addr>>,
) -> io::Result<()> {
    for _ in 0..ARP_ROUNDS {
        let answered = answered.lock().unwrap().clone();
        let silent: Vec<_> = hosts.iter().filter(|ip| !answered.contains(ip)).collect();
        for burst in silent.chunks(BURST) {
            for ip in burst {
                tx.send_to(&build_arp_request(iface, **ip), None)
                    .unwrap_or(Ok(()))?;
            }
            std::thread::sleep(BURST_PAUSE);
        }
        std::thread::sleep(ARP_ROUND_WAIT);
    }
    Ok(())
}

/// Build a 42-byte ARP request packet.
fn build_arp_request(iface: &SelectedInterface, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut buf = vec![0u8; 42];
    let (ethernet, payload) = buf.split_at_mut(14);

    let mut eth_packet = MutableEthernetPacket::new(ethernet).unwrap();
    eth_packet.set_destination(MacAddr::broadcast());
    eth_packet.set_source(MacAddr::from(iface.mac));
    eth_packet.set_ethertype(EtherTypes::Arp);

    let mut arp_packet = MutableArpPacket::new(payload).unwrap();
    arp_packet.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp_packet.set_protocol_type(EtherTypes::Ipv4);
    arp_packet.set_hw_addr_len(6);
    arp_packet.set_proto_addr_len(4);
    arp_packet.set_operation(ArpOperations::Request);
    arp_packet.set_sender_hw_addr(MacAddr::from(iface.mac));
    arp_packet.set_sender_proto_addr(iface.ip);
    arp_packet.set_target_hw_addr(MacAddr::zero());
    arp_packet.set_target_proto_addr(target_ip);

    buf
}

/// The device that sent an ARP frame. Requests count as much as replies: both
/// prove that the sender is there.
fn parse_arp_sender(frame: &[u8], iface: &SelectedInterface) -> Option<(Ipv4Addr, Mac)> {
    let eth = EthernetPacket::new(frame)?;
    if eth.get_ethertype() != EtherTypes::Arp {
        return None;
    }
    let arp = ArpPacket::new(eth.payload())?;
    let mac = arp.get_sender_hw_addr().octets();
    // Our own requests come back to us, too.
    (mac != iface.mac).then_some((arp.get_sender_proto_addr(), mac))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppState;

    fn iface(last_octet: u8) -> SelectedInterface {
        SelectedInterface {
            mac: [2, 0, 0, 0, 0, last_octet],
            ip: Ipv4Addr::new(192, 168, 1, last_octet),
            ..SelectedInterface::example()
        }
    }

    #[test]
    fn arp_request_is_broadcast_and_names_the_target() {
        let target = Ipv4Addr::new(192, 168, 1, 7);
        let frame = build_arp_request(&iface(5), target);
        assert_eq!(frame.len(), 42);
        assert_eq!(frame[..6], [0xff; 6]);
        let arp = ArpPacket::new(&frame[14..]).unwrap();
        assert_eq!(arp.get_operation(), ArpOperations::Request);
        assert_eq!(arp.get_target_proto_addr(), target);
    }

    #[test]
    fn reports_each_device_once_and_ourselves_along_with_the_first() {
        let own = SelectedInterface::example();
        let shared = SharedState::new(AppState::new(own.clone(), true));
        let mut reporter = Reporter::new(&own, &shared);
        reporter.report(vec![]);
        assert!(shared.lock().devices.is_empty());

        let first = this_machine(&iface(3));
        reporter.report(vec![first]);
        assert_eq!(shared.lock().devices.len(), 2);
        assert_eq!(shared.lock().selected_device().unwrap().mac, first.mac);

        shared.update(|s| s.clear_devices());
        reporter.report(vec![first]);
        assert!(shared.lock().devices.is_empty());
        shared.request_rescan();
        reporter.report(vec![first]);
        assert_eq!(shared.lock().devices.len(), 2);
    }

    #[test]
    fn learns_from_other_senders_but_not_from_ourselves() {
        let frame = build_arp_request(&iface(9), Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(
            parse_arp_sender(&frame, &iface(5)),
            Some((Ipv4Addr::new(192, 168, 1, 9), [2, 0, 0, 0, 0, 9]))
        );
        assert_eq!(parse_arp_sender(&frame, &iface(9)), None);
    }

    #[test]
    fn ignores_frames_that_are_not_arp() {
        let mut frame = build_arp_request(&iface(9), Ipv4Addr::new(192, 168, 1, 1));
        frame[12] = 0x86; // now an IPv6 frame
        assert_eq!(parse_arp_sender(&frame, &iface(5)), None);
        assert_eq!(parse_arp_sender(&frame[..20], &iface(5)), None);
    }
}
