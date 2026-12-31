//! Asking devices for their names and services over multicast DNS.
//!
//! Questions go out in two ways. A multicast from port 5353 is answered by
//! multicast, which most firewalls let in. A direct question from a random
//! port is answered directly, which works even where multicast doesn't.

use crate::app::SharedState;
use crate::device::{Finding, Name};
use crate::identify;
use crate::network::dns::{self, Data, Message};
use crate::network::interface::SelectedInterface;
use crate::network::schedule::Schedule;
use crate::network::udp;
use anyhow::{Context, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::Instant;

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;

/// Asks a device which types of service it offers.
const ALL_TYPES: &str = "_services._dns-sd._udp.local";

/// Types that say most about a device. Devices list others when asked for
/// `ALL_TYPES`, but not all of them answer that.
const COMMON_TYPES: &[&str] = &[
    "_googlecast._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_companion-link._tcp",
    "_ipp._tcp",
    "_printer._tcp",
    "_hap._tcp",
    "_androidtvremote2._tcp",
    "_amzn-wplay._tcp",
    "_matterd._udp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_workstation._tcp",
    "_ssh._tcp",
    "_smb._tcp",
    "_http._tcp",
];

/// Keep packets small: some devices only read the first few hundred bytes.
const QUESTIONS_PER_PACKET: usize = 12;

/// Multicast questions reach everyone, so each pause is twice as long as the
/// one before, as the standard (RFC 6762) demands.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(3600);

const TTL: u32 = 255;

/// Limits for what strangers on the network can make us remember.
const MAX_HOSTS: usize = 4096;
const MAX_TYPES: usize = 256;

pub async fn run_mdns(shared: SharedState, iface: SelectedInterface) {
    if let Err(e) = listen(&shared, &iface).await {
        shared.log(format!("mDNS stopped: {e:#}"));
    }
}

async fn listen(shared: &SharedState, iface: &SelectedInterface) -> Result<()> {
    let direct = udp::open(iface.ip, TTL).context("can't open a UDP socket")?;
    let multicast = match udp::join(iface.ip, GROUP, PORT, TTL) {
        Ok(socket) => Some(socket),
        Err(e) => {
            shared.log(format!("Not listening for mDNS announcements: {e}"));
            None
        }
    };

    let mut reader = Reader::new(iface.clone());
    let mut schedule = Schedule::new(shared);
    let mut next_multicast = Instant::now();
    let mut pause = FIRST_PAUSE;
    let (mut direct_buffer, mut multicast_buffer) = ([0; 9000], [0; 9000]);

    loop {
        let received = tokio::select! {
            result = direct.recv_from(&mut direct_buffer) => {
                result.map(|(len, sender)| (&direct_buffer[..len], sender))
            }
            result = udp::receive(multicast.as_ref(), &mut multicast_buffer) => {
                result.map(|(len, sender)| (&multicast_buffer[..len], sender))
            }
            _ = tokio::time::sleep_until(next_multicast) => {
                let socket = multicast.as_ref().unwrap_or(&direct);
                ask(socket, GROUP, &reader.all_questions()).await;
                next_multicast = Instant::now() + pause;
                pause = (pause * 2).min(LONGEST_PAUSE);
                continue;
            }
            due = schedule.next() => {
                if due.starts_over {
                    next_multicast = Instant::now();
                    pause = FIRST_PAUSE;
                }
                for ip in due.devices {
                    reader.forget_asked(ip);
                    ask(&direct, ip, &direct_questions(ip)).await;
                }
                continue;
            }
        };

        let Ok((packet, sender)) = received else {
            // Rare, and it passes. But don't spin if it doesn't.
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let IpAddr::V4(sender) = sender.ip() else {
            continue;
        };
        let Some(message) = dns::parse(packet) else {
            continue;
        };
        let (findings, new_types) = reader.read(&message, sender);
        if !findings.is_empty() {
            shared.update(|s| {
                for (ip, finding) in findings {
                    s.record_finding(ip, finding);
                }
            });
        }
        if !new_types.is_empty() {
            ask(&direct, sender, &new_types).await;
            if let Some(socket) = &multicast {
                ask(socket, GROUP, &new_types).await;
            }
        }
    }
}

async fn ask(socket: &UdpSocket, to: Ipv4Addr, names: &[String]) {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for names in names.chunks(QUESTIONS_PER_PACKET) {
        let _ = socket
            .send_to(&dns::ptr_query(0, false, names), (to, PORT))
            .await;
    }
}

/// What to ask a single device: its name and what it offers.
fn direct_questions(ip: Ipv4Addr) -> Vec<String> {
    let fixed = [dns::reverse_name(ip), ALL_TYPES.to_string()];
    let types = COMMON_TYPES.iter().map(|t| format!("{t}.local"));
    fixed.into_iter().chain(types).collect()
}

/// Makes sense of responses.
struct Reader {
    iface: SelectedInterface,
    /// Addresses of `.local` hosts, from all responses so far. Some of them are
    /// in other networks.
    hosts: HashMap<String, Ipv4Addr>,
    /// Service types someone announced, besides the common ones.
    types: BTreeSet<String>,
    /// The types we asked each device about because it listed them.
    asked: HashSet<(Ipv4Addr, String)>,
}

impl Reader {
    fn new(iface: SelectedInterface) -> Self {
        Reader {
            iface,
            hosts: HashMap::new(),
            types: BTreeSet::new(),
            asked: HashSet::new(),
        }
    }

    fn remember_host(&mut self, host: &str, ip: Ipv4Addr) {
        let host = host.to_lowercase();
        // A machine with containers or a VPN has addresses that don't concern us.
        let known = self.hosts.get(&host).copied();
        if known.is_some_and(|k| self.iface.contains(k)) && !self.iface.contains(ip) {
            return;
        }
        if self.hosts.len() >= MAX_HOSTS {
            self.hosts.clear();
        }
        self.hosts.insert(host, ip);
    }

    fn forget_asked(&mut self, ip: Ipv4Addr) {
        self.asked.retain(|(asked_ip, _)| *asked_ip != ip);
    }

    /// Everything to ask for by multicast.
    fn all_questions(&self) -> Vec<String> {
        let common = COMMON_TYPES.iter().copied();
        let types = common.chain(self.types.iter().map(String::as_str));
        let types = types.map(|t| format!("{t}.local"));
        std::iter::once(ALL_TYPES.to_string())
            .chain(types)
            .collect()
    }

    /// What a message says about devices, and what to ask its sender next.
    fn read(
        &mut self,
        message: &Message,
        sender: Ipv4Addr,
    ) -> (Vec<(Ipv4Addr, Finding)>, Vec<String>) {
        // Queries list answers the asker already knows: other devices' services.
        if !message.is_response || !self.iface.contains(sender) {
            return Default::default();
        }

        let mut findings = Vec::new();
        for record in &message.records {
            if let (Data::A(ip), Some(host)) = (&record.data, host_name(&record.name)) {
                self.remember_host(host, *ip);
                findings.push((*ip, named(host)));
            }
        }

        // A response can be about another device: routers pass them on between
        // networks, and some devices answer for others that sleep. So look up
        // the host behind each service.
        let mut owners: HashMap<String, Ipv4Addr> = HashMap::new();
        for record in &message.records {
            let Data::Srv(target) = &record.data else {
                continue;
            };
            let host = host_name(target).map(str::to_lowercase);
            if let Some(ip) = host.and_then(|h| self.hosts.get(&h)) {
                owners.insert(record.name.to_string().to_lowercase(), *ip);
            }
        }
        let owner_of = |instance: &dns::Name| {
            let known = owners.get(&instance.to_string().to_lowercase());
            known.copied().unwrap_or(sender)
        };

        let mut new_types = Vec::new();
        for record in &message.records {
            match &record.data {
                Data::Ptr(target) => {
                    if let Some(ip) = dns::parse_reverse_name(&record.name) {
                        findings.extend(host_name(target).map(|host| (ip, named(host))));
                    } else if record.name.to_string().eq_ignore_ascii_case(ALL_TYPES) {
                        let Some((service, _)) = split_service(target) else {
                            continue;
                        };
                        let finding = identify::from_service(&service, None, &[]);
                        findings.push((sender, finding));
                        if self.types.len() < MAX_TYPES && !COMMON_TYPES.contains(&&*service) {
                            self.types.insert(service.clone());
                        }
                        if self.asked.len() < MAX_HOSTS
                            && self.asked.insert((sender, service.clone()))
                        {
                            new_types.push(format!("{service}.local"));
                        }
                    } else if let Some((service, Some(instance))) = split_service(target) {
                        let finding = identify::from_service(&service, Some(&instance), &[]);
                        findings.push((owner_of(target), finding));
                    }
                }
                Data::Txt(txt) => {
                    if let Some((service, Some(instance))) = split_service(&record.name) {
                        let finding = identify::from_service(&service, Some(&instance), txt);
                        findings.push((owner_of(&record.name), finding));
                    }
                }
                Data::A(_) | Data::Srv(_) => {}
            }
        }
        findings.retain(|(ip, finding)| self.iface.contains(*ip) && !finding.is_empty());
        (findings, new_types)
    }
}

fn named(host: &str) -> Finding {
    Finding {
        hostname: Some(Name::new(host, 60)),
        ..Finding::default()
    }
}

/// "tv" for "tv.local".
fn host_name(name: &dns::Name) -> Option<&str> {
    match name.strip_suffix(&["local"])? {
        [host] => Some(host),
        _ => None,
    }
}

/// Splits "Living Room._airplay._tcp.local" into "_airplay._tcp" and
/// "Living Room". Names of types have no instance, and subtypes such as
/// "_universal._sub._ipp._tcp.local" count as their main type.
fn split_service(name: &dns::Name) -> Option<(String, Option<String>)> {
    let labels = name.strip_suffix(&["local"])?;
    let [before @ .., service, protocol] = labels else {
        return None;
    };
    if !service.starts_with('_') || !matches!(protocol.as_str(), "_tcp" | "_udp") {
        return None;
    }
    let instance = match before {
        [instance] => Some(instance.clone()),
        _ => None,
    };
    Some((format!("{}.{protocol}", service.to_lowercase()), instance))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{Device, DeviceType};
    use crate::network::dns::testing::*;

    const TV: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 21);

    fn reader() -> Reader {
        Reader::new(SelectedInterface::example())
    }

    /// The device at `ip` after reading one packet from `sender`.
    fn device_after(packet: &[u8], sender: Ipv4Addr, ip: Ipv4Addr) -> Device {
        let message = dns::parse(packet).unwrap();
        let mut device = Device::example();
        let (findings, _) = reader().read(&message, sender);
        for (_, finding) in findings.into_iter().filter(|(i, _)| *i == ip) {
            device.learn(finding);
        }
        device
    }

    #[test]
    fn chromecast() {
        let id = "Chromecast-0123456789abcdef0123456789abcdef";
        let instance = [id, "_googlecast", "_tcp", "local"];
        let host = ["01234567-89ab-cdef-0123-456789abcdef", "local"];
        let packet = response(&[
            ptr(&["_googlecast", "_tcp", "local"], &instance),
            txt(&instance, &["md=Chromecast", "fn=Living Room", "ca=201221"]),
            srv(&instance, &host),
            a(&host, TV.octets()),
        ]);
        let device = device_after(&packet, TV, TV);
        assert_eq!(device.name(), Some("Living Room"));
        assert_eq!(device.model.as_deref(), Some("Chromecast"));
        assert_eq!(device.verdict().label(), "Smart TV");
        assert!(device.services.contains_key("_googlecast._tcp"));
    }

    #[test]
    fn mac_with_airplay_is_a_computer() {
        let airplay = ["Ana’s MacBook", "_airplay", "_tcp", "local"];
        let link = ["Ana’s MacBook", "_companion-link", "_tcp", "local"];
        let host = ["Anas-MacBook", "local"];
        let packet = response(&[
            ptr(&["_airplay", "_tcp", "local"], &airplay),
            ptr(&["_companion-link", "_tcp", "local"], &link),
            srv(&airplay, &host),
            srv(&link, &host),
            txt(&airplay, &["model=Mac14,2", "flags=0x204"]),
            a(&host, TV.octets()),
        ]);
        let device = device_after(&packet, TV, TV);
        assert_eq!(device.name(), Some("Ana’s MacBook"));
        assert_eq!(device.hostname(), Some("Anas-MacBook"));
        assert_eq!(device.verdict().label(), "Computer");
        assert_eq!(device.os(), Some("macOS"));
    }

    #[test]
    fn printer() {
        let instance = ["Office Printer", "_ipp", "_tcp", "local"];
        let packet = response(&[
            ptr(&["_universal", "_sub", "_ipp", "_tcp", "local"], &instance),
            txt(&instance, &["ty=ACME LaserJet 400", "pdl=image/urf"]),
        ]);
        let device = device_after(&packet, TV, TV);
        assert_eq!(device.name(), Some("Office Printer"));
        assert_eq!(device.model.as_deref(), Some("ACME LaserJet 400"));
        assert_eq!(device.verdict().label(), "Printer");
    }

    // What Avahi 0.9 answers to our direct questions, as received.
    const AVAHI_SERVICES: &[u8] = b"\
        \x00\x00\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\t_services\x07_dns-sd\x04_udp\
        \x05local\x00\x00\x0c\x00\x01\xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\n\x00\x0c\x04_\
        ipp\x04_tcp\xc0#";
    const AVAHI_PRINTER: &[u8] = b"\
        \x00\x00\x84\x00\x00\x01\x00\x05\x00\x00\x00\x00\x04_ipp\x04_tcp\x05local\x00\
        \x00\x0c\x00\x01\xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\n\x00\x14\x11B\xc3\xbcro\
        \xe2\x80\x99s Printer\xc0\x0c\xc0-\x00\x10\x00\x01\x00\x00\x00\n\x001\ttxtvers=1\
        \x0fty=ACME Jet 400\x16product=(ACME Jet 400)\xc0-\x00!\x00\x01\x00\x00\x00\n\
        \x00\x0d\x00\x00\x00\x00\x02w\x04acme\xc0\x16\xc0\x90\x00\x1c\x00\x01\x00\x00\
        \x00\n\x00\x10\xfe\x80\x00\x00\x00\x00\x00\x00\x1c\xc3\xba\xff\xfei\x98\x1a\xc0\
        \x90\x00\x01\x00\x01\x00\x00\x00\n\x00\x04\xc0\xa8\x01\t";

    #[test]
    fn a_printer_shared_by_a_real_avahi() {
        let server = Ipv4Addr::new(192, 168, 1, 9);
        let services = dns::parse(AVAHI_SERVICES).unwrap();
        let (_, next_questions) = reader().read(&services, server);
        assert_eq!(next_questions, ["_ipp._tcp.local"]);

        let device = device_after(AVAHI_PRINTER, server, server);
        assert_eq!(device.name(), Some("Büro’s Printer"));
        assert_eq!(device.hostname(), Some("acme"));
        assert_eq!(device.model.as_deref(), Some("ACME Jet 400"));
        assert_eq!(device.verdict().label(), "Printer");
    }

    #[test]
    fn asking_for_a_chromecast_does_not_make_you_one() {
        let known = ptr(
            &["_googlecast", "_tcp", "local"],
            &["Chromecast-1", "_googlecast", "_tcp", "local"],
        );
        let query = message(0, 0, &[known]);
        let device = device_after(&query, TV, TV);
        assert_eq!(device.verdict().kind, DeviceType::Unknown);
        assert!(device.services.is_empty());
    }

    #[test]
    fn responses_passed_on_by_a_router_count_for_the_real_device() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let instance = ["Kitchen", "_airplay", "_tcp", "local"];
        let host = ["kitchen", "local"];
        let packet = response(&[
            ptr(&["_airplay", "_tcp", "local"], &instance),
            srv(&instance, &host),
            txt(&instance, &["model=AudioAccessory5,1"]),
            a(&host, TV.octets()),
        ]);
        assert_eq!(
            device_after(&packet, router, TV).verdict().kind,
            DeviceType::Speaker
        );
        assert_eq!(
            device_after(&packet, router, router).verdict().kind,
            DeviceType::Unknown
        );
    }

    #[test]
    fn devices_in_other_networks_are_not_mistaken_for_the_router() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let instance = ["Lobby", "_airplay", "_tcp", "local"];
        let host = ["lobby", "local"];
        let records = [
            srv(&instance, &host),
            txt(&instance, &["model=AppleTV11,1"]),
            a(&host, [10, 20, 0, 9]),
        ];
        let device = device_after(&response(&records), router, router);
        assert_eq!(device.verdict().kind, DeviceType::Unknown);
    }

    #[test]
    fn an_address_in_our_network_beats_one_elsewhere() {
        let instance = ["Files", "_adisk", "_tcp", "local"];
        let host = ["files", "local"];
        let packet = response(&[
            srv(&instance, &host),
            a(&host, TV.octets()),
            a(&host, [172, 17, 0, 1]),
            txt(&instance, &["sys=waMa=0"]),
        ]);
        let sleep_proxy = Ipv4Addr::new(192, 168, 1, 2);
        assert_eq!(
            device_after(&packet, sleep_proxy, TV).verdict().kind,
            DeviceType::Nas
        );
    }

    #[test]
    fn reverse_lookup_gives_the_hostname() {
        let packet = response(&[ptr(
            &["21", "1", "168", "192", "in-addr", "arpa"],
            &["workshop", "local"],
        )]);
        assert_eq!(device_after(&packet, TV, TV).name(), Some("workshop"));
    }

    #[test]
    fn asks_once_for_every_type_a_device_lists() {
        let list = ["_services", "_dns-sd", "_udp", "local"];
        let packet = response(&[
            ptr(&list, &["_ssh", "_tcp", "local"]),
            ptr(&list, &["_esphomelib", "_tcp", "local"]),
        ]);
        let message = dns::parse(&packet).unwrap();
        let mut reader = reader();
        let (findings, new_types) = reader.read(&message, TV);
        assert_eq!(findings.len(), 2);
        assert_eq!(new_types, ["_ssh._tcp.local", "_esphomelib._tcp.local"]);
        assert!(reader.read(&message, TV).1.is_empty());
        reader.forget_asked(TV);
        assert_eq!(reader.read(&message, TV).1.len(), 2);

        let questions = reader.all_questions();
        assert!(questions.contains(&"_esphomelib._tcp.local".to_string()));
        assert!(questions.contains(&"_ssh._tcp.local".to_string()));
    }

    #[test]
    fn ignores_answers_from_other_networks() {
        let packet = response(&[ptr(
            &["_ipp", "_tcp", "local"],
            &["P", "_ipp", "_tcp", "local"],
        )]);
        let message = dns::parse(&packet).unwrap();
        let (findings, _) = reader().read(&message, Ipv4Addr::new(10, 0, 0, 1));
        assert!(findings.is_empty());
    }

    #[test]
    fn questions_are_valid_queries() {
        let mut questions = reader().all_questions();
        questions.extend(direct_questions(TV));
        let names: Vec<&str> = questions.iter().map(String::as_str).collect();
        for names in names.chunks(QUESTIONS_PER_PACKET) {
            let packet = dns::ptr_query(0, false, names);
            assert!(packet.len() <= 512, "{} bytes", packet.len());
            assert!(!dns::parse(&packet).unwrap().is_response);
        }
    }
}
