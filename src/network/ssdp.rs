//! Finding UPnP devices and reading their descriptions.

use crate::app::SharedState;
use crate::device::{Finding, Name};
use crate::identify;
use crate::network::http;
use crate::network::interface::SelectedInterface;
use crate::network::schedule::Schedule;
use crate::network::udp;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep_until, Instant};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const PORT: u16 = 1900;

const TTL: u32 = 2;

/// What to search for. Some TVs don't answer to "all", only to the protocol
/// for launching apps on them.
const TARGETS: [&str; 2] = ["ssdp:all", "urn:dial-multiscreen-org:service:dial:1"];

/// How long to wait after asking devices directly before asking by multicast.
const KNOCK_TIME: Duration = Duration::from_millis(500);
/// Limit for how many descriptions strangers can make us fetch.
const MAX_DESCRIPTIONS: usize = 1024;

pub async fn run_ssdp(shared: SharedState, iface: SelectedInterface) {
    if let Err(e) = listen(&shared, &iface).await {
        shared.log(format!("UPnP search stopped: {e:#}"));
    }
}

async fn listen(shared: &SharedState, iface: &SelectedInterface) -> Result<()> {
    let search = udp::open(iface.ip, TTL).context("can't open a UDP socket")?;
    let announcements = match udp::join(iface.ip, GROUP, PORT, TTL) {
        Ok(socket) => Some(socket),
        Err(e) => {
            shared.log(format!("Not listening for UPnP announcements: {e}"));
            None
        }
    };

    let mut fetched = HashSet::new();
    let mut schedule = Schedule::new(shared);
    let mut multicast_at: Option<Instant> = None;
    let (mut search_buffer, mut announcement_buffer) = ([0; 4096], [0; 4096]);

    loop {
        let received = tokio::select! {
            result = search.recv_from(&mut search_buffer) => {
                result.map(|(len, sender)| (&search_buffer[..len], sender))
            }
            result = udp::receive(announcements.as_ref(), &mut announcement_buffer) => {
                result.map(|(len, sender)| (&announcement_buffer[..len], sender))
            }
            due = schedule.next() => {
                if due.starts_over {
                    fetched.clear();
                }
                // Search by multicast, but knock on every door first. A
                // firewall drops answers to a multicast because it can't tell
                // what they belong to. Once we have sent something to a device
                // directly, its answers get through.
                for ip in due.devices {
                    ask(&search, ip).await;
                }
                multicast_at.get_or_insert(Instant::now() + KNOCK_TIME);
                continue;
            }
            _ = sleep_until(multicast_at.unwrap_or_else(Instant::now)), if multicast_at.is_some() => {
                multicast_at = None;
                ask(&search, GROUP).await;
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
        if !iface.contains(sender) {
            continue;
        }
        let Some((finding, location)) = read(&String::from_utf8_lossy(packet)) else {
            continue;
        };
        if !finding.is_empty() {
            shared.update(|s| s.record_finding(sender, finding));
        }
        let Some((ip, port, path)) = location.as_deref().and_then(http::split_url) else {
            continue;
        };
        // Only follow links back to the device itself.
        if ip == sender
            && fetched.len() < MAX_DESCRIPTIONS
            && fetched.insert((ip, port, path.to_string()))
        {
            let (shared, path) = (shared.clone(), path.to_string());
            tokio::spawn(async move {
                if let Some(response) = http::get(ip, port, &path).await {
                    let finding = read_description(&response.body);
                    shared.update(|s| s.record_finding(ip, finding));
                }
            });
        }
    }
}

async fn ask(socket: &UdpSocket, to: Ipv4Addr) {
    for target in TARGETS {
        let _ = socket
            .send_to(&search_request(to, target), (to, PORT))
            .await;
    }
}

fn search_request(to: Ipv4Addr, target: &str) -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {to}:{PORT}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: 2\r\n\
         ST: {target}\r\n\
         \r\n"
    )
    .into_bytes()
}

/// What an announcement or search result says, and where its description is.
fn read(message: &str) -> Option<(Finding, Option<String>)> {
    let first_line = message.lines().next()?;
    let is_result = first_line.starts_with("HTTP/1.") && first_line.contains(" 200");
    let is_alive = first_line.starts_with("NOTIFY")
        && http::header(message, "nts").is_some_and(|nts| nts.eq_ignore_ascii_case("ssdp:alive"));
    if !is_result && !is_alive {
        return None;
    }
    let mut finding = Finding::default();
    for header in ["st", "nt"] {
        if let Some(urn) = http::header(message, header) {
            finding.evidence.extend(identify::from_upnp_type(urn));
        }
    }
    if let Some(server) = http::header(message, "server") {
        finding.evidence.extend(identify::from_upnp_server(server));
    }
    Some((finding, http::header(message, "location").map(String::from)))
}

/// Reads the first device in a UPnP description, which is the main one.
fn read_description(xml: &str) -> Finding {
    let manufacturer = xml_value(xml, "manufacturer");
    let mut evidence = Vec::new();
    if let Some(urn) = xml_value(xml, "deviceType") {
        evidence.extend(identify::from_upnp_type(&urn));
    }
    let model = match (xml_value(xml, "modelName"), xml_value(xml, "modelNumber")) {
        // The number often repeats part of the name, or is a version.
        (Some(name), Some(number)) if number.len() >= 4 && !name.contains(&number) => {
            Some(format!("{name} {number}"))
        }
        (name, number) => name.or(number),
    };
    Finding {
        friendly_name: xml_value(xml, "friendlyName").map(|name| Name::new(&name, 30)),
        manufacturer,
        model,
        evidence,
        ..Finding::default()
    }
}

/// The text of the first `<tag>` in a document.
fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let (_, rest) = xml.split_once(&format!("<{tag}>"))?;
    let (value, _) = rest.split_once(&format!("</{tag}>"))?;
    let value = value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{Device, DeviceType};

    fn device_with(finding: Finding) -> Device {
        let mut device = Device::example();
        device.learn(finding);
        device
    }

    #[test]
    fn search_result_from_a_router() {
        let message = "HTTP/1.1 200 OK\r\n\
             CACHE-CONTROL: max-age=120\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
             EXT:\r\n\
             SERVER: ACME_Router UPnP/1.1 MiniUPnPd/2.2.0\r\n\
             LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let (finding, location) = read(message).unwrap();
        assert_eq!(
            location.as_deref(),
            Some("http://192.168.1.1:5000/rootDesc.xml")
        );
        assert_eq!(device_with(finding).verdict().kind, DeviceType::Router);
    }

    #[test]
    fn announcements_count_only_while_alive() {
        let notify = |nts: &str| {
            format!(
                "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNTS: {nts}\r\n\
                 NT: urn:schemas-upnp-org:device:Printer:1\r\n\r\n"
            )
        };
        let (finding, _) = read(&notify("ssdp:alive")).unwrap();
        assert_eq!(device_with(finding).verdict().kind, DeviceType::Printer);
        assert!(read(&notify("ssdp:byebye")).is_none());
    }

    #[test]
    fn ignores_other_peoples_searches() {
        let search = String::from_utf8(search_request(GROUP, TARGETS[0])).unwrap();
        assert!(read(&search).is_none());
        assert!(read("").is_none());
    }

    #[test]
    fn reads_a_device_description() {
        let xml = "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\
             <device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
             <friendlyName>[TV] Ana &amp; Ben&apos;s TV</friendlyName>\
             <manufacturer>Samsung Electronics</manufacturer>\
             <modelName>QN65Q80</modelName><modelNumber>1.0</modelNumber>\
             <deviceList><device><friendlyName>Inner</friendlyName></device></deviceList>\
             </device></root>";
        let device = device_with(read_description(xml));
        assert_eq!(device.name(), Some("[TV] Ana & Ben's TV"));
        assert_eq!(device.model.as_deref(), Some("QN65Q80"));
        assert_eq!(device.vendor.as_deref(), Some("Samsung Electronics"));
        assert_eq!(device.verdict().kind, DeviceType::SmartTV);
    }

    #[test]
    fn description_without_a_device_says_nothing() {
        assert!(read_description("<html>404</html>").is_empty());
        assert!(read_description("<friendlyName>unfinished").is_empty());
    }
}
