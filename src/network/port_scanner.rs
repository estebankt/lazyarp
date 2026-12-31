//! Checking which common TCP ports a device has open.

use crate::app::SharedState;
use crate::device::Mac;
use crate::network::http;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// The ports to check and what usually listens there, sorted by number.
const COMMON_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (139, "NetBIOS"),
    (443, "HTTPS"),
    (445, "SMB"),
    (548, "AFP"),
    (554, "RTSP video"),
    (631, "IPP printing"),
    (1400, "Sonos"),
    (1883, "MQTT"),
    (3389, "Remote Desktop"),
    (5000, "HTTP or AirPlay"),
    (5900, "VNC"),
    (6668, "Tuya"),
    (7000, "AirPlay"),
    (8002, "Samsung TV"),
    (8008, "Google Cast"),
    (8009, "Google Cast"),
    (8060, "Roku"),
    (8080, "HTTP"),
    (8443, "HTTPS"),
    (9100, "Raw printing"),
    (37777, "Dahua camera"),
    (49152, "UPnP or other"),
    (55443, "Alexa"),
    (62078, "iPhone/iPad sync"),
];

const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

/// How many devices are scanned at the same time.
const MAX_PARALLEL_SCANS: usize = 4;

/// Scans devices as the state asks for it, until the app exits.
pub async fn run_port_scans(shared: SharedState) {
    let mut changes = shared.subscribe();
    let mut running = JoinSet::new();
    loop {
        while running.len() < MAX_PARALLEL_SCANS {
            let Some((mac, ip)) = shared.lock().next_port_scan() else {
                break;
            };
            shared.announce_change();
            running.spawn(scan_device(shared.clone(), mac, ip));
        }
        tokio::select! {
            changed = changes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            Some(_) = running.join_next() => {}
        }
    }
}

async fn scan_device(shared: SharedState, mac: Mac, ip: Ipv4Addr) {
    let open_ports = scan_ports(ip).await;
    let http_port = [80, 8080].into_iter().find(|p| open_ports.contains(p));
    let http_banner = match http_port {
        Some(port) => http::get(ip, port, "/")
            .await
            .and_then(|response| response.header("server").map(String::from)),
        None => None,
    };

    shared.update(|s| {
        // The list may have been cleared in the meantime.
        let Some(device) = s.devices.get_mut(&mac) else {
            return;
        };
        let count = open_ports.len();
        device.finish_port_scan(open_ports, http_banner);
        s.push_log(format!("Port scan {ip}: {count} open port(s)"));
    });
}

/// Try the common ports concurrently. Returns the open ones in order.
async fn scan_ports(ip: Ipv4Addr) -> Vec<u16> {
    let mut attempts = JoinSet::new();
    for &(port, _) in COMMON_PORTS {
        attempts.spawn(async move {
            let connection = timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port))).await;
            matches!(connection, Ok(Ok(_))).then_some(port)
        });
    }
    let mut open_ports: Vec<u16> = attempts.join_all().await.into_iter().flatten().collect();
    open_ports.sort();
    open_ports
}

/// What usually listens on one of the common ports.
pub fn port_service(port: u16) -> &'static str {
    COMMON_PORTS
        .iter()
        .find(|&&(p, _)| p == port)
        .map(|&(_, s)| s)
        .unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ports() {
        assert_eq!(port_service(22), "SSH");
        assert_eq!(port_service(80), "HTTP");
        assert_eq!(port_service(443), "HTTPS");
        assert_eq!(port_service(21), "FTP");
    }

    #[test]
    fn unknown_port() {
        assert_eq!(port_service(9999), "?");
    }

    #[test]
    fn common_ports_sorted() {
        let ports: Vec<u16> = COMMON_PORTS.iter().map(|&(p, _)| p).collect();
        let mut sorted = ports.clone();
        sorted.sort();
        assert_eq!(ports, sorted);
    }
}
