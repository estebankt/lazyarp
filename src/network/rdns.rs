//! Asking the router for the names devices gave it when they joined.

use crate::app::SharedState;
use crate::device::{Finding, Name};
use crate::network::dns::{self, Data};
use crate::network::interface::SelectedInterface;
use crate::network::schedule::Schedule;
use anyhow::{Context, Result};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::UdpSocket;

const PORT: u16 = 53;

pub async fn run_reverse_dns(shared: SharedState, iface: SelectedInterface) {
    let Some(gateway) = iface.gateway else {
        return;
    };
    if let Err(e) = ask_router(&shared, &iface, gateway).await {
        shared.log(format!("Can't ask the router for names: {e:#}"));
    }
}

async fn ask_router(
    shared: &SharedState,
    iface: &SelectedInterface,
    gateway: Ipv4Addr,
) -> Result<()> {
    let socket = UdpSocket::bind((iface.ip, 0))
        .await
        .context("can't open a UDP socket")?;
    // Only accept packets from the router's DNS server.
    socket.connect((gateway, PORT)).await?;

    let mut schedule = Schedule::new(shared);
    let mut buffer = [0; 1500];
    loop {
        tokio::select! {
            received = socket.recv(&mut buffer) => match received {
                Ok(len) => {
                    if let Some((ip, finding)) = read(&buffer[..len]) {
                        shared.update(|s| s.record_finding(ip, finding));
                    }
                }
                // The router doesn't offer DNS. Keep trying, but calmly.
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            },
            due = schedule.next() => {
                for ip in due.devices {
                    let id = u16::from_be_bytes([ip.octets()[2], ip.octets()[3]]);
                    let query = dns::ptr_query(id, true, &[&dns::reverse_name(ip)]);
                    let _ = socket.send(&query).await;
                }
            }
        }
    }
}

fn read(packet: &[u8]) -> Option<(Ipv4Addr, Finding)> {
    let message = dns::parse(packet).filter(|m| m.is_response)?;
    message.records.iter().find_map(|record| {
        let Data::Ptr(name) = &record.data else {
            return None;
        };
        let finding = Finding {
            hostname: Some(Name::new(&name.to_string(), 40)),
            ..Finding::default()
        };
        Some((dns::parse_reverse_name(&record.name)?, finding))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::dns::testing::*;

    #[test]
    fn reads_the_name_of_the_right_device() {
        let owner = ["21", "1", "168", "192", "in-addr", "arpa"];
        let packet = response(&[ptr(&owner, &["living-room-tv", "lan"])]);
        let (ip, finding) = read(&packet).unwrap();
        assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 21));
        assert_eq!(finding.hostname.unwrap().text, "living-room-tv.lan");
    }

    #[test]
    fn no_name_no_finding() {
        assert_eq!(read(&message(1, 0x8183, &[])), None); // "no such name"
        assert_eq!(read(b"garbage"), None);
    }
}
