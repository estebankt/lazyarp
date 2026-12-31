//! The result of a single scan as JSON, for scripts.

use crate::app::{AppState, ScanStatus, SharedState};
use crate::device::{Device, DeviceStatus};
use anyhow::{bail, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::io::{ErrorKind, Write};
use std::net::Ipv4Addr;
use std::time::Duration;

/// Time for the last devices to answer after the sweep has found them.
const ANSWER_TIME: Duration = Duration::from_secs(4);
/// Don't wait longer than this for port scans.
const MAX_PORT_SCAN_TIME: Duration = Duration::from_secs(60);

#[derive(Serialize)]
struct Report<'a> {
    time: DateTime<Utc>,
    interface: &'a str,
    subnet: String,
    mode: &'static str,
    devices: Vec<Entry<'a>>,
}

#[derive(Serialize)]
struct Entry<'a> {
    ip: Ipv4Addr,
    other_ips: Vec<Ipv4Addr>,
    mac: &'a str,
    vendor: Option<&'a str>,
    name: Option<&'a str>,
    hostname: Option<&'a str>,
    model: Option<&'a str>,
    #[serde(rename = "type")]
    kind: &'static str,
    confidence: u8,
    reasons: Vec<String>,
    os: Option<&'a str>,
    /// `null` if the ports weren't scanned.
    open_ports: Option<&'a [u16]>,
    web_server: Option<&'a str>,
    services: Vec<&'a str>,
    is_gateway: bool,
    is_this_machine: bool,
    is_new: bool,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

/// Wait for one scan to finish and print what it found.
pub async fn print_scan(shared: &SharedState) -> Result<()> {
    let is_finished = |s: &AppState| matches!(s.scan_status, ScanStatus::Done | ScanStatus::Failed);
    shared.wait_until(is_finished).await;
    if shared.lock().scan_status == ScanStatus::Failed {
        let reason = shared.lock().logs.last().map(|entry| entry.message.clone());
        bail!(reason.unwrap_or_default());
    }
    tokio::time::sleep(ANSWER_TIME).await;
    let port_scans = shared.wait_until(|s| !s.has_open_port_scans());
    let _ = tokio::time::timeout(MAX_PORT_SCAN_TIME, port_scans).await;

    let text = serde_json::to_string_pretty(&report(&shared.lock()))?;
    match writeln!(std::io::stdout(), "{text}") {
        // Whoever reads this has seen enough, for example `head`.
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn report(state: &AppState) -> Report<'_> {
    let devices = state.visible_devices().into_iter();
    Report {
        time: Utc::now(),
        interface: &state.iface.name,
        subnet: state.iface.subnet(),
        mode: if state.passive_mode {
            "passive"
        } else {
            "active"
        },
        devices: devices
            .filter(|d| d.status == DeviceStatus::Active)
            .map(|d| entry(d, state.is_new(d)))
            .collect(),
    }
}

fn entry(device: &Device, is_new: bool) -> Entry<'_> {
    let verdict = device.verdict();
    let other_ips = device.seen_ips.iter().copied();
    Entry {
        ip: device.ip,
        other_ips: other_ips.filter(|ip| *ip != device.ip).collect(),
        mac: &device.mac_str,
        vendor: device.vendor.as_deref(),
        name: device.name(),
        hostname: device.hostname(),
        model: device.model.as_deref(),
        kind: verdict.kind.as_str(),
        confidence: verdict.confidence,
        reasons: verdict.reasons,
        os: device.os(),
        open_ports: device.open_ports.as_deref(),
        web_server: device.http_banner.as_deref(),
        services: device.services.keys().map(String::as_str).collect(),
        is_gateway: device.is_gateway,
        is_this_machine: device.is_this_machine,
        is_new,
        first_seen: device.first_seen,
        last_seen: device.last_seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{state_with, sweep};

    #[test]
    fn lists_devices_that_are_online() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        for _ in 0..2 {
            sweep(&mut state, &[("192.168.1.1", 1)]);
        }
        let json = serde_json::to_value(report(&state)).unwrap();
        assert_eq!(json["subnet"], "192.168.1.0/24");
        assert_eq!(json["devices"].as_array().unwrap().len(), 1);
        let gateway = &json["devices"][0];
        assert_eq!(gateway["ip"], "192.168.1.1");
        assert_eq!(gateway["type"], "Router");
        assert_eq!(gateway["is_gateway"], true);
        assert_eq!(gateway["open_ports"], serde_json::Value::Null);
    }
}
