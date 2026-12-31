//! Application state: the device list, the selection and the log.

use crate::oui::lookup::{lookup_vendor, vendor_device_hint};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{watch, Notify};

/// A device that misses this many sweeps in a row is shown as inactive.
const MISSED_SWEEPS_THRESHOLD: u8 = 2;
const MAX_LOG_ENTRIES: usize = 200;

pub type Mac = [u8; 6];

/// Handle to the state shared by the scanner, the listeners and the TUI.
///
/// The lock is only held for short synchronous sections, never across an await.
#[derive(Clone)]
pub struct SharedState {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<AppState>,
    changed: watch::Sender<()>,
    rescan: Notify,
}

impl SharedState {
    pub fn new(state: AppState) -> Self {
        SharedState {
            inner: Arc::new(Inner {
                state: Mutex::new(state),
                changed: watch::Sender::new(()),
                rescan: Notify::new(),
            }),
        }
    }

    /// Lock the state without announcing a change.
    pub fn lock(&self) -> MutexGuard<'_, AppState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the state and wake every subscriber.
    pub fn update<T>(&self, change: impl FnOnce(&mut AppState) -> T) -> T {
        let result = change(&mut self.lock());
        self.announce_change();
        result
    }

    pub fn announce_change(&self) {
        self.inner.changed.send_replace(());
    }

    /// A receiver that resolves after each change; changes in between are merged.
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.inner.changed.subscribe()
    }

    pub fn log(&self, message: impl Into<String>) {
        self.update(|s| s.push_log(message));
    }

    pub fn request_rescan(&self) {
        self.inner.rescan.notify_one();
    }

    pub async fn rescan_requested(&self) {
        self.inner.rescan.notified().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DeviceStatus {
    Active,
    Inactive,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub enum DeviceType {
    #[default]
    Unknown,
    Router,
    Phone,
    Computer,
    #[allow(dead_code)]
    Tablet,
    Printer,
    SmartTV,
    IoT,
    Nas,
    AccessPoint,
}

impl DeviceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceType::Unknown => "Unknown",
            DeviceType::Router => "Router",
            DeviceType::Phone => "Phone",
            DeviceType::Computer => "Computer",
            DeviceType::Tablet => "Tablet",
            DeviceType::Printer => "Printer",
            DeviceType::SmartTV => "Smart TV",
            DeviceType::IoT => "IoT",
            DeviceType::Nas => "NAS",
            DeviceType::AccessPoint => "Access Point",
        }
    }

    pub fn tag(&self) -> &'static str {
        match self {
            DeviceType::Unknown => "❓",
            DeviceType::Router => "🌐",
            DeviceType::Phone => "📱",
            DeviceType::Computer => "💻",
            DeviceType::Tablet => "📟",
            DeviceType::Printer => "🖨",
            DeviceType::SmartTV => "📺",
            DeviceType::IoT => "💡",
            DeviceType::Nas => "🗄",
            DeviceType::AccessPoint => "📡",
        }
    }
}

/// Where a device stands with the port scanner.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum PortScan {
    #[default]
    Idle,
    /// Asked for with `Enter`; starts as soon as there is a free slot.
    Requested,
    Running,
}

/// Proof that a device is on the network: it answered from `ip` at `at`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sighting {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    /// Every address this device answered from in the last sweep that saw it.
    pub seen_ips: Vec<Ipv4Addr>,
    pub mac: Mac,
    pub mac_str: String,
    pub vendor: Option<String>,
    pub status: DeviceStatus,
    pub last_seen: DateTime<Utc>,
    /// Number of the last sweep that saw this device.
    last_sweep: u64,
    missed_sweeps: u8,
    pub port_scan: PortScan,
    /// Open ports, or `None` until the first scan finishes.
    pub open_ports: Option<Vec<u16>>,
    pub hostname: Option<String>,
    pub device_type: DeviceType,
    pub mdns_services: Vec<String>,
    pub os_hint: Option<String>,
    pub http_banner: Option<String>,
}

impl Device {
    pub fn new(ip: Ipv4Addr, mac: Mac, vendor: Option<String>) -> Self {
        let device_type = vendor
            .as_deref()
            .and_then(vendor_device_hint)
            .unwrap_or_default();
        Device {
            ip,
            seen_ips: vec![ip],
            mac,
            mac_str: format_mac(&mac),
            vendor,
            status: DeviceStatus::Active,
            last_seen: Utc::now(),
            last_sweep: 0,
            missed_sweeps: 0,
            port_scan: PortScan::Idle,
            open_ports: None,
            hostname: None,
            device_type,
            mdns_services: Vec::new(),
            os_hint: None,
            http_banner: None,
        }
    }
}

pub fn format_mac(mac: &Mac) -> String {
    mac.map(|octet| format!("{octet:02X}")).join(":")
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ScanStatus {
    Idle,
    Scanning,
    Done,
    Failed,
}

/// What the keyboard currently controls.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Mode {
    #[default]
    Normal,
    /// Typing a filter.
    Filter,
    /// Answering "clear the list?".
    ConfirmClear,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub message: String,
}

pub struct AppState {
    pub devices: HashMap<Mac, Device>,
    pub scan_status: ScanStatus,
    pub interface_name: String,
    pub logs: Vec<LogEntry>,
    /// The selected device, not its row: rows shift as devices come and go.
    selected: Option<Mac>,
    pub filter: String,
    pub mode: Mode,
    pub sweep_count: u64,
    pub passive_mode: bool,
}

impl AppState {
    pub fn new(interface_name: String, passive_mode: bool) -> Self {
        AppState {
            devices: HashMap::new(),
            scan_status: ScanStatus::Idle,
            interface_name,
            logs: Vec::new(),
            selected: None,
            filter: String::new(),
            mode: Mode::Normal,
            sweep_count: 0,
            passive_mode,
        }
    }

    /// Returns devices sorted by IP, filtered by the current filter string.
    pub fn visible_devices(&self) -> Vec<&Device> {
        let filter = self.filter.to_lowercase();
        let mut devices: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| {
                let matches = |text: &str| text.to_lowercase().contains(&filter);
                filter.is_empty()
                    || d.seen_ips.iter().any(|ip| matches(&ip.to_string()))
                    || matches(&d.ip.to_string())
                    || matches(&d.mac_str)
                    || matches(d.vendor.as_deref().unwrap_or(""))
                    || matches(d.hostname.as_deref().unwrap_or(""))
                    || matches(d.device_type.as_str())
            })
            .collect();
        devices.sort_by_key(|d| (d.ip, d.mac));
        devices
    }

    pub fn push_log(&mut self, message: impl Into<String>) {
        self.logs.push(LogEntry {
            timestamp: Utc::now(),
            message: message.into(),
        });
        if self.logs.len() > MAX_LOG_ENTRIES {
            self.logs.drain(0..self.logs.len() - MAX_LOG_ENTRIES);
        }
    }

    // --- Sweeps ---

    pub fn begin_sweep(&mut self) -> u64 {
        self.scan_status = ScanStatus::Scanning;
        self.sweep_count += 1;
        self.sweep_count
    }

    pub fn record_sightings(&mut self, sightings: &[Sighting]) {
        for sighting in sightings {
            let device = self.devices.entry(sighting.mac).or_insert_with(|| {
                Device::new(sighting.ip, sighting.mac, lookup_vendor(&sighting.mac))
            });
            if device.last_sweep != self.sweep_count {
                device.last_sweep = self.sweep_count;
                device.seen_ips.clear();
            }
            if !device.seen_ips.contains(&sighting.ip) {
                device.seen_ips.push(sighting.ip);
            }
            device.status = DeviceStatus::Active;
            device.missed_sweeps = 0;
            device.last_seen = device.last_seen.max(sighting.at);
        }
        self.ensure_selection();
    }

    /// Close a complete sweep: settle addresses and mark devices that stopped
    /// answering.
    pub fn finish_sweep(&mut self) {
        for device in self.devices.values_mut() {
            if device.last_sweep == self.sweep_count {
                // Keep the known address while it still answers, so a device
                // with several addresses doesn't jump between them.
                device.seen_ips.sort();
                if !device.seen_ips.contains(&device.ip) {
                    device.ip = device.seen_ips[0];
                }
            } else {
                device.missed_sweeps = device.missed_sweeps.saturating_add(1);
                if device.missed_sweeps >= MISSED_SWEEPS_THRESHOLD {
                    device.status = DeviceStatus::Inactive;
                }
            }
        }
        self.scan_status = ScanStatus::Done;
    }

    /// Close a sweep that broke off. It says nothing about the devices it
    /// didn't see.
    pub fn abandon_sweep(&mut self) {
        self.scan_status = ScanStatus::Failed;
    }

    pub fn active_count(&self) -> usize {
        self.devices
            .values()
            .filter(|d| d.status == DeviceStatus::Active)
            .count()
    }

    /// Forget every device. The next sweep finds the ones that are still here.
    pub fn clear_devices(&mut self) {
        self.devices.clear();
        self.selected = None;
    }

    /// The device currently using `ip`. An address can move from one device to
    /// another, so the one seen last wins.
    pub fn device_at_mut(&mut self, ip: Ipv4Addr) -> Option<&mut Device> {
        self.devices
            .values_mut()
            .filter(|d| d.ip == ip || d.seen_ips.contains(&ip))
            .max_by_key(|d| (d.last_sweep, d.last_seen))
    }

    // --- Selection ---

    /// Row of the selected device in `visible_devices`.
    pub fn selected_index(&self) -> Option<usize> {
        let selected = self.selected?;
        self.visible_devices()
            .iter()
            .position(|d| d.mac == selected)
    }

    pub fn selected_device(&self) -> Option<&Device> {
        let selected = self.selected?;
        self.visible_devices()
            .into_iter()
            .find(|d| d.mac == selected)
    }

    pub fn select_next(&mut self) {
        self.move_selection(|row, last| (row + 1).min(last));
    }

    pub fn select_previous(&mut self) {
        self.move_selection(|row, _| row.saturating_sub(1));
    }

    fn move_selection(&mut self, target: impl Fn(usize, usize) -> usize) {
        let visible = self.visible_devices();
        let Some(last) = visible.len().checked_sub(1) else {
            self.selected = None;
            return;
        };
        let row = match self.selected_index() {
            Some(row) => target(row, last),
            None => 0,
        };
        self.selected = Some(visible[row].mac);
    }

    /// Select the first visible device if the current selection isn't visible.
    pub fn ensure_selection(&mut self) {
        if self.selected_index().is_none() {
            self.selected = self.visible_devices().first().map(|d| d.mac);
        }
    }

    // --- Port scans ---

    /// Ask for a new scan of the selected device, even if it was scanned before.
    pub fn request_port_scan(&mut self) {
        let Some(mac) = self.selected_device().map(|d| d.mac) else {
            return;
        };
        if let Some(device) = self.devices.get_mut(&mac) {
            if device.port_scan == PortScan::Idle {
                device.port_scan = PortScan::Requested;
            }
        }
    }

    /// Take the next device to scan and mark it as running: requested scans
    /// first, then the selected device if it was never scanned.
    pub fn next_port_scan(&mut self) -> Option<(Mac, Ipv4Addr)> {
        let requested = self
            .devices
            .values()
            .find(|d| d.port_scan == PortScan::Requested);
        let selected = self.selected_device().filter(|d| {
            d.port_scan == PortScan::Idle
                && d.open_ports.is_none()
                && d.status == DeviceStatus::Active
        });
        let mac = requested.or(selected)?.mac;
        let device = self.devices.get_mut(&mac)?;
        device.port_scan = PortScan::Running;
        Some((mac, device.ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_state() -> AppState {
        AppState::new("eth0".to_string(), false)
    }

    fn sighting(ip: &str, last_mac_octet: u8) -> Sighting {
        Sighting {
            ip: ip.parse().unwrap(),
            mac: [0, 0, 0, 0, 0, last_mac_octet],
            at: Utc::now(),
        }
    }

    /// A state after one sweep that saw the given (ip, last MAC octet) pairs.
    fn state_with(devices: &[(&str, u8)]) -> AppState {
        let mut state = make_state();
        sweep(&mut state, devices);
        state
    }

    fn sweep(state: &mut AppState, devices: &[(&str, u8)]) {
        state.begin_sweep();
        let sightings: Vec<_> = devices.iter().map(|&(ip, m)| sighting(ip, m)).collect();
        state.record_sightings(&sightings);
        state.finish_sweep();
    }

    fn visible_ips(state: &AppState) -> Vec<String> {
        let visible = state.visible_devices();
        visible.iter().map(|d| d.ip.to_string()).collect()
    }

    fn selected_ip(state: &AppState) -> Option<String> {
        state.selected_device().map(|d| d.ip.to_string())
    }

    fn device_mut(state: &mut AppState, last_mac_octet: u8) -> &mut Device {
        state
            .devices
            .get_mut(&[0, 0, 0, 0, 0, last_mac_octet])
            .unwrap()
    }

    #[test]
    fn visible_devices_empty() {
        assert!(make_state().visible_devices().is_empty());
    }

    #[test]
    fn visible_devices_sorted() {
        let state = state_with(&[("192.168.1.10", 1), ("192.168.1.2", 2), ("192.168.1.5", 3)]);
        assert_eq!(
            visible_ips(&state),
            ["192.168.1.2", "192.168.1.5", "192.168.1.10"]
        );
    }

    #[test]
    fn filter_by_ip() {
        let mut state = state_with(&[("192.168.1.1", 1), ("10.0.0.1", 2)]);
        state.filter = "192".to_string();
        assert_eq!(visible_ips(&state), ["192.168.1.1"]);
    }

    #[test]
    fn filter_by_vendor() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        device_mut(&mut state, 1).vendor = Some("Apple, Inc.".to_string());
        device_mut(&mut state, 2).vendor = Some("Dell Inc.".to_string());
        state.filter = "apple".to_string();
        assert_eq!(visible_ips(&state), ["192.168.1.1"]);
    }

    #[test]
    fn filter_by_mac() {
        let mut state = state_with(&[("192.168.1.1", 0xAB), ("192.168.1.2", 2)]);
        state.filter = "00:ab".to_string();
        assert_eq!(visible_ips(&state), ["192.168.1.1"]);
    }

    #[test]
    fn filter_by_hostname() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        device_mut(&mut state, 1).hostname = Some("iphone-test".to_string());
        state.filter = "iphone".to_string();
        assert_eq!(visible_ips(&state), ["192.168.1.1"]);
    }

    #[test]
    fn first_device_is_selected_automatically() {
        let state = state_with(&[("192.168.1.9", 1)]);
        assert_eq!(selected_ip(&state).as_deref(), Some("192.168.1.9"));
    }

    #[test]
    fn selection_follows_the_device_when_rows_shift() {
        let mut state = state_with(&[("192.168.1.5", 5), ("192.168.1.9", 9)]);
        state.select_next();
        assert_eq!(state.selected_index(), Some(1));

        // Two devices appear above the selected one.
        sweep(
            &mut state,
            &[
                ("192.168.1.1", 1),
                ("192.168.1.2", 2),
                ("192.168.1.5", 5),
                ("192.168.1.9", 9),
            ],
        );
        assert_eq!(selected_ip(&state).as_deref(), Some("192.168.1.9"));
        assert_eq!(state.selected_index(), Some(3));
    }

    #[test]
    fn selection_stops_at_both_ends() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        state.select_previous();
        assert_eq!(state.selected_index(), Some(0));
        state.select_next();
        state.select_next();
        assert_eq!(state.selected_index(), Some(1));
    }

    #[test]
    fn selection_moves_to_a_visible_device_when_filtered_out() {
        let mut state = state_with(&[("192.168.1.1", 1), ("10.0.0.1", 2)]);
        assert_eq!(selected_ip(&state).as_deref(), Some("10.0.0.1"));
        state.filter = "192".to_string();
        state.ensure_selection();
        assert_eq!(selected_ip(&state).as_deref(), Some("192.168.1.1"));
        state.filter = "no match".to_string();
        state.ensure_selection();
        assert_eq!(selected_ip(&state), None);
    }

    #[test]
    fn device_goes_inactive_after_two_missed_sweeps_and_recovers() {
        let mut state = state_with(&[("192.168.1.1", 1)]);
        sweep(&mut state, &[]);
        assert_eq!(device_mut(&mut state, 1).status, DeviceStatus::Active);
        sweep(&mut state, &[]);
        assert_eq!(device_mut(&mut state, 1).status, DeviceStatus::Inactive);
        sweep(&mut state, &[("192.168.1.1", 1)]);
        assert_eq!(device_mut(&mut state, 1).status, DeviceStatus::Active);
    }

    #[test]
    fn failed_sweep_does_not_count_against_devices() {
        let mut state = state_with(&[("192.168.1.1", 1)]);
        for _ in 0..3 {
            state.begin_sweep();
            state.abandon_sweep();
        }
        assert_eq!(device_mut(&mut state, 1).status, DeviceStatus::Active);
    }

    #[test]
    fn device_with_two_addresses_keeps_the_one_it_was_found_at() {
        let mut state = state_with(&[("192.168.1.8", 1)]);
        for _ in 0..2 {
            sweep(&mut state, &[("192.168.1.3", 1), ("192.168.1.8", 1)]);
            assert_eq!(visible_ips(&state), ["192.168.1.8"]);
        }
        assert_eq!(device_mut(&mut state, 1).seen_ips.len(), 2);
    }

    #[test]
    fn device_moves_when_its_address_changes() {
        let mut state = state_with(&[("192.168.1.8", 1)]);
        sweep(&mut state, &[("192.168.1.30", 1)]);
        assert_eq!(visible_ips(&state), ["192.168.1.30"]);
    }

    #[test]
    fn reused_address_belongs_to_the_device_seen_last() {
        let mut state = state_with(&[("192.168.1.8", 1)]);
        sweep(&mut state, &[("192.168.1.8", 2)]);
        let device = state.device_at_mut("192.168.1.8".parse().unwrap()).unwrap();
        assert_eq!(device.mac[5], 2);
    }

    #[test]
    fn selected_device_is_scanned_without_a_key_press() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        let (mac, ip) = state.next_port_scan().unwrap();
        assert_eq!(ip.to_string(), "192.168.1.1");
        // Only once: it is running now, and the other device isn't selected.
        assert_eq!(state.next_port_scan(), None);

        let device = state.devices.get_mut(&mac).unwrap();
        device.port_scan = PortScan::Idle;
        device.open_ports = Some(vec![]);
        assert_eq!(state.next_port_scan(), None);
    }

    #[test]
    fn enter_scans_again_but_never_twice_at_once() {
        let mut state = state_with(&[("192.168.1.1", 1)]);
        device_mut(&mut state, 1).open_ports = Some(vec![80]);
        assert_eq!(state.next_port_scan(), None);

        state.request_port_scan();
        assert!(state.next_port_scan().is_some());
        state.request_port_scan();
        assert_eq!(state.next_port_scan(), None);
    }

    #[test]
    fn push_log_ring_buffer() {
        let mut state = make_state();
        for i in 0..250 {
            state.push_log(format!("message {i}"));
        }
        assert_eq!(state.logs.len(), 200);
        // The oldest messages were drained; last message should be the most recent
        assert!(state.logs.last().unwrap().message.contains("249"));
    }
}
