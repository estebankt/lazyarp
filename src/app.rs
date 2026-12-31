//! Application state: the device list, the selection and the log.

use crate::device::{Device, DeviceStatus, Finding, Mac, PortScan};
use crate::network::interface::SelectedInterface;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

/// A device that misses this many sweeps in a row is shown as inactive.
const MISSED_SWEEPS_THRESHOLD: u8 = 2;
const MAX_LOG_ENTRIES: usize = 200;

/// How long and how many findings wait for their device to turn up.
const EARLY_LIFETIME: Duration = Duration::from_secs(60);
const MAX_EARLY: usize = 1024;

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

    /// Sweep now, and ask every device for its details again.
    pub fn request_rescan(&self) {
        self.update(|s| s.identify_round += 1);
        self.inner.rescan.notify_one();
    }

    pub async fn rescan_requested(&self) {
        self.inner.rescan.notified().await;
    }
}

/// Proof that a device is on the network: it answered from `ip` at `at`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sighting {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub at: DateTime<Utc>,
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

/// Something learned about an address before its device was seen.
struct Early {
    ip: Ipv4Addr,
    at: Instant,
    finding: Finding,
}

pub struct AppState {
    pub devices: HashMap<Mac, Device>,
    pub scan_status: ScanStatus,
    pub iface: SelectedInterface,
    /// What this machine calls itself.
    pub own_hostname: Option<String>,
    /// Goes up when devices should be asked for their details again.
    pub identify_round: u64,
    early: Vec<Early>,
    pub logs: Vec<LogEntry>,
    /// The selected device, not its row: rows shift as devices come and go.
    selected: Option<Mac>,
    pub filter: String,
    pub mode: Mode,
    pub sweep_count: u64,
    pub passive_mode: bool,
}

impl AppState {
    pub fn new(iface: SelectedInterface, passive_mode: bool) -> Self {
        AppState {
            devices: HashMap::new(),
            scan_status: ScanStatus::Idle,
            iface,
            own_hostname: None,
            identify_round: 0,
            early: Vec::new(),
            logs: Vec::new(),
            selected: None,
            filter: String::new(),
            mode: Mode::Normal,
            sweep_count: 0,
            passive_mode,
        }
    }

    /// The devices that match the filter, sorted by IP.
    pub fn visible_devices(&self) -> Vec<&Device> {
        let mut devices: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| self.matches_filter(d))
            .collect();
        devices.sort_by_key(|d| (d.ip, d.mac));
        devices
    }

    fn matches_filter(&self, device: &Device) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let filter = self.filter.to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&filter);
        let texts = [
            Some(device.mac_str.as_str()),
            Some(device.vendor_label()),
            Some(device.verdict().kind.as_str()),
            device.name(),
            device.hostname(),
            device.model.as_deref(),
            device.os(),
        ];
        let mut ips = device.seen_ips.iter().chain([&device.ip]);
        texts.into_iter().flatten().any(matches) || ips.any(|ip| matches(&ip.to_string()))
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
        for &Sighting { ip, mac, at } in sightings {
            let device = self
                .devices
                .entry(mac)
                .or_insert_with(|| Device::new(ip, mac));
            if device.last_sweep != self.sweep_count {
                device.last_sweep = self.sweep_count;
                device.seen_ips.clear();
            }
            if !device.seen_ips.contains(&ip) {
                device.seen_ips.push(ip);
            }
            device.status = DeviceStatus::Active;
            device.missed_sweeps = 0;
            device.last_seen = device.last_seen.max(at);

            if self.iface.gateway == Some(ip) {
                device.mark_gateway();
            }
            if self.iface.mac == mac {
                device.mark_this_machine(self.own_hostname.as_deref());
            }
            self.apply_early_findings(ip);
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
        self.early.clear();
        self.selected = None;
    }

    /// The device currently using `ip`. An address can move from one device to
    /// another, so the one seen last wins.
    fn device_at(&mut self, ip: Ipv4Addr) -> Option<&mut Device> {
        self.devices
            .values_mut()
            .filter(|d| d.status == DeviceStatus::Active)
            .filter(|d| d.ip == ip || d.seen_ips.contains(&ip))
            .max_by_key(|d| (d.last_sweep, d.last_seen))
    }

    // --- Identification ---

    /// Take in what a listener learned about the device at `ip`. Answers often
    /// arrive before the sweep gets to the device; they are kept until it does.
    pub fn record_finding(&mut self, ip: Ipv4Addr, finding: Finding) {
        if finding.is_empty() {
            return;
        }
        if let Some(device) = self.device_at(ip) {
            device.learn(finding);
            return;
        }
        let at = Instant::now();
        self.early.retain(|e| at - e.at < EARLY_LIFETIME);
        if self.early.len() < MAX_EARLY {
            self.early.push(Early { ip, at, finding });
        }
    }

    fn apply_early_findings(&mut self, ip: Ipv4Addr) {
        let (mine, others) = std::mem::take(&mut self.early)
            .into_iter()
            .partition::<Vec<_>, _>(|e| e.ip == ip);
        self.early = others;
        if let Some(device) = self.device_at(ip) {
            for early in mine {
                if early.at.elapsed() < EARLY_LIFETIME {
                    device.learn(early.finding);
                }
            }
        }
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
        let device = self.devices.get(&self.selected?)?;
        self.matches_filter(device).then_some(device)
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
        if self.selected_device().is_none() {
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
pub mod testing {
    use super::*;

    /// Belongs to no vendor, so it hints at nothing.
    pub fn mac(last_octet: u8) -> Mac {
        [0xFC, 0xFF, 0xFF, 0, 0, last_octet]
    }

    pub fn empty_state() -> AppState {
        AppState::new(SelectedInterface::example(), false)
    }

    pub fn sighting(ip: &str, last_mac_octet: u8) -> Sighting {
        Sighting {
            ip: ip.parse().unwrap(),
            mac: mac(last_mac_octet),
            at: Utc::now(),
        }
    }

    /// A state after one sweep that saw the given (ip, last MAC octet) pairs.
    pub fn state_with(devices: &[(&str, u8)]) -> AppState {
        let mut state = empty_state();
        sweep(&mut state, devices);
        state
    }

    pub fn sweep(state: &mut AppState, devices: &[(&str, u8)]) {
        state.begin_sweep();
        let sightings: Vec<_> = devices.iter().map(|&(ip, m)| sighting(ip, m)).collect();
        state.record_sightings(&sightings);
        state.finish_sweep();
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::device::{DeviceType, Name};

    fn visible_ips(state: &AppState) -> Vec<String> {
        let visible = state.visible_devices();
        visible.iter().map(|d| d.ip.to_string()).collect()
    }

    fn selected_ip(state: &AppState) -> Option<String> {
        state.selected_device().map(|d| d.ip.to_string())
    }

    fn called(hostname: &str) -> Finding {
        Finding {
            hostname: Some(Name::new(hostname, 40)),
            ..Finding::default()
        }
    }

    fn device_mut(state: &mut AppState, last_mac_octet: u8) -> &mut Device {
        state.devices.get_mut(&mac(last_mac_octet)).unwrap()
    }

    #[test]
    fn visible_devices_empty() {
        assert!(empty_state().visible_devices().is_empty());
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
        state.record_finding("192.168.1.1".parse().unwrap(), called("iphone-test"));
        state.filter = "iPhone".to_string();
        assert_eq!(visible_ips(&state), ["192.168.1.1"]);
        state.filter = "phone".to_string();
        assert_eq!(visible_ips(&state).len(), 1, "by type");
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
        let ip = "192.168.1.8".parse().unwrap();
        state.record_finding(ip, called("tv"));
        assert_eq!(device_mut(&mut state, 1).name(), None);
        assert_eq!(device_mut(&mut state, 2).name(), Some("tv"));
    }

    #[test]
    fn early_answers_wait_for_their_device() {
        let mut state = empty_state();
        state.record_finding("192.168.1.8".parse().unwrap(), called("tv"));
        sweep(&mut state, &[("192.168.1.7", 7)]);
        sweep(&mut state, &[("192.168.1.7", 7), ("192.168.1.8", 8)]);
        assert_eq!(device_mut(&mut state, 7).name(), None);
        assert_eq!(device_mut(&mut state, 8).name(), Some("tv"));
        assert!(state.early.is_empty());
    }

    #[test]
    fn answers_do_not_go_to_a_device_that_left() {
        let mut state = state_with(&[("192.168.1.8", 1)]);
        sweep(&mut state, &[]);
        sweep(&mut state, &[]);
        // Someone new got the address, but the sweep hasn't seen them yet.
        state.record_finding("192.168.1.8".parse().unwrap(), called("tv"));
        sweep(&mut state, &[("192.168.1.8", 2)]);
        assert_eq!(device_mut(&mut state, 1).name(), None);
        assert_eq!(device_mut(&mut state, 2).name(), Some("tv"));
    }

    #[test]
    fn strangers_cannot_fill_the_memory() {
        let mut state = empty_state();
        for i in 0..5000_u32 {
            state.record_finding(Ipv4Addr::from(i), called("x"));
        }
        assert_eq!(state.early.len(), MAX_EARLY);
    }

    #[test]
    fn knows_the_gateway_and_this_machine() {
        let mut state = empty_state();
        state.own_hostname = Some("workstation".to_string());
        let own = Sighting {
            ip: state.iface.ip,
            mac: state.iface.mac,
            at: Utc::now(),
        };
        state.begin_sweep();
        state.record_sightings(&[own, sighting("192.168.1.1", 1), sighting("192.168.1.7", 7)]);

        let gateway = device_mut(&mut state, 1);
        assert!(gateway.is_gateway && !gateway.is_this_machine);
        assert_eq!(gateway.verdict().kind, DeviceType::Router);

        let me = &state.devices[&own.mac];
        assert!(me.is_this_machine && !me.is_gateway);
        assert_eq!(me.name(), Some("workstation"));
        assert_eq!(me.verdict().kind, DeviceType::Computer);

        let other = device_mut(&mut state, 7);
        assert!(!other.is_gateway && !other.is_this_machine);
    }

    #[test]
    fn selected_device_is_scanned_without_a_key_press() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        let (mac, ip) = state.next_port_scan().unwrap();
        assert_eq!(ip.to_string(), "192.168.1.1");
        // Only once: it is running now, and the other device isn't selected.
        assert_eq!(state.next_port_scan(), None);

        let device = state.devices.get_mut(&mac).unwrap();
        device.finish_port_scan(vec![], None);
        assert_eq!(state.next_port_scan(), None);
    }

    #[test]
    fn enter_scans_again_but_never_twice_at_once() {
        let mut state = state_with(&[("192.168.1.1", 1)]);
        device_mut(&mut state, 1).finish_port_scan(vec![80], None);
        assert_eq!(state.next_port_scan(), None);

        state.request_port_scan();
        assert!(state.next_port_scan().is_some());
        state.request_port_scan();
        assert_eq!(state.next_port_scan(), None);
    }

    #[test]
    fn push_log_ring_buffer() {
        let mut state = empty_state();
        for i in 0..250 {
            state.push_log(format!("message {i}"));
        }
        assert_eq!(state.logs.len(), 200);
        // The oldest messages were drained; last message should be the most recent
        assert!(state.logs.last().unwrap().message.contains("249"));
    }
}
