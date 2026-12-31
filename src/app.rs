//! Application state: the device list, the selection and the log.

use crate::device::{parse_mac, Device, DeviceStatus, Finding, KnownDevice, Mac, PortScan};
use crate::memory::{Memory, Network, Update};
use crate::network::interface::SelectedInterface;
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

/// A device that misses this many sweeps in a row is shown as inactive.
const MISSED_SWEEPS_THRESHOLD: u8 = 2;
const MAX_LOG_ENTRIES: usize = 1000;

/// How long and how many findings wait for their device to turn up.
const EARLY_LIFETIME: Duration = Duration::from_secs(60);
const MAX_EARLY: usize = 1024;

/// For this long after the first scan of a network, everything is new to us,
/// so nothing gets marked as new. Dozing devices can take a while to show up.
const SETTLING_IN: TimeDelta = TimeDelta::hours(1);
/// How long a device counts as new.
const NEW_FOR: TimeDelta = TimeDelta::hours(24);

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
    save: Notify,
}

impl SharedState {
    pub fn new(state: AppState) -> Self {
        SharedState {
            inner: Arc::new(Inner {
                state: Mutex::new(state),
                changed: watch::Sender::new(()),
                rescan: Notify::new(),
                save: Notify::new(),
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

    /// Wait until the state fulfils a condition.
    pub async fn wait_until(&self, condition: impl Fn(&AppState) -> bool) {
        let mut changes = self.subscribe();
        while !condition(&self.lock()) {
            // Can't fail: we hold the sender.
            let _ = changes.changed().await;
        }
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

    /// Write the device list to disk now instead of some time later.
    pub fn request_save(&self) {
        self.inner.save.notify_one();
    }

    pub async fn save_requested(&self) {
        self.inner.save.notified().await;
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
    /// Typing a name for this device.
    Rename(Mac),
    /// Answering "forget all devices?".
    ConfirmClear,
    /// Reading the list of keys.
    Help,
    /// Reading the log, this many lines up from the end.
    Log { scrolled: usize },
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub message: String,
    /// Not worth keeping once there is another one like it.
    is_routine: bool,
}

/// The network we are in, recognised by its router.
struct CurrentNetwork {
    id: String,
    first_scan: DateTime<Utc>,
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
    /// What earlier runs found out, until we know which network this is.
    memory: Memory,
    network: Option<CurrentNetwork>,
    /// The names the user gave or removed in this run.
    renamed: BTreeMap<String, Option<String>>,
    /// Scan the ports of every device, not only when asked to.
    pub port_scans_on: bool,
    pub logs: Vec<LogEntry>,
    /// The selected device, not its row: rows shift as devices come and go.
    selected: Option<Mac>,
    pub filter: String,
    pub name_input: String,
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
            memory: Memory::default(),
            network: None,
            renamed: BTreeMap::new(),
            port_scans_on: true,
            logs: Vec::new(),
            selected: None,
            filter: String::new(),
            name_input: String::new(),
            mode: Mode::Normal,
            sweep_count: 0,
            passive_mode,
        }
    }

    /// What this kind of scan is called, on screen and in `--json`.
    pub fn scan_mode(&self) -> &'static str {
        if self.passive_mode {
            "passive"
        } else {
            "active"
        }
    }

    /// The devices that match the filter, sorted by IP, with inactive ones last.
    pub fn visible_devices(&self) -> Vec<&Device> {
        let mut devices: Vec<&Device> = self
            .devices
            .values()
            .filter(|d| self.matches_filter(d))
            .collect();
        devices.sort_by_key(|d| (d.status == DeviceStatus::Inactive, d.ip, d.mac));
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
            self.is_new(device).then_some("new"),
        ];
        let mut ips = device.seen_ips.iter().chain([&device.ip]);
        texts.into_iter().flatten().any(matches) || ips.any(|ip| matches(&ip.to_string()))
    }

    pub fn push_log(&mut self, message: impl Into<String>) {
        self.add_log_entry(message.into(), false);
    }

    /// Log something that happens all the time. Only the last one in a row stays.
    pub fn push_routine_log(&mut self, message: impl Into<String>) {
        self.add_log_entry(message.into(), true);
    }

    fn add_log_entry(&mut self, message: String, is_routine: bool) {
        if is_routine && self.logs.last().is_some_and(|entry| entry.is_routine) {
            self.logs.pop();
        }
        self.logs.push(LogEntry {
            timestamp: Utc::now(),
            message,
            is_routine,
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
        let is_first_sweep = self.sweep_count <= 1;
        let mut unknown = Vec::new();
        for &Sighting { ip, mac, at } in sightings {
            let is_unknown = !self.devices.contains_key(&mac);
            if is_unknown {
                unknown.push(mac);
            }
            let device = self.devices.entry(mac).or_insert_with(|| {
                let mut device = Device::new(ip, mac);
                device.rename(self.memory.names.get(&device.mac_str).cloned());
                device
            });
            let is_back = !is_unknown && device.status == DeviceStatus::Inactive;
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
            if is_back && !is_first_sweep {
                let message = format!("{ip} is back: {}", device.label());
                self.push_log(message);
            }
            self.apply_early_findings(ip);
        }
        if self.network.is_none() {
            self.recognise_network();
        }
        // Only now can we tell which ones are new to this network.
        for mac in unknown {
            let device = &self.devices[&mac];
            if self.is_new(device) {
                let message = format!("New device at {}: {}", device.ip, device.label());
                self.push_log(message);
            }
        }
        self.ensure_selection();
    }

    /// Close a complete sweep: settle addresses and mark devices that stopped
    /// answering.
    pub fn finish_sweep(&mut self) {
        let mut left = Vec::new();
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
                if device.missed_sweeps >= MISSED_SWEEPS_THRESHOLD
                    && device.status == DeviceStatus::Active
                {
                    device.status = DeviceStatus::Inactive;
                    left.push(format!("{} left: {}", device.ip, device.label()));
                }
            }
        }
        for message in left {
            self.push_log(message);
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

    /// Forget every device on this network. The next sweep finds the ones that
    /// are still here.
    pub fn clear_devices(&mut self) {
        self.devices.clear();
        self.early.clear();
        self.selected = None;
        if let Some(network) = &mut self.network {
            network.first_scan = Utc::now();
        }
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

    // --- Memory ---

    /// Take in what earlier runs saved. The devices appear once we know which
    /// network this is.
    pub fn remember(&mut self, memory: Memory) {
        self.memory = memory;
    }

    /// Find out which network this is and bring back the devices we know there.
    fn recognise_network(&mut self) {
        // Many networks use the same addresses, but a router's MAC is unique.
        let id = match self.iface.gateway {
            Some(gateway) => match self.device_at(gateway) {
                Some(router) => router.mac_str.clone(),
                None => return,
            },
            None => self.iface.subnet(),
        };
        let known = self.memory.networks.remove(&id).unwrap_or(Network {
            first_scan: Utc::now(),
            devices: Vec::new(),
        });
        self.network = Some(CurrentNetwork {
            id,
            first_scan: known.first_scan,
        });
        for known in known.devices {
            let Some(mac) = parse_mac(&known.mac) else {
                continue;
            };
            let device = self.devices.entry(mac).or_insert_with(|| {
                let mut device = Device::new(known.ip, mac);
                device.status = DeviceStatus::Inactive;
                device.last_seen = known.last_seen;
                device.rename(self.memory.names.get(&known.mac).cloned());
                device
            });
            device.recall(known);
        }
    }

    /// What to save for the next run.
    pub fn to_save(&self) -> Update {
        let network = self.network.as_ref().map(|network| {
            let mut devices: Vec<_> = self.devices.values().map(KnownDevice::new).collect();
            devices.sort_by_key(|d| d.ip);
            let known = Network {
                first_scan: network.first_scan,
                devices,
            };
            (network.id.clone(), known)
        });
        Update {
            names: self.renamed.clone(),
            network,
        }
    }

    /// Whether a device joined this network for the first time not long ago.
    pub fn is_new(&self, device: &Device) -> bool {
        self.network.as_ref().is_some_and(|network| {
            device.first_seen - network.first_scan > SETTLING_IN
                && Utc::now() - device.first_seen < NEW_FOR
        })
    }

    /// Give the device the typed name, or take its name away if the input is
    /// empty.
    pub fn rename_device(&mut self, mac: Mac) {
        let Some(device) = self.devices.get_mut(&mac) else {
            return;
        };
        let name = Some(self.name_input.trim().to_string()).filter(|n| !n.is_empty());
        device.rename(name.clone());
        let mac = device.mac_str.clone();
        match &name {
            Some(name) => self.memory.names.insert(mac.clone(), name.clone()),
            None => self.memory.names.remove(&mac),
        };
        self.renamed.insert(mac, name);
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

    /// Move the selection down by some rows, or up if negative.
    pub fn move_selection(&mut self, rows: isize) {
        let visible = self.visible_devices();
        let Some(last) = visible.len().checked_sub(1) else {
            self.selected = None;
            return;
        };
        let row = match self.selected_index() {
            Some(row) => row.saturating_add_signed(rows).min(last),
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

    /// Ask for a scan of the selected device, even if it was scanned before.
    pub fn request_port_scan(&mut self) {
        let Some(mac) = self.selected_device().map(|d| d.mac) else {
            return;
        };
        if let Some(device) = self.devices.get_mut(&mac) {
            if device.port_scan != PortScan::Running {
                device.port_scan = PortScan::Requested;
            }
        }
    }

    /// Take the next device to scan and mark it as running: requested scans
    /// first, then the selected device, then the others in order.
    pub fn next_port_scan(&mut self) -> Option<(Mac, Ipv4Addr)> {
        let requested = |d: &&Device| d.port_scan == PortScan::Requested;
        let device = self
            .devices
            .values()
            .find(requested)
            .or_else(|| self.selected_device().filter(|d| self.is_scan_due(d)))
            .or_else(|| {
                let due = self.devices.values().filter(|d| self.is_scan_due(d));
                due.min_by_key(|d| d.ip)
            })?;
        let (mac, ip) = (device.mac, device.ip);
        self.devices.get_mut(&mac)?.port_scan = PortScan::Running;
        Some((mac, ip))
    }

    fn is_scan_due(&self, device: &Device) -> bool {
        self.port_scans_on
            && device.port_scan == PortScan::Due
            && device.status == DeviceStatus::Active
    }

    /// Whether port scans are running or about to.
    pub fn has_open_port_scans(&self) -> bool {
        self.devices.values().any(|d| {
            self.is_scan_due(d) || matches!(d.port_scan, PortScan::Requested | PortScan::Running)
        })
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
        state.move_selection(1);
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
        state.move_selection(-1);
        assert_eq!(state.selected_index(), Some(0));
        state.move_selection(1);
        state.move_selection(1);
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

    /// Runs the port scans that are due and returns their targets in order.
    fn run_port_scans(state: &mut AppState) -> Vec<u8> {
        let mut scanned = Vec::new();
        while let Some((mac, ip)) = state.next_port_scan() {
            scanned.push(ip.octets()[3]);
            let device = state.devices.get_mut(&mac).unwrap();
            device.finish_port_scan(vec![], None);
        }
        scanned
    }

    #[test]
    fn every_device_is_scanned_once_starting_with_the_selected_one() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2), ("192.168.1.3", 3)]);
        state.move_selection(1);
        assert!(state.has_open_port_scans());
        assert_eq!(run_port_scans(&mut state), [2, 1, 3]);
        assert!(!state.has_open_port_scans());
        sweep(&mut state, &[("192.168.1.1", 1)]);
        assert!(run_port_scans(&mut state).is_empty());
    }

    #[test]
    fn switched_off_only_enter_scans() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.2", 2)]);
        state.port_scans_on = false;
        assert!(!state.has_open_port_scans());
        assert!(run_port_scans(&mut state).is_empty());
        state.request_port_scan();
        assert!(state.has_open_port_scans());
        assert_eq!(run_port_scans(&mut state), [1]);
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

    /// What a run leaves behind for the next one, as if it was `days` ago.
    fn memory_from(state: &AppState, days: i64) -> Memory {
        let (id, mut network) = state.to_save().network.unwrap();
        network.first_scan -= TimeDelta::days(days);
        for device in &mut network.devices {
            device.first_seen -= TimeDelta::days(days);
            device.last_seen -= TimeDelta::days(days);
        }
        let mut memory = Memory::default();
        memory.networks.insert(id, network);
        for (mac, name) in state.to_save().names {
            memory.names.insert(mac, name.unwrap());
        }
        memory
    }

    #[test]
    fn devices_from_earlier_come_back() {
        let mut earlier = state_with(&[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        earlier.record_finding("192.168.1.8".parse().unwrap(), called("tv"));

        let mut state = empty_state();
        state.remember(memory_from(&earlier, 3));
        assert!(state.devices.is_empty(), "we don't know the network yet");
        sweep(&mut state, &[("192.168.1.1", 1), ("192.168.1.9", 9)]);
        // The one that isn't here comes last.
        assert_eq!(
            visible_ips(&state),
            ["192.168.1.1", "192.168.1.9", "192.168.1.8"]
        );
        let tv = device_mut(&mut state, 8);
        assert_eq!(tv.status, DeviceStatus::Inactive);
        assert_eq!(tv.name(), Some("tv"));
        assert_eq!(state.active_count(), 2);

        let new: Vec<_> = state.devices.values().filter(|d| state.is_new(d)).collect();
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].ip.to_string(), "192.168.1.9");
        let logged =
            |state: &AppState, text: &str| state.logs.iter().any(|l| l.message.contains(text));
        assert!(logged(&state, "New device at 192.168.1.9"));
        assert!(!logged(&state, "192.168.1.1"));
    }

    #[test]
    fn another_router_means_another_network() {
        let earlier = state_with(&[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        let mut state = empty_state();
        state.remember(memory_from(&earlier, 3));
        sweep(&mut state, &[("192.168.1.1", 0x99)]);
        assert_eq!(state.devices.len(), 1);
        assert_eq!(
            state.devices.values().filter(|d| state.is_new(d)).count(),
            0
        );
    }

    #[test]
    fn nothing_is_new_on_a_new_network_or_after_forgetting() {
        let mut state = state_with(&[("192.168.1.1", 1)]);
        sweep(&mut state, &[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        assert!(!state.is_new(&state.devices[&mac(8)]));

        let mut state = empty_state();
        state.remember(memory_from(&state_with(&[("192.168.1.1", 1)]), 3));
        sweep(&mut state, &[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        assert!(state.is_new(&state.devices[&mac(8)]));
        state.clear_devices();
        sweep(&mut state, &[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        assert!(!state.is_new(&state.devices[&mac(8)]));
    }

    #[test]
    fn names_follow_the_device_to_the_next_run_and_other_networks() {
        let mut earlier = state_with(&[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        earlier.name_input = "Grandma's radio".to_string();
        earlier.rename_device(mac(8));
        earlier.clear_devices();
        sweep(&mut earlier, &[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        assert_eq!(device_mut(&mut earlier, 8).name(), Some("Grandma's radio"));

        let mut state = empty_state();
        state.remember(memory_from(&earlier, 3));
        sweep(&mut state, &[("192.168.1.1", 0x99), ("192.168.1.30", 8)]);
        assert_eq!(device_mut(&mut state, 8).name(), Some("Grandma's radio"));
    }

    #[test]
    fn network_without_a_router_is_known_by_its_addresses() {
        let mut state = empty_state();
        state.iface.gateway = None;
        sweep(&mut state, &[("192.168.1.8", 8)]);
        assert_eq!(state.to_save().network.unwrap().0, "192.168.1.0/24");
    }

    #[test]
    fn log_tells_who_comes_and_goes() {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        for _ in 0..3 {
            sweep(&mut state, &[("192.168.1.1", 1)]);
        }
        sweep(&mut state, &[("192.168.1.1", 1), ("192.168.1.8", 8)]);
        let log: Vec<&str> = state.logs.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(
            log,
            [
                "192.168.1.8 left: Unknown vendor",
                "192.168.1.8 is back: Unknown vendor"
            ]
        );
    }

    #[test]
    fn routine_messages_replace_each_other() {
        let mut state = empty_state();
        state.push_routine_log("sweep 1");
        state.push_routine_log("sweep 2");
        state.push_log("news");
        state.push_routine_log("sweep 3");
        state.push_routine_log("sweep 4");
        let log: Vec<&str> = state.logs.iter().map(|l| l.message.as_str()).collect();
        assert_eq!(log, ["sweep 2", "news", "sweep 4"]);
    }

    #[test]
    fn log_drops_the_oldest_messages() {
        let mut state = empty_state();
        for i in 0..MAX_LOG_ENTRIES + 50 {
            state.push_log(format!("message {i}"));
        }
        assert_eq!(state.logs.len(), MAX_LOG_ENTRIES);
        assert_eq!(state.logs[0].message, "message 50");
    }
}
