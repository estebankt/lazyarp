//! A device and what we know about it.
//!
//! Many sources hint at what a device is: its vendor, its name, its open
//! ports, the services it announces. None of them is always right, so each
//! hint is kept as `Evidence` with a weight, and the verdict follows from all
//! of them together.

use crate::identify;
use crate::oui::lookup::lookup_vendor;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

pub type Mac = [u8; 6];

const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DeviceStatus {
    Active,
    Inactive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DeviceType {
    #[default]
    Unknown,
    Router,
    AccessPoint,
    Computer,
    Phone,
    Tablet,
    SmartTV,
    Speaker,
    Camera,
    Console,
    Printer,
    Nas,
    IoT,
}

impl DeviceType {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceType::Unknown => "Unknown",
            DeviceType::Router => "Router",
            DeviceType::AccessPoint => "Access Point",
            DeviceType::Computer => "Computer",
            DeviceType::Phone => "Phone",
            DeviceType::Tablet => "Tablet",
            DeviceType::SmartTV => "Smart TV",
            DeviceType::Speaker => "Speaker",
            DeviceType::Camera => "Camera",
            DeviceType::Console => "Game Console",
            DeviceType::Printer => "Printer",
            DeviceType::Nas => "NAS",
            DeviceType::IoT => "IoT",
        }
    }

    /// An emoji two terminal cells wide. The narrow ones come with a space.
    pub fn tag(self) -> &'static str {
        match self {
            DeviceType::Unknown => "❓",
            DeviceType::Router => "🌐",
            DeviceType::AccessPoint => "📡",
            DeviceType::Computer => "💻",
            DeviceType::Phone => "📱",
            DeviceType::Tablet => "📟",
            DeviceType::SmartTV => "📺",
            DeviceType::Speaker => "🔊",
            DeviceType::Camera => "📷",
            DeviceType::Console => "🎮",
            DeviceType::Printer => "🖨 ",
            DeviceType::Nas => "🗄 ",
            DeviceType::IoT => "💡",
        }
    }
}

/// Where a piece of evidence comes from.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Source {
    /// Its place in the network, such as being the gateway.
    Network,
    Vendor,
    Name,
    Ports,
    Mdns,
    Upnp,
}

/// One reason to think that a device is of some type or runs some system.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: Source,
    /// Shown to the user, for example "IPP service".
    pub reason: String,
    pub kind: Option<DeviceType>,
    pub os: Option<String>,
    /// How convincing this is on its own, in percent. 100 settles it.
    pub weight: u8,
    /// When we last saw this.
    pub at: DateTime<Utc>,
}

/// The conclusion from all evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub kind: DeviceType,
    /// In percent.
    pub confidence: u8,
    /// The evidence behind it, strongest first.
    pub reasons: Vec<String>,
}

impl Verdict {
    /// The type, marked if we aren't sure.
    pub fn label(&self) -> String {
        let kind = self.kind.as_str();
        match self.confidence {
            _ if self.kind == DeviceType::Unknown => kind.to_string(),
            80.. => kind.to_string(),
            50.. => format!("{kind} (likely)"),
            _ => format!("{kind} (guess)"),
        }
    }
}

/// Combine evidence as independent chances: two 50% hints make 75%. Many weak
/// hints add up, but don't easily outweigh a strong one.
fn weigh(evidence: &[Evidence]) -> Verdict {
    let mut doubts: Vec<(DeviceType, f64)> = Vec::new();
    for e in evidence {
        let Some(kind) = e.kind else { continue };
        let doubt = 1.0 - f64::from(e.weight) / 100.0;
        match doubts.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, total)) => *total *= doubt,
            None => doubts.push((kind, doubt)),
        }
    }
    doubts.sort_by(|a, b| a.1.total_cmp(&b.1));

    let unknown = Verdict {
        kind: DeviceType::Unknown,
        confidence: 0,
        reasons: Vec::new(),
    };
    let (kind, doubt) = match doubts[..] {
        [] => return unknown,
        // Equally good arguments for two types settle nothing.
        [(_, best), (_, second), ..] if second - best < 1e-9 => return unknown,
        [best, ..] => best,
    };
    let mut supporting: Vec<&Evidence> = evidence.iter().filter(|e| e.kind == Some(kind)).collect();
    supporting.sort_by_key(|e| std::cmp::Reverse(e.weight));
    Verdict {
        kind,
        confidence: ((1.0 - doubt) * 100.0).round() as u8,
        reasons: supporting.iter().map(|e| e.reason.clone()).collect(),
    }
}

/// A name and how much it is worth: the better its source, the more. Names
/// that a machine made up, such as serial numbers, are worth nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Name {
    pub text: String,
    pub worth: u8,
}

impl Name {
    pub fn new(text: &str, worth: u8) -> Self {
        Name {
            text: text.to_string(),
            worth,
        }
    }
}

/// Replace a name if the new one is worth at least as much. The same source
/// has to be able to replace its own name, because devices get renamed.
fn improve(known: &mut Option<Name>, new: Name) {
    let text = clean(&new.text);
    let worth = match identify::looks_generated(&text) {
        true => 0,
        false => new.worth,
    };
    if !text.is_empty() && known.as_ref().is_none_or(|k| worth >= k.worth) {
        *known = Some(Name { text, worth });
    }
}

/// Names come from the network. Keep control characters out of the terminal.
fn clean(text: &str) -> String {
    let printable: String = text.chars().filter(|c| !c.is_control()).collect();
    printable.trim().chars().take(MAX_NAME_LEN).collect()
}

/// What a listener learned about the device at some address.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Finding {
    /// What the network calls it, such as "tv.lan".
    pub hostname: Option<Name>,
    /// What its owner calls it, such as "Living Room".
    pub friendly_name: Option<Name>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub services: BTreeSet<String>,
    pub evidence: Vec<Evidence>,
}

impl Finding {
    pub fn is_empty(&self) -> bool {
        *self == Finding::default()
    }
}

/// Where a device stands with the port scanner.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum PortScan {
    /// Not scanned since the program started.
    #[default]
    Due,
    /// Asked for with `Enter`; starts as soon as there is a free slot.
    Requested,
    Running,
    Done,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    /// Every address this device answered from in the last sweep that saw it.
    pub seen_ips: Vec<Ipv4Addr>,
    pub mac: Mac,
    pub mac_str: String,
    pub vendor: Option<String>,
    pub is_gateway: bool,
    pub is_this_machine: bool,
    pub status: DeviceStatus,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Number of the last sweep that saw this device.
    pub last_sweep: u64,
    pub missed_sweeps: u8,
    /// The name the user gave it here.
    pub custom_name: Option<String>,
    hostname: Option<Name>,
    friendly_name: Option<Name>,
    pub model: Option<String>,
    /// mDNS service types, such as "_ipp._tcp", and when we last heard of them.
    pub services: BTreeMap<String, DateTime<Utc>>,
    pub port_scan: PortScan,
    /// Open ports, or `None` until the first scan finishes.
    pub open_ports: Option<Vec<u16>>,
    pub http_banner: Option<String>,
    evidence: Vec<Evidence>,
}

impl Device {
    pub fn new(ip: Ipv4Addr, mac: Mac) -> Self {
        let vendor = lookup_vendor(&mac);
        let now = Utc::now();
        Device {
            ip,
            seen_ips: vec![ip],
            mac,
            mac_str: format_mac(&mac),
            is_gateway: false,
            is_this_machine: false,
            status: DeviceStatus::Active,
            first_seen: now,
            last_seen: now,
            last_sweep: 0,
            missed_sweeps: 0,
            custom_name: None,
            hostname: None,
            friendly_name: None,
            model: None,
            services: BTreeMap::new(),
            port_scan: PortScan::Due,
            open_ports: None,
            http_banner: None,
            evidence: match &vendor {
                Some(vendor) => identify::from_vendor(vendor),
                None if is_private(&mac) => identify::from_private_mac(),
                None => Vec::new(),
            },
            vendor,
        }
    }

    pub fn mark_gateway(&mut self) {
        self.is_gateway = true;
        self.replace_evidence(Source::Network, identify::gateway());
    }

    pub fn mark_this_machine(&mut self, hostname: Option<&str>) {
        self.is_this_machine = true;
        self.replace_evidence(Source::Network, identify::this_machine());
        self.learn(Finding {
            hostname: hostname.map(|name| Name::new(name, 100)),
            ..Finding::default()
        });
    }

    /// Take in what a listener found.
    pub fn learn(&mut self, finding: Finding) {
        if let Some(name) = finding.hostname {
            improve(&mut self.hostname, name);
        }
        if let Some(name) = finding.friendly_name {
            improve(&mut self.friendly_name, name);
        }
        if let Some(model) = finding.model.map(|m| clean(&m)) {
            // Services differ in how much detail they give.
            if model.len() > self.model.as_ref().map_or(0, String::len) {
                self.model = Some(model);
            }
        }
        if let Some(manufacturer) = finding.manufacturer.map(|m| clean(&m)) {
            // If the MAC address tells the vendor, this is no new argument.
            if !self.evidence.iter().any(|e| e.source == Source::Vendor) {
                self.replace_evidence(Source::Vendor, identify::from_vendor(&manufacturer));
            }
            self.vendor.get_or_insert(manufacturer);
        }
        let now = Utc::now();
        self.services
            .extend(finding.services.into_iter().map(|s| (s, now)));
        for evidence in finding.evidence {
            self.add_evidence(evidence);
        }
        self.weigh_names();
    }

    pub fn finish_port_scan(&mut self, open_ports: Vec<u16>, http_banner: Option<String>) {
        self.replace_evidence(Source::Ports, identify::from_ports(&open_ports));
        self.open_ports = Some(open_ports);
        self.http_banner = http_banner.map(|b| clean(&b));
        self.port_scan = PortScan::Done;
    }

    /// Set or remove the name the user gives it.
    pub fn rename(&mut self, name: Option<String>) {
        self.custom_name = name.map(|n| clean(&n)).filter(|n| !n.is_empty());
        self.weigh_names();
    }

    fn weigh_names(&mut self) {
        let names = [
            self.custom_name.as_deref(),
            self.friendly_name(),
            self.short_hostname(),
        ];
        let mut evidence: Vec<_> = names
            .into_iter()
            .flatten()
            .flat_map(identify::from_name)
            .collect();
        if let Some(model) = &self.model {
            evidence.extend(identify::from_model(model));
        }
        self.replace_evidence(Source::Name, evidence);
    }

    fn replace_evidence(&mut self, source: Source, evidence: Vec<Evidence>) {
        self.evidence.retain(|e| e.source != source);
        for e in evidence {
            self.add_evidence(e);
        }
    }

    fn add_evidence(&mut self, new: Evidence) {
        // The same argument twice isn't a second argument.
        let same = |e: &&mut Evidence| {
            e.reason == new.reason && e.kind == new.kind && e.source == new.source
        };
        match self.evidence.iter_mut().find(same) {
            Some(known) => *known = new,
            None => self.evidence.push(new),
        }
    }

    pub fn verdict(&self) -> Verdict {
        weigh(&self.evidence)
    }

    pub fn os(&self) -> Option<&str> {
        let with_os = self.evidence.iter().filter(|e| e.os.is_some());
        with_os.max_by_key(|e| e.weight)?.os.as_deref()
    }

    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_ref().map(|name| name.text.as_str())
    }

    fn friendly_name(&self) -> Option<&str> {
        self.friendly_name.as_ref().map(|name| name.text.as_str())
    }

    /// The best name we have, unless a machine made it up.
    pub fn name(&self) -> Option<&str> {
        let is_telling = |name: &Option<Name>| name.as_ref().is_some_and(|n| n.worth > 0);
        if self.custom_name.is_some() {
            self.custom_name.as_deref()
        } else if is_telling(&self.friendly_name) {
            self.friendly_name()
        } else if is_telling(&self.hostname) {
            self.short_hostname()
        } else {
            None
        }
    }

    /// What to call it in a list: its name, or at least its model.
    pub fn title(&self) -> Option<&str> {
        self.name().or(self.model.as_deref())
    }

    /// What to call it in a sentence, even if we know next to nothing.
    pub fn label(&self) -> &str {
        self.title().unwrap_or(self.vendor_label())
    }

    /// The hostname without its domain. The domain says something about the
    /// router, not the device: "fritz.box", for example.
    fn short_hostname(&self) -> Option<&str> {
        self.hostname()?.split('.').next()
    }

    /// Who made it, or why we don't know.
    pub fn vendor_label(&self) -> &str {
        match &self.vendor {
            Some(vendor) => vendor,
            None if is_private(&self.mac) => "Private address",
            None => "Unknown vendor",
        }
    }
}

/// What to remember of a device after the program ends. The rest follows from
/// this or has to be found out again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnownDevice {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub hostname: Option<Name>,
    #[serde(default)]
    pub friendly_name: Option<Name>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub services: BTreeMap<String, DateTime<Utc>>,
    #[serde(default)]
    pub open_ports: Option<Vec<u16>>,
    #[serde(default)]
    pub http_banner: Option<String>,
    /// What it said about itself.
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}

impl KnownDevice {
    pub fn new(device: &Device) -> Self {
        let own_words = |e: &&Evidence| matches!(e.source, Source::Mdns | Source::Upnp);
        KnownDevice {
            mac: device.mac_str.clone(),
            ip: device.ip,
            first_seen: device.first_seen,
            last_seen: device.last_seen,
            vendor: device.vendor.clone(),
            hostname: device.hostname.clone(),
            friendly_name: device.friendly_name.clone(),
            model: device.model.clone(),
            services: device.services.clone(),
            open_ports: device.open_ports.clone(),
            http_banner: device.http_banner.clone(),
            evidence: device.evidence.iter().filter(own_words).cloned().collect(),
        }
    }
}

impl Device {
    /// Add what an earlier run knew. Anything found out since then wins.
    pub fn recall(&mut self, known: KnownDevice) {
        self.first_seen = self.first_seen.min(known.first_seen);
        let fresh_names = [
            std::mem::replace(&mut self.hostname, known.hostname),
            std::mem::replace(&mut self.friendly_name, known.friendly_name),
        ];
        let [hostname, friendly_name] = fresh_names;
        let services = std::mem::replace(&mut self.services, known.services);
        self.services.extend(services);
        for evidence in known.evidence {
            if !self.evidence.iter().any(|e| e.reason == evidence.reason) {
                self.evidence.push(evidence);
            }
        }
        if self.open_ports.is_none() {
            self.replace_evidence(
                Source::Ports,
                identify::from_ports(known.open_ports.as_deref().unwrap_or_default()),
            );
            self.open_ports = known.open_ports;
            self.http_banner = known.http_banner;
        }
        self.learn(Finding {
            hostname,
            friendly_name,
            manufacturer: known.vendor,
            model: known.model,
            ..Finding::default()
        });
    }
}

pub fn format_mac(mac: &Mac) -> String {
    mac.map(|octet| format!("{octet:02X}")).join(":")
}

/// Reads "00:1B:63:01:02:0F", also without leading zeros, as macOS writes it.
pub fn parse_mac(text: &str) -> Option<Mac> {
    let octets = text.split(':').map(|octet| u8::from_str_radix(octet, 16));
    let octets: Vec<u8> = octets.collect::<Result<_, _>>().ok()?;
    octets.try_into().ok()
}

/// Phones and laptops make up a different MAC for every network they join.
/// Such addresses have the "locally administered" bit set.
fn is_private(mac: &Mac) -> bool {
    mac[0] & 0b10 != 0
}

#[cfg(test)]
impl Device {
    /// A device whose address hints at nothing.
    pub fn example() -> Self {
        Device::new(Ipv4Addr::new(192, 168, 1, 9), [0xFC, 0xFF, 0xFF, 0, 0, 9])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIVATE_MAC: Mac = [0x02, 0, 0, 0, 0, 1];

    fn evidence(source: Source, reason: &str, kind: DeviceType, weight: u8) -> Evidence {
        Evidence {
            source,
            reason: reason.to_string(),
            kind: Some(kind),
            os: None,
            weight,
            at: Utc::now(),
        }
    }

    fn mdns(reason: &str, kind: DeviceType, weight: u8) -> Evidence {
        evidence(Source::Mdns, reason, kind, weight)
    }

    fn device() -> Device {
        Device::new(Ipv4Addr::new(192, 168, 1, 9), PRIVATE_MAC)
    }

    fn named(name: &str, worth: u8) -> Finding {
        Finding {
            friendly_name: Some(Name::new(name, worth)),
            ..Finding::default()
        }
    }

    fn with_hostname(name: &str) -> Finding {
        Finding {
            hostname: Some(Name::new(name, 50)),
            ..Finding::default()
        }
    }

    #[test]
    fn no_evidence_means_unknown() {
        assert_eq!(weigh(&[]).kind, DeviceType::Unknown);
        assert_eq!(weigh(&[]).label(), "Unknown");
    }

    #[test]
    fn hints_add_up() {
        let verdict = weigh(&[
            mdns("port 9100", DeviceType::Printer, 50),
            mdns("IPP", DeviceType::Printer, 60),
        ]);
        assert_eq!(verdict.kind, DeviceType::Printer);
        assert_eq!(verdict.confidence, 80);
        assert_eq!(verdict.reasons, ["IPP", "port 9100"]);
    }

    #[test]
    fn one_strong_reason_beats_two_weak_ones() {
        let verdict = weigh(&[
            mdns("SMB", DeviceType::Computer, 35),
            mdns("SSH", DeviceType::Computer, 45),
            mdns("vendor Synology", DeviceType::Nas, 90),
        ]);
        assert_eq!(verdict.kind, DeviceType::Nas);
        assert_eq!(verdict.reasons, ["vendor Synology"]);
    }

    #[test]
    fn a_tie_settles_nothing() {
        let verdict = weigh(&[
            mdns("HP", DeviceType::Printer, 30),
            mdns("HP", DeviceType::Computer, 30),
        ]);
        assert_eq!(verdict.kind, DeviceType::Unknown);
    }

    #[test]
    fn labels_tell_how_sure_we_are() {
        let label = |weight| weigh(&[mdns("", DeviceType::Phone, weight)]).label();
        assert_eq!(label(90), "Phone");
        assert_eq!(label(60), "Phone (likely)");
        assert_eq!(label(30), "Phone (guess)");
    }

    #[test]
    fn repeating_a_reason_does_not_strengthen_it() {
        let mut device = device();
        for _ in 0..5 {
            device.learn(Finding {
                evidence: vec![mdns("SSH", DeviceType::Computer, 45)],
                ..Finding::default()
            });
        }
        assert_eq!(device.verdict().confidence, 45);
    }

    #[test]
    fn a_new_port_scan_replaces_the_old_one() {
        let mut device = device();
        device.finish_port_scan(vec![9100], None);
        assert_eq!(device.verdict().kind, DeviceType::Printer);
        device.finish_port_scan(vec![], None);
        assert_ne!(device.verdict().kind, DeviceType::Printer);
    }

    #[test]
    fn port_scan_does_not_override_what_the_device_says() {
        let mut device = device();
        device.learn(Finding {
            evidence: vec![mdns("model AppleTV11,1", DeviceType::SmartTV, 95)],
            ..Finding::default()
        });
        device.finish_port_scan(vec![445, 62078], None);
        assert_eq!(device.verdict().kind, DeviceType::SmartTV);
    }

    #[test]
    fn better_names_win_whatever_the_order() {
        let mut device = device();
        device.learn(named("Living Room", 90));
        device.learn(named("UPnP Device", 30));
        assert_eq!(device.name(), Some("Living Room"));
        device.learn(named("Bedroom", 90));
        assert_eq!(device.name(), Some("Bedroom"), "renamed");
    }

    #[test]
    fn generated_names_lose_to_real_ones() {
        let mut device = device();
        device.learn(with_hostname("0A1B2C3D4E5F"));
        assert_eq!(device.name(), None);
        assert_eq!(device.hostname(), Some("0A1B2C3D4E5F"));
        device.learn(with_hostname("kitchen-plug.lan"));
        assert_eq!(device.name(), Some("kitchen-plug"));
        device.learn(with_hostname("0A1B2C3D4E5F"));
        assert_eq!(device.name(), Some("kitchen-plug"));
    }

    #[test]
    fn names_cannot_smuggle_in_escape_sequences() {
        let mut device = device();
        device.learn(named(" \u{1b}[2JEvil\n\u{7}TV ", 90));
        assert_eq!(device.name(), Some("[2JEvilTV"));
        device.learn(named(&"x".repeat(500), 90));
        assert_eq!(device.name().unwrap().len(), MAX_NAME_LEN);
    }

    #[test]
    fn private_addresses_are_labelled() {
        let device = device();
        assert_eq!(device.vendor_label(), "Private address");
        assert_eq!(device.verdict().label(), "Phone (guess)");

        let unlisted = Device::example();
        assert_eq!(unlisted.vendor_label(), "Unknown vendor");
        assert_eq!(unlisted.verdict().kind, DeviceType::Unknown);
    }

    #[test]
    fn the_domain_does_not_count_as_part_of_the_name() {
        let mut device = Device::example();
        device.learn(with_hostname("toaster.fritz.box"));
        assert_eq!(device.name(), Some("toaster"));
        assert_eq!(device.verdict().kind, DeviceType::Unknown);
    }

    #[test]
    fn the_most_detailed_model_stays() {
        let mut device = device();
        for model in ["Q80", "QN65Q80CAF", "Q80"] {
            device.learn(Finding {
                model: Some(model.to_string()),
                ..Finding::default()
            });
        }
        assert_eq!(device.model.as_deref(), Some("QN65Q80CAF"));
    }

    #[test]
    fn the_model_settles_what_a_mac_is() {
        let mut device = device();
        device.learn(Finding {
            model: Some("Mac14,2".to_string()),
            evidence: vec![mdns("AirPlay", DeviceType::SmartTV, 30)],
            ..Finding::default()
        });
        assert_eq!(device.verdict().label(), "Computer");
        assert_eq!(device.os(), Some("macOS"));
    }

    #[test]
    fn the_gateway_is_a_router_whatever_else_it_does() {
        let mut device = device();
        device.learn(Finding {
            evidence: vec![
                mdns("Samsung TV", DeviceType::SmartTV, 95),
                mdns("Android TV", DeviceType::SmartTV, 95),
            ],
            ..Finding::default()
        });
        device.mark_gateway();
        assert_eq!(device.verdict().label(), "Router");
    }

    #[test]
    fn a_name_from_the_user_beats_all_others() {
        let mut device = Device::example();
        device.learn(named("Chromecast", 95));
        device.rename(Some(" Bedroom printer ".to_string()));
        assert_eq!(device.name(), Some("Bedroom printer"));
        assert_eq!(device.verdict().kind, DeviceType::Printer);
        device.rename(Some("  ".to_string()));
        assert_eq!(device.name(), Some("Chromecast"));
        assert_eq!(device.verdict().kind, DeviceType::SmartTV);
    }

    #[test]
    fn a_known_device_comes_back_as_it_was() {
        let mut device = Device::example();
        device.learn(Finding {
            hostname: Some(Name::new("printer.lan", 40)),
            manufacturer: Some("ACME".to_string()),
            model: Some("ACME 400".to_string()),
            services: ["_ipp._tcp".to_string()].into(),
            evidence: vec![mdns("printing", DeviceType::Printer, 75)],
            ..named("Office", 35)
        });
        device.finish_port_scan(vec![9100], Some("httpd".to_string()));

        let mut recalled = Device::example();
        recalled.recall(KnownDevice::new(&device));
        assert_eq!(recalled.verdict(), device.verdict());
        assert_eq!(recalled.name(), Some("Office"));
        assert_eq!(recalled.vendor, device.vendor);
        assert_eq!(recalled.first_seen, device.first_seen);
        assert_eq!(recalled.port_scan, PortScan::Due);
        assert_eq!(KnownDevice::new(&recalled).services, device.services);
    }

    #[test]
    fn fresh_facts_win_over_remembered_ones() {
        let mut old = Device::example();
        old.learn(named("Office", 35));
        old.learn(with_hostname("old.lan"));
        old.finish_port_scan(vec![22], None);

        let mut device = Device::example();
        device.learn(named("Kitchen", 35));
        device.finish_port_scan(vec![80], None);
        device.recall(KnownDevice::new(&old));
        assert_eq!(device.name(), Some("Kitchen"));
        assert_eq!(device.hostname(), Some("old.lan"));
        assert_eq!(device.open_ports, Some(vec![80]));
    }

    #[test]
    fn mac_addresses_round_trip() {
        let mac = [0, 0x1B, 0xFF, 1, 2, 0xA0];
        assert_eq!(parse_mac(&format_mac(&mac)), Some(mac));
        assert_eq!(parse_mac("0:1b:ff:1:2:a0"), Some(mac));
        for bad in [
            "",
            "00:1B",
            "00:1B:FF:01:02:A0:00",
            "0G:00:00:00:00:00",
            "(incomplete)",
        ] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_same_maker_counts_once() {
        let description = Finding {
            manufacturer: Some("NETGEAR, Inc.".to_string()),
            ..Finding::default()
        };
        // The vendor from the MAC address comes first...
        let mut device = Device::new(Ipv4Addr::new(192, 168, 1, 9), [0x00, 0x09, 0x5B, 0, 0, 1]);
        let before = device.verdict();
        device.learn(description.clone());
        assert_eq!(device.verdict(), before);
        assert_eq!(device.vendor.as_deref(), Some("NETGEAR"));

        // ...but if it says nothing, the description fills the gap.
        let mut device = Device::example();
        device.learn(description);
        assert_eq!(device.verdict().kind, DeviceType::Router);
        assert_eq!(device.vendor.as_deref(), Some("NETGEAR, Inc."));
    }
}
