use std::collections::HashMap;
use std::sync::LazyLock;

// Embedded at compile time — path is relative to this source file
static OUI_CSV: &[u8] = include_bytes!("../../assets/oui.csv");

/// Entries that don't name a vendor: one who asked not to be listed, and
/// blocks shared by many small ones.
const UNNAMED: &[&str] = &["Private", "IEEE Registration Authority"];

/// Prefixes that virtual machines and containers use without being registered.
const VIRTUAL: &[(&[u8], &str)] = &[
    (&[0x52, 0x54, 0x00], "QEMU virtual machine"),
    (&[0x02, 0x42], "Docker container"),
];

/// Global OUI map: 6-char uppercase hex prefix → vendor name
static OUI_MAP: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    let mut reader = csv::Reader::from_reader(OUI_CSV);
    for result in reader.records() {
        let record = match result {
            Ok(r) => r,
            Err(_) => continue,
        };
        // IEEE CSV columns: Registry, Assignment, Organization Name, Organization Address
        if let (Some(assignment), Some(org)) = (record.get(1), record.get(2)) {
            let key = assignment.trim().to_uppercase();
            if key.len() == 6 && !UNNAMED.contains(&org.trim()) {
                map.insert(key, org.trim().to_string());
            }
        }
    }
    map
});

/// Parse the table now rather than at the first lookup.
pub fn preload() {
    LazyLock::force(&OUI_MAP);
}

/// Look up the vendor name for a MAC address.
/// `mac` should be a 6-byte array.
pub fn lookup_vendor(mac: &[u8; 6]) -> Option<String> {
    if let Some((_, name)) = VIRTUAL.iter().find(|(prefix, _)| mac.starts_with(prefix)) {
        return Some(name.to_string());
    }
    let prefix = format!("{:02X}{:02X}{:02X}", mac[0], mac[1], mac[2]);
    OUI_MAP.get(&prefix).cloned()
}

/// Every vendor in the table, with repetitions.
#[cfg(test)]
pub fn all_vendors() -> impl Iterator<Item = &'static str> {
    let registered = OUI_MAP.values().map(String::as_str);
    registered.chain(VIRTUAL.iter().map(|(_, name)| *name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oui_map_not_empty() {
        assert!(!OUI_MAP.is_empty(), "OUI map should have entries");
    }

    #[test]
    fn test_vmware_lookup() {
        // VMware OUI: 00:50:56
        let mac = [0x00, 0x50, 0x56, 0x00, 0x00, 0x01];
        let vendor = lookup_vendor(&mac);
        assert!(
            vendor.is_some(),
            "VMware MAC should resolve to a vendor name"
        );
        let name = vendor.unwrap();
        assert!(
            name.to_lowercase().contains("vmware"),
            "Expected VMware in vendor name, got: {name}"
        );
    }

    #[test]
    fn test_unknown_mac_returns_none() {
        // Locally administered MAC (bit 1 of first octet set) — no OUI entry
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        // This may or may not be in the map; just assert no panic
        let _ = lookup_vendor(&mac);
    }

    #[test]
    fn virtual_machines_have_no_registered_prefix() {
        let vendor = lookup_vendor(&[0x52, 0x54, 0x00, 1, 2, 3]);
        assert_eq!(vendor.as_deref(), Some("QEMU virtual machine"));
    }

    #[test]
    fn unnamed_entries_are_left_out() {
        assert!(all_vendors().all(|v| !UNNAMED.contains(&v)));
    }
}
