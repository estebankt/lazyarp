//! Remembering devices between runs, in one JSON file.

use crate::device::KnownDevice;
use anyhow::{bail, Context, Result};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Devices without a name from the user are forgotten if they stay away.
const FORGET_AFTER: TimeDelta = TimeDelta::days(30);
/// Services come and go. Don't trust what a device offered long ago.
const STALE_AFTER: TimeDelta = TimeDelta::days(7);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    /// The version of lazyarp that wrote the file.
    version: String,
    /// The names the user gave to devices, by MAC address.
    pub names: BTreeMap<String, String>,
    /// What was found on each network, by the MAC address of its router.
    pub networks: BTreeMap<String, Network>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Network {
    /// Devices that turn up well after this are new, not just unseen so far.
    pub first_scan: DateTime<Utc>,
    pub devices: Vec<KnownDevice>,
}

/// What this run has to add to the file.
#[derive(Debug, Default, Clone)]
pub struct Update {
    /// `None` removes a name.
    pub names: BTreeMap<String, Option<String>>,
    pub network: Option<(String, Network)>,
}

impl Memory {
    fn apply(&mut self, update: Update) {
        for (mac, name) in update.names {
            match name {
                Some(name) => self.names.insert(mac, name),
                None => self.names.remove(&mac),
            };
        }
        self.networks.extend(update.network);
    }

    fn tidy(&mut self, now: DateTime<Utc>) {
        // Another version may draw other conclusions from what devices say.
        let is_outdated = self.version != VERSION;
        self.version = VERSION.to_string();
        for network in self.networks.values_mut() {
            network
                .devices
                .retain(|d| now - d.last_seen < FORGET_AFTER || self.names.contains_key(&d.mac));
            for device in &mut network.devices {
                device
                    .evidence
                    .retain(|e| !is_outdated && now - e.at < STALE_AFTER);
                device.services.retain(|_, at| now - *at < STALE_AFTER);
            }
        }
        self.networks.retain(|_, n| !n.devices.is_empty());
    }
}

pub struct Store {
    /// `None` without a home directory. Then nothing is remembered.
    path: Option<PathBuf>,
    /// Held while writing, so that two saves can't mix.
    writing: Mutex<()>,
}

impl Store {
    /// The store in the user's home directory.
    pub fn open() -> Self {
        let dir = |variable| {
            let path = std::env::var_os(variable).map(PathBuf::from);
            path.filter(|p| p.is_absolute())
        };
        let parent = if cfg!(target_os = "macos") {
            dir("HOME").map(|home| home.join("Library/Application Support"))
        } else {
            dir("XDG_STATE_HOME").or_else(|| Some(dir("HOME")?.join(".local/state")))
        };
        Self::at(parent.map(|p| p.join("lazyarp/devices.json")))
    }

    fn at(path: Option<PathBuf>) -> Self {
        Store {
            path,
            writing: Mutex::new(()),
        }
    }

    pub fn load(&self) -> Result<Memory> {
        let Some(path) = &self.path else {
            return Ok(Memory::default());
        };
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => String::from("{}"),
            Err(e) => return Err(e).with_context(|| format!("can't read {}", path.display())),
        };
        let mut memory: Memory = match serde_json::from_str(&text) {
            Ok(memory) => memory,
            Err(e) => {
                // Keep it: it may hold names that someone typed in.
                let aside = path.with_extension("damaged");
                fs::rename(path, &aside)?;
                bail!(
                    "{} is damaged ({e}), moved it to {}",
                    path.display(),
                    aside.display()
                );
            }
        };
        memory.tidy(Utc::now());
        Ok(memory)
    }

    pub fn save(&self, update: Update) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        // Another lazyarp may have saved since we started. Keep its part.
        let mut memory = self.load()?;
        memory.apply(update);
        memory.tidy(Utc::now());
        let text = serde_json::to_string_pretty(&memory)?;
        write(path, text.as_bytes()).with_context(|| format!("can't write {}", path.display()))
    }
}

/// Replace a file in one step, so that it is never half written.
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("no parent directory")?;
    // Who is on the network, and when, is nobody else's business.
    let mut dirs = fs::DirBuilder::new();
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        dirs.mode(0o700);
        options.mode(0o600);
    }
    dirs.recursive(true).create(dir)?;
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = options
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temporary)?;
    file.write_all(bytes)?;
    for path in [dir, &temporary] {
        give_to_user(path);
    }
    Ok(fs::rename(&temporary, path)?)
}

/// With sudo we may be root in someone else's home. Without this, they couldn't
/// use the file when they run lazyarp without sudo.
#[cfg(unix)]
fn give_to_user(path: &Path) {
    use std::os::unix::fs::{chown, MetadataExt};
    let home = std::env::var_os("HOME").and_then(|home| fs::metadata(home).ok());
    let ours = fs::metadata(path).ok();
    if let (Some(home), Some(ours)) = (home, ours) {
        if ours.uid() == 0 && home.uid() != 0 {
            let _ = chown(path, Some(home.uid()), Some(home.gid()));
        }
    }
}

#[cfg(not(unix))]
fn give_to_user(_: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{Device, DeviceType, Evidence, Finding, Source};

    /// A store in a new directory that is removed at the end of the test.
    struct TestStore {
        dir: PathBuf,
        path: PathBuf,
        store: Store,
    }

    impl TestStore {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("lazyarp-{}-{name}", std::process::id()));
            let path = dir.join("new/devices.json");
            let store = Store::at(Some(path.clone()));
            TestStore { dir, path, store }
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn printer() -> KnownDevice {
        let mut device = Device::example();
        device.learn(Finding {
            services: ["_ipp._tcp".to_string()].into(),
            evidence: vec![Evidence {
                source: Source::Mdns,
                reason: "printing".to_string(),
                kind: Some(DeviceType::Printer),
                os: None,
                weight: 75,
                at: Utc::now(),
            }],
            ..Finding::default()
        });
        KnownDevice::new(&device)
    }

    fn network(devices: Vec<KnownDevice>) -> Network {
        Network {
            first_scan: Utc::now(),
            devices,
        }
    }

    fn update(router: &str, devices: Vec<KnownDevice>) -> Update {
        Update {
            network: Some((router.to_string(), network(devices))),
            ..Update::default()
        }
    }

    #[test]
    fn saves_and_loads() {
        let test = TestStore::new("saves");
        let store = &test.store;
        assert!(store.load().unwrap().networks.is_empty());
        let printer = printer();
        store.save(update("home", vec![printer.clone()])).unwrap();
        assert_eq!(store.load().unwrap().networks["home"].devices, [printer]);
    }

    #[cfg(unix)]
    #[test]
    fn others_cannot_read_it() {
        use std::os::unix::fs::PermissionsExt;
        let test = TestStore::new("private");
        let store = &test.store;
        store.save(update("home", vec![printer()])).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&test.path), 0o600);
        assert_eq!(mode(test.path.parent().unwrap()), 0o700);
        let files = fs::read_dir(test.path.parent().unwrap()).unwrap();
        assert_eq!(files.count(), 1, "no temporary file left");
    }

    #[test]
    fn works_without_a_home_directory() {
        let store = Store::at(None);
        store.save(update("home", vec![printer()])).unwrap();
        assert_eq!(store.load().unwrap(), Memory::default());
    }

    #[test]
    fn keeps_what_others_saved() {
        let test = TestStore::new("merge");
        let store = &test.store;
        let name = |name: Option<&str>| Update {
            names: [("AA".to_string(), name.map(String::from))].into(),
            ..Update::default()
        };
        store.save(update("home", vec![printer()])).unwrap();
        store.save(name(Some("Office"))).unwrap();
        store.save(update("work", vec![printer()])).unwrap();
        let memory = store.load().unwrap();
        assert_eq!(memory.networks.len(), 2);
        assert_eq!(memory.names["AA"], "Office");
        store.save(name(None)).unwrap();
        assert!(store.load().unwrap().names.is_empty());
    }

    #[test]
    fn never_overwrites_a_damaged_file() {
        let test = TestStore::new("damaged");
        let store = &test.store;
        fs::create_dir_all(test.path.parent().unwrap()).unwrap();
        fs::write(&test.path, "{\"names\": {\"AA\": \"Off").unwrap();
        let error = store.load().unwrap_err().to_string();
        assert!(error.contains("damaged"), "{error}");
        store.save(update("home", vec![printer()])).unwrap();
        let aside = fs::read_to_string(test.path.with_extension("damaged")).unwrap();
        assert!(aside.contains("Off"));
    }

    #[test]
    fn reads_files_with_missing_and_unknown_fields() {
        let text = "{\"version\": \"9\", \"colour\": 1, \"networks\": {\"home\": {\
                    \"first_scan\": \"2026-01-01T00:00:00Z\", \"devices\": [{\
                    \"mac\": \"AA\", \"ip\": \"192.168.1.9\", \"shoe_size\": 43,\
                    \"first_seen\": \"2026-01-01T00:00:00Z\",\
                    \"last_seen\": \"2026-01-01T00:00:00Z\"}]}}}";
        let memory: Memory = serde_json::from_str(text).unwrap();
        assert_eq!(memory.networks["home"].devices[0].mac, "AA");
    }

    #[test]
    fn forgets_strangers_but_not_named_devices() {
        let mut memory = Memory::default();
        memory.apply(update("home", vec![printer()]));
        memory.apply(update("cafe", vec![printer()]));
        let mac = printer().mac;
        let later = Utc::now() + TimeDelta::days(31);

        let mut named = memory.clone();
        named.names.insert(mac, "Office".to_string());
        named.tidy(later);
        assert_eq!(named.networks["home"].devices.len(), 1);

        memory.tidy(later);
        assert!(memory.networks.is_empty());
    }

    #[test]
    fn old_statements_expire() {
        let mut memory = Memory::default();
        memory.apply(update("home", vec![printer()]));
        memory.version = VERSION.to_string();
        let facts = |memory: &Memory| {
            let device = &memory.networks["home"].devices[0];
            (device.evidence.len(), device.services.len())
        };
        memory.tidy(Utc::now() + TimeDelta::days(6));
        assert_eq!(facts(&memory), (1, 1));

        let mut other_version = memory.clone();
        other_version.version = "0.0.1".to_string();
        other_version.tidy(Utc::now());
        assert_eq!(facts(&other_version), (0, 1));

        memory.tidy(Utc::now() + TimeDelta::days(8));
        assert_eq!(facts(&memory), (0, 0));
    }
}
