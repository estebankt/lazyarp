//! Rules that turn what we see of a device into evidence for what it is.
//!
//! A weight says how convincing a rule is on its own, in percent: about 90 if
//! the device says so itself, 70 for something only one type normally does,
//! 50 if it is more likely than not, and 30 or less for a mere hint.

use crate::device::DeviceType::{self, *};
use crate::device::{Evidence, Finding, Name, Source};
use chrono::Utc;

type Kinds = &'static [(DeviceType, u8)];

const LINUX: Option<&str> = Some("Linux");
const WINDOWS: Option<&str> = Some("Windows");
const MACOS: Option<&str> = Some("macOS");
const IOS: Option<&str> = Some("iOS");
const IPADOS: Option<&str> = Some("iPadOS");
const TVOS: Option<&str> = Some("tvOS");
const ANDROID: Option<&str> = Some("Android");

fn evidence(
    source: Source,
    reason: &str,
    kinds: &[(DeviceType, u8)],
    os: Option<&str>,
) -> Vec<Evidence> {
    kinds
        .iter()
        .map(|&(kind, weight)| Evidence {
            source,
            reason: reason.to_string(),
            kind: Some(kind),
            os: os.map(String::from),
            weight,
            at: Utc::now(),
        })
        .collect()
}

// --- The network ---

pub fn gateway() -> Vec<Evidence> {
    let reason = "default gateway";
    evidence(Source::Network, reason, &[(Router, 100)], None)
}

pub fn this_machine() -> Vec<Evidence> {
    let os = match std::env::consts::OS {
        "linux" => LINUX,
        "macos" => MACOS,
        "windows" => WINDOWS,
        _ => None,
    };
    evidence(Source::Network, "this machine", &[(Computer, 85)], os)
}

pub fn from_private_mac() -> Vec<Evidence> {
    let reason = "private address, typical of phones";
    evidence(Source::Network, reason, &[(Phone, 30)], None)
}

// --- Vendors ---

/// Vendors whose products are mostly of one type. The first match counts, so
/// divisions come before their parent company. Vendors that make everything
/// (Samsung, Google, Huawei) are left out or get equal weights: only other
/// evidence can tell their products apart.
const VENDORS: &[(&str, Kinds)] = &[
    // Networking
    ("cisco meraki", &[(AccessPoint, 55), (Router, 30)]),
    ("linksys", &[(Router, 60)]),
    ("cisco", &[(Router, 45)]),
    ("calix", &[(Router, 60)]),
    ("netgear", &[(Router, 50)]),
    ("tp-link", &[(Router, 45), (IoT, 30)]),
    ("zyxel", &[(Router, 55)]),
    ("d-link", &[(Router, 50)]),
    ("belkin", &[(Router, 35), (IoT, 30)]),
    ("routerboard", &[(Router, 80)]),
    ("arris", &[(Router, 60)]),
    ("commscope", &[(Router, 55)]),
    ("technicolor", &[(Router, 60)]),
    ("vantiva", &[(Router, 60)]),
    ("sagemcom", &[(Router, 60)]),
    ("avm", &[(Router, 75)]),
    ("tenda", &[(Router, 60)]),
    ("actiontec", &[(Router, 60)]),
    ("eero", &[(Router, 65), (AccessPoint, 40)]),
    ("ubiquiti", &[(AccessPoint, 50), (Router, 30)]),
    ("ruckus", &[(AccessPoint, 75)]),
    ("juniper", &[(Router, 50)]),
    ("fortinet", &[(Router, 65)]),
    ("adtran", &[(Router, 55)]),
    ("gl technologies", &[(Router, 65)]),
    ("hitron", &[(Router, 60)]),
    ("compal broadband", &[(Router, 60)]),
    // Computers
    ("raspberry pi", &[(Computer, 75)]),
    ("intel", &[(Computer, 60)]),
    ("dell", &[(Computer, 65)]),
    ("motorola mobility", &[(Phone, 75)]),
    ("lenovo", &[(Computer, 60)]),
    ("liteon", &[(Computer, 40)]),
    ("azurewave", &[(Computer, 30)]),
    ("rivet networks", &[(Computer, 60)]),
    ("giga-byte", &[(Computer, 65)]),
    ("micro-star", &[(Computer, 65)]),
    ("asrock", &[(Computer, 70)]),
    ("super micro", &[(Computer, 75)]),
    ("framework computer", &[(Computer, 85)]),
    ("elitegroup", &[(Computer, 55)]),
    ("clevo", &[(Computer, 65)]),
    ("quanta computer", &[(Computer, 50)]),
    ("wistron", &[(Computer, 45)]),
    ("compal information", &[(Computer, 50)]),
    ("pegatron", &[(Computer, 40)]),
    ("vmware", &[(Computer, 75)]),
    ("pcs systemtechnik", &[(Computer, 75)]), // VirtualBox
    ("proxmox", &[(Computer, 75)]),
    ("xensource", &[(Computer, 70)]),
    ("qemu", &[(Computer, 75)]),
    ("docker", &[(Computer, 70)]),
    ("parallels", &[(Computer, 75)]),
    ("microsoft", &[(Computer, 45), (Console, 25)]),
    ("asustek", &[(Computer, 30), (Router, 30)]),
    ("hewlett packard", &[(Computer, 30), (Printer, 30)]),
    ("hp inc", &[(Computer, 30), (Printer, 30)]),
    // Phones
    ("oneplus", &[(Phone, 75)]),
    ("oppo", &[(Phone, 70)]),
    ("vivo mobile", &[(Phone, 75)]),
    ("realme", &[(Phone, 75)]),
    ("hmd global", &[(Phone, 75)]),
    ("honor device", &[(Phone, 65)]),
    ("huawei device", &[(Phone, 55)]),
    ("xiaomi", &[(Phone, 40), (IoT, 30)]),
    ("fairphone", &[(Phone, 90)]),
    ("htc", &[(Phone, 65)]),
    ("nothing technology", &[(Phone, 70)]),
    // Screens and sound
    ("roku", &[(SmartTV, 85)]),
    ("vizio", &[(SmartTV, 85)]),
    ("hisense", &[(SmartTV, 55)]),
    ("skyworth", &[(SmartTV, 50)]),
    ("tcl", &[(SmartTV, 55)]),
    ("tpv", &[(SmartTV, 55)]),
    ("tp vision", &[(SmartTV, 80)]),
    ("lg innotek", &[(SmartTV, 45)]),
    ("gaoshengda", &[(SmartTV, 30)]), // Wi-Fi modules, many of them in TVs
    ("lg electronics", &[(SmartTV, 40), (Phone, 25)]),
    ("sonos", &[(Speaker, 95)]),
    ("bose", &[(Speaker, 80)]),
    ("harman", &[(Speaker, 55)]),
    ("bang & olufsen", &[(Speaker, 80)]),
    ("sound united", &[(Speaker, 65)]),
    ("devialet", &[(Speaker, 90)]),
    ("libratone", &[(Speaker, 90)]),
    ("sony interactive", &[(Console, 90)]),
    ("nintendo", &[(Console, 90)]),
    ("valve", &[(Console, 65)]),
    // Printers
    ("canon", &[(Printer, 65)]),
    ("epson", &[(Printer, 80)]),
    ("brother", &[(Printer, 85)]),
    ("lexmark", &[(Printer, 90)]),
    ("xerox", &[(Printer, 85)]),
    ("ricoh", &[(Printer, 75)]),
    ("kyocera", &[(Printer, 65)]),
    ("konica minolta", &[(Printer, 80)]),
    ("zebra technologies", &[(Printer, 60)]),
    // Storage
    ("synology", &[(Nas, 90)]),
    ("qnap", &[(Nas, 90)]),
    ("western digital", &[(Nas, 60)]),
    ("seagate", &[(Nas, 60)]),
    ("netapp", &[(Nas, 80)]),
    ("buffalo", &[(Nas, 35), (Router, 35)]),
    // Cameras
    ("dahua", &[(Camera, 80)]),
    ("hikvision", &[(Camera, 80)]),
    ("axis communications", &[(Camera, 80)]),
    ("reolink", &[(Camera, 90)]),
    ("amcrest", &[(Camera, 85)]),
    ("arlo", &[(Camera, 85)]),
    ("ring", &[(Camera, 65)]),
    ("blink", &[(Camera, 85)]),
    ("vivotek", &[(Camera, 85)]),
    ("hanwha vision", &[(Camera, 80)]),
    ("uniview", &[(Camera, 80)]),
    ("ezviz", &[(Camera, 80)]),
    ("lorex", &[(Camera, 80)]),
    ("wyze", &[(Camera, 55), (IoT, 40)]),
    // Smart home
    ("amazon", &[(Speaker, 35), (SmartTV, 25), (IoT, 20)]),
    ("nest labs", &[(IoT, 50), (Camera, 30)]),
    ("tuya", &[(IoT, 80)]),
    ("espressif", &[(IoT, 75)]),
    ("signify", &[(IoT, 90)]),
    ("philips lighting", &[(IoT, 90)]),
    ("lumi united", &[(IoT, 85)]),
    ("ecobee", &[(IoT, 90)]),
    ("irobot", &[(IoT, 90)]),
    ("roborock", &[(IoT, 90)]),
    ("dreame", &[(IoT, 80)]),
    ("broadlink", &[(IoT, 80)]),
    ("wiz", &[(IoT, 90)]),
    ("tado", &[(IoT, 90)]),
    ("netatmo", &[(IoT, 80)]),
    ("resideo", &[(IoT, 80)]),
    ("honeywell", &[(IoT, 55)]),
    ("chamberlain", &[(IoT, 85)]),
    ("woan", &[(IoT, 80)]), // SwitchBot
    ("meross", &[(IoT, 85)]),
    ("ikea", &[(IoT, 80)]),
    ("silicon laboratories", &[(IoT, 55)]),
    ("nordic semiconductor", &[(IoT, 55)]),
    ("texas instruments", &[(IoT, 40)]),
];

pub fn from_vendor(vendor: &str) -> Vec<Evidence> {
    let lower = vendor.to_lowercase();
    match VENDORS.iter().find(|(name, _)| has_words(&lower, name)) {
        Some((_, kinds)) => evidence(Source::Vendor, &format!("vendor {vendor}"), kinds, None),
        None => Vec::new(),
    }
}

/// Whether `text` contains `words` as whole words: "ring" is in "Ring LLC",
/// but not in "Murata Manufacturing".
fn has_words(text: &str, words: &str) -> bool {
    text.match_indices(words).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + words.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

// --- Names and models ---

type TextRule = (&'static str, DeviceType, u8, Option<&'static str>);

/// Distinctive enough to count anywhere in a name, ignoring spaces and dashes.
const PHRASES: &[TextRule] = &[
    ("iphone", Phone, 85, IOS),
    ("macbook", Computer, 85, MACOS),
    ("macmini", Computer, 85, MACOS),
    ("macstudio", Computer, 85, MACOS),
    ("appletv", SmartTV, 90, TVOS),
    ("homepod", Speaker, 90, None),
    ("applewatch", IoT, 80, Some("watchOS")),
    ("androidtv", SmartTV, 85, Some("Android TV")),
    ("googletv", SmartTV, 85, Some("Google TV")),
    ("chromecast", SmartTV, 75, None),
    ("googlehome", Speaker, 85, None),
    ("homemini", Speaker, 80, None),
    // Has a screen and says so over Google Cast, but it's a speaker at heart.
    ("nesthub", Speaker, 92, None),
    ("nestmini", Speaker, 90, None),
    ("nestaudio", Speaker, 90, None),
    ("firetv", SmartTV, 90, Some("Fire OS")),
    ("webostv", SmartTV, 90, Some("webOS")),
    ("smarttv", SmartTV, 85, None),
    ("bravia", SmartTV, 85, None),
    ("soundbar", Speaker, 85, None),
    ("sonos", Speaker, 90, None),
    ("galaxytab", Tablet, 90, ANDROID),
    ("galaxywatch", IoT, 85, Some("Wear OS")),
    ("galaxybook", Computer, 85, WINDOWS),
    ("galaxy", Phone, 60, ANDROID),
    ("redmi", Phone, 75, ANDROID),
    ("oneplus", Phone, 80, ANDROID),
    ("android", Phone, 45, ANDROID),
    ("amazonplug", IoT, 90, None),
    ("smartplug", IoT, 90, None),
    ("thermostat", IoT, 85, None),
    ("tasmota", IoT, 90, None),
    ("shelly", IoT, 90, None),
    ("sonoff", IoT, 90, None),
    ("esphome", IoT, 90, None),
    ("roomba", IoT, 90, None),
    ("roborock", IoT, 90, None),
    ("doorbell", Camera, 80, None),
    ("ipcamera", Camera, 85, None),
    ("playstation", Console, 90, None),
    ("nintendo", Console, 90, None),
    ("steamdeck", Console, 90, LINUX),
    ("xbox", Console, 90, None),
    ("diskstation", Nas, 90, None),
    ("synology", Nas, 85, None),
    ("truenas", Nas, 90, None),
    ("readynas", Nas, 90, None),
    ("unraid", Nas, 85, None),
    ("laserjet", Printer, 90, None),
    ("officejet", Printer, 90, None),
    ("deskjet", Printer, 90, None),
    ("pixma", Printer, 90, None),
    ("ecotank", Printer, 90, None),
    ("epson", Printer, 80, None),
    ("printer", Printer, 80, None),
    ("raspberrypi", Computer, 80, LINUX),
    ("archlinux", Computer, 75, LINUX),
    ("ubuntu", Computer, 70, LINUX),
    ("debian", Computer, 70, LINUX),
    ("fedora", Computer, 70, LINUX),
    ("chromebook", Computer, 85, Some("ChromeOS")),
    ("thinkpad", Computer, 85, None),
    ("ideapad", Computer, 80, None),
    ("openwrt", Router, 85, Some("OpenWrt")),
    ("fritzbox", Router, 90, None),
];

/// Too short to trust inside other words. These must stand alone, except for a
/// number at the end: "cam2" counts as "cam".
const WORDS: &[TextRule] = &[
    ("ipad", Tablet, 85, IPADOS),
    ("imac", Computer, 85, MACOS),
    ("mac", Computer, 70, MACOS),
    ("pc", Computer, 65, None),
    ("laptop", Computer, 75, None),
    ("desktop", Computer, 70, None),
    ("notebook", Computer, 65, None),
    ("workstation", Computer, 65, None),
    ("server", Computer, 50, None),
    ("phone", Phone, 70, None),
    ("pixel", Phone, 60, ANDROID),
    ("poco", Phone, 60, ANDROID),
    ("moto", Phone, 60, ANDROID),
    ("realme", Phone, 75, ANDROID),
    ("oppo", Phone, 65, ANDROID),
    ("vivo", Phone, 60, ANDROID),
    ("tecno", Phone, 70, ANDROID),
    ("infinix", Phone, 70, ANDROID),
    ("xiaomi", Phone, 50, ANDROID),
    ("huawei", Phone, 45, ANDROID),
    ("honor", Phone, 50, ANDROID),
    ("kindle", Tablet, 75, Some("Fire OS")),
    ("tablet", Tablet, 75, None),
    ("tv", SmartTV, 75, None),
    ("roku", SmartTV, 85, Some("Roku OS")),
    ("echo", Speaker, 60, None),
    ("alexa", Speaker, 60, None),
    ("speaker", Speaker, 70, None),
    ("nas", Nas, 75, None),
    ("qnap", Nas, 85, None),
    ("cam", Camera, 65, None),
    ("camera", Camera, 75, None),
    ("ipc", Camera, 60, None),
    ("nvr", Camera, 75, None),
    ("dvr", Camera, 70, None),
    ("plug", IoT, 75, None),
    ("bulb", IoT, 80, None),
    ("lamp", IoT, 75, None),
    ("light", IoT, 60, None),
    ("sensor", IoT, 75, None),
    ("esp", IoT, 70, None),
    ("wiz", IoT, 85, None),
    ("wled", IoT, 90, None),
    ("vacuum", IoT, 75, None),
    ("ps4", Console, 85, None),
    ("ps5", Console, 85, None),
    ("router", Router, 75, None),
    ("gateway", Router, 60, None),
    ("orbi", Router, 60, None),
    ("rbr", Router, 70, None),      // Netgear Orbi router
    ("rbs", AccessPoint, 70, None), // Netgear Orbi satellite
];

pub fn from_name(name: &str) -> Vec<Evidence> {
    let mut found = from_text(name, &format!("called \"{name}\""));

    // Names that devices give themselves from the factory.
    let (prefix, rest) = name.split_once('-').unwrap_or((name, ""));
    let is_code = |len: usize| {
        rest.len() == len
            && rest
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    };
    let windows_name = matches!(prefix, "DESKTOP" if is_code(7))
        || matches!(prefix, "LAPTOP" if is_code(8))
        || matches!(prefix, "WIN" if is_code(11));
    if windows_name {
        let reason = "default Windows name";
        found.extend(evidence(Source::Name, reason, &[(Computer, 85)], WINDOWS));
    }
    let hex_after = |prefix: &str, len: usize| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.len() == len && rest.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if hex_after("NPI", 6) || hex_after("HP", 6) || hex_after("BRW", 12) || hex_after("BRN", 12) {
        let reason = "default printer name";
        found.extend(evidence(Source::Name, reason, &[(Printer, 80)], None));
    }
    found
}

pub fn from_model(model: &str) -> Vec<Evidence> {
    let reason = format!("model {model}");
    match apple_model(model) {
        Some((kinds, os)) => evidence(Source::Name, &reason, kinds, os),
        // Amazon's models: "AFTMM" is a Fire TV Stick, for example.
        None if model.starts_with("AFT") => {
            evidence(Source::Name, &reason, &[(SmartTV, 90)], Some("Fire OS"))
        }
        None => from_text(model, &reason),
    }
}

/// Apple's model identifiers, such as "iPhone14,2" or "Mac14,2".
fn apple_model(model: &str) -> Option<(Kinds, Option<&'static str>)> {
    // Not Macs: file servers on Linux use these to get a nice icon in Finder.
    if model.starts_with("Xserve") || model.starts_with("RackMac") {
        return Some((&[(Nas, 60)], None));
    }
    let (family, version) = model.split_at(model.find(|c: char| c.is_ascii_digit())?);
    let (major, minor) = version.split_once(',')?;
    if [major, minor].iter().any(|n| n.parse::<u8>().is_err()) {
        return None;
    }
    Some(match family {
        "iPhone" | "iPod" => (&[(Phone, 97)], IOS),
        "iPad" => (&[(Tablet, 97)], IPADOS),
        "AppleTV" => (&[(SmartTV, 97)], TVOS),
        "AudioAccessory" => (&[(Speaker, 97)], None),
        "Watch" => (&[(IoT, 90)], Some("watchOS")),
        "AirPort" | "TimeCapsule" => (&[(AccessPoint, 95)], None),
        "iMac" | "iMacPro" | "VirtualMac" => (&[(Computer, 97)], MACOS),
        _ if family.starts_with("Mac") => (&[(Computer, 97)], MACOS),
        _ => return None,
    })
}

fn from_text(text: &str, reason: &str) -> Vec<Evidence> {
    let lower = text.to_lowercase();
    let compact: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).collect();
    let has_word = |wanted: &str| {
        words.iter().any(|word| {
            *word == wanted || word.trim_end_matches(|c: char| c.is_ascii_digit()) == wanted
        })
    };

    let phrases = PHRASES.iter().filter(|(p, ..)| compact.contains(p));
    let words = WORDS.iter().filter(|(w, ..)| has_word(w));
    match phrases.chain(words).max_by_key(|(_, _, weight, _)| weight) {
        Some(&(_, kind, weight, os)) => evidence(Source::Name, reason, &[(kind, weight)], os),
        None => Vec::new(),
    }
}

/// Whether a name was made up by a machine (a serial number, MAC or UUID) or
/// says nothing, so that anything else makes a better title.
pub fn looks_generated(name: &str) -> bool {
    let is_placeholder = ["localhost", "unknown", "none", "null", "(none)"]
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
        || name.starts_with("none-");
    let mut run = 0;
    let has_long_code = name.chars().any(|c| {
        match c {
            '-' | ':' | '_' => {}
            c if c.is_ascii_hexdigit() => run += 1,
            _ => run = 0,
        }
        run >= 12
    });
    let has_letter = name.chars().any(char::is_alphabetic);
    is_placeholder || has_long_code || !has_letter
}

// --- Open ports ---

pub fn from_ports(open_ports: &[u16]) -> Vec<Evidence> {
    let rule = |port: u16| -> (Kinds, Option<&'static str>) {
        match port {
            22 => (&[(Computer, 25)], None),
            53 => (&[(Router, 40)], None),
            445 => (&[(Computer, 35), (Nas, 25)], None),
            548 => (&[(Nas, 40), (Computer, 30)], None),
            554 => (&[(Camera, 60)], None),
            631 => (&[(Printer, 50)], None),
            1400 => (&[(Speaker, 75)], None),
            1883 => (&[(IoT, 40)], None),
            3389 => (&[(Computer, 80)], WINDOWS),
            5900 => (&[(Computer, 45)], None),
            6668 => (&[(IoT, 60)], None),
            7000 => (&[(SmartTV, 25), (Computer, 20)], None),
            8002 => (&[(SmartTV, 60)], None),
            8009 => (&[(SmartTV, 45), (Speaker, 35)], None),
            8060 => (&[(SmartTV, 80)], Some("Roku OS")),
            9100 => (&[(Printer, 75)], None),
            37777 => (&[(Camera, 80)], None),
            55443 => (&[(Speaker, 45), (SmartTV, 25)], None),
            62078 => (&[(Phone, 75)], IOS),
            _ => (&[], None),
        }
    };
    open_ports
        .iter()
        .flat_map(|&port| {
            let (kinds, os) = rule(port);
            evidence(Source::Ports, &format!("port {port} open"), kinds, os)
        })
        .collect()
}

// --- mDNS services ---

/// Key-value pairs that describe an mDNS service. Keys are in lower case.
pub type Txt = [(String, String)];

/// What an announced service says about the device behind it.
pub fn from_service(service: &str, instance: Option<&str>, txt: &Txt) -> Finding {
    let value = |key: &str| {
        let (_, value) = txt.iter().find(|(k, _)| k == key)?;
        Some(value.as_str()).filter(|v| !v.is_empty())
    };

    let (label, kinds, os): (&str, Kinds, Option<&'static str>) = match service {
        // Printers. Computers that share one announce it as well.
        "_ipp._tcp" | "_ipps._tcp" => ("printing (IPP)", &[(Printer, 75)], None),
        "_printer._tcp" | "_pdl-datastream._tcp" => ("printing", &[(Printer, 75)], None),
        "_scanner._tcp" | "_uscan._tcp" | "_uscans._tcp" => ("scanning", &[(Printer, 60)], None),

        // Screens and speakers
        "_googlecast._tcp" => {
            // Bit 0 of the capabilities means "has a video output".
            let kinds: Kinds = match value("ca").and_then(|ca| ca.parse::<u32>().ok()) {
                Some(ca) if ca & 1 == 1 => &[(SmartTV, 85)],
                Some(_) => &[(Speaker, 85)],
                None => &[(SmartTV, 50)],
            };
            ("Google Cast", kinds, None)
        }
        "_airplay._tcp" | "_raop._tcp" => ("AirPlay", &[(SmartTV, 30), (Speaker, 25)], None),
        "_mediaremotetv._tcp" | "_touch-able._tcp" | "_appletv-v2._tcp" => {
            ("Apple TV remote", &[(SmartTV, 80)], TVOS)
        }
        "_androidtvremote2._tcp" | "_androidtvremote._tcp" => {
            ("Android TV remote", &[(SmartTV, 90)], Some("Android TV"))
        }
        "_amzn-wplay._tcp" => ("Fire TV casting", &[(SmartTV, 65)], Some("Fire OS")),
        "_amzn-alexa._tcp" => ("Alexa", &[(Speaker, 75)], None),
        "_samsungmsf._tcp" => ("Samsung TV", &[(SmartTV, 90)], Some("Tizen")),
        "_viziocast._tcp" => ("Vizio casting", &[(SmartTV, 95)], None),
        "_xbmc-jsonrpc._tcp" => ("Kodi", &[(SmartTV, 60)], None),
        "_sonos._tcp" => ("Sonos", &[(Speaker, 95)], None),
        "_soundtouch._tcp" => ("Bose SoundTouch", &[(Speaker, 95)], None),
        "_spotify-connect._tcp" => ("Spotify Connect", &[(Speaker, 40), (SmartTV, 20)], None),
        "_matterd._udp" => {
            let kinds: Kinds = match value("dt") {
                Some("35" | "40") => &[(SmartTV, 85)],
                Some("34") => &[(Speaker, 85)],
                _ => &[],
            };
            ("Matter casting", kinds, None)
        }

        // Phones and tablets
        "_apple-mobdev2._tcp" => ("iPhone/iPad sync", &[(Phone, 75)], IOS),

        // Computers and storage
        "_workstation._tcp" => ("Linux workstation", &[(Computer, 70)], LINUX),
        "_udisks-ssh._tcp" => ("Linux disks", &[(Computer, 70)], LINUX),
        "_net-assistant._udp" | "_eppc._tcp" => ("Mac remote control", &[(Computer, 80)], MACOS),
        "_rdp._tcp" | "_ms-wbt-server._tcp" => ("remote desktop", &[(Computer, 75)], WINDOWS),
        "_nvstream._tcp" => ("game streaming host", &[(Computer, 65)], None),
        "_ssh._tcp" | "_sftp-ssh._tcp" => ("SSH", &[(Computer, 45)], None),
        "_rfb._tcp" => ("screen sharing", &[(Computer, 55)], None),
        "_smb._tcp" => ("file sharing (SMB)", &[(Computer, 35), (Nas, 30)], None),
        "_afpovertcp._tcp" => ("file sharing (AFP)", &[(Nas, 40), (Computer, 30)], None),
        "_nfs._tcp" => ("file sharing (NFS)", &[(Nas, 45), (Computer, 25)], None),
        "_adisk._tcp" => ("Time Machine storage", &[(Nas, 65)], None),
        "_qdiscover._tcp" => ("QNAP", &[(Nas, 95)], None),
        "_readynas._tcp" => ("ReadyNAS", &[(Nas, 95)], None),

        // The network and the smart home
        "_airport._tcp" => ("AirPort base station", &[(AccessPoint, 95)], None),
        "_axis-video._tcp" => ("Axis camera", &[(Camera, 95)], None),
        "_rtsp._tcp" => ("video stream", &[(Camera, 70)], None),
        "_hap._tcp" => {
            let kinds: Kinds = match value("ci") {
                Some("17" | "18") => &[(Camera, 90)],
                Some("26") => &[(Speaker, 85)],
                Some("31") => &[(SmartTV, 90)],
                Some("33") => &[(Router, 90)],
                _ => &[(IoT, 80)],
            };
            ("HomeKit accessory", kinds, None)
        }
        "_matter._tcp" | "_matterc._udp" => ("Matter device", &[(IoT, 40)], None),
        "_meshcop._udp" => ("Thread border router", &[(Speaker, 30), (IoT, 20)], None),
        "_home-assistant._tcp" => ("Home Assistant", &[(Computer, 55)], LINUX),
        "_hue._tcp" => ("Hue bridge", &[(IoT, 95)], None),
        "_esphomelib._tcp" => ("ESPHome", &[(IoT, 95)], None),
        "_shelly._tcp" => ("Shelly", &[(IoT, 95)], None),
        "_ewelink._tcp" => ("eWeLink", &[(IoT, 95)], None),
        "_wled._tcp" => ("WLED", &[(IoT, 95)], None),
        "_nanoleafapi._tcp" => ("Nanoleaf", &[(IoT, 95)], None),
        "_elg._tcp" => ("Elgato light", &[(IoT, 95)], None),
        _ => ("", &[], None),
    };

    let after_at = || instance.map(|i| i.split_once('@').map_or(i, |(_, name)| name));
    // Each service is worth something else, so that two of them with different
    // names don't take turns.
    let (name, worth) = match service {
        // Names that people give their devices.
        "_googlecast._tcp" => (value("fn"), 95),
        "_airplay._tcp" => (instance, 90),
        "_amzn-wplay._tcp" => (value("n"), 85),
        "_matterd._udp" => (value("dn"), 80),
        "_androidtvremote2._tcp" => (instance, 75),
        "_companion-link._tcp" => (instance, 70),
        "_raop._tcp" => (after_at(), 65),
        "_sonos._tcp" => (after_at(), 65),
        "_samsungmsf._tcp" => (instance, 60),
        "_esphomelib._tcp" => (value("friendly_name").or(instance), 60),
        "_hap._tcp" => (instance, 55),
        "_hue._tcp" => (instance, 50),
        // Mostly the hostname. Avahi adds the MAC: "server [00:11:22:33:44:55]"
        "_workstation._tcp" => (instance.and_then(|i| i.split(" [").next()), 45),
        "_device-info._tcp" => (instance, 44),
        "_smb._tcp" => (instance, 43),
        "_afpovertcp._tcp" => (instance, 42),
        "_ssh._tcp" | "_sftp-ssh._tcp" => (instance, 41),
        "_rfb._tcp" => (instance, 40),
        // Names of printers, but a computer can share several.
        "_ipp._tcp" | "_ipps._tcp" => (instance, 35),
        "_printer._tcp" | "_pdl-datastream._tcp" => (instance, 34),
        "_http._tcp" => (instance, 10),
        _ => (None, 0),
    };

    let model = match service {
        "_googlecast._tcp" | "_hap._tcp" => value("md"),
        "_airplay._tcp" | "_device-info._tcp" => value("model"),
        "_raop._tcp" => value("am"),
        "_companion-link._tcp" => value("rpmd"),
        "_ipp._tcp" | "_ipps._tcp" | "_printer._tcp" | "_pdl-datastream._tcp" => value("ty"),
        "_meshcop._udp" => value("mn"),
        "_hue._tcp" => value("modelid"),
        _ => None,
    };

    let reason = format!("announces {label}");
    Finding {
        friendly_name: name.map(|name| Name::new(name, worth)),
        model: model.map(String::from),
        services: [service.to_string()].into(),
        evidence: evidence(Source::Mdns, &reason, kinds, os),
        ..Finding::default()
    }
}

// --- UPnP ---

/// Evidence from a UPnP device or service type, such as
/// "urn:schemas-upnp-org:device:InternetGatewayDevice:1".
pub fn from_upnp_type(urn: &str) -> Vec<Evidence> {
    let lower = urn.to_lowercase();
    let rules: &[(&str, &str, Kinds)] = &[
        ("internetgatewaydevice", "UPnP gateway", &[(Router, 80)]),
        ("wlanaccesspoint", "UPnP access point", &[(AccessPoint, 85)]),
        ("device:printer", "UPnP printer", &[(Printer, 90)]),
        ("zoneplayer", "Sonos player", &[(Speaker, 95)]),
        ("roku", "Roku", &[(SmartTV, 90)]),
        (
            "dial-multiscreen",
            "TV app launcher (DIAL)",
            &[(SmartTV, 60)],
        ),
        ("tvdevice", "UPnP TV", &[(SmartTV, 90)]),
        (
            "remotecontrolreceiver",
            "Samsung TV remote",
            &[(SmartTV, 85)],
        ),
        (
            "mediarenderer",
            "UPnP media player",
            &[(SmartTV, 45), (Speaker, 40)],
        ),
        (
            "mediaserver",
            "UPnP media server",
            &[(Nas, 40), (Computer, 30)],
        ),
        ("digitalsecuritycamera", "UPnP camera", &[(Camera, 90)]),
    ];
    let rule = rules.iter().find(|(part, ..)| lower.contains(part));
    rule.map(|(_, reason, kinds)| evidence(Source::Upnp, reason, kinds, None))
        .unwrap_or_default()
}

/// Evidence from the SERVER header of a UPnP device.
pub fn from_upnp_server(server: &str) -> Vec<Evidence> {
    if server.contains("Microsoft-Windows") {
        return evidence(Source::Upnp, "UPnP on Windows", &[(Computer, 70)], WINDOWS);
    }
    let reason = format!("UPnP server \"{server}\"");
    let mut found = from_text(server, &reason);
    for e in &mut found {
        e.source = Source::Upnp;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oui::lookup;

    /// The type with the highest weight, or `Unknown`.
    fn top(evidence: &[Evidence]) -> DeviceType {
        let best = evidence.iter().max_by_key(|e| e.weight);
        best.and_then(|e| e.kind).unwrap_or_default()
    }

    fn txt(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        let own = |(k, v): &(&str, &str)| (k.to_string(), v.to_string());
        pairs.iter().map(own).collect()
    }

    #[test]
    fn vendor_rules_need_whole_words() {
        let kind = |vendor| top(&from_vendor(vendor));
        assert_eq!(kind("Ring LLC"), Camera);
        assert_eq!(kind("Murata Manufacturing Co., Ltd."), Unknown);
        assert_eq!(kind("Pegasus Technologies Inc."), Unknown);
        assert_eq!(kind("TP-LINK TECHNOLOGIES CO.,LTD."), Router);
        assert_eq!(kind("Zhejiang Dahua Technology Co., Ltd."), Camera);
        assert_eq!(kind("Apple, Inc."), Unknown);
    }

    #[test]
    fn divisions_win_over_their_parent_company() {
        let kind = |vendor| top(&from_vendor(vendor));
        assert_eq!(kind("Motorola Mobility LLC, a Lenovo Company"), Phone);
        assert_eq!(kind("Cisco Meraki"), AccessPoint);
        assert_eq!(kind("Blink by Amazon"), Camera);
    }

    #[test]
    fn every_vendor_rule_matches_a_registered_vendor() {
        let unused: Vec<&str> = VENDORS
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !lookup::all_vendors().any(|v| has_words(&v.to_lowercase(), name)))
            .collect();
        assert_eq!(unused, Vec::<&str>::new());
    }

    #[test]
    fn names_give_devices_away() {
        for (name, expected) in [
            ("iPhone", Phone),
            ("Anas-iPhone", Phone),
            ("iPad", Tablet),
            ("MacBook Pro", Computer),
            ("Mac", Computer),
            ("LGwebOSTV", SmartTV),
            ("Living Room TV", SmartTV),
            ("Kitchen Fire TV", SmartTV),
            ("Apple TV", SmartTV),
            ("AmazonPlug0123", IoT),
            ("ESP_0A1B2C", IoT),
            ("Redmi-Note-12", Phone),
            ("Galaxy-Tab-S9", Tablet),
            ("Galaxy-S23", Phone),
            ("Galaxy-Watch6", IoT),
            ("moto-g84-5G", Phone),
            ("DESKTOP-AB12CD3", Computer),
            ("NPI1A2B3C", Printer),
            ("EPSON1A2B3C", Printer),
            ("front-door-cam2", Camera),
            ("PS5-123", Console),
            ("raspberrypi", Computer),
            // Not a Mac, a TV, a NAS or a camera
            ("machine", Unknown),
            ("atv", Unknown),
            ("nassau", Unknown),
            ("campus", Unknown),
            ("wlan0", Unknown),
        ] {
            assert_eq!(top(&from_name(name)), expected, "{name}");
        }
    }

    #[test]
    fn windows_default_names_reveal_the_system() {
        let is_windows = |name| from_name(name).iter().any(|e| e.os.as_deref() == WINDOWS);
        assert!(is_windows("DESKTOP-AB12CD3"));
        assert!(is_windows("LAPTOP-AB12CD34"));
        assert!(!is_windows("laptop-of-ana"));
    }

    #[test]
    fn models() {
        for (model, expected) in [
            ("AFTMM", SmartTV),
            ("ACME LaserJet 400", Printer),
            ("iPhone14,2", Phone),
            ("iPad13,1", Tablet),
            ("Mac14,2", Computer),
            ("MacBookAir10,1", Computer),
            ("Macmini9,1", Computer),
            ("AppleTV11,1", SmartTV),
            ("AudioAccessory5,1", Speaker),
            ("Xserve", Nas),
            ("0,1,2", Unknown),
            ("Machine 5", Unknown),
        ] {
            assert_eq!(top(&from_model(model)), expected, "{model}");
        }
    }

    #[test]
    fn generated_names_are_recognised() {
        for name in [
            "0A1B2C3D4E5F",
            "01234567-89ab-cdef-0123-456789abcdef",
            "a4:c3:f0:12:34:56",
            "none-5",
            "12345",
            "localhost",
        ] {
            assert!(looks_generated(name), "{name}");
        }
        for name in ["wlan0", "RBR50", "Living Room", "ESP_0A1B2C", "Ana's café"] {
            assert!(!looks_generated(name), "{name}");
        }
    }

    #[test]
    fn port_49152_alone_does_not_make_an_iphone() {
        assert_eq!(top(&from_ports(&[49152])), Unknown);
        assert_eq!(top(&from_ports(&[49152, 62078])), Phone);
    }

    #[test]
    fn smb_alone_does_not_mean_windows() {
        assert!(from_ports(&[445]).iter().all(|e| e.os.is_none()));
        assert!(from_ports(&[3389])
            .iter()
            .any(|e| e.os.as_deref() == WINDOWS));
    }

    #[test]
    fn cast_devices_with_and_without_a_screen() {
        let cast = |ca, md| {
            let txt = txt(&[("ca", ca), ("md", md), ("fn", "Kitchen")]);
            from_service("_googlecast._tcp", Some("some-id"), &txt)
        };
        let screen = cast("201221", "Chromecast");
        assert_eq!(top(&screen.evidence), SmartTV);
        assert_eq!(screen.model.as_deref(), Some("Chromecast"));
        assert_eq!(screen.friendly_name.unwrap().text, "Kitchen");
        assert_eq!(top(&cast("199172", "Nest Mini").evidence), Speaker);
    }

    #[test]
    fn a_mac_is_not_an_iphone_because_of_companion_link() {
        let finding = from_service("_companion-link._tcp", Some("MacBook Pro"), &[]);
        assert_eq!(finding.evidence, []);
        let airplay = txt(&[("model", "Mac14,2")]);
        let finding = from_service("_airplay._tcp", Some("MacBook Pro"), &airplay);
        assert_eq!(finding.model.as_deref(), Some("Mac14,2"));
    }

    #[test]
    fn raop_name_comes_without_the_mac() {
        let finding = from_service("_raop._tcp", Some("0A1B2C3D4E5F@Bedroom"), &[]);
        assert_eq!(finding.friendly_name.unwrap().text, "Bedroom");
    }

    #[test]
    fn upnp_types() {
        let kind = |urn| top(&from_upnp_type(urn));
        assert_eq!(
            kind("urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
            Router
        );
        assert_eq!(kind("urn:schemas-upnp-org:device:Printer:1"), Printer);
        assert_eq!(kind("urn:schemas-upnp-org:device:Basic:1"), Unknown);
        assert_eq!(kind("upnp:rootdevice"), Unknown);
    }
}
