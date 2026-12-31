//! Just enough DNS to ask for names and services and to read the answers.
//!
//! Devices put spaces, apostrophes and emoji into their names, and some send
//! records that are slightly off. So the parser keeps what it understands
//! instead of rejecting the whole packet.

use std::fmt;
use std::net::Ipv4Addr;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
/// In mDNS this bit of the class means "replace what you have cached".
const CACHE_FLUSH: u16 = 0x8000;
const FLAG_RESPONSE: u16 = 0x8000;
const FLAG_RECURSE: u16 = 0x0100;

const HEADER_LEN: usize = 12;

/// A domain name. Labels are kept apart because they can contain dots.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name(pub Vec<String>);

impl Name {
    /// The name without its last labels, if it ends with `suffix`.
    pub fn strip_suffix(&self, suffix: &[&str]) -> Option<&[String]> {
        let split = self.0.len().checked_sub(suffix.len())?;
        let (rest, end) = self.0.split_at(split);
        let matches = end
            .iter()
            .zip(suffix)
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
        matches.then_some(rest)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0.join("."))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    A(Ipv4Addr),
    Ptr(Name),
    /// The host that offers a service.
    Srv(Name),
    /// Key-value pairs with keys in lower case.
    Txt(Vec<(String, String)>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub name: Name,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub id: u16,
    pub is_response: bool,
    pub records: Vec<Record>,
}

/// Build a query for the PTR records of some names.
pub fn ptr_query(id: u16, recurse: bool, names: &[&str]) -> Vec<u8> {
    let flags = if recurse { FLAG_RECURSE } else { 0 };
    let mut packet = Vec::with_capacity(512);
    for field in [id, flags, names.len() as u16, 0, 0, 0] {
        packet.extend(field.to_be_bytes());
    }
    for name in names {
        for label in name.split('.') {
            debug_assert!((1..64).contains(&label.len()), "bad label in {name}");
            packet.push(label.len() as u8);
            packet.extend(label.as_bytes());
        }
        packet.push(0);
        packet.extend(TYPE_PTR.to_be_bytes());
        packet.extend(CLASS_IN.to_be_bytes());
    }
    packet
}

/// The name that maps an address back to its host name.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// The address in a name made by `reverse_name`.
pub fn parse_reverse_name(name: &Name) -> Option<Ipv4Addr> {
    let octets: Vec<u8> = name
        .strip_suffix(&["in-addr", "arpa"])?
        .iter()
        .rev()
        .map(|label| label.parse().ok())
        .collect::<Option<_>>()?;
    Some(<[u8; 4]>::try_from(octets).ok()?.into())
}

/// Read a message. Returns `None` if it isn't DNS at all; records that are
/// broken, of other types, or announced as gone are left out.
pub fn parse(packet: &[u8]) -> Option<Message> {
    let field = |i: usize| u16_at(packet, i * 2);
    let (id, flags) = (field(0)?, field(1)?);
    let questions = field(2)?;
    let answers = usize::from(field(3)?) + usize::from(field(4)?) + usize::from(field(5)?);

    let mut at = HEADER_LEN;
    for _ in 0..questions {
        (_, at) = read_name(packet, at)?;
        at += 4; // type and class
    }

    let mut records = Vec::new();
    for _ in 0..answers {
        let Some((record, next)) = read_record(packet, at) else {
            break;
        };
        records.extend(record);
        at = next;
    }
    Some(Message {
        id,
        is_response: flags & FLAG_RESPONSE != 0,
        records,
    })
}

fn u16_at(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?))
}

/// Reads the record at `at`. Returns it, if it is of use, and the position
/// after it.
fn read_record(packet: &[u8], at: usize) -> Option<(Option<Record>, usize)> {
    let (name, at) = read_name(packet, at)?;
    let kind = u16_at(packet, at)?;
    let class = u16_at(packet, at + 2)? & !CACHE_FLUSH;
    let ttl = packet.get(at + 4..at + 8)?;
    let len = usize::from(u16_at(packet, at + 8)?);
    let start = at + 10;
    let end = start + len;
    let bytes = packet.get(start..end)?;

    let is_goodbye = ttl == [0; 4];
    let data = match kind {
        _ if is_goodbye || class != CLASS_IN => None,
        TYPE_A => <[u8; 4]>::try_from(bytes).ok().map(|ip| Data::A(ip.into())),
        // Names can point back into the packet, so they need all of it.
        TYPE_PTR => read_name(packet, start).map(|(name, _)| Data::Ptr(name)),
        TYPE_SRV => read_name(packet, start + 6).map(|(name, _)| Data::Srv(name)),
        TYPE_TXT => Some(Data::Txt(read_txt(bytes))),
        _ => None,
    };
    Some((data.map(|data| Record { name, data }), end))
}

/// Reads the name at `at`. Returns it and the position after it.
fn read_name(packet: &[u8], mut at: usize) -> Option<(Name, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    // A pointer has to lead further back than the last one, or it could loop.
    let mut limit = at;
    loop {
        let len = usize::from(*packet.get(at)?);
        match len >> 6 {
            0 if len == 0 => {
                return Some((Name(labels), end.unwrap_or(at + 1)));
            }
            0 => {
                let label = packet.get(at + 1..at + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + len;
            }
            0b11 => {
                end.get_or_insert(at + 2);
                let target = usize::from(u16_at(packet, at)? & 0x3FFF);
                if target >= limit {
                    return None;
                }
                (at, limit) = (target, target);
            }
            _ => return None,
        }
    }
}

fn read_txt(mut bytes: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    while let [len, rest @ ..] = bytes {
        let (text, next) = rest.split_at(usize::from(*len).min(rest.len()));
        let text = String::from_utf8_lossy(text);
        let (key, value) = text.split_once('=').unwrap_or((&text, ""));
        if !key.is_empty() {
            pairs.push((key.to_lowercase(), value.to_string()));
        }
        bytes = next;
    }
    pairs
}

/// Builds responses for tests.
#[cfg(test)]
pub mod testing {
    use super::*;

    pub fn name(labels: &[&str]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in labels {
            bytes.push(label.len() as u8);
            bytes.extend(label.as_bytes());
        }
        bytes.push(0);
        bytes
    }

    pub fn record(owner: &[&str], kind: u16, data: &[u8]) -> Vec<u8> {
        record_with_ttl(owner, kind, data, 120)
    }

    pub fn record_with_ttl(owner: &[&str], kind: u16, data: &[u8], ttl: u32) -> Vec<u8> {
        let mut bytes = name(owner);
        bytes.extend(kind.to_be_bytes());
        bytes.extend((CLASS_IN | CACHE_FLUSH).to_be_bytes());
        bytes.extend(ttl.to_be_bytes());
        bytes.extend((data.len() as u16).to_be_bytes());
        bytes.extend(data);
        bytes
    }

    pub fn a(owner: &[&str], ip: [u8; 4]) -> Vec<u8> {
        record(owner, TYPE_A, &ip)
    }

    pub fn ptr(owner: &[&str], target: &[&str]) -> Vec<u8> {
        record(owner, TYPE_PTR, &name(target))
    }

    pub fn srv(owner: &[&str], host: &[&str]) -> Vec<u8> {
        let mut data = vec![0; 6]; // priority, weight, port
        data.extend(name(host));
        record(owner, TYPE_SRV, &data)
    }

    pub fn txt(owner: &[&str], pairs: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        for pair in pairs {
            data.push(pair.len() as u8);
            data.extend(pair.as_bytes());
        }
        record(owner, TYPE_TXT, &data)
    }

    pub fn message(id: u16, flags: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for field in [id, flags, 0, records.len() as u16, 0, 0] {
            bytes.extend(field.to_be_bytes());
        }
        bytes.extend(records.concat());
        bytes
    }

    pub fn response(records: &[Vec<u8>]) -> Vec<u8> {
        message(0, FLAG_RESPONSE, records)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn labels(labels: &[&str]) -> Name {
        Name(labels.iter().map(|l| l.to_string()).collect())
    }

    #[test]
    fn query_has_one_question_per_name() {
        let query = ptr_query(7, true, &["_ssh._tcp.local", "_ipp._tcp.local"]);
        assert_eq!(query[..12], [0, 7, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(query[12..18], *b"\x04_ssh\x04");
        let message = parse(&query).unwrap();
        assert_eq!(message.id, 7);
        assert!(!message.is_response);
        assert_eq!(message.records, []);
    }

    #[test]
    fn reads_names_with_apostrophes_dots_and_emoji() {
        for instance in ["Ana’s MacBook", "Dr. Who", "Küche 🍳"] {
            let packet = response(&[ptr(
                &["_airplay", "_tcp", "local"],
                &[instance, "_airplay", "_tcp", "local"],
            )]);
            let message = parse(&packet).unwrap();
            let Data::Ptr(target) = &message.records[0].data else {
                panic!("expected a PTR record");
            };
            assert_eq!(target.0[0], instance);
        }
    }

    #[test]
    fn follows_compression_pointers() {
        // "tv.local" at offset 12, then a record whose name points to it and
        // whose target is "x" + a pointer to "local".
        let mut packet = response(&[a(&["tv", "local"], [192, 168, 1, 9])]);
        packet[7] = 2;
        packet.extend([0xC0, 12]);
        packet.extend([0, 12, 0, 1, 0, 0, 0, 120, 0, 4]);
        packet.extend([1, b'x', 0xC0, 15]);
        let message = parse(&packet).unwrap();
        assert_eq!(message.records[1].name, labels(&["tv", "local"]));
        assert_eq!(message.records[1].data, Data::Ptr(labels(&["x", "local"])));
    }

    #[test]
    fn pointer_loops_end() {
        let mut packet = response(&[]);
        packet[7] = 1;
        packet.extend([0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(parse(&packet).unwrap().records, []);
    }

    #[test]
    fn keeps_good_records_next_to_unknown_and_broken_ones() {
        let nsec = record(&["tv", "local"], 47, &[0xFF, 0xFF, 0xFF]);
        let bad_a = record(&["tv", "local"], TYPE_A, &[1, 2, 3]);
        let good = a(&["tv", "local"], [192, 168, 1, 9]);
        let mut packet = response(&[nsec, bad_a, good.clone(), good]);
        packet.truncate(packet.len() - 2); // the last one is cut off
        let message = parse(&packet).unwrap();
        assert_eq!(
            message.records,
            [Record {
                name: labels(&["tv", "local"]),
                data: Data::A(Ipv4Addr::new(192, 168, 1, 9)),
            }]
        );
    }

    #[test]
    fn skips_services_that_say_goodbye() {
        let target = name(&["TV", "_airplay", "_tcp", "local"]);
        let owner = ["_airplay", "_tcp", "local"];
        let packet = response(&[record_with_ttl(&owner, TYPE_PTR, &target, 0)]);
        assert_eq!(parse(&packet).unwrap().records, []);
    }

    #[test]
    fn reads_txt_pairs() {
        let packet = response(&[txt(
            &["x", "local"],
            &["fn=Living = Room", "UDS", "Md=Cast", ""],
        )]);
        let pairs = [("fn", "Living = Room"), ("uds", ""), ("md", "Cast")];
        let pairs = pairs.map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(
            parse(&packet).unwrap().records[0].data,
            Data::Txt(pairs.to_vec())
        );
    }

    #[test]
    fn never_panics_on_garbage() {
        // Every truncation and every single-byte change of a real message.
        let packet = response(&[
            ptr(&["_ipp", "_tcp", "local"], &["P", "_ipp", "_tcp", "local"]),
            srv(&["P", "_ipp", "_tcp", "local"], &["p", "local"]),
            txt(&["P", "_ipp", "_tcp", "local"], &["ty=Printer"]),
            a(&["p", "local"], [192, 168, 1, 9]),
        ]);
        for len in 0..packet.len() {
            parse(&packet[..len]);
        }
        for i in 0..packet.len() {
            for value in [0, 1, 0x3F, 0x40, 0xC0, 0xFF] {
                let mut changed = packet.clone();
                changed[i] = value;
                parse(&changed);
            }
        }
    }

    #[test]
    fn reverse_names_round_trip() {
        let ip = Ipv4Addr::new(192, 168, 1, 9);
        assert_eq!(reverse_name(ip), "9.1.168.192.in-addr.arpa");
        let name = labels(&["9", "1", "168", "192", "in-addr", "arpa"]);
        assert_eq!(parse_reverse_name(&name), Some(ip));
        assert_eq!(parse_reverse_name(&labels(&["9", "in-addr", "arpa"])), None);
        assert_eq!(parse_reverse_name(&labels(&["tv", "local"])), None);
    }
}
