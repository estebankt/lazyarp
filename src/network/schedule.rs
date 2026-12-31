//! Deciding which devices to ask for details, and when to ask again.

use crate::app::{AppState, SharedState};
use crate::device::{DeviceStatus, Mac};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, Interval};

/// Pauses before asking again. Dozing devices often miss the first question;
/// after that, only names and services that change matter. The last pause
/// repeats.
const PAUSES: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(600),
];

pub struct Schedule {
    shared: SharedState,
    changes: watch::Receiver<()>,
    tick: Interval,
    plan: Plan,
}

/// Who to ask now.
#[derive(Debug, Default, PartialEq)]
pub struct Due {
    pub devices: Vec<Ipv4Addr>,
    /// The user wants everything asked again.
    pub starts_over: bool,
}

impl Schedule {
    pub fn new(shared: &SharedState) -> Self {
        Schedule {
            shared: shared.clone(),
            changes: shared.subscribe(),
            tick: tokio::time::interval(PAUSES[0]),
            plan: Plan::default(),
        }
    }

    /// Wait until there is someone to ask. Safe to use in `select!`.
    pub async fn next(&mut self) -> Due {
        loop {
            tokio::select! {
                _ = self.changes.changed() => {}
                _ = self.tick.tick() => {}
            }
            let due = self.plan.due(&self.shared.lock(), Instant::now());
            if due != Due::default() {
                return due;
            }
        }
    }
}

#[derive(Default)]
struct Plan {
    round: u64,
    asked: HashMap<Mac, Asked>,
}

struct Asked {
    ip: Ipv4Addr,
    times: usize,
    last: Instant,
}

impl Plan {
    /// The devices to ask now. Calling this counts as asking them.
    fn due(&mut self, state: &AppState, now: Instant) -> Due {
        let mut due = Due::default();
        if self.round != state.identify_round {
            self.round = state.identify_round;
            self.asked.clear();
            due.starts_over = true;
        }
        for device in state.devices.values() {
            if device.status != DeviceStatus::Active {
                continue;
            }
            let times = match self.asked.get(&device.mac) {
                Some(asked) if asked.ip == device.ip => {
                    let pause = PAUSES[(asked.times - 1).min(PAUSES.len() - 1)];
                    if now.duration_since(asked.last) < pause {
                        continue;
                    }
                    asked.times
                }
                _ => 0,
            };
            let asked = Asked {
                ip: device.ip,
                times: times + 1,
                last: now,
            };
            self.asked.insert(device.mac, asked);
            due.devices.push(device.ip);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{mac, state_with};

    #[test]
    fn asks_new_devices_at_once_and_then_less_often() {
        let state = state_with(&[("192.168.1.8", 8)]);
        let mut plan = Plan::default();
        let start = Instant::now();
        let asked_at: Vec<u64> = (0..1300)
            .filter(|&s| {
                let now = start + Duration::from_secs(s);
                !plan.due(&state, now).devices.is_empty()
            })
            .collect();
        assert_eq!(asked_at, [0, 5, 35, 635, 1235]);
    }

    #[test]
    fn starts_over_after_a_rescan() {
        let mut state = state_with(&[("192.168.1.8", 8)]);
        let mut plan = Plan::default();
        let now = Instant::now();
        let ip = state.devices[&mac(8)].ip;
        assert_eq!(plan.due(&state, now).devices, [ip]);
        assert_eq!(plan.due(&state, now), Due::default());

        state.identify_round += 1;
        let due = plan.due(&state, now);
        assert_eq!(due.devices, [ip]);
        assert!(due.starts_over);
        assert_eq!(plan.due(&state, now), Due::default());
    }

    #[test]
    fn asks_again_at_a_new_address() {
        let mut state = state_with(&[("192.168.1.8", 8)]);
        let mut plan = Plan::default();
        let now = Instant::now();
        plan.due(&state, now);
        let new_ip = Ipv4Addr::new(192, 168, 1, 9);
        state.devices.get_mut(&mac(8)).unwrap().ip = new_ip;
        assert_eq!(plan.due(&state, now).devices, [new_ip]);
    }

    #[test]
    fn leaves_inactive_devices_alone() {
        let mut state = state_with(&[("192.168.1.8", 8)]);
        state.devices.get_mut(&mac(8)).unwrap().status = DeviceStatus::Inactive;
        assert_eq!(Plan::default().due(&state, Instant::now()), Due::default());
    }

    #[tokio::test(start_paused = true)]
    async fn wakes_up_for_new_devices() {
        let shared = SharedState::new(state_with(&[("192.168.1.8", 8)]));
        let mut schedule = Schedule::new(&shared);
        let start = Instant::now();
        assert_eq!(schedule.next().await.devices.len(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(schedule.next().await.devices.len(), 1);
        assert_eq!(start.elapsed(), PAUSES[0]);
    }
}
