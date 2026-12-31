//! Terminal setup, the event loop and the keybindings.

use crate::app::{AppState, Mode, SharedState};
use crate::device::Mac;
use crate::ui::app_ui::render;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::DefaultTerminal;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

/// Changes that come in quick succession share a frame.
const MIN_FRAME_TIME: Duration = Duration::from_millis(33);

/// How far Page Up and Page Down move.
const PAGE: isize = 10;

/// What a key press asks for beyond changing the state.
#[derive(Debug, PartialEq)]
enum Action {
    None,
    Quit,
    Rescan,
    Save,
    /// Save the empty list and scan again.
    Clear,
    YankIp(Ipv4Addr),
}

pub async fn run(shared: SharedState) -> anyhow::Result<()> {
    let mut terminal = ratatui::try_init()?;
    let result = event_loop(&mut terminal, &shared).await;
    ratatui::restore();
    result
}

async fn event_loop(terminal: &mut DefaultTerminal, shared: &SharedState) -> anyhow::Result<()> {
    let mut events = EventStream::new();
    let mut changes = shared.subscribe();
    let mut needs_draw = true;
    let mut next_draw = Instant::now();

    loop {
        tokio::select! {
            _ = sleep_until(next_draw), if needs_draw => {
                // Before drawing: a change during it needs another frame.
                changes.borrow_and_update();
                needs_draw = false;
                next_draw = Instant::now() + MIN_FRAME_TIME;
                terminal.draw(|f| render(f, &mut shared.lock()))?;
            }
            Ok(()) = changes.changed(), if !needs_draw => needs_draw = true,
            event = events.next() => {
                // The stream ends when the terminal goes away.
                let Some(event) = event else { return Ok(()) };
                needs_draw = true; // the terminal may have a new size
                let Event::Key(key) = event? else { continue };
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                match shared.update(|s| handle_key(s, key)) {
                    Action::None => {}
                    Action::Quit => return Ok(()),
                    Action::Rescan => shared.request_rescan(),
                    Action::Save => shared.request_save(),
                    Action::Clear => {
                        shared.request_save();
                        shared.request_rescan();
                    }
                    Action::YankIp(ip) => {
                        let shared = shared.clone();
                        tokio::task::spawn_blocking(move || {
                            shared.log(match copy_to_clipboard(&ip.to_string()) {
                                Ok(()) => format!("Copied {ip}"),
                                Err(e) => format!("Couldn't copy {ip}: {e}"),
                            });
                        });
                    }
                }
            }
        }
    }
}

fn handle_key(state: &mut AppState, key: KeyEvent) -> Action {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match (key.code, state.mode) {
            (KeyCode::Char('c'), _) => return Action::Quit,
            (KeyCode::Char('u'), Mode::Filter) => {
                state.filter.clear();
                state.ensure_selection();
            }
            (KeyCode::Char('u'), Mode::Rename(_)) => state.name_input.clear(),
            _ => {}
        }
        return Action::None;
    }
    match state.mode {
        Mode::Normal => return handle_normal_key(state, key.code),
        Mode::Filter => handle_filter_key(state, key.code),
        Mode::Rename(mac) => return handle_rename_key(state, key.code, mac),
        Mode::ConfirmClear => {
            state.mode = Mode::Normal;
            if matches!(key.code, KeyCode::Char('y' | 'Y')) {
                state.clear_devices();
                state.push_log("Forgot all devices on this network");
                return Action::Clear;
            }
        }
        Mode::Help => state.mode = Mode::Normal,
        Mode::Log { scrolled } => handle_log_key(state, key.code, scrolled),
    }
    Action::None
}

fn handle_normal_key(state: &mut AppState, key: KeyCode) -> Action {
    match key {
        KeyCode::Char('q') => return Action::Quit,
        KeyCode::Char('?') => state.mode = Mode::Help,
        KeyCode::Char('l') => state.mode = Mode::Log { scrolled: 0 },
        KeyCode::Char('j') | KeyCode::Down => state.move_selection(1),
        KeyCode::Char('k') | KeyCode::Up => state.move_selection(-1),
        KeyCode::PageDown => state.move_selection(PAGE),
        KeyCode::PageUp => state.move_selection(-PAGE),
        KeyCode::Char('g') | KeyCode::Home => state.move_selection(isize::MIN),
        KeyCode::Char('G') | KeyCode::End => state.move_selection(isize::MAX),
        KeyCode::Enter => state.request_port_scan(),
        KeyCode::Char('p') => {
            state.port_scans_on = !state.port_scans_on;
            state.push_log(match state.port_scans_on {
                true => "Scanning the ports of all devices",
                false => "Scanning ports only when you press Enter",
            });
        }
        KeyCode::Char('/') => {
            state.mode = Mode::Filter;
            state.filter.clear();
        }
        KeyCode::Esc => {
            state.filter.clear();
            state.ensure_selection();
        }
        KeyCode::Char('n') => {
            if let Some(device) = state.selected_device() {
                let (mac, name) = (device.mac, device.custom_name.clone());
                state.name_input = name.unwrap_or_default();
                state.mode = Mode::Rename(mac);
            }
        }
        KeyCode::Char('r') => {
            state.push_log("Scanning again");
            return Action::Rescan;
        }
        KeyCode::Char('y') => {
            if let Some(device) = state.selected_device() {
                return Action::YankIp(device.ip);
            }
        }
        KeyCode::Char('C') => state.mode = Mode::ConfirmClear,
        _ => {}
    }
    Action::None
}

fn handle_filter_key(state: &mut AppState, key: KeyCode) {
    match key {
        KeyCode::Esc => {
            state.mode = Mode::Normal;
            state.filter.clear();
        }
        KeyCode::Enter => state.mode = Mode::Normal,
        KeyCode::Backspace => {
            state.filter.pop();
        }
        KeyCode::Char(c) => state.filter.push(c),
        _ => {}
    }
    state.ensure_selection();
}

fn handle_rename_key(state: &mut AppState, key: KeyCode, mac: Mac) -> Action {
    match key {
        KeyCode::Esc => state.mode = Mode::Normal,
        KeyCode::Enter => {
            state.mode = Mode::Normal;
            state.rename_device(mac);
            return Action::Save;
        }
        KeyCode::Backspace => {
            state.name_input.pop();
        }
        KeyCode::Char(c) => state.name_input.push(c),
        _ => {}
    }
    Action::None
}

fn handle_log_key(state: &mut AppState, key: KeyCode, scrolled: usize) {
    let scrolled = match key {
        KeyCode::Char('k') | KeyCode::Up => scrolled + 1,
        KeyCode::Char('j') | KeyCode::Down => scrolled.saturating_sub(1),
        KeyCode::PageUp => scrolled + PAGE.unsigned_abs(),
        KeyCode::PageDown => scrolled.saturating_sub(PAGE.unsigned_abs()),
        KeyCode::Char('g') | KeyCode::Home => usize::MAX,
        KeyCode::Char('G') | KeyCode::End => 0,
        _ => {
            state.mode = Mode::Normal;
            return;
        }
    };
    state.mode = Mode::Log { scrolled };
}

fn copy_to_clipboard(text: &str) -> Result<(), String> {
    const TOOLS: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
        ("pbcopy", &[]),
        ("clip", &[]),
    ];
    for (tool, args) in TOOLS {
        // Output is discarded: anything printed would garble the screen.
        let Ok(mut child) = Command::new(tool)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        // The tools leave a process behind that serves the clipboard. One that
        // is still here after a second is doing just that, so don't wait on it.
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => return Err(format!("{tool} failed ({status})")),
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(e.to_string()),
            }
        }
        return Ok(());
    }
    Err("no clipboard tool found (install wl-clipboard, xclip, or xsel)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{sighting, state_with};
    use crate::device::PortScan;

    /// Two devices, with the first one selected.
    fn two_devices() -> AppState {
        state_with(&[("192.168.1.5", 5), ("192.168.1.9", 9)])
    }

    fn press(state: &mut AppState, key: KeyCode) -> Action {
        handle_key(state, KeyEvent::new(key, KeyModifiers::NONE))
    }

    fn press_ctrl(state: &mut AppState, letter: char) -> Action {
        let key = KeyEvent::new(KeyCode::Char(letter), KeyModifiers::CONTROL);
        handle_key(state, key)
    }

    fn type_text(state: &mut AppState, text: &str) {
        for c in text.chars() {
            assert_eq!(press(state, KeyCode::Char(c)), Action::None);
        }
    }

    #[test]
    fn yank_copies_the_selected_device_after_rows_shift() {
        let mut state = two_devices();
        press(&mut state, KeyCode::Char('j'));
        state.record_sightings(&[sighting("192.168.1.1", 1)]);
        assert_eq!(
            press(&mut state, KeyCode::Char('y')),
            Action::YankIp(Ipv4Addr::new(192, 168, 1, 9))
        );
    }

    #[test]
    fn clearing_needs_a_yes() {
        let mut state = state_with(&[("192.168.1.5", 5)]);
        press(&mut state, KeyCode::Char('C'));
        assert_eq!(press(&mut state, KeyCode::Char('n')), Action::None);
        assert_eq!(state.devices.len(), 1);

        press(&mut state, KeyCode::Char('C'));
        assert_eq!(press(&mut state, KeyCode::Char('y')), Action::Clear);
        assert!(state.devices.is_empty());
        assert_eq!(state.mode, Mode::Normal);
    }

    #[test]
    fn letters_go_into_the_filter_while_typing_one() {
        let mut state = two_devices();
        press(&mut state, KeyCode::Char('/'));
        type_text(&mut state, "1.9q");
        assert_eq!(state.filter, "1.9q");
        assert!(state.selected_device().is_none());

        press(&mut state, KeyCode::Backspace);
        assert_eq!(state.selected_device().unwrap().ip.octets()[3], 9);

        press(&mut state, KeyCode::Enter);
        assert_eq!(state.visible_devices().len(), 1);
        press(&mut state, KeyCode::Esc);
        assert_eq!(state.visible_devices().len(), 2);
    }

    #[test]
    fn clearing_a_filter_without_matches_selects_a_device_again() {
        let mut state = state_with(&[("192.168.1.5", 5)]);
        press(&mut state, KeyCode::Char('/'));
        type_text(&mut state, "nothing");
        press(&mut state, KeyCode::Enter);
        assert!(state.selected_device().is_none());
        press(&mut state, KeyCode::Esc);
        assert!(state.selected_device().is_some());
    }

    #[test]
    fn naming_a_device() {
        let mut state = two_devices();
        press(&mut state, KeyCode::Char('n'));
        type_text(&mut state, "TV of Q");
        assert_eq!(press(&mut state, KeyCode::Enter), Action::Save);
        assert_eq!(state.selected_device().unwrap().name(), Some("TV of Q"));

        // Esc leaves it alone; an empty name removes it.
        press(&mut state, KeyCode::Char('n'));
        type_text(&mut state, "uiet");
        assert_eq!(press(&mut state, KeyCode::Esc), Action::None);
        assert_eq!(state.selected_device().unwrap().name(), Some("TV of Q"));
        press(&mut state, KeyCode::Char('n'));
        press(&mut state, KeyCode::Backspace);
        assert_eq!(state.name_input, "TV of ");
        press_ctrl(&mut state, 'u');
        press(&mut state, KeyCode::Enter);
        assert_eq!(state.selected_device().unwrap().name(), None);
    }

    #[test]
    fn the_name_goes_to_the_device_it_was_typed_for() {
        let mut state = two_devices();
        let mac = state.selected_device().unwrap().mac;
        press(&mut state, KeyCode::Char('n'));
        type_text(&mut state, "Office");
        // Meanwhile the selection moves on, as it does when a device stops
        // matching the filter.
        state.move_selection(1);
        press(&mut state, KeyCode::Enter);
        assert_eq!(state.devices[&mac].name(), Some("Office"));
        assert_eq!(state.selected_device().unwrap().name(), None);
    }

    #[test]
    fn ctrl_combinations_do_not_type_letters() {
        let mut state = two_devices();
        press(&mut state, KeyCode::Char('/'));
        type_text(&mut state, "nothing has this name");
        press_ctrl(&mut state, 'r');
        assert_eq!(state.filter, "nothing has this name");
        assert!(state.selected_device().is_none());
        press_ctrl(&mut state, 'u');
        assert_eq!(state.filter, "");
        assert!(state.selected_device().is_some());
    }

    #[test]
    fn moving_far_stops_at_the_ends() {
        let mut state = two_devices();
        for (key, row) in [
            (KeyCode::Char('G'), 1),
            (KeyCode::Char('g'), 0),
            (KeyCode::PageDown, 1),
            (KeyCode::PageUp, 0),
        ] {
            press(&mut state, key);
            assert_eq!(state.selected_index(), Some(row), "{key:?}");
        }
    }

    #[test]
    fn log_scrolls_and_other_keys_close_it() {
        let mut state = two_devices();
        press(&mut state, KeyCode::Char('l'));
        press(&mut state, KeyCode::Char('k'));
        press(&mut state, KeyCode::PageUp);
        assert_eq!(state.mode, Mode::Log { scrolled: 11 });
        press(&mut state, KeyCode::Char('G'));
        assert_eq!(state.mode, Mode::Log { scrolled: 0 });
        assert_eq!(press(&mut state, KeyCode::Char('q')), Action::None);
        assert_eq!(state.mode, Mode::Normal);
    }

    #[test]
    fn enter_requests_a_port_scan() {
        let mut state = state_with(&[("192.168.1.5", 5)]);
        press(&mut state, KeyCode::Enter);
        assert_eq!(
            state.selected_device().unwrap().port_scan,
            PortScan::Requested
        );
    }

    #[test]
    fn ctrl_c_quits_from_every_mode() {
        for mode in [
            Mode::Normal,
            Mode::Filter,
            Mode::Rename([0; 6]),
            Mode::ConfirmClear,
            Mode::Help,
            Mode::Log { scrolled: 3 },
        ] {
            let mut state = state_with(&[]);
            state.mode = mode;
            assert_eq!(press_ctrl(&mut state, 'c'), Action::Quit);
        }
    }
}
