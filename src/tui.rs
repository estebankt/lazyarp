//! Terminal setup, the event loop and the keybindings.

use crate::app::{AppState, Mode, SharedState};
use crate::ui::app_ui::render;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use ratatui::DefaultTerminal;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// What a key press asks for beyond changing the state.
#[derive(Debug, PartialEq)]
enum Action {
    None,
    Quit,
    Rescan,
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
    let mut ticker = tokio::time::interval(Duration::from_millis(16)); // ~60fps

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                terminal.draw(|f| render(f, &shared.lock()))?;
            }
            event = events.next() => {
                // The stream ends when the terminal goes away.
                let Some(event) = event else { return Ok(()) };
                let Event::Key(key) = event? else { continue };
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                match shared.update(|s| handle_key(s, key)) {
                    Action::None => {}
                    Action::Quit => return Ok(()),
                    Action::Rescan => shared.request_rescan(),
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
    if key.modifiers == KeyModifiers::CONTROL && key.code == KeyCode::Char('c') {
        return Action::Quit;
    }
    match state.mode {
        Mode::Normal => return handle_normal_key(state, key.code),
        Mode::Filter => handle_filter_key(state, key.code),
        Mode::ConfirmClear => {
            state.mode = Mode::Normal;
            if matches!(key.code, KeyCode::Char('y' | 'Y')) {
                state.clear_devices();
                state.push_log("Device list cleared");
                return Action::Rescan;
            }
        }
    }
    Action::None
}

fn handle_normal_key(state: &mut AppState, key: KeyCode) -> Action {
    match key {
        KeyCode::Char('q') => return Action::Quit,
        KeyCode::Char('j') | KeyCode::Down => state.select_next(),
        KeyCode::Char('k') | KeyCode::Up => state.select_previous(),
        KeyCode::Enter => state.request_port_scan(),
        KeyCode::Char('/') => {
            state.mode = Mode::Filter;
            state.filter.clear();
        }
        KeyCode::Esc => {
            state.filter.clear();
            state.ensure_selection();
        }
        KeyCode::Char('r') => {
            state.push_log("Manual rescan triggered");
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
    use crate::app::{PortScan, Sighting};
    use chrono::Utc;

    fn state_with_devices(last_octets: &[u8]) -> AppState {
        let mut state = AppState::new("eth0".to_string(), true);
        state.begin_sweep();
        let sightings: Vec<_> = last_octets
            .iter()
            .map(|&n| Sighting {
                ip: Ipv4Addr::new(192, 168, 1, n),
                mac: [0, 0, 0, 0, 0, n],
                at: Utc::now(),
            })
            .collect();
        state.record_sightings(&sightings);
        state.finish_sweep();
        state
    }

    fn press(state: &mut AppState, key: KeyCode) -> Action {
        handle_key(state, KeyEvent::new(key, KeyModifiers::NONE))
    }

    fn type_text(state: &mut AppState, text: &str) {
        for c in text.chars() {
            assert_eq!(press(state, KeyCode::Char(c)), Action::None);
        }
    }

    #[test]
    fn yank_copies_the_selected_device_after_rows_shift() {
        let mut state = state_with_devices(&[5, 9]);
        press(&mut state, KeyCode::Char('j'));
        state.record_sightings(&[Sighting {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            mac: [0, 0, 0, 0, 0, 1],
            at: Utc::now(),
        }]);
        assert_eq!(
            press(&mut state, KeyCode::Char('y')),
            Action::YankIp(Ipv4Addr::new(192, 168, 1, 9))
        );
    }

    #[test]
    fn clearing_needs_a_yes() {
        let mut state = state_with_devices(&[5]);
        press(&mut state, KeyCode::Char('C'));
        assert_eq!(press(&mut state, KeyCode::Char('n')), Action::None);
        assert_eq!(state.devices.len(), 1);

        press(&mut state, KeyCode::Char('C'));
        assert_eq!(press(&mut state, KeyCode::Char('y')), Action::Rescan);
        assert!(state.devices.is_empty());
        assert_eq!(state.mode, Mode::Normal);
    }

    #[test]
    fn letters_go_into_the_filter_while_typing_one() {
        let mut state = state_with_devices(&[5, 9]);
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
        let mut state = state_with_devices(&[5]);
        press(&mut state, KeyCode::Char('/'));
        type_text(&mut state, "nothing");
        press(&mut state, KeyCode::Enter);
        assert!(state.selected_device().is_none());
        press(&mut state, KeyCode::Esc);
        assert!(state.selected_device().is_some());
    }

    #[test]
    fn enter_requests_a_port_scan() {
        let mut state = state_with_devices(&[5]);
        press(&mut state, KeyCode::Enter);
        assert_eq!(
            state.selected_device().unwrap().port_scan,
            PortScan::Requested
        );
    }

    #[test]
    fn ctrl_c_quits_from_every_mode() {
        for mode in [Mode::Normal, Mode::Filter, Mode::ConfirmClear] {
            let mut state = state_with_devices(&[]);
            state.mode = mode;
            let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
            assert_eq!(handle_key(&mut state, ctrl_c), Action::Quit);
        }
    }
}
