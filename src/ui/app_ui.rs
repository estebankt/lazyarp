//! The layout of the screen, and the popups on top of it.

use super::device_details::render_device_details;
use super::device_list::render_device_list;
use super::log_pane::{render_log, render_status};
use super::text::cells;
use crate::app::{AppState, Mode};
use ratatui::{
    layout::{Constraint, Flex, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

/// Below this width, the details go under the list instead of next to it.
const MIN_WIDTH_FOR_COLUMNS: u16 = 74;

const STATUS_HEIGHT: u16 = 3;

const KEYS: &[(&str, &str)] = &[
    ("j k ↓ ↑", "move"),
    ("g G", "first, last"),
    ("/", "filter by name, type, vendor, IP…"),
    ("Esc", "clear the filter"),
    ("Enter", "scan the device's ports again"),
    ("n", "give the device a name"),
    ("y", "copy its IP address"),
    ("r", "scan the network again"),
    ("p", "port scans of all devices on/off"),
    ("l", "log"),
    ("C", "forget all devices on this network"),
    ("q", "quit"),
];

pub fn render(f: &mut Frame, state: &mut AppState) {
    let [main, status] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(STATUS_HEIGHT)]).areas(f.area());

    if let Mode::Log { scrolled } = &mut state.mode {
        let max = render_log(f, &state.logs, main, *scrolled);
        *scrolled = (*scrolled).min(max);
    } else {
        let [list, details] = if main.width >= MIN_WIDTH_FOR_COLUMNS {
            // Room for an address and a name, but no more than that needs.
            let list_width = (main.width * 2 / 5).clamp(39, 64);
            Layout::horizontal([Constraint::Length(list_width), Constraint::Min(0)]).areas(main)
        } else {
            Layout::vertical([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(main)
        };
        render_device_list(f, state, list);
        render_device_details(f, state, details);
    }
    render_status(f, state, status);

    match state.mode {
        Mode::Help => render_help(f),
        Mode::ConfirmClear => render_popup(
            f,
            " Forget devices ",
            vec![
                Line::from("Forget all devices on this network"),
                Line::from("and scan again? Your names are kept."),
                Line::default(),
                Line::from(vec![
                    "y".green().bold(),
                    Span::raw(" yes   any other key: no"),
                ]),
            ],
        ),
        Mode::Rename(mac) => render_popup(
            f,
            &match state.devices.get(&mac) {
                Some(device) => format!(" Name for {} ", device.ip),
                None => " Name ".to_string(),
            },
            vec![
                Line::from(vec![
                    Span::raw(state.name_input.clone()).white().bold(),
                    Span::raw("▏"),
                ]),
                Line::default(),
                Line::from("Enter save   Esc cancel   Ctrl+U clear").dark_gray(),
            ],
        ),
        Mode::Normal | Mode::Filter | Mode::Log { .. } => {}
    }
}

fn render_help(f: &mut Frame) {
    let mut lines: Vec<Line> = KEYS
        .iter()
        .map(|(key, action)| Line::from(vec![format!("{key:<9}").yellow(), Span::raw(*action)]))
        .collect();
    lines.push(Line::default());
    lines.push(Line::from(vec![
        "●".green(),
        Span::raw(" online   "),
        "○".dark_gray(),
        Span::raw(" seen before, but not now"),
    ]));
    render_popup(f, " Keys ", lines);
}

/// A box in the middle of the screen, as big as its text.
fn render_popup(f: &mut Frame, title: &str, lines: Vec<Line>) {
    let text_width = lines.iter().map(Line::width).max().unwrap_or(0);
    let width = text_width.max(cells(title)) as u16 + 4;
    let height = lines.len() as u16 + 2;
    let [area] = Layout::vertical([Constraint::Length(height)])
        .flex(Flex::Center)
        .areas::<1>(f.area());
    let [area]: [Rect; 1] = Layout::horizontal([Constraint::Length(width)])
        .flex(Flex::Center)
        .areas(area);

    let block = Block::new()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::Yellow))
        .padding(ratatui::widgets::Padding::horizontal(1));
    f.render_widget(Clear, area);
    f.render_widget(Paragraph::new(lines).block(block), area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::state_with;
    use crate::device::{Finding, Name};
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(state: &mut AppState, width: u16, height: u16) -> Vec<String> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| render(f, state)).unwrap();
        let buffer = terminal.backend().buffer();
        let cells: Vec<&str> = buffer.content().iter().map(|c| c.symbol()).collect();
        cells.chunks(width.into()).map(|row| row.concat()).collect()
    }

    fn state() -> AppState {
        let mut state = state_with(&[("192.168.1.1", 1), ("192.168.1.200", 200)]);
        let finding = Finding {
            friendly_name: Some(Name::new("Living Room TV", 90)),
            ..Finding::default()
        };
        state.record_finding("192.168.1.200".parse().unwrap(), finding);
        state
    }

    const MODES: [Mode; 6] = [
        Mode::Normal,
        Mode::Filter,
        Mode::Rename([0; 6]),
        Mode::ConfirmClear,
        Mode::Help,
        Mode::Log { scrolled: 9 },
    ];

    #[test]
    fn everything_important_fits_80_columns() {
        let mut state = state();
        state.move_selection(1);
        let rows = screen(&mut state, 80, 24);
        assert!(
            rows[2].contains("192.168.1.200 Living Room TV"),
            "{rows:#?}"
        );
        let screen = rows.join("\n");
        for text in [
            "Living Room TV ",
            "192.168.1.200",
            "Smart TV",
            "? help",
            "q quit",
        ] {
            assert!(screen.contains(text), "no {text:?} in\n{screen}");
        }
    }

    #[test]
    fn the_status_line_names_the_scan_mode() {
        let mut state = state();
        for (passive_mode, label) in [(false, "(active)"), (true, "(passive)")] {
            state.passive_mode = passive_mode;
            let rows = screen(&mut state, 80, 24);
            assert!(rows.iter().any(|row| row.contains(label)), "{rows:#?}");
        }
    }

    #[test]
    fn help_fits_80_by_24() {
        let mut state = state();
        state.mode = Mode::Help;
        let screen = screen(&mut state, 80, 24).join("\n");
        for (_, action) in KEYS {
            assert!(screen.contains(action), "no {action:?} in\n{screen}");
        }
        assert!(screen.contains("online"));
    }

    #[test]
    fn narrow_terminals_show_the_details_below() {
        let rows = screen(&mut state(), 50, 30);
        let row_of = |text: &str| rows.iter().position(|row| row.contains(text));
        assert!(row_of(" Devices").unwrap() < row_of(" Details").unwrap());
    }

    #[test]
    fn no_size_is_too_small() {
        let mut state = state();
        for mode in MODES {
            for (width, height) in [
                (1, 1),
                (3, 2),
                (10, 4),
                (20, 8),
                (80, 5),
                (500, 3),
                (12, 90),
            ] {
                state.mode = mode;
                screen(&mut state, width, height);
            }
        }
    }

    #[test]
    fn log_cannot_be_scrolled_past_its_beginning() {
        let mut state = state();
        for i in 0..100 {
            state.push_log(format!("message {i}"));
        }
        state.mode = Mode::Log {
            scrolled: usize::MAX,
        };
        let rows = screen(&mut state, 80, 24);
        assert!(rows[1].contains("message 0"), "{rows:#?}");
        // 24 rows, minus the status pane and the borders of the log
        assert_eq!(state.mode, Mode::Log { scrolled: 100 - 19 });

        state.mode = Mode::Log { scrolled: 0 };
        assert!(screen(&mut state, 80, 24)[19].contains("message 99"));
    }
}
