use crate::app::{AppState, Mode};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
    Frame,
};

use super::{
    device_details::render_device_details, device_list::render_device_list,
    log_pane::render_log_pane,
};

pub fn render(f: &mut Frame, state: &AppState) {
    let size = f.area();

    // Outer layout: main area (top) + log pane (bottom, 3 lines)
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(3)])
        .split(size);

    let main_area = outer[0];
    let log_area = outer[1];

    // Inner layout: device list (35%) | device details (65%)
    let inner = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
        .split(main_area);

    let list_area = inner[0];
    let details_area = inner[1];

    render_device_list(f, state, list_area);
    render_device_details(f, state, details_area);
    render_log_pane(f, state, log_area);

    if state.mode == Mode::ConfirmClear {
        render_confirm_clear(f, size);
    }
}

fn render_confirm_clear(f: &mut Frame, area: Rect) {
    let dialog_width = 52u16;
    let dialog_height = 5u16;
    let x = area.x + area.width.saturating_sub(dialog_width) / 2;
    let y = area.y + area.height.saturating_sub(dialog_height) / 2;
    let dialog_area = Rect::new(
        x,
        y,
        dialog_width.min(area.width),
        dialog_height.min(area.height),
    );

    f.render_widget(Clear, dialog_area);

    let lines = vec![
        Line::from(""),
        Line::from(vec![Span::styled(
            "  Clear the device list and scan again?",
            Style::default().fg(Color::White),
        )]),
        Line::from(vec![
            Span::styled("  [", Style::default().fg(Color::DarkGray)),
            Span::styled(
                "y",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("] Yes   [", Style::default().fg(Color::DarkGray)),
            Span::styled(
                "any",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled("] No (default)", Style::default().fg(Color::DarkGray)),
            Span::styled("  ", Style::default()),
        ]),
        Line::from(""),
    ];

    let block = Block::default()
        .title(" Confirm Clear ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

    f.render_widget(Paragraph::new(lines).block(block), dialog_area);
}
