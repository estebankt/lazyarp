//! The status line at the bottom and the full log.

use super::local_time;
use crate::app::{AppState, LogEntry, ScanStatus};
use ratatui::{
    layout::Rect,
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

/// What is going on, and the latest message.
pub fn render_status(f: &mut Frame, state: &AppState, area: Rect) {
    let scan_status = match state.scan_status {
        ScanStatus::Scanning => " SCANNING ".yellow().bold(),
        ScanStatus::Done => " DONE ".green(),
        ScanStatus::Failed => " FAILED ".red(),
        ScanStatus::Idle => " STARTING ".dark_gray(),
    };
    let mut title = vec![
        Span::raw(" lazyarp"),
        scan_status,
        Span::raw(format!("{} ", state.iface.name)).gray(),
    ];
    if state.passive_mode {
        title.push("(passive) ".cyan());
    }
    if !state.port_scans_on {
        title.push("(no port scans) ".cyan());
    }
    let block = Block::new()
        .title(Line::from(title))
        .title_bottom(Line::from(" ? help  / filter  q quit ").right_aligned())
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::DarkGray));
    let message = state.logs.last().map(describe).unwrap_or_default();
    f.render_widget(Paragraph::new(message).block(block), area);
}

/// The log, scrolled up by some lines. Returns how far up it goes.
pub fn render_log(f: &mut Frame, logs: &[LogEntry], area: Rect, scrolled: usize) -> usize {
    let block = Block::new()
        .title(" Log ")
        .title_bottom(Line::from(" j/k scroll  Esc close ").right_aligned())
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::Blue));
    let height = usize::from(block.inner(area).height);
    let max_scroll = logs.len().saturating_sub(height);
    let end = logs.len() - scrolled.min(max_scroll);
    let lines: Vec<Line> = logs[end.saturating_sub(height)..end]
        .iter()
        .map(describe)
        .collect();
    f.render_widget(Paragraph::new(lines).block(block), area);
    max_scroll
}

fn describe(entry: &LogEntry) -> Line<'_> {
    Line::from(vec![
        Span::raw(format!("{} ", local_time(entry.timestamp))).dark_gray(),
        Span::raw(&entry.message).white(),
    ])
}
