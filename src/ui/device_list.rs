use super::text::{cells, fit};
use crate::app::{AppState, Mode};
use crate::device::{Device, DeviceStatus};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState},
    Frame,
};

const HIGHLIGHT: &str = "> ";

pub fn render_device_list(f: &mut Frame, state: &AppState, area: Rect) {
    let devices = state.visible_devices();

    let title = if state.mode == Mode::Filter {
        format!(" Devices [/{}] ", state.filter)
    } else if state.filter.is_empty() {
        format!(" Devices ({}) ", devices.len())
    } else {
        format!(" Devices [{}/{}] ", devices.len(), state.filter)
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));

    let width = usize::from(block.inner(area).width).saturating_sub(cells(HIGHLIGHT));
    let ip_width = devices.iter().map(|d| d.ip.to_string().len()).max();
    let items = devices
        .iter()
        .map(|d| ListItem::new(describe(d, ip_width.unwrap_or(0), width)));

    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(HIGHLIGHT);

    let mut list_state = ListState::default().with_selected(state.selected_index());
    f.render_stateful_widget(list, area, &mut list_state);
}

/// One row: status, type, address, and the best name we have.
fn describe(device: &Device, ip_width: usize, width: usize) -> Line<'static> {
    let bullet = match device.status {
        DeviceStatus::Active => "●".green(),
        DeviceStatus::Inactive => "○".dark_gray(),
    };
    let tag = format!(" {} ", device.verdict().kind.tag());
    let ip = format!("{:<ip_width$} ", device.ip.to_string());

    let marker = match (device.is_gateway, device.is_this_machine) {
        (true, _) => " (gateway)",
        (_, true) => " (you)",
        _ => "",
    };
    let used = cells(&bullet.content) + cells(&tag) + cells(&ip) + cells(marker);
    let room = width.saturating_sub(used);
    let name = match device.title() {
        Some(name) => Span::raw(fit(name, room)).white(),
        None => Span::raw(fit(device.vendor_label(), room)).dark_gray(),
    };
    Line::from(vec![
        bullet,
        Span::raw(tag),
        Span::raw(ip).white().bold(),
        name,
        Span::raw(marker).cyan(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{Finding, Name};

    #[test]
    fn rows_fit_and_keep_the_marker() {
        let mut device = Device::example();
        device.mark_gateway();
        device.learn(Finding {
            hostname: Some(Name::new("a-router-with-a-long-name", 40)),
            ..Finding::default()
        });
        let row = describe(&device, 13, 38);
        assert_eq!(row.width(), 38);
        assert!(row.to_string().ends_with(" a-router… (gateway)"), "{row}");
    }

    #[test]
    fn devices_without_a_name_show_the_vendor() {
        let row = describe(&Device::example(), 11, 50).to_string();
        assert_eq!(row, "● ❓ 192.168.1.9 Unknown vendor");
    }
}
