use super::local_time;
use super::text::wrap;
use crate::app::AppState;
use crate::device::{Device, DeviceStatus, DeviceType, PortScan};
use crate::network::port_scanner::port_service;
use ratatui::{
    layout::Rect,
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

const LABEL_WIDTH: usize = 11;

/// How many reasons to show for a type.
const MAX_REASONS: usize = 4;

pub fn render_device_details(f: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::new()
        .title(" Details ")
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::Blue));
    let inner = block.inner(area);

    let mut lines = match state.selected_device() {
        Some(device) => describe(device, state.is_new(device), usize::from(inner.width)),
        None => vec![Line::from(" No device selected").dark_gray()],
    };
    let height = usize::from(inner.height);
    if lines.len() > height && height > 0 {
        lines.truncate(height - 1);
        lines.push(Line::from(" …").dark_gray());
    }
    f.render_widget(Paragraph::new(lines).block(block), area);
}

/// Everything we know about a device, the most important things first, for a
/// pane of the given width.
fn describe(device: &Device, is_new: bool, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut row = |label: &str, value: &str, style: Style| {
        let value_width = width.saturating_sub(LABEL_WIDTH + 2);
        for (i, part) in wrap(value, value_width).into_iter().enumerate() {
            let label = if i == 0 { label } else { "" };
            lines.push(Line::from(vec![
                Span::raw(format!(" {label:<LABEL_WIDTH$}")).gray(),
                Span::styled(part, style),
            ]));
        }
    };
    let plain = Style::new().white();
    let quiet = Style::new().gray();

    row("Name", device.name().unwrap_or("—"), plain.bold());

    let verdict = device.verdict();
    let type_style = match verdict.kind {
        DeviceType::Unknown => Style::new().dark_gray(),
        _ => Style::new().yellow(),
    };
    row("Type", &verdict.label(), type_style);
    if !verdict.reasons.is_empty() {
        let shown = verdict.reasons.len().min(MAX_REASONS);
        let mut reasons = verdict.reasons[..shown].join(", ");
        if verdict.reasons.len() > shown {
            reasons += &format!(", and {} more", verdict.reasons.len() - shown);
        }
        row("Why", &reasons, quiet);
    }
    if let Some(os) = device.os() {
        row("System", os, plain);
    }
    if let Some(model) = &device.model {
        row("Model", model, plain);
    }

    let role = match (device.is_gateway, device.is_this_machine) {
        (true, _) => " (gateway)",
        (_, true) => " (this machine)",
        _ => "",
    };
    row("IP", &format!("{}{role}", device.ip), plain);
    let other_ips: Vec<String> = device
        .seen_ips
        .iter()
        .filter(|ip| **ip != device.ip)
        .map(|ip| ip.to_string())
        .collect();
    if !other_ips.is_empty() {
        row("Also at", &other_ips.join(", "), plain);
    }
    row("MAC", &device.mac_str, plain);
    row("Vendor", device.vendor_label(), plain);
    if let Some(hostname) = device.hostname() {
        row("Hostname", hostname, plain);
    }

    let last_seen = local_time(device.last_seen);
    match device.status {
        DeviceStatus::Active => row("Online", &last_seen, Style::new().green()),
        DeviceStatus::Inactive => row("Last seen", &last_seen, Style::new().red()),
    }
    let first_seen = local_time(device.first_seen);
    match is_new {
        true => row(
            "First seen",
            &format!("{first_seen} NEW"),
            Style::new().magenta(),
        ),
        false => row("First seen", &first_seen, quiet),
    }

    let ports = match device.open_ports.as_deref() {
        None => "not scanned (press Enter)".to_string(),
        Some([]) => "none found".to_string(),
        Some(ports) => {
            let describe = |port: &u16| format!("{port} {}", port_service(*port));
            ports.iter().map(describe).collect::<Vec<_>>().join(", ")
        }
    };
    match (device.port_scan, &device.open_ports) {
        (PortScan::Requested | PortScan::Running, _) => {
            row("Open ports", "scanning…", Style::new().yellow());
        }
        (_, Some(_)) => row("Open ports", &ports, plain),
        (_, None) => row("Open ports", &ports, Style::new().dark_gray()),
    }
    if let Some(banner) = &device.http_banner {
        row("Web server", banner, quiet);
    }
    if !device.services.is_empty() {
        let services: Vec<&str> = device.services.keys().map(|s| short_service(s)).collect();
        row("Services", &services.join(", "), quiet);
    }
    lines
}

/// "ipp" for "_ipp._tcp".
fn short_service(service: &str) -> &str {
    let name = service.split('.').next().unwrap_or(service);
    name.trim_start_matches('_')
}

#[cfg(test)]
mod tests {
    use super::super::text::cells;
    use super::*;
    use crate::device::{Finding, Name};
    use crate::identify;

    fn text(lines: &[Line]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn shows_the_name_the_type_and_why() {
        let mut device = Device::example();
        device.learn(identify::from_service(
            "_ipp._tcp",
            Some("Office Printer"),
            &[("ty".to_string(), "ACME 400".to_string())],
        ));
        device.finish_port_scan(vec![80, 9100], None);
        let lines = text(&describe(&device, false, 60)).join("\n");
        for expected in [
            " Name       Office Printer",
            " Type       Printer",
            " Why        called \"Office Printer\", announces printing",
            "            (IPP), port 9100 open",
            " Model      ACME 400",
            " Open ports 80 HTTP, 9100 Raw printing",
            " Services   ipp",
        ] {
            assert!(lines.contains(expected), "no {expected:?} in\n{lines}");
        }
    }

    #[test]
    fn never_wider_than_the_pane() {
        let mut device = Device::example();
        device.learn(Finding {
            friendly_name: Some(Name::new(&"Living Room ".repeat(5), 90)),
            services: ["_googlecast._tcp".to_string(), "_ipp._tcp".to_string()].into(),
            ..Finding::default()
        });
        for line in text(&describe(&device, true, 38)) {
            assert!(cells(&line) <= 38, "{line:?}");
        }
    }
}
