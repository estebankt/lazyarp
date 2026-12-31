use super::text::wrap;
use crate::app::AppState;
use crate::device::{Device, DeviceStatus, DeviceType, PortScan};
use crate::network::port_scanner::port_service;
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

const LABEL_WIDTH: usize = 11;

pub fn render_device_details(f: &mut Frame, state: &AppState, area: Rect) {
    let block = Block::default()
        .title(" Device Details ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));
    let inner = block.inner(area);

    let Some(device) = state.selected_device() else {
        let paragraph = Paragraph::new("No device selected.\n\nUse j/k to navigate the list.")
            .block(block)
            .style(Style::default().fg(Color::DarkGray));
        f.render_widget(paragraph, area);
        return;
    };

    let mut lines = describe(device, usize::from(inner.width));
    lines.push(Line::default());
    lines.push(
        Line::from(" j/k=move  y=copy IP  /=filter  r=rescan  Enter=ports  C=clear  q=quit")
            .dark_gray()
            .dim(),
    );
    f.render_widget(Paragraph::new(lines).block(block), area);
}

/// Everything we know about a device, for a pane of the given width.
fn describe(device: &Device, width: usize) -> Vec<Line<'static>> {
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
    let plain = Style::default().fg(Color::White);
    let quiet = Style::default().fg(Color::Gray);

    row(
        "Name",
        device.name().unwrap_or("—"),
        plain.add_modifier(Modifier::BOLD),
    );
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
    if let Some(model) = &device.model {
        row("Model", model, plain);
    }

    let verdict = device.verdict();
    let type_color = match verdict.kind {
        DeviceType::Unknown => Color::DarkGray,
        _ => Color::Yellow,
    };
    row("Type", &verdict.label(), Style::default().fg(type_color));
    if !verdict.reasons.is_empty() {
        row("Why", &verdict.reasons.join(", "), quiet);
    }
    if let Some(os) = device.os() {
        row("System", os, plain);
    }

    let last_seen = device.last_seen.format("%H:%M:%S UTC");
    match device.status {
        DeviceStatus::Active => row("Status", "● Active", Style::default().fg(Color::Green)),
        DeviceStatus::Inactive => row("Status", "○ Inactive", Style::default().fg(Color::Red)),
    }
    row("Last seen", &last_seen.to_string(), plain);
    if !device.services.is_empty() {
        let services: Vec<&str> = device.services.iter().map(|s| short_service(s)).collect();
        row("Services", &services.join(", "), quiet);
    }
    if let Some(banner) = &device.http_banner {
        row("Web server", banner, quiet);
    }

    lines.push(Line::default());
    lines.extend(describe_ports(device));
    lines
}

fn describe_ports(device: &Device) -> Vec<Line<'static>> {
    let mut header = vec![Span::raw(" "), Span::raw("Open ports").underlined()];
    if device.port_scan != PortScan::Idle {
        header.push(Span::raw("  scanning…").yellow().dim());
    }
    let mut lines = vec![Line::from(header)];
    match device.open_ports.as_deref() {
        None if device.port_scan == PortScan::Idle => {
            lines.push(Line::from(" Not scanned yet (Enter to scan)").dark_gray());
        }
        None => {}
        Some([]) => lines.push(Line::from(" None found").dark_gray()),
        Some(ports) => lines.extend(ports.iter().map(|port| {
            Line::from(vec![
                Span::raw(format!(" {port:>5}")).green().bold(),
                Span::raw(format!("  {}", port_service(*port))).white(),
            ])
        })),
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
        let lines = text(&describe(&device, 60)).join("\n");
        for expected in [
            " Name       Office Printer",
            " Model      ACME 400",
            " Type       Printer",
            " Why        called \"Office Printer\", announces printing",
            "            (IPP), port 9100 open",
            " Services   ipp",
            "  9100  Raw printing",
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
        for line in text(&describe(&device, 38)) {
            assert!(cells(&line) <= 38, "{line:?}");
        }
    }
}
