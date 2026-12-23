use crate::model::Snapshot;
use crate::ui::theme;
use crate::ui::widgets::{
    fmt_bps, fmt_count, fmt_pps, fmt_speed, render_braille_chart, render_pipeline,
    render_scrollbar, ChartSeries,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState};
use ratatui::Frame;

pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    iface_table_state: &mut TableState,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(10.min(area.height.saturating_sub(14)).max(5)),
            Constraint::Length(7),
            Constraint::Min(9),
        ])
        .split(area);

    render_interfaces_table(f, chunks[0], snap, selected_idx, iface_table_state);

    if let Some(iface) = snap.interfaces.get(selected_idx) {
        render_pipeline(f, chunks[1], iface);

        let bottom = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
            .split(chunks[2]);

        // Plot TX first so RX overlays crisply on top.
        let series = [
            ChartSeries {
                name: "TX",
                data: &iface.rates.tx_bps_history,
                color: theme::TX_COLOR,
            },
            ChartSeries {
                name: "RX",
                data: &iface.rates.rx_bps_history,
                color: theme::RX_COLOR,
            },
        ];
        render_braille_chart(
            f,
            bottom[0],
            format!(
                "RX {} / TX {}  (Peak {}) │",
                fmt_bps(iface.rates.l3_kernel_rx_bps),
                fmt_bps(iface.rates.l3_kernel_tx_bps),
                fmt_bps(iface.rates.peak_l3_kernel_rx_bps.max(iface.rates.peak_tx_bps))
            ),
            &series,
            snap.sample_interval_ms,
            false,
        );
        render_quick_summary(f, bottom[1], snap, iface);
    } else {
        let empty = Paragraph::new("No network interfaces discovered.")
            .block(theme::rounded_block(" Pipeline ", false));
        f.render_widget(empty, chunks[1]);
    }
}

fn render_interfaces_table(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    table_state: &mut TableState,
) {
    let header = Row::new([
        "Interface",
        "State",
        "Speed",
        "RX (All)",
        "RX (Clean)",
        "TX Rate",
        "RX PPS",
        "Drops",
        "Errors",
        "eBPF",
    ])
    .style(theme::header_style())
    .height(1);

    let rows: Vec<Row> = snap
        .interfaces
        .iter()
        .enumerate()
        .map(|(i, iface)| {
            let (state_text, state_style) = if iface.link.operstate == "UP" {
                ("● UP".to_string(), theme::ok_style())
            } else if iface.link.is_up {
                (format!("◐ {}", iface.link.operstate), theme::warn_style())
            } else {
                ("○ DOWN".to_string(), theme::muted_style())
            };
            let drops = iface.link.stats64.rx_dropped + iface.ebpf.drop_count_total;
            let errs = iface.total_errors;
            let ebpf_badge = if iface.ebpf.xdp_attached && iface.ebpf.tc_attached {
                format!("{}+TC", iface.ebpf.xdp_mode)
            } else if iface.ebpf.xdp_attached {
                iface.ebpf.xdp_mode.clone()
            } else if iface.ebpf.tc_attached {
                "TC".to_string()
            } else {
                "-".to_string()
            };

            Row::new(vec![
                Cell::from(iface.link.name.clone()).style(theme::text_style()),
                Cell::from(state_text).style(state_style),
                Cell::from(fmt_speed(iface.ethtool.speed_mbps)),
                Cell::from(fmt_bps(iface.rates.rx_with_errors_bps))
                    .style(Style::default().fg(theme::WARN_COLOR)),
                Cell::from(fmt_bps(iface.rates.rx_without_errors_bps))
                    .style(Style::default().fg(theme::RX_COLOR)),
                Cell::from(fmt_bps(iface.rates.l3_kernel_tx_bps))
                    .style(Style::default().fg(theme::TX_COLOR)),
                Cell::from(fmt_pps(iface.rates.l3_kernel_rx_pps)),
                Cell::from(fmt_count(drops)).style(if drops > 0 {
                    theme::warn_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(fmt_count(errs)).style(if errs > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                }),
                Cell::from(ebpf_badge).style(if iface.ebpf.xdp_attached {
                    theme::ok_style()
                } else {
                    theme::muted_style()
                }),
            ])
            .style(theme::zebra_row_style(i))
        })
        .collect();

    let widths = [
        Constraint::Min(14),
        Constraint::Length(10),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
    ];

    if snap.interfaces.is_empty() {
        table_state.select(None);
    } else {
        table_state.select(Some(selected_idx.min(snap.interfaces.len() - 1)));
    }

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(
            format!(" All Interfaces ({})  [↑/↓ select] ", snap.interfaces.len()),
            true,
        ))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, area, table_state);
    render_scrollbar(f, area, snap.interfaces.len(), selected_idx);
}

fn render_quick_summary(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    iface: &crate::model::InterfaceSnapshot,
) {
    let csum_bad = iface.ebpf.xdp.csum_bad_ipv4
        + iface.ebpf.tc.ipv4_bad
        + iface.ebpf.tc.tcp_bad
        + iface.ebpf.tc.udp_bad
        + iface.ebpf.tc.icmp_bad;
    let csum_fixed = iface.ebpf.xdp.csum_repaired_ipv4
        + iface.ebpf.tc.ipv4_repaired
        + iface.ebpf.tc.tcp_repaired
        + iface.ebpf.tc.udp_repaired
        + iface.ebpf.tc.icmp_repaired;
    let util = iface
        .rates
        .link_utilization_pct
        .map(|u| format!("{u:.2}%"))
        .unwrap_or_else(|| "N/A".to_string());
    let ips = if !iface.link.ipv4_addrs.is_empty() {
        iface.link.ipv4_addrs.join(", ")
    } else if !iface.link.ipv6_addrs.is_empty() {
        iface.link.ipv6_addrs.join(", ")
    } else {
        "none".to_string()
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Total Errors (All): ", theme::muted_style()),
            Span::styled(
                fmt_count(snap.errors.grand_total),
                if snap.errors.grand_total > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Selected Iface Err: ", theme::muted_style()),
            Span::styled(
                fmt_count(iface.total_errors),
                if iface.total_errors > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Checksum Bad/Fixed: ", theme::muted_style()),
            Span::styled(
                format!("{csum_bad} / {csum_fixed}"),
                if csum_bad > 0 {
                    theme::warn_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Link Util / Clean:  ", theme::muted_style()),
            Span::styled(util, theme::title_style()),
            Span::styled(" │ ", theme::muted_style()),
            Span::styled(
                format!("{:.1}%", iface.rates.rx_clean_pct),
                if iface.rates.rx_clean_pct < 99.0 {
                    theme::warn_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("RX All/Clean: ", theme::muted_style()),
            Span::styled(
                fmt_bps(iface.rates.rx_with_errors_bps),
                Style::default().fg(theme::WARN_COLOR),
            ),
            Span::styled(" / ", theme::muted_style()),
            Span::styled(
                fmt_bps(iface.rates.rx_without_errors_bps),
                Style::default().fg(theme::RX_COLOR),
            ),
        ]),
    ];

    if iface.ethtool.is_wireless {
        let sig = iface
            .ethtool
            .wifi_signal_dbm
            .map(|d| format!("{d} dBm"))
            .unwrap_or_else(|| "N/A".to_string());
        lines.push(Line::from(vec![
            Span::styled("Wi-Fi Signal / Spd: ", theme::muted_style()),
            Span::styled(sig, theme::ok_style()),
            Span::styled(format!("  {}", fmt_speed(iface.ethtool.speed_mbps)), theme::text_style()),
        ]));
    }

    lines.push(Line::from(vec![
        Span::styled("MAC: ", theme::muted_style()),
        Span::styled(iface.link.mac.clone(), theme::text_style()),
        Span::styled(format!("  MTU {}", iface.link.mtu), theme::muted_style()),
    ]));
    lines.push(Line::from(vec![
        Span::styled("IP:  ", theme::muted_style()),
        Span::styled(ips, theme::text_style()),
    ]));
    lines.push(Line::from(vec![
        Span::styled("Drv: ", theme::muted_style()),
        Span::styled(
            if iface.ethtool.driver.is_empty() {
                "-".to_string()
            } else {
                iface.ethtool.driver.clone()
            },
            theme::text_style(),
        ),
    ]));

    f.render_widget(
        Paragraph::new(lines).block(theme::rounded_block(" Summary ", false)),
        area,
    );
}
