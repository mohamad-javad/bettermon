use crate::model::Snapshot;
use crate::ui::theme;
use crate::ui::widgets::{
    fmt_bps, fmt_bytes, fmt_inline_bar, fmt_pct, fmt_speed, render_braille_chart,
    render_scrollbar, soft_bar_color, ChartSeries,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Gauge, Paragraph, Row, Table, TableState};
use ratatui::Frame;

pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    table_state: &mut TableState,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(11),
            Constraint::Min(9),
            Constraint::Length(8.min(area.height.saturating_sub(20)).max(5)),
        ])
        .split(area);

    if let Some(iface) = snap.interfaces.get(selected_idx) {
        let top = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
            .split(chunks[0]);

        render_comparison_card(f, top[0], iface);
        render_utilization_card(f, top[1], iface);

        // Plot lowest curve first so highest curve (L1 Wire RX) always stays visible on top.
        let series = [
            ChartSeries {
                name: "L4 Goodput",
                data: &iface.rates.goodput_bps_history,
                color: theme::ACCENT_SECONDARY,
            },
            ChartSeries {
                name: "L3 Kernel RX",
                data: &iface.rates.rx_bps_history,
                color: theme::TX_COLOR,
            },
            ChartSeries {
                name: "L1 Wire RX",
                data: &iface.rates.wire_bps_history,
                color: theme::RX_COLOR,
            },
        ];
        render_braille_chart(
            f,
            chunks[1],
            format!("Layer Bandwidth History — {} │", iface.link.name),
            &series,
            snap.sample_interval_ms,
            true,
        );
    }

    render_all_iface_rates_table(f, chunks[2], snap, selected_idx, table_state);
}

fn render_comparison_card(f: &mut Frame, area: Rect, iface: &crate::model::InterfaceSnapshot) {
    let block = theme::rounded_block(
        format!(" Pre-NIC vs Post-NIC Rates — {} (3s smooth) ", iface.link.name),
        false,
    );
    let inner = block.inner(area);
    f.render_widget(block, area);

    let r = &iface.rates;
    let base = r.l1_wire_rx_bps.max(1.0);
    let bar_w = inner.width.saturating_sub(60).clamp(6, 22) as usize;

    let make_row = |label: &str,
                    live: f64,
                    avg30: f64,
                    peak: f64,
                    session: u64,
                    col: Color|
     -> Line<'static> {
        let ratio = if r.l1_wire_rx_bps > 0.0 {
            (live / base).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let (filled, empty) = fmt_inline_bar(ratio, bar_w);
        Line::from(vec![
            Span::styled(
                format!("{label:<13}"),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("{:>11} ", fmt_bps(live)), theme::text_style()),
            Span::styled(format!("{:>11} ", fmt_bps(avg30)), theme::muted_style()),
            Span::styled(format!("{:>11} ", fmt_bps(peak)), theme::muted_style()),
            Span::styled(format!("{:>10} ", fmt_bytes(session)), theme::muted_style()),
            Span::styled(filled, Style::default().fg(soft_bar_color(col))),
            Span::styled(empty, Style::default().fg(Color::Rgb(50, 62, 80))),
        ])
    };

    let sep_w = inner.width as usize;
    let lines = vec![
        Line::from(Span::styled(
            format!(
                "{:<13}{:>11} {:>11} {:>11} {:>10}  {}",
                "Layer", "Live (3s)", "Avg (30s)", "Peak", "Session", "Meter"
            ),
            theme::header_style(),
        )),
        make_row(
            "L1 Wire/PHY",
            r.l1_wire_rx_bps,
            r.avg30_l1_wire_rx_bps,
            r.peak_l1_wire_rx_bps,
            r.session_l1_wire_bytes,
            theme::RX_COLOR,
        ),
        make_row(
            "L2 XDP Entry",
            r.l2_xdp_rx_bps,
            r.avg30_l2_xdp_rx_bps,
            r.peak_l2_xdp_rx_bps,
            r.session_l2_xdp_bytes,
            theme::ACCENT,
        ),
        make_row(
            "L3 Kernel RX",
            r.l3_kernel_rx_bps,
            r.avg30_l3_kernel_rx_bps,
            r.peak_l3_kernel_rx_bps,
            r.session_l3_kernel_rx_bytes,
            theme::TX_COLOR,
        ),
        make_row(
            "L4 Goodput",
            r.l4_goodput_rx_bps,
            r.avg30_l4_goodput_rx_bps,
            r.peak_l4_goodput_rx_bps,
            r.session_l4_goodput_bytes,
            theme::ACCENT_SECONDARY,
        ),
        Line::from(Span::styled("─".repeat(sep_w), theme::border_style())),
        Line::from(vec![
            Span::styled("RX w/Err: ", theme::muted_style()),
            Span::styled(
                fmt_bps(r.rx_with_errors_bps),
                Style::default().fg(theme::WARN_COLOR),
            ),
            Span::styled("  │ Clean: ", theme::muted_style()),
            Span::styled(
                fmt_bps(r.rx_without_errors_bps),
                Style::default().fg(theme::RX_COLOR),
            ),
            Span::styled(
                format!(" ({})  │ Err: ", fmt_pct(r.rx_clean_pct)),
                theme::muted_style(),
            ),
            Span::styled(
                fmt_bps(r.rx_error_bps),
                if r.rx_error_bps > 0.0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Source: ", theme::muted_style()),
            Span::styled(r.l1_source.clone(), theme::title_style()),
            Span::styled("   Overhead: ", theme::muted_style()),
            Span::styled(
                format!(
                    "{} ({})",
                    fmt_bps(r.framing_overhead_bps),
                    fmt_pct(r.framing_overhead_pct)
                ),
                theme::warn_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Gap Wire→NIC: ", theme::muted_style()),
            Span::styled(
                fmt_bps(r.wire_to_nic_gap_bps),
                if r.wire_to_nic_gap_bps > 1_000.0 {
                    theme::warn_style()
                } else {
                    theme::ok_style()
                },
            ),
            Span::styled("   Gap NIC→RAM: ", theme::muted_style()),
            Span::styled(
                fmt_bps(r.nic_to_kernel_gap_bps),
                if r.nic_to_kernel_gap_bps > 1_000.0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
    ];

    f.render_widget(Paragraph::new(lines), inner);
}

fn render_utilization_card(f: &mut Frame, area: Rect, iface: &crate::model::InterfaceSnapshot) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let pct = iface
        .rates
        .link_utilization_pct
        .unwrap_or(0.0)
        .clamp(0.0, 100.0);
    let color = if pct >= 85.0 {
        theme::ERR_COLOR
    } else if pct >= 60.0 {
        theme::WARN_COLOR
    } else {
        theme::RX_COLOR
    };

    let gauge_label = if let Some(u) = iface.rates.link_utilization_pct {
        format!("{u:.2}% of {}", fmt_speed(iface.ethtool.speed_mbps))
    } else {
        "Link speed unknown".to_string()
    };

    let gauge = Gauge::default()
        .block(theme::rounded_block(" Wire Line Utilization ", false))
        .gauge_style(
            Style::default()
                .fg(soft_bar_color(color))
                .bg(Color::Rgb(20, 28, 40)),
        )
        .percent(pct.round() as u16)
        .label(gauge_label);
    f.render_widget(gauge, split[0]);

    let cap = iface
        .rates
        .link_capacity_bps
        .map(fmt_bps)
        .unwrap_or_else(|| "Unknown".to_string());
    let mut note = vec![
        Line::from(vec![
            Span::styled("Capacity: ", theme::muted_style()),
            Span::styled(cap, theme::text_style()),
            if let Some(sig) = iface.ethtool.wifi_signal_dbm {
                Span::styled(format!("  Sig: {sig} dBm"), theme::ok_style())
            } else {
                Span::raw("")
            },
        ]),
        Line::from(vec![
            Span::styled("TX (3s):  ", theme::muted_style()),
            Span::styled(
                fmt_bps(iface.rates.l3_kernel_tx_bps),
                Style::default().fg(theme::TX_COLOR),
            ),
            Span::styled(
                format!("  Avg: {}", fmt_bps(iface.rates.avg30_tx_bps)),
                theme::muted_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("TX Total: ", theme::muted_style()),
            Span::styled(fmt_bytes(iface.rates.session_tx_bytes), theme::text_style()),
        ]),
        Line::from(Span::styled(
            if iface.ethtool.is_wireless {
                "802.11 Wi-Fi PHY (+36B framing)"
            } else {
                "802.3: +8B Pre +4B FCS +12B IFG"
            },
            theme::muted_style(),
        )),
    ];
    if !iface.ethtool.is_wireless {
        note.truncate(4);
    }
    f.render_widget(
        Paragraph::new(note).block(theme::rounded_block(" Link Info ", false)),
        split[1],
    );
}

fn render_all_iface_rates_table(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    table_state: &mut TableState,
) {
    let header = Row::new([
        "Interface",
        "Speed",
        "RX (w/Err)",
        "RX (Clean)",
        "Clean%",
        "L1 Wire",
        "L3 Kernel",
        "Ovh%",
        "Util%",
        "Source",
    ])
    .style(theme::header_style())
    .height(1);

    let rows: Vec<Row> = snap
        .interfaces
        .iter()
        .enumerate()
        .map(|(idx, i)| {
            let util = i
                .rates
                .link_utilization_pct
                .map(|u| format!("{u:.1}%"))
                .unwrap_or_else(|| "-".to_string());
            let clean_style = if i.rates.rx_clean_pct < 99.0 {
                theme::warn_style()
            } else {
                theme::ok_style()
            };
            Row::new(vec![
                Cell::from(i.link.name.clone()).style(theme::text_style()),
                Cell::from(fmt_speed(i.ethtool.speed_mbps)),
                Cell::from(fmt_bps(i.rates.rx_with_errors_bps))
                    .style(Style::default().fg(theme::WARN_COLOR)),
                Cell::from(fmt_bps(i.rates.rx_without_errors_bps))
                    .style(Style::default().fg(theme::RX_COLOR)),
                Cell::from(fmt_pct(i.rates.rx_clean_pct)).style(clean_style),
                Cell::from(fmt_bps(i.rates.l1_wire_rx_bps)),
                Cell::from(fmt_bps(i.rates.l3_kernel_rx_bps))
                    .style(Style::default().fg(theme::TX_COLOR)),
                Cell::from(fmt_pct(i.rates.framing_overhead_pct)),
                Cell::from(util),
                Cell::from(i.rates.l1_source.clone()).style(theme::muted_style()),
            ])
            .style(theme::zebra_row_style(idx))
        })
        .collect();

    let widths = [
        Constraint::Min(14),
        Constraint::Length(6),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(7),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(20),
    ];

    if snap.interfaces.is_empty() {
        table_state.select(None);
    } else {
        table_state.select(Some(selected_idx.min(snap.interfaces.len() - 1)));
    }

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(
            " All Interfaces — Layer Rate Comparison ",
            false,
        ))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, area, table_state);
    render_scrollbar(f, area, snap.interfaces.len(), selected_idx);
}
