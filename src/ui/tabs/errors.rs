use crate::model::{ErrorEntry, Protocol, Snapshot};
use crate::ui::theme;
use crate::ui::widgets::{
    fmt_bytes_mode, fmt_count_mode, fmt_pct, fmt_rate_mode, level_style, protocol_style,
    render_kpi_card, render_scrollbar, DisplayPrefs,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

fn fmt_elapsed(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    table_state: &mut TableState,
    non_zero_only: bool,
    selected_iface_only: bool,
    display: DisplayPrefs,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(3),
            Constraint::Min(7),
            Constraint::Length(6),
        ])
        .split(area);

    let s = &snap.errors;
    let total_f = s.grand_total.max(1) as f64;
    let share_sub = |n: u64| -> Option<String> {
        if s.grand_total > 0 && n > 0 {
            Some(fmt_pct((n as f64 / total_f) * 100.0))
        } else {
            None
        }
    };

    // Row 1: 6 rounded KPI cards with count + share % / total rate
    let kpis = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(19),
            Constraint::Percentage(16),
            Constraint::Percentage(16),
            Constraint::Percentage(16),
            Constraint::Percentage(17),
            Constraint::Percentage(16),
        ])
        .split(chunks[0]);

    render_kpi_card(
        f,
        kpis[0],
        if s.reset_active {
            "TOTAL (RESET)"
        } else {
            "GRAND TOTAL"
        },
        fmt_count_mode(s.grand_total, display.number_format),
        Some(fmt_rate_mode(s.grand_rate_per_sec, display.number_format)),
        if s.grand_total > 0 {
            theme::err_style()
        } else {
            theme::ok_style()
        },
    );
    render_kpi_card(
        f,
        kpis[1],
        "L1 PHY",
        fmt_count_mode(s.total_physical_phy, display.number_format),
        share_sub(s.total_physical_phy),
        if s.total_physical_phy > 0 {
            theme::err_style()
        } else {
            theme::ok_style()
        },
    );
    render_kpi_card(
        f,
        kpis[2],
        "L1/2 NIC HW",
        fmt_count_mode(s.total_nic_hardware, display.number_format),
        share_sub(s.total_nic_hardware),
        if s.total_nic_hardware > 0 {
            theme::err_style()
        } else {
            theme::ok_style()
        },
    );
    render_kpi_card(
        f,
        kpis[3],
        "L2 RING/XDP",
        fmt_count_mode(s.total_driver_ring_xdp, display.number_format),
        share_sub(s.total_driver_ring_xdp),
        if s.total_driver_ring_xdp > 0 {
            theme::warn_style()
        } else {
            theme::ok_style()
        },
    );
    render_kpi_card(
        f,
        kpis[4],
        "L3 KERNEL RAM",
        fmt_count_mode(s.total_kernel_ram, display.number_format),
        share_sub(s.total_kernel_ram),
        if s.total_kernel_ram > 0 {
            theme::secondary_title_style()
        } else {
            theme::ok_style()
        },
    );
    render_kpi_card(
        f,
        kpis[5],
        "L4 SOCKET",
        fmt_count_mode(s.total_socket_protocol, display.number_format),
        share_sub(s.total_socket_protocol),
        if s.total_socket_protocol > 0 {
            theme::warn_style()
        } else {
            theme::ok_style()
        },
    );

    // Row 2: Protocol breakdown pills
    let protos = [
        Protocol::Physical,
        Protocol::Ethernet,
        Protocol::Ipv4,
        Protocol::Ipv6,
        Protocol::Tcp,
        Protocol::Udp,
        Protocol::Icmp,
        Protocol::Icmpv6,
        Protocol::Arp,
        Protocol::Other,
    ];
    let mut proto_spans: Vec<Span> = Vec::new();
    let mut any_proto = false;
    for p in protos {
        let count = s.per_protocol_totals.get(&p).copied().unwrap_or(0);
        if count > 0 {
            any_proto = true;
            proto_spans.push(Span::styled(
                format!(" {} ", p.label()),
                protocol_style(p).add_modifier(ratatui::style::Modifier::BOLD),
            ));
            proto_spans.push(Span::styled(
                format!("{}  ", fmt_count_mode(count, display.number_format)),
                theme::text_style(),
            ));
        }
    }
    if !any_proto {
        proto_spans.push(Span::styled(" ● No active errors across protocols", theme::ok_style()));
    }
    let proto_title = if s.reset_active {
        format!(
            " Errors by Protocol (Since Reset: {}) ",
            fmt_elapsed(s.reset_elapsed_secs.unwrap_or(0))
        )
    } else {
        " Errors by Protocol ".to_string()
    };
    f.render_widget(
        Paragraph::new(Line::from(proto_spans)).block(theme::rounded_block(proto_title, false)),
        chunks[1],
    );

    // Row 3: Detailed Error Table with short explanation beside every error
    let filter_iface = if selected_iface_only {
        snap.interfaces
            .get(selected_idx)
            .map(|i| i.link.name.as_str())
    } else {
        None
    };

    let filtered: Vec<&ErrorEntry> = s
        .entries
        .iter()
        .filter(|e| {
            (!non_zero_only || e.count > 0) && filter_iface.is_none_or(|name| e.interface == name)
        })
        .collect();

    let header = Row::new([
        "Interface",
        "Level",
        "Proto",
        "Error Type",
        "Count",
        "Rate/s",
        "Share",
        "Explanation",
    ])
    .style(theme::header_style())
    .height(1);

    let rows: Vec<Row> = if filtered.is_empty() {
        vec![Row::new(vec![
            Cell::from("● Clean").style(theme::ok_style()),
            Cell::from(""),
            Cell::from(""),
            Cell::from(if non_zero_only {
                "No non-zero errors (press 'z' to show all)"
            } else {
                "No errors matching filter"
            })
            .style(theme::muted_style()),
            Cell::from("0"),
            Cell::from("0/s"),
            Cell::from("0%"),
            Cell::from(if s.reset_active {
                "All monitored counters are zero since reset (press 'C' to restore cumulative)."
            } else {
                "All monitored counters are currently zero."
            })
            .style(theme::muted_style()),
        ])]
    } else {
        filtered
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let c_style = if e.count > 0 {
                    theme::err_style()
                } else {
                    theme::muted_style()
                };
                let share = if s.grand_total > 0 && e.count > 0 {
                    fmt_pct((e.count as f64 / total_f) * 100.0)
                } else {
                    "0%".to_string()
                };
                Row::new(vec![
                    Cell::from(e.interface.clone()).style(theme::text_style()),
                    Cell::from(e.level.short_label()).style(level_style(e.level)),
                    Cell::from(e.protocol.label()).style(protocol_style(e.protocol)),
                    Cell::from(e.error_type.clone()).style(theme::text_style()),
                    Cell::from(fmt_count_mode(e.count, display.number_format)).style(c_style),
                    Cell::from(fmt_rate_mode(e.rate_per_sec, display.number_format)),
                    Cell::from(share).style(theme::muted_style()),
                    Cell::from(e.description.clone()).style(theme::muted_style()),
                ])
                .style(theme::zebra_row_style(i))
            })
            .collect()
    };

    let widths = [
        Constraint::Length(16),
        Constraint::Length(9),
        Constraint::Length(7),
        Constraint::Length(22),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Min(22),
    ];

    let title = if s.reset_active {
        format!(
            " Detailed Errors ({} rows) │ Filter: {} │ Scope: {} │ Since Reset ({})  [z/f/c/C] ",
            filtered.len(),
            if non_zero_only { "Non-Zero" } else { "All" },
            filter_iface.unwrap_or("All Interfaces"),
            fmt_elapsed(s.reset_elapsed_secs.unwrap_or(0)),
        )
    } else {
        format!(
            " Detailed Errors ({} rows) │ Filter: {} │ Scope: {} │ Cumulative  [z/f/c] ",
            filtered.len(),
            if non_zero_only { "Non-Zero" } else { "All" },
            filter_iface.unwrap_or("All Interfaces"),
        )
    };

    if filtered.is_empty() {
        table_state.select(None);
        *table_state.offset_mut() = 0;
    } else {
        let clamped = table_state
            .selected()
            .unwrap_or(0)
            .min(filtered.len() - 1);
        table_state.select(Some(clamped));
    }

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(title, true))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, chunks[2], table_state);
    render_scrollbar(
        f,
        chunks[2],
        filtered.len(),
        table_state.selected().unwrap_or(0),
    );

    // Row 4: Selected Error Inspector with full meaning + actionable diagnostic hint
    let selected_entry = table_state
        .selected()
        .and_then(|idx| filtered.get(idx).copied());

    let inspector_lines = if let Some(e) = selected_entry {
        let share = if s.grand_total > 0 {
            (e.count as f64 / total_f) * 100.0
        } else {
            0.0
        };
        vec![
            Line::from(vec![
                Span::styled("Error: ", theme::muted_style()),
                Span::styled(e.error_type.clone(), theme::err_style()),
                Span::styled("   Level: ", theme::muted_style()),
                Span::styled(e.level.label(), level_style(e.level)),
                Span::styled("   Proto: ", theme::muted_style()),
                Span::styled(e.protocol.label(), protocol_style(e.protocol)),
                Span::styled("   Iface: ", theme::muted_style()),
                Span::styled(e.interface.clone(), theme::text_style()),
                Span::styled(format!("   [{}]", e.source), theme::muted_style()),
            ]),
            Line::from(vec![
                Span::styled("Count: ", theme::muted_style()),
                Span::styled(
                    fmt_count_mode(e.count, display.number_format),
                    theme::text_style(),
                ),
                Span::styled("   Share: ", theme::muted_style()),
                Span::styled(fmt_pct(share), theme::title_style()),
                Span::styled("   Rate: ", theme::muted_style()),
                Span::styled(
                    fmt_rate_mode(e.rate_per_sec, display.number_format),
                    theme::text_style(),
                ),
                Span::styled("   Bytes Lost: ", theme::muted_style()),
                Span::styled(
                    fmt_bytes_mode(e.bytes, display.number_format),
                    theme::text_style(),
                ),
            ]),
            Line::from(vec![
                Span::styled("Meaning: ", theme::title_style()),
                Span::styled(e.description.clone(), theme::text_style()),
            ]),
            Line::from(vec![
                Span::styled("Hint:    ", theme::warn_style()),
                Span::styled(e.hint.clone(), theme::warn_style()),
            ]),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                "No error row selected.",
                theme::muted_style(),
            )),
            Line::from(Span::styled(
                "Press 'z' (zero-value), 'f' (iface scope), 'c' (reset counters), or 'C' (restore cumulative).",
                theme::muted_style(),
            )),
        ]
    };

    f.render_widget(
        Paragraph::new(inspector_lines)
            .wrap(Wrap { trim: true })
            .block(theme::rounded_block(" Selected Error Inspector ", false)),
        chunks[3],
    );
}
