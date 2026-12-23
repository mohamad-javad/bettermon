use crate::model::Snapshot;
use crate::ui::theme;
use crate::ui::widgets::{
    fmt_count_mode, fmt_rate_mode, fmt_speed, render_scrollbar, DisplayPrefs, NumberFormat,
};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    table_state: &mut TableState,
    display: DisplayPrefs,
) {
    let Some(iface) = snap.interfaces.get(selected_idx) else {
        f.render_widget(
            Paragraph::new("No interface selected.")
                .block(theme::rounded_block(" Hardware ", false)),
            area,
        );
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Min(6),
        ])
        .split(area);

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[0]);

    // Left: `ip` link & addresses card
    let l = &iface.link;
    let ip4 = if l.ipv4_addrs.is_empty() {
        "-".to_string()
    } else {
        l.ipv4_addrs.join(", ")
    };
    let ip6 = if l.ipv6_addrs.is_empty() {
        "-".to_string()
    } else {
        l.ipv6_addrs.join(", ")
    };
    let carrier = match l.carrier {
        Some(true) => Span::styled("● YES", theme::ok_style()),
        Some(false) => Span::styled("○ NO", theme::err_style()),
        None => Span::styled("N/A", theme::muted_style()),
    };
    let link_lines = vec![
        Line::from(vec![
            Span::styled("State / Kind:  ", theme::muted_style()),
            Span::styled(format!("{} / {}", l.operstate, l.kind), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Flags:         ", theme::muted_style()),
            Span::styled(l.flag_names.join(","), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("MAC Address:   ", theme::muted_style()),
            Span::styled(l.mac.clone(), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("MTU / TxQLen:  ", theme::muted_style()),
            Span::styled(format!("{} / {}", l.mtu, l.txqueuelen), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Qdisc/Carrier: ", theme::muted_style()),
            Span::styled(format!("{} / ", l.qdisc), theme::text_style()),
            carrier,
            Span::styled(
                format!(" (chg:{})", l.carrier_changes.unwrap_or(0)),
                theme::muted_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("IPv4:          ", theme::muted_style()),
            Span::styled(ip4, theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("IPv6:          ", theme::muted_style()),
            Span::styled(ip6, theme::text_style()),
        ]),
    ];
    f.render_widget(
        Paragraph::new(link_lines).block(theme::rounded_block(
            format!(" Link & Addresses (ip) — {} ", l.name),
            false,
        )),
        top[0],
    );

    // Right: `ethtool` driver / link / rings / channels card
    let e = &iface.ethtool;
    let ring_txt = format!(
        "RX {}/{}  TX {}/{}",
        e.rings.rx.map(|v| v.to_string()).unwrap_or("-".into()),
        e.rings.rx_max.map(|v| v.to_string()).unwrap_or("-".into()),
        e.rings.tx.map(|v| v.to_string()).unwrap_or("-".into()),
        e.rings.tx_max.map(|v| v.to_string()).unwrap_or("-".into()),
    );
    let ch_txt = format!(
        "Comb {}/{}  RX {}  TX {}",
        e.channels.combined.map(|v| v.to_string()).unwrap_or("-".into()),
        e.channels
            .combined_max
            .map(|v| v.to_string())
            .unwrap_or("-".into()),
        e.channels.rx.map(|v| v.to_string()).unwrap_or("-".into()),
        e.channels.tx.map(|v| v.to_string()).unwrap_or("-".into()),
    );
    let sqi = match (e.sqi, e.sqi_max) {
        (Some(s), Some(m)) => format!("{s}/{m}"),
        (Some(s), None) => format!("{s}"),
        _ => "-".to_string(),
    };
    let eth_lines = vec![
        Line::from(vec![
            Span::styled("Driver / Ver:  ", theme::muted_style()),
            Span::styled(
                format!("{} / {}", non_empty(&e.driver), non_empty(&e.driver_version)),
                theme::text_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Firmware:      ", theme::muted_style()),
            Span::styled(non_empty(&e.fw_version), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Bus Info:      ", theme::muted_style()),
            Span::styled(non_empty(&e.bus_info), theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Speed/Duplex:  ", theme::muted_style()),
            Span::styled(
                format!(
                    "{} / {}  AutoNeg:{}",
                    fmt_speed(e.speed_mbps),
                    e.duplex,
                    fmt_opt_bool(e.autoneg)
                ),
                theme::text_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Port / SQI:    ", theme::muted_style()),
            Span::styled(
                if e.is_wireless {
                    let sig = e
                        .wifi_signal_dbm
                        .map(|d| format!("{d} dBm"))
                        .unwrap_or_else(|| "-".into());
                    let rx_r = e.wifi_rx_bitrate_mbps.map(|m| format!("{m}M")).unwrap_or("-".into());
                    let tx_r = e.wifi_tx_bitrate_mbps.map(|m| format!("{m}M")).unwrap_or("-".into());
                    format!("{} │ {} (RX:{rx_r} TX:{tx_r})", e.port, sig)
                } else {
                    format!("{} / {}", e.port, sqi)
                },
                theme::text_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Ring Buffers:  ", theme::muted_style()),
            Span::styled(ring_txt, theme::text_style()),
        ]),
        Line::from(vec![
            Span::styled("Channels:      ", theme::muted_style()),
            Span::styled(ch_txt, theme::text_style()),
        ]),
    ];
    f.render_widget(
        Paragraph::new(eth_lines).block(theme::rounded_block(" NIC & PHY Info (ethtool) ", false)),
        top[1],
    );

    // Middle: Offloads + Standard IEEE 802.3 PHY/MAC/RMON/FEC/Pause stats
    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
        .split(chunks[1]);

    let offload_lines: Vec<Line> = if e.offloads.is_empty() {
        vec![Line::from(Span::styled(
            "No offload info exposed by driver",
            theme::muted_style(),
        ))]
    } else {
        let items: Vec<(&String, &bool)> = e.offloads.iter().collect();
        items
            .chunks(2)
            .map(|pair| {
                let mut spans = Vec::new();
                for (j, &(k, &v)) in pair.iter().enumerate() {
                    if j == 1 {
                        spans.push(Span::raw("  "));
                    }
                    if v {
                        spans.push(Span::styled("✓ ", theme::ok_style()));
                        spans.push(Span::styled(format!("{k:<21}"), theme::text_style()));
                    } else {
                        spans.push(Span::styled("✗ ", theme::muted_style()));
                        spans.push(Span::styled(format!("{k:<21}"), theme::muted_style()));
                    }
                }
                Line::from(spans)
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(offload_lines)
            .wrap(Wrap { trim: false })
            .block(theme::rounded_block(" Offloads & Capture Features ", false)),
        mid[0],
    );

    let st = &e.std_stats;
    let cf = display.number_format;
    let std_lines = vec![
        Line::from(format!(
            "ETH_PHY  sym_err: {:<6} │ PHY rx/tx: {}/{} (err:{}/{})",
            opt_u64(st.eth_phy_symbol_errors, cf),
            opt_u64(st.phydev_rx_pkts, cf),
            opt_u64(st.phydev_tx_pkts, cf),
            opt_u64(st.phydev_rx_errors, cf),
            opt_u64(st.phydev_tx_errors, cf),
        )),
        Line::from(format!(
            "ETH_MAC  fcs: {:<6} │ align: {:<5} │ int:{}/{} │ long: {}",
            opt_u64(st.mac_fcs_errors, cf),
            opt_u64(st.mac_align_errors, cf),
            opt_u64(st.mac_rx_internal_errors, cf),
            opt_u64(st.mac_tx_internal_errors, cf),
            opt_u64(st.mac_frame_too_long, cf),
        )),
        Line::from(format!(
            "RMON     under: {:<4} │ over: {:<4} │ frag: {:<4} │ jab: {}",
            opt_u64(st.rmon_undersize, cf),
            opt_u64(st.rmon_oversize, cf),
            opt_u64(st.rmon_fragments, cf),
            opt_u64(st.rmon_jabbers, cf),
        )),
        Line::from(format!(
            "FEC      corr: {:<5} │ uncorr: {:<4} │ corr_bits: {}",
            opt_u64(st.fec_corrected, cf),
            opt_u64(st.fec_uncorrected, cf),
            opt_u64(st.fec_corrected_bits, cf),
        )),
        Line::from(format!(
            "PAUSE    rx: {:<7} │ tx: {:<6} │ unsup_op: {}",
            opt_u64(st.pause_rx_frames.or(st.ctrl_rx_pause), cf),
            opt_u64(st.pause_tx_frames.or(st.ctrl_tx_pause), cf),
            opt_u64(st.ctrl_rx_unsupported_opcodes, cf),
        )),
    ];
    f.render_widget(
        Paragraph::new(std_lines).block(theme::rounded_block(
            " IEEE 802.3 Standard PHY / MAC / RMON / FEC ",
            false,
        )),
        mid[1],
    );

    // Bottom: Scrollable vendor `ethtool -S` table with persistent TableState
    let header = Row::new(["Vendor Counter (ethtool -S)", "Value", "Rate/s"])
        .style(theme::header_style())
        .height(1);

    let rows: Vec<Row> = if e.vendor_stats.is_empty() {
        vec![Row::new(vec![
            Cell::from("Driver does not expose ethtool -S vendor counters")
                .style(theme::muted_style()),
            Cell::from("-"),
            Cell::from("-"),
        ])]
    } else {
        e.vendor_stats
            .iter()
            .enumerate()
            .map(|(i, (name, val))| {
                let rate = e.vendor_stat_rates.get(name).copied().unwrap_or(0.0);
                let is_err =
                    crate::collectors::ethtool::classify_vendor_stat_error(name).is_some()
                        && *val > 0;
                Row::new(vec![
                    Cell::from(name.clone()).style(theme::text_style()),
                    Cell::from(fmt_count_mode(*val, cf)).style(if is_err {
                        theme::err_style()
                    } else {
                        theme::muted_style()
                    }),
                    Cell::from(fmt_rate_mode(rate, cf)),
                ])
                .style(theme::zebra_row_style(i))
            })
            .collect()
    };

    if e.vendor_stats.is_empty() {
        table_state.select(None);
        *table_state.offset_mut() = 0;
    } else {
        let clamped = table_state
            .selected()
            .unwrap_or(0)
            .min(e.vendor_stats.len() - 1);
        table_state.select(Some(clamped));
    }

    let widths = [
        Constraint::Min(34),
        Constraint::Length(14),
        Constraint::Length(12),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(
            format!(
                " Vendor Hardware Stats ({})  [j/k/PgUp/PgDn scroll] ",
                e.vendor_stats.len()
            ),
            true,
        ))
        .highlight_symbol("▸ ")
        .row_highlight_style(theme::selected_row_style());

    f.render_stateful_widget(table, chunks[2], table_state);
    render_scrollbar(
        f,
        chunks[2],
        e.vendor_stats.len(),
        table_state.selected().unwrap_or(0),
    );
}

fn non_empty(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn opt_u64(v: Option<u64>, cf: NumberFormat) -> String {
    v.map(|n| fmt_count_mode(n, cf))
        .unwrap_or_else(|| "-".to_string())
}

fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "on",
        Some(false) => "off",
        None => "-",
    }
}
