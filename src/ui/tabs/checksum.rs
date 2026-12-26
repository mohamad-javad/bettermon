use crate::model::Snapshot;
use crate::ui::theme;
use crate::ui::widgets::{fmt_count_mode, fmt_pass_pct, DisplayPrefs};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

pub fn render(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    display: DisplayPrefs,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),
            Constraint::Length(11),
            Constraint::Min(6),
        ])
        .split(area);

    // Top banner: eBPF status + Checksum Repair badge
    let eb = &snap.ebpf_status;
    let repair_badge = if eb.repair_checksum_enabled {
        Span::styled("● ON — ACTIVE REPAIR ", theme::warn_style())
    } else {
        Span::styled("● OFF — Monitor Only ", theme::ok_style())
    };
    let status_badge = if eb.active {
        Span::styled("● ACTIVE ", theme::ok_style())
    } else if snap.is_root {
        Span::styled("● LIMITED (eBPF load failed) ", theme::warn_style())
    } else {
        Span::styled("● LIMITED (run with sudo for full eBPF) ", theme::warn_style())
    };
    let banner_lines = vec![
        Line::from(vec![
            Span::styled("eBPF Engine:         ", theme::muted_style()),
            status_badge,
            Span::styled(
                format!(
                    " │ XDP: {}  TC: {}  BTF Reasons: {}",
                    eb.xdp_attached_count, eb.tc_attached_count, eb.btf_reasons_loaded
                ),
                theme::text_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Checksum Repair [r]: ", theme::muted_style()),
            repair_badge,
            Span::styled(
                "(Opt-in rewrite for faulty middleboxes; do NOT mask bad cables)",
                theme::muted_style(),
            ),
        ]),
        Line::from(Span::styled(
            eb.last_error
                .as_deref()
                .unwrap_or(&eb.status_message)
                .to_string(),
            if eb.last_error.is_some() {
                theme::warn_style()
            } else {
                theme::muted_style()
            },
        )),
    ];
    f.render_widget(
        Paragraph::new(banner_lines)
            .wrap(Wrap { trim: true })
            .block(theme::rounded_block(" High-Rate Checksum & eBPF Engine ", true)),
        chunks[0],
    );

    // Middle: Per-Protocol Checksum Table for selected interface
    render_protocol_checksum_table(f, chunks[1], snap, selected_idx, display);

    // Bottom: Left = per-iface attachment status, Right = per-CPU softnet_stat
    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(chunks[2]);

    render_attachments(f, bottom[0], snap, display);
    render_softnet(f, bottom[1], snap, display);
}

fn render_protocol_checksum_table(
    f: &mut Frame,
    area: Rect,
    snap: &Snapshot,
    selected_idx: usize,
    display: DisplayPrefs,
) {
    let header = Row::new([
        "Protocol",
        "XDP Pkts",
        "Checked",
        "Valid",
        "Bad Csum",
        "Repaired",
        "Pass %",
        "Skipped/GSO",
    ])
    .style(theme::header_style())
    .height(1);

    let cf = display.number_format;
    let (rows, title) = if let Some(iface) = snap.interfaces.get(selected_idx) {
        let x = &iface.ebpf.xdp;
        let t = &iface.ebpf.tc;
        let mk = |idx: usize, name: &str, pkts: u64, chk: u64, bad: u64, rep: u64, skip: u64| {
            let valid = chk.saturating_sub(bad);
            let pass_txt = fmt_pass_pct(valid, chk);
            Row::new(vec![
                Cell::from(name.to_string()).style(theme::text_style()),
                Cell::from(fmt_count_mode(pkts, cf)),
                Cell::from(fmt_count_mode(chk, cf)),
                Cell::from(fmt_count_mode(valid, cf)).style(Style::default().fg(theme::RX_COLOR)),
                Cell::from(fmt_count_mode(bad, cf)).style(if bad > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                }),
                Cell::from(fmt_count_mode(rep, cf)).style(if rep > 0 {
                    theme::warn_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(pass_txt).style(if bad > 0 {
                    theme::warn_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(fmt_count_mode(skip, cf)).style(theme::muted_style()),
            ])
            .style(theme::zebra_row_style(idx))
        };
        let list = vec![
            mk(
                0,
                "IPv4 (L3)",
                x.proto_ipv4,
                t.ipv4_checked + x.csum_checked_ipv4,
                t.ipv4_bad + x.csum_bad_ipv4,
                t.ipv4_repaired + x.csum_repaired_ipv4,
                0,
            ),
            mk(1, "IPv6 (L3)", x.proto_ipv6, 0, 0, 0, 0),
            mk(
                2,
                "TCP  (L4)",
                x.proto_tcp,
                t.tcp_checked,
                t.tcp_bad,
                t.tcp_repaired,
                t.l4_skipped_large_or_gso,
            ),
            mk(
                3,
                "UDP  (L4)",
                x.proto_udp,
                t.udp_checked,
                t.udp_bad,
                t.udp_repaired,
                t.l4_skipped_large_or_gso,
            ),
            mk(
                4,
                "ICMP (L4)",
                x.proto_icmp,
                t.icmp_checked,
                t.icmp_bad,
                t.icmp_repaired,
                0,
            ),
            mk(5, "ICMPv6", x.proto_icmpv6, 0, 0, 0, 0),
            mk(6, "ARP", x.proto_arp, 0, 0, 0, 0),
            mk(7, "VLAN/Other", x.proto_vlan + x.proto_other, 0, 0, 0, 0),
        ];
        (
            list,
            format!(" Per-Protocol Checksum Telemetry — {} ", iface.link.name),
        )
    } else {
        (vec![], " Per-Protocol Checksum Telemetry ".to_string())
    };

    let widths = [
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Min(12),
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(theme::rounded_block(title, false));
    f.render_widget(table, area);
}

fn render_attachments(f: &mut Frame, area: Rect, snap: &Snapshot, display: DisplayPrefs) {
    let header = Row::new(["Interface", "XDP Mode", "TC Ingress", "Kernel Drops"])
        .style(theme::header_style())
        .height(1);

    let cf = display.number_format;
    let rows: Vec<Row> = snap
        .interfaces
        .iter()
        .enumerate()
        .map(|(idx, i)| {
            Row::new(vec![
                Cell::from(i.link.name.clone()).style(theme::text_style()),
                Cell::from(if i.ebpf.xdp_mode.is_empty() {
                    "○ OFF".to_string()
                } else {
                    i.ebpf.xdp_mode.clone()
                })
                .style(if i.ebpf.xdp_attached {
                    theme::ok_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(if i.ebpf.tc_attached { "● ON" } else { "○ OFF" }).style(
                    if i.ebpf.tc_attached {
                        theme::ok_style()
                    } else {
                        theme::muted_style()
                    },
                ),
                Cell::from(fmt_count_mode(i.ebpf.drop_count_total, cf)).style(
                    if i.ebpf.drop_count_total > 0 {
                        theme::err_style()
                    } else {
                        theme::muted_style()
                    },
                ),
            ])
            .style(theme::zebra_row_style(idx))
        })
        .collect();

    let widths = [
        Constraint::Min(12),
        Constraint::Length(10),
        Constraint::Length(11),
        Constraint::Length(12),
    ];

    f.render_widget(
        Table::new(rows, widths)
            .header(header)
            .block(theme::rounded_block(" eBPF Probe Attachments ", false)),
        area,
    );
}

fn render_softnet(f: &mut Frame, area: Rect, snap: &Snapshot, display: DisplayPrefs) {
    let header = Row::new(["CPU", "Processed", "Dropped", "TimeSqueeze", "RPS"])
        .style(theme::header_style())
        .height(1);

    let cf = display.number_format;
    let rows: Vec<Row> = snap
        .softnet
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            Row::new(vec![
                Cell::from(format!("cpu{}", c.cpu)).style(theme::text_style()),
                Cell::from(fmt_count_mode(c.processed, cf)),
                Cell::from(fmt_count_mode(c.dropped, cf)).style(if c.dropped > 0 {
                    theme::err_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(fmt_count_mode(c.time_squeeze, cf)).style(if c.time_squeeze > 0 {
                    theme::warn_style()
                } else {
                    theme::muted_style()
                }),
                Cell::from(fmt_count_mode(c.received_rps, cf)),
            ])
            .style(theme::zebra_row_style(idx))
        })
        .collect();

    let widths = [
        Constraint::Length(7),
        Constraint::Length(11),
        Constraint::Length(9),
        Constraint::Length(12),
        Constraint::Min(8),
    ];

    f.render_widget(
        Table::new(rows, widths)
            .header(header)
            .block(theme::rounded_block(" SoftIRQ /proc/net/softnet_stat ", false)),
        area,
    );
}
