use crate::model::{ErrorLevel, InterfaceSnapshot, Protocol};
use crate::ui::theme;
use ratatui::layout::{Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState,
};
use ratatui::Frame;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum RateUnit {
    #[default]
    Bits,
    Bytes,
}

impl RateUnit {
    pub fn toggle(self) -> Self {
        match self {
            RateUnit::Bits => RateUnit::Bytes,
            RateUnit::Bytes => RateUnit::Bits,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            RateUnit::Bits => "bit",
            RateUnit::Bytes => "byte",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum NumberFormat {
    #[default]
    Approx,
    Exact,
}

impl NumberFormat {
    pub fn toggle(self) -> Self {
        match self {
            NumberFormat::Approx => NumberFormat::Exact,
            NumberFormat::Exact => NumberFormat::Approx,
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            NumberFormat::Approx => "Approx",
            NumberFormat::Exact => "Exact",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DisplayPrefs {
    pub rate_unit: RateUnit,
    pub number_format: NumberFormat,
}

pub fn fmt_bps(bps: f64) -> String {
    if bps >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} Mbps", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} Kbps", bps / 1_000.0)
    } else {
        format!("{:.0} bps", bps)
    }
}

pub fn fmt_rate_unit(bps: f64, unit: RateUnit, fmt: NumberFormat) -> String {
    let non_neg = bps.max(0.0);
    match (unit, fmt) {
        (RateUnit::Bits, NumberFormat::Approx) => fmt_bps(non_neg),
        (RateUnit::Bits, NumberFormat::Exact) => format!("{} bps", non_neg.round() as u64),
        (RateUnit::Bytes, NumberFormat::Approx) => {
            let bytes_per_sec = non_neg / 8.0;
            if bytes_per_sec >= 1_073_741_824.0 {
                format!("{:.2} GiB/s", bytes_per_sec / 1_073_741_824.0)
            } else if bytes_per_sec >= 1_048_576.0 {
                format!("{:.2} MiB/s", bytes_per_sec / 1_048_576.0)
            } else if bytes_per_sec >= 1_024.0 {
                format!("{:.1} KiB/s", bytes_per_sec / 1_024.0)
            } else {
                format!("{:.0} B/s", bytes_per_sec)
            }
        }
        (RateUnit::Bytes, NumberFormat::Exact) => {
            format!("{} B/s", (non_neg / 8.0).round() as u64)
        }
    }
}

pub fn fmt_bytes(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1_073_741_824.0 {
        format!("{:.2} GiB", b / 1_073_741_824.0)
    } else if b >= 1_048_576.0 {
        format!("{:.2} MiB", b / 1_048_576.0)
    } else if b >= 1_024.0 {
        format!("{:.1} KiB", b / 1_024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn fmt_bytes_mode(bytes: u64, fmt: NumberFormat) -> String {
    match fmt {
        NumberFormat::Approx => fmt_bytes(bytes),
        NumberFormat::Exact => format!("{bytes} B"),
    }
}

pub fn fmt_pps(pps: f64) -> String {
    if pps >= 1_000_000.0 {
        format!("{:.2} Mpps", pps / 1_000_000.0)
    } else if pps >= 1_000.0 {
        format!("{:.1} Kpps", pps / 1_000.0)
    } else {
        format!("{:.0} pps", pps)
    }
}

pub fn fmt_pps_mode(pps: f64, fmt: NumberFormat) -> String {
    match fmt {
        NumberFormat::Approx => fmt_pps(pps),
        NumberFormat::Exact => format!("{} pps", pps.max(0.0).round() as u64),
    }
}

pub fn fmt_rate(rate: f64) -> String {
    if rate >= 1000.0 {
        format!("{:.1}k/s", rate / 1000.0)
    } else if rate >= 0.05 {
        format!("{:.1}/s", rate)
    } else {
        "0/s".to_string()
    }
}

pub fn fmt_rate_mode(rate: f64, fmt: NumberFormat) -> String {
    match fmt {
        NumberFormat::Approx => fmt_rate(rate),
        NumberFormat::Exact => {
            if rate >= 0.05 {
                format!("{rate:.1}/s")
            } else {
                "0/s".to_string()
            }
        }
    }
}

pub fn fmt_count(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}G", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

pub fn fmt_count_mode(n: u64, mode: NumberFormat) -> String {
    match mode {
        NumberFormat::Approx => fmt_count(n),
        NumberFormat::Exact => n.to_string(),
    }
}

pub fn fmt_speed(mbps: Option<u32>) -> String {
    match mbps {
        Some(m) if m >= 1000 => format!("{}G", m / 1000),
        Some(m) => format!("{m}M"),
        None => "-".to_string(),
    }
}

pub fn fmt_pct(val: f64) -> String {
    if val >= 99.95 {
        "100%".to_string()
    } else if val >= 10.0 {
        format!("{val:.1}%")
    } else if val >= 0.05 {
        format!("{val:.2}%")
    } else {
        "0%".to_string()
    }
}

/// Formats a pass rate percentage so non-zero errors never misleadingly display `100%`.
pub fn fmt_pass_pct(valid: u64, total: u64) -> String {
    if total == 0 {
        return "-".to_string();
    }
    if valid >= total {
        return "100%".to_string();
    }
    let pct = (valid as f64 / total as f64) * 100.0;
    if pct >= 99.9 {
        format!("{pct:.2}%").replace("100.00%", "99.99%")
    } else if pct >= 10.0 {
        format!("{pct:.1}%")
    } else {
        format!("{pct:.2}%")
    }
}

pub fn level_style(level: ErrorLevel) -> Style {
    match level {
        ErrorLevel::PhysicalPhy => theme::err_style(),
        ErrorLevel::NicHardware => Style::default()
            .fg(ratatui::style::Color::Rgb(251, 146, 60))
            .add_modifier(Modifier::BOLD),
        ErrorLevel::DriverRingXdp => theme::warn_style(),
        ErrorLevel::KernelRam => theme::secondary_title_style(),
        ErrorLevel::SocketProtocol => Style::default()
            .fg(theme::ACCENT)
            .add_modifier(Modifier::BOLD),
    }
}

pub fn protocol_style(proto: Protocol) -> Style {
    match proto {
        Protocol::Physical => Style::default().fg(theme::ERR_COLOR),
        Protocol::Ethernet => Style::default().fg(theme::WARN_COLOR),
        Protocol::Ipv4 => Style::default().fg(theme::RX_COLOR),
        Protocol::Ipv6 => Style::default().fg(ratatui::style::Color::Rgb(45, 212, 191)),
        Protocol::Tcp => Style::default().fg(theme::TX_COLOR),
        Protocol::Udp => Style::default().fg(theme::ACCENT_SECONDARY),
        Protocol::Icmp | Protocol::Icmpv6 => Style::default().fg(theme::ACCENT),
        Protocol::Arp => Style::default().fg(ratatui::style::Color::Rgb(244, 114, 182)),
        Protocol::Other => theme::muted_style(),
    }
}

/// Renders the visual 3-level packet tracking pipeline with rounded stage cards:
/// `[1. Wire / PHY (Pre-NIC)] ══► [2. NIC / Ring / XDP] ══► [3. Kernel RAM (sk_buff)]`
pub fn render_pipeline(f: &mut Frame, area: Rect, iface: &InterfaceSnapshot, prefs: DisplayPrefs) {
    let outer = theme::rounded_block(
        format!(" 3-Level Receive Pipeline — {} ", iface.link.name),
        false,
    );
    let inner = outer.inner(area);
    f.render_widget(outer, area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(31),
            Constraint::Length(5),
            Constraint::Percentage(31),
            Constraint::Length(5),
            Constraint::Min(20),
        ])
        .split(inner);

    let l1_errs = iface
        .ethtool
        .std_stats
        .eth_phy_symbol_errors
        .unwrap_or(0)
        + iface.ethtool.std_stats.phydev_rx_errors.unwrap_or(0)
        + iface.ethtool.std_stats.fec_uncorrected.unwrap_or(0)
        + iface
            .ethtool
            .std_stats
            .mac_fcs_errors
            .unwrap_or(iface.link.stats64.rx_crc_errors);

    let s1_dot = if l1_errs > 0 {
        Span::styled("● ", theme::err_style())
    } else {
        Span::styled("● ", theme::ok_style())
    };
    let s1 = vec![
        Line::from(vec![
            s1_dot,
            Span::styled("Rate ", theme::muted_style()),
            Span::styled(
                fmt_rate_unit(iface.rates.l1_wire_rx_bps, prefs.rate_unit, prefs.number_format),
                Style::default()
                    .fg(theme::RX_COLOR)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Pkts ", theme::muted_style()),
            Span::styled(
                fmt_pps_mode(iface.rates.l1_wire_rx_pps, prefs.number_format),
                theme::text_style(),
            ),
            Span::styled(format!("  {}", iface.rates.l1_source), theme::muted_style()),
        ]),
        Line::from(vec![
            Span::styled("PHY/FCS Err ", theme::muted_style()),
            Span::styled(
                fmt_count_mode(l1_errs, prefs.number_format),
                if l1_errs > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
    ];

    let l2_errs = iface.link.stats64.rx_missed_errors
        + iface.link.stats64.rx_dropped
        + iface.ebpf.xdp.csum_bad_ipv4;
    let s2_dot = if l2_errs > 0 {
        Span::styled("● ", theme::warn_style())
    } else if iface.ebpf.xdp_attached {
        Span::styled("● ", theme::ok_style())
    } else {
        Span::styled("○ ", theme::muted_style())
    };
    let s2 = vec![
        Line::from(vec![
            s2_dot,
            Span::styled("Rate ", theme::muted_style()),
            Span::styled(
                fmt_rate_unit(iface.rates.l2_xdp_rx_bps, prefs.rate_unit, prefs.number_format),
                Style::default()
                    .fg(theme::ACCENT)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Pkts ", theme::muted_style()),
            Span::styled(
                fmt_pps_mode(iface.rates.l2_xdp_rx_pps, prefs.number_format),
                theme::text_style(),
            ),
            Span::styled("  XDP ", theme::muted_style()),
            Span::styled(
                iface.ebpf.xdp_mode.clone(),
                if iface.ebpf.xdp_attached {
                    theme::ok_style()
                } else {
                    theme::muted_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Drops/Miss  ", theme::muted_style()),
            Span::styled(
                fmt_count_mode(l2_errs, prefs.number_format),
                if l2_errs > 0 {
                    theme::warn_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
    ];

    let l3_errs = iface.ebpf.drop_count_total
        + iface.ebpf.tc.ipv4_bad
        + iface.ebpf.tc.tcp_bad
        + iface.ebpf.tc.udp_bad
        + iface.ebpf.tc.icmp_bad;
    let s3_dot = if l3_errs > 0 {
        Span::styled("● ", theme::err_style())
    } else {
        Span::styled("● ", theme::ok_style())
    };
    let s3 = vec![
        Line::from(vec![
            s3_dot,
            Span::styled("Rate ", theme::muted_style()),
            Span::styled(
                fmt_rate_unit(iface.rates.l3_kernel_rx_bps, prefs.rate_unit, prefs.number_format),
                Style::default()
                    .fg(theme::TX_COLOR)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Goodput ", theme::muted_style()),
            Span::styled(
                fmt_rate_unit(iface.rates.l4_goodput_rx_bps, prefs.rate_unit, prefs.number_format),
                theme::text_style(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Drop/Csum   ", theme::muted_style()),
            Span::styled(
                fmt_count_mode(l3_errs, prefs.number_format),
                if l3_errs > 0 {
                    theme::err_style()
                } else {
                    theme::ok_style()
                },
            ),
        ]),
    ];

    let stage_block = |title: &'static str, border_col: ratatui::style::Color| {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border_col))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(border_col)
                    .add_modifier(Modifier::BOLD),
            ))
    };

    f.render_widget(
        Paragraph::new(s1).block(stage_block(" 1. Wire/PHY (Pre-NIC) ", theme::RX_COLOR)),
        cols[0],
    );
    f.render_widget(
        Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                " ══►",
                if iface.rates.wire_to_nic_gap_bps > 1_000.0 {
                    theme::warn_style()
                } else {
                    Style::default().fg(theme::RX_COLOR)
                },
            )),
            Line::from(Span::styled(
                if iface.rates.wire_to_nic_gap_bps > 1_000.0 {
                    " !gap"
                } else {
                    "  ok"
                },
                if iface.rates.wire_to_nic_gap_bps > 1_000.0 {
                    theme::warn_style()
                } else {
                    theme::muted_style()
                },
            )),
        ]),
        cols[1],
    );
    f.render_widget(
        Paragraph::new(s2).block(stage_block(" 2. NIC / Ring / XDP ", theme::ACCENT)),
        cols[2],
    );
    f.render_widget(
        Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                " ══►",
                if iface.rates.nic_to_kernel_gap_bps > 1_000.0 {
                    theme::err_style()
                } else {
                    Style::default().fg(theme::TX_COLOR)
                },
            )),
            Line::from(Span::styled(
                if iface.rates.nic_to_kernel_gap_bps > 1_000.0 {
                    " !drp"
                } else {
                    "  ok"
                },
                if iface.rates.nic_to_kernel_gap_bps > 1_000.0 {
                    theme::err_style()
                } else {
                    theme::muted_style()
                },
            )),
        ]),
        cols[3],
    );
    f.render_widget(
        Paragraph::new(s3).block(stage_block(" 3. Kernel RAM (sk_buff) ", theme::TX_COLOR)),
        cols[4],
    );
}

pub fn render_kpi_card(
    f: &mut Frame,
    area: Rect,
    label: &str,
    value: String,
    subtitle: Option<String>,
    val_style: Style,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme::border_style());
    let inner = block.inner(area);
    f.render_widget(block, area);

    let val_line = if let Some(sub) = subtitle {
        Line::from(vec![
            Span::styled(value, val_style),
            Span::raw(" "),
            Span::styled(sub, theme::muted_style()),
        ])
    } else {
        Line::from(Span::styled(value, val_style))
    };

    let p = Paragraph::new(vec![
        Line::from(Span::styled(label, theme::muted_style())),
        val_line,
    ]);
    f.render_widget(p, inner);
}

pub fn render_scrollbar(f: &mut Frame, area: Rect, total_items: usize, position: usize) {
    // 2 border lines + 1 header row
    let visible_rows = area.height.saturating_sub(3) as usize;
    if total_items <= visible_rows || visible_rows == 0 || area.height < 4 {
        return;
    }
    let mut sb_state = ScrollbarState::new(total_items).position(position.min(total_items - 1));
    let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
        .begin_symbol(Some("▲"))
        .end_symbol(Some("▼"))
        .track_symbol(Some("│"))
        .thumb_symbol("█")
        .thumb_style(Style::default().fg(theme::ACCENT))
        .track_style(theme::muted_style());
    f.render_stateful_widget(
        scrollbar,
        area.inner(Margin {
            vertical: 1,
            horizontal: 0,
        }),
        &mut sb_state,
    );
}

/// Softens an accent color to a calmer translucent-feel shade (~65-74% luminance).
pub fn soft_bar_color(c: Color) -> Color {
    match c {
        Color::Rgb(r, g, b) => Color::Rgb(
            (r as u16 * 65 / 100) as u8,
            (g as u16 * 70 / 100) as u8,
            (b as u16 * 74 / 100) as u8,
        ),
        other => other,
    }
}

/// Semi-transparent inline meter bar using Unicode shade glyphs (`▓`, `▒`, `░`)
/// so the terminal's background/transparency shines gently through.
pub fn fmt_inline_bar(ratio: f64, width: usize) -> (String, String) {
    if width == 0 {
        return (String::new(), String::new());
    }
    let clamped = ratio.clamp(0.0, 1.0);
    let exact = clamped * (width as f64);
    let full = exact.floor() as usize;
    let frac = exact - full as f64;

    let mut filled = String::with_capacity(width * 3);
    for _ in 0..full.min(width) {
        filled.push('▓');
    }
    let mut used = full.min(width);
    if used < width && frac >= 0.25 {
        filled.push('▒');
        used += 1;
    }
    let empty_count = width.saturating_sub(used);
    let empty = "░".repeat(empty_count);
    (filled, empty)
}

/// A single series plotted on a high-resolution Braille overlay chart.
pub struct ChartSeries<'a> {
    pub name: &'a str,
    pub data: &'a [u64],
    pub color: Color,
}

/// Rounds chart Y-axis maximum up to a clean readable ceiling in the selected unit.
fn nice_ceil_bps(val: f64, unit: RateUnit) -> f64 {
    let round_nice = |target: f64| -> f64 {
        let exp = target.log10().floor();
        let base = 10f64.powf(exp);
        let frac = target / base;
        let nice = if frac <= 1.0 {
            1.0
        } else if frac <= 2.0 {
            2.0
        } else if frac <= 2.5 {
            2.5
        } else if frac <= 5.0 {
            5.0
        } else if frac <= 7.5 {
            7.5
        } else {
            10.0
        };
        nice * base
    };

    match unit {
        RateUnit::Bits => {
            let min_floor = 1_000.0; // 1 Kbps floor so flat zero sits cleanly on bottom axis
            if val <= min_floor {
                return min_floor;
            }
            round_nice(val * 1.15)
        }
        RateUnit::Bytes => {
            let bytes_per_sec = val / 8.0;
            let min_floor = 1_024.0; // 1 KiB/s floor
            if bytes_per_sec <= min_floor {
                return min_floor * 8.0;
            }
            let target = bytes_per_sec * 1.15;
            let scale = if target >= 1_073_741_824.0 {
                1_073_741_824.0
            } else if target >= 1_048_576.0 {
                1_048_576.0
            } else {
                1_024.0
            };
            round_nice(target / scale) * scale * 8.0
        }
    }
}

/// Braille bit mapping matching Unicode U+2800..U+28FF for `(col 0..=1, row 0..=3)`.
#[inline]
fn braille_bit(cx: usize, cy: usize) -> u8 {
    const TABLE: [[u8; 4]; 2] = [
        [0x01, 0x02, 0x04, 0x40],
        [0x08, 0x10, 0x20, 0x80],
    ];
    TABLE[cx][cy]
}

fn dim_color(c: Color) -> Color {
    match c {
        Color::Rgb(r, g, b) => Color::Rgb(
            (r as u16 * 30 / 100) as u8,
            (g as u16 * 36 / 100) as u8,
            (b as u16 * 34 / 100) as u8,
        ),
        _ => Color::Rgb(28, 60, 56),
    }
}

fn boost_color(c: Color) -> Color {
    match c {
        Color::Rgb(r, g, b) => Color::Rgb(
            (r as u16 + 22).min(255) as u8,
            (g as u16 + 24).min(255) as u8,
            (b as u16 + 22).min(255) as u8,
        ),
        other => other,
    }
}

fn series_marker_glyph(si: usize, total: usize) -> char {
    let dist_from_top = total.saturating_sub(1 + si);
    match dist_from_top {
        0 => '●', // primary (last) series
        1 => '◆', // secondary series
        _ => '▪', // tertiary+ series
    }
}

/// Renders a crisp multi-series chart combining:
/// - **single larger, distinct bold shape** per column (`●` primary, `◆` secondary, `▪` tertiary)
/// - lighter single `•` connector only when a spike jumps > 1 full row
/// - soft Braille checkerboard area fill under the primary (last) series
/// - subtle horizontal reference gridlines at 0% / 50% / 100%
/// - auto-scaled Y-axis rate labels (bit/byte & approx/exact), time X-axis labels, and matching glyph legend in top border.
#[allow(clippy::too_many_arguments)]
pub fn render_braille_chart(
    f: &mut Frame,
    area: Rect,
    title_prefix: String,
    series: &[ChartSeries<'_>],
    sample_interval_ms: u64,
    active: bool,
    prefs: DisplayPrefs,
) {
    let max_len = series.iter().map(|s| s.data.len()).max().unwrap_or(0);
    let peak = series
        .iter()
        .flat_map(|s| s.data.iter().copied())
        .max()
        .unwrap_or(0) as f64;
    let y_max = nice_ceil_bps(peak, prefs.rate_unit);
    let y_mid = y_max / 2.0;
    let y_max_lbl = fmt_rate_unit(y_max, prefs.rate_unit, prefs.number_format);
    let y_mid_lbl = fmt_rate_unit(y_mid, prefs.rate_unit, prefs.number_format);

    // Inline legend in block title showing each series' exact distinct marker shape.
    let num_series = series.len();
    let mut title_spans: Vec<Span> =
        vec![Span::styled(format!(" {title_prefix} "), theme::title_style())];
    for (si, s) in series.iter().enumerate() {
        let glyph = series_marker_glyph(si, num_series);
        let vivid = boost_color(s.color);
        title_spans.push(Span::styled(
            format!("{glyph} "),
            Style::default().fg(vivid).add_modifier(Modifier::BOLD),
        ));
        title_spans.push(Span::styled(
            format!("{}  ", s.name),
            Style::default().fg(vivid).add_modifier(Modifier::BOLD),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(if active {
            theme::active_border_style()
        } else {
            theme::border_style()
        })
        .title(Line::from(title_spans));

    let inner = block.inner(area);
    f.render_widget(block, area);

    if inner.height < 3 || inner.width < 20 {
        f.render_widget(Paragraph::new("Terminal too small for chart"), inner);
        return;
    }

    let needed_w = (y_max_lbl.chars().count().max(y_mid_lbl.chars().count()) as u16).max(12);
    let y_label_w = needed_w.min(inner.width / 3);
    let plot_w = inner.width.saturating_sub(y_label_w + 1) as usize;
    let plot_h = inner.height.saturating_sub(1) as usize; // reserve bottom row for X-axis labels
    if plot_w < 4 || plot_h < 2 {
        return;
    }

    let dot_w = plot_w * 2;
    let dot_h = plot_h * 4;
    let max_y_dot = (dot_h - 1) as i32;
    let max_row = (plot_h - 1) as i32;

    #[derive(Clone, Copy)]
    struct PlotCell {
        ch: char,
        braille_mask: u8,
        color: Color,
        bold: bool,
        prio: u8, // 0=empty, 1=grid, 2=fill, 3+=series glyph/connector
    }

    let mut grid = vec![
        PlotCell {
            ch: ' ',
            braille_mask: 0,
            color: theme::FG_MUTED,
            bold: false,
            prio: 0,
        };
        plot_w * plot_h
    ];

    let set_braille = |grid: &mut [PlotCell], px: i32, py: i32, color: Color, prio: u8| {
        if px < 0 || py < 0 || px >= dot_w as i32 || py >= dot_h as i32 {
            return;
        }
        let ux = px as usize;
        let uy = py as usize;
        let cell = &mut grid[(uy / 4) * plot_w + (ux / 2)];
        if prio < cell.prio {
            return;
        }
        let bit = braille_bit(ux % 2, uy % 4);
        if prio > cell.prio {
            cell.braille_mask = bit;
            cell.ch = ' ';
            cell.color = color;
            cell.bold = false;
            cell.prio = prio;
        } else {
            cell.braille_mask |= bit;
            cell.color = color;
        }
    };

    let set_glyph = |grid: &mut [PlotCell], col: usize, row: i32, ch: char, color: Color, bold: bool, prio: u8| {
        if col >= plot_w || row < 0 || row >= plot_h as i32 {
            return;
        }
        let cell = &mut grid[(row as usize) * plot_w + col];
        if prio >= cell.prio {
            cell.ch = ch;
            cell.braille_mask = 0;
            cell.color = color;
            cell.bold = bold;
            cell.prio = prio;
        }
    };

    // 1. Subtle horizontal reference gridlines at top (100%), middle (50%), and bottom (0%).
    let grid_col = Color::Rgb(42, 54, 74);
    for row_y in [0i32, max_y_dot / 2, max_y_dot] {
        for x in (0..dot_w as i32).step_by(4) {
            set_braille(&mut grid, x, row_y, grid_col, 1);
        }
    }

    // Helper mapping a data series onto row indices `0..plot_h` for each column `0..plot_w`.
    let sample_series_rows = |data: &[u64]| -> Vec<i32> {
        let mut rows = Vec::with_capacity(plot_w);
        if data.is_empty() {
            rows.resize(plot_w, max_row);
            return rows;
        }
        if data.len() == 1 {
            let norm = (data[0] as f64 / y_max).clamp(0.0, 1.0);
            let r = ((1.0 - norm) * max_row as f64).round() as i32;
            rows.resize(plot_w, r);
            return rows;
        }
        let last = (data.len() - 1) as f64;
        for col in 0..plot_w {
            let pos = (col as f64 / (plot_w - 1).max(1) as f64) * last;
            let i0 = pos.floor() as usize;
            let i1 = (i0 + 1).min(data.len() - 1);
            let frac = pos - i0 as f64;
            let v = data[i0] as f64 * (1.0 - frac) + data[i1] as f64 * frac;
            let norm = (v / y_max).clamp(0.0, 1.0);
            let r = ((1.0 - norm) * max_row as f64).round() as i32;
            rows.push(r.clamp(0, max_row));
        }
        rows
    };

    // Helper for smooth area fill pixel top edge beneath primary curve.
    let sample_series_dot_y = |data: &[u64]| -> Vec<i32> {
        let mut ys = Vec::with_capacity(dot_w);
        if data.is_empty() {
            ys.resize(dot_w, max_y_dot);
            return ys;
        }
        if data.len() == 1 {
            let norm = (data[0] as f64 / y_max).clamp(0.0, 1.0);
            let py = ((1.0 - norm) * max_y_dot as f64).round() as i32;
            ys.resize(dot_w, py);
            return ys;
        }
        let last = (data.len() - 1) as f64;
        for x in 0..dot_w {
            let pos = (x as f64 / (dot_w - 1).max(1) as f64) * last;
            let i0 = pos.floor() as usize;
            let i1 = (i0 + 1).min(data.len() - 1);
            let frac = pos - i0 as f64;
            let v = data[i0] as f64 * (1.0 - frac) + data[i1] as f64 * frac;
            let norm = (v / y_max).clamp(0.0, 1.0);
            let py = ((1.0 - norm) * max_y_dot as f64).round() as i32;
            ys.push(py.clamp(0, max_y_dot));
        }
        ys
    };

    // 2. Keep soft Braille checkerboard area fill under the primary (last) series.
    if let Some(primary) = series.last() {
        let fill_ys = sample_series_dot_y(primary.data);
        let fill_col = dim_color(primary.color);
        for (x, &top_y) in fill_ys.iter().enumerate() {
            let xi = x as i32;
            for y in (top_y + 2)..=max_y_dot {
                if ((xi + y) & 1) == 0 && (y & 1) == 0 {
                    set_braille(&mut grid, xi, y, fill_col, 2);
                }
            }
        }
    }

    // 3. Draw 1 vivid, distinct, larger shape per column (`●`, `◆`, `▪`).
    //    Use a lighter single `•` connector only when jumping more than 1 full row.
    for (si, s) in series.iter().enumerate() {
        let glyph = series_marker_glyph(si, num_series);
        let vivid = boost_color(s.color);
        let prio_conn = 3 + (si as u8) * 2;
        let prio_main = prio_conn + 1;
        let rows = sample_series_rows(s.data);

        for col in 0..plot_w {
            let r_cur = rows[col];
            if col > 0 {
                let r_prev = rows[col - 1];
                let diff = (r_cur - r_prev).abs();
                if diff > 1 {
                    let (lo, hi) = if r_prev < r_cur {
                        (r_prev + 1, r_cur - 1)
                    } else {
                        (r_cur + 1, r_prev - 1)
                    };
                    for r in lo..=hi {
                        set_glyph(&mut grid, col, r, '•', s.color, false, prio_conn);
                    }
                }
            }
            set_glyph(&mut grid, col, r_cur, glyph, vivid, true, prio_main);
        }
    }

    // 4. Write plot buffer + crisp Y-axis labels & divider line.
    let buf = f.buffer_mut();
    let plot_x0 = inner.x + y_label_w + 1;
    let plot_y0 = inner.y;

    for row in 0..plot_h {
        let screen_y = plot_y0 + row as u16;
        let y_lbl = if row == 0 {
            Some(y_max_lbl.as_str())
        } else if row == plot_h / 2 {
            Some(y_mid_lbl.as_str())
        } else if row + 1 == plot_h {
            Some("0")
        } else {
            None
        };
        if let Some(lbl) = y_lbl {
            let formatted = format!("{lbl:>w$}", w = y_label_w as usize);
            let style = if row == 0 {
                theme::text_style()
            } else {
                theme::muted_style()
            };
            buf.set_string(inner.x, screen_y, formatted, style);
        }
        buf.set_string(inner.x + y_label_w, screen_y, "│", theme::border_style());

        for col in 0..plot_w {
            let cell = grid[row * plot_w + col];
            let ch = if cell.ch != ' ' {
                cell.ch
            } else if cell.braille_mask != 0 {
                char::from_u32(0x2800 + cell.braille_mask as u32).unwrap_or(' ')
            } else {
                continue;
            };
            let style = if cell.bold {
                Style::default().fg(cell.color).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(cell.color)
            };
            if let Some(bcell) = buf.cell_mut((plot_x0 + col as u16, screen_y)) {
                bcell.set_char(ch).set_style(style);
            }
        }
    }

    // 5. Bottom X-axis line with time labels (`-Ns`, `-N/2s`, `now`).
    let axis_y = plot_y0 + plot_h as u16;
    buf.set_string(inner.x + y_label_w, axis_y, "└", theme::border_style());
    for col in 0..plot_w {
        buf.set_string(plot_x0 + col as u16, axis_y, "─", theme::border_style());
    }

    let total_secs = ((max_len.max(2) - 1) as f64
        * (sample_interval_ms.max(100) as f64)
        / 1000.0)
        .round() as u64;
    let mid_secs = total_secs / 2;
    let left_lbl = format!("-{total_secs}s");
    let mid_lbl = format!("-{mid_secs}s");
    let right_lbl = "now";

    buf.set_string(plot_x0 + 1, axis_y, &left_lbl, theme::muted_style());
    let mid_x = plot_x0 + (plot_w as u16 / 2).saturating_sub(mid_lbl.len() as u16 / 2);
    if mid_x > plot_x0 + left_lbl.len() as u16 + 2 {
        buf.set_string(mid_x, axis_y, &mid_lbl, theme::muted_style());
    }
    let right_x = plot_x0 + (plot_w as u16).saturating_sub(right_lbl.len() as u16 + 1);
    if right_x > mid_x + mid_lbl.len() as u16 + 2 {
        buf.set_string(right_x, axis_y, right_lbl, theme::text_style());
    }
}
