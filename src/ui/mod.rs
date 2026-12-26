pub mod tabs;
pub mod theme;
pub mod widgets;

use crate::model::Snapshot;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, TableState, Tabs};
use ratatui::Frame;

pub const TAB_TITLES: [&str; 6] = [
    " 1 Overview ",
    " 2 Rates & Wire ",
    " 3 Errors ",
    " 4 Hardware ",
    " 5 Checksum & eBPF ",
    " 6 Tuning ",
];

#[derive(Debug, Clone)]
pub struct AppState {
    pub active_tab: usize,
    pub selected_iface: usize,
    pub error_scroll: usize,
    pub hw_scroll: usize,
    pub iface_table_state: TableState,
    pub error_table_state: TableState,
    pub hw_table_state: TableState,
    pub errors_non_zero_only: bool,
    pub errors_selected_iface_only: bool,
    pub display: widgets::DisplayPrefs,
    pub tuning: tabs::tuning::TuningUiState,
    pub paused: bool,
    pub should_quit: bool,
    pub tab_areas: Vec<(Rect, usize)>,
}

impl Default for AppState {
    fn default() -> Self {
        let mut iface_table_state = TableState::default();
        iface_table_state.select(Some(0));
        let mut error_table_state = TableState::default();
        error_table_state.select(Some(0));
        let mut hw_table_state = TableState::default();
        hw_table_state.select(Some(0));

        Self {
            active_tab: 0,
            selected_iface: 0,
            error_scroll: 0,
            hw_scroll: 0,
            iface_table_state,
            error_table_state,
            hw_table_state,
            errors_non_zero_only: true,
            errors_selected_iface_only: false,
            display: widgets::DisplayPrefs::default(),
            tuning: tabs::tuning::TuningUiState::default(),
            paused: false,
            should_quit: false,
            tab_areas: Vec::new(),
        }
    }
}

impl AppState {
    pub fn toggle_rate_unit(&mut self) {
        self.display.rate_unit = self.display.rate_unit.toggle();
    }

    pub fn toggle_number_format(&mut self) {
        self.display.number_format = self.display.number_format.toggle();
    }

    pub fn next_tab(&mut self) {
        self.active_tab = (self.active_tab + 1) % TAB_TITLES.len();
    }

    pub fn prev_tab(&mut self) {
        self.active_tab = (self.active_tab + TAB_TITLES.len() - 1) % TAB_TITLES.len();
    }

    pub fn set_tab(&mut self, idx: usize) {
        if idx < TAB_TITLES.len() {
            self.active_tab = idx;
        }
    }

    pub fn next_iface(&mut self, count: usize) {
        if count > 0 {
            self.selected_iface = (self.selected_iface + 1) % count;
            self.iface_table_state.select(Some(self.selected_iface));
            self.hw_scroll = 0;
            self.hw_table_state.select(Some(0));
            *self.hw_table_state.offset_mut() = 0;
        }
    }

    pub fn prev_iface(&mut self, count: usize) {
        if count > 0 {
            self.selected_iface = (self.selected_iface + count - 1) % count;
            self.iface_table_state.select(Some(self.selected_iface));
            self.hw_scroll = 0;
            self.hw_table_state.select(Some(0));
            *self.hw_table_state.offset_mut() = 0;
        }
    }

    pub fn filtered_error_count(&self, snap: &Snapshot) -> usize {
        let filter_iface = if self.errors_selected_iface_only {
            snap.interfaces
                .get(self.selected_iface)
                .map(|i| i.link.name.as_str())
        } else {
            None
        };
        snap.errors
            .entries
            .iter()
            .filter(|e| {
                (!self.errors_non_zero_only || e.count > 0)
                    && filter_iface.is_none_or(|name| e.interface == name)
            })
            .count()
    }

    pub fn hw_stats_count(&self, snap: &Snapshot) -> usize {
        snap.interfaces
            .get(self.selected_iface)
            .map(|i| i.ethtool.vendor_stats.len())
            .unwrap_or(0)
    }

    /// Strictly clamps selection indices to live table lengths so pressing `k` after
    /// holding `j` at the bottom always moves up immediately on the very first keypress.
    pub fn clamp_state(&mut self, snap: &Snapshot) {
        if snap.interfaces.is_empty() {
            self.selected_iface = 0;
            self.iface_table_state.select(None);
        } else {
            self.selected_iface = self.selected_iface.min(snap.interfaces.len() - 1);
            self.iface_table_state.select(Some(self.selected_iface));
        }

        let err_len = self.filtered_error_count(snap);
        if err_len == 0 {
            self.error_scroll = 0;
            self.error_table_state.select(None);
            *self.error_table_state.offset_mut() = 0;
        } else {
            self.error_scroll = self.error_scroll.min(err_len - 1);
            self.error_table_state.select(Some(self.error_scroll));
        }

        let hw_len = self.hw_stats_count(snap);
        if hw_len == 0 {
            self.hw_scroll = 0;
            self.hw_table_state.select(None);
            *self.hw_table_state.offset_mut() = 0;
        } else {
            self.hw_scroll = self.hw_scroll.min(hw_len - 1);
            self.hw_table_state.select(Some(self.hw_scroll));
        }
    }

    pub fn scroll_down(&mut self, snap: &Snapshot, step: usize) {
        match self.active_tab {
            0 | 1 => {
                let len = snap.interfaces.len();
                if len > 0 {
                    let max_idx = len - 1;
                    self.selected_iface = (self.selected_iface.min(max_idx))
                        .saturating_add(step)
                        .min(max_idx);
                    self.iface_table_state.select(Some(self.selected_iface));
                }
            }
            2 => {
                let len = self.filtered_error_count(snap);
                if len > 0 {
                    let max_idx = len - 1;
                    self.error_scroll = (self.error_scroll.min(max_idx))
                        .saturating_add(step)
                        .min(max_idx);
                    self.error_table_state.select(Some(self.error_scroll));
                } else {
                    self.error_scroll = 0;
                    self.error_table_state.select(None);
                }
            }
            3 => {
                let len = self.hw_stats_count(snap);
                if len > 0 {
                    let max_idx = len - 1;
                    self.hw_scroll = (self.hw_scroll.min(max_idx))
                        .saturating_add(step)
                        .min(max_idx);
                    self.hw_table_state.select(Some(self.hw_scroll));
                } else {
                    self.hw_scroll = 0;
                    self.hw_table_state.select(None);
                }
            }
            5 => self.tuning.scroll_down(step),
            _ => {}
        }
    }

    pub fn scroll_up(&mut self, snap: &Snapshot, step: usize) {
        match self.active_tab {
            0 | 1 => {
                let len = snap.interfaces.len();
                if len > 0 {
                    let cur = self.selected_iface.min(len - 1);
                    self.selected_iface = cur.saturating_sub(step);
                    self.iface_table_state.select(Some(self.selected_iface));
                }
            }
            2 => {
                let len = self.filtered_error_count(snap);
                if len > 0 {
                    let cur = self.error_scroll.min(len - 1);
                    self.error_scroll = cur.saturating_sub(step);
                    self.error_table_state.select(Some(self.error_scroll));
                } else {
                    self.error_scroll = 0;
                    self.error_table_state.select(None);
                }
            }
            3 => {
                let len = self.hw_stats_count(snap);
                if len > 0 {
                    let cur = self.hw_scroll.min(len - 1);
                    self.hw_scroll = cur.saturating_sub(step);
                    self.hw_table_state.select(Some(self.hw_scroll));
                } else {
                    self.hw_scroll = 0;
                    self.hw_table_state.select(None);
                }
            }
            5 => self.tuning.scroll_up(step),
            _ => {}
        }
    }

    pub fn scroll_top(&mut self) {
        match self.active_tab {
            2 => {
                self.error_scroll = 0;
                self.error_table_state.select(Some(0));
                *self.error_table_state.offset_mut() = 0;
            }
            3 => {
                self.hw_scroll = 0;
                self.hw_table_state.select(Some(0));
                *self.hw_table_state.offset_mut() = 0;
            }
            0 | 1 => {
                self.selected_iface = 0;
                self.iface_table_state.select(Some(0));
                *self.iface_table_state.offset_mut() = 0;
            }
            5 => self.tuning.scroll_top(),
            _ => {}
        }
    }

    pub fn scroll_bottom(&mut self, snap: &Snapshot) {
        match self.active_tab {
            2 => {
                let len = self.filtered_error_count(snap);
                if len > 0 {
                    self.error_scroll = len - 1;
                    self.error_table_state.select(Some(self.error_scroll));
                }
            }
            3 => {
                let len = self.hw_stats_count(snap);
                if len > 0 {
                    self.hw_scroll = len - 1;
                    self.hw_table_state.select(Some(self.hw_scroll));
                }
            }
            0 | 1 => {
                let len = snap.interfaces.len();
                if len > 0 {
                    self.selected_iface = len - 1;
                    self.iface_table_state.select(Some(self.selected_iface));
                }
            }
            5 => self.tuning.scroll_bottom(),
            _ => {}
        }
    }

    pub fn handle_tab_click(&mut self, col: u16, row: u16) -> bool {
        for &(rect, idx) in &self.tab_areas {
            if col >= rect.x
                && col < rect.x.saturating_add(rect.width)
                && row >= rect.y
                && row < rect.y.saturating_add(rect.height)
            {
                self.active_tab = idx;
                return true;
            }
        }
        false
    }
}

pub fn render(f: &mut Frame, state: &mut AppState, snap: &Snapshot) {
    state.clamp_state(snap);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(f.area());

    // Header + Tab Bar with dynamic error count badge (compact labels on narrow terminals)
    let right_w = if root[0].width < 115 { 24 } else { 32 };
    let header_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(right_w)])
        .split(root[0]);

    let compact_tabs = header_chunks[0].width < 92;
    let err_tab_label = if compact_tabs {
        if snap.errors.grand_total > 0 {
            format!(
                "3:Err({})",
                widgets::fmt_count_mode(snap.errors.grand_total, state.display.number_format)
            )
        } else {
            "3:Err".to_string()
        }
    } else if snap.errors.grand_total > 0 {
        format!(
            " 3 Errors ({}) ",
            widgets::fmt_count_mode(snap.errors.grand_total, state.display.number_format)
        )
    } else {
        TAB_TITLES[2].to_string()
    };
    let dynamic_labels: [String; 6] = if compact_tabs {
        [
            "1:Ovr".to_string(),
            "2:Rate".to_string(),
            err_tab_label,
            "4:HW".to_string(),
            "5:eBPF".to_string(),
            "6:Tune".to_string(),
        ]
    } else {
        [
            TAB_TITLES[0].to_string(),
            TAB_TITLES[1].to_string(),
            err_tab_label,
            TAB_TITLES[3].to_string(),
            TAB_TITLES[4].to_string(),
            TAB_TITLES[5].to_string(),
        ]
    };

    // Record exact clickable tab bounding boxes.
    state.tab_areas.clear();
    let mut cursor_x = header_chunks[0].x.saturating_add(1);
    for (i, label) in dynamic_labels.iter().enumerate() {
        let w = label.chars().count() as u16;
        state.tab_areas.push((
            Rect {
                x: cursor_x,
                y: header_chunks[0].y,
                width: w,
                height: header_chunks[0].height,
            },
            i,
        ));
        cursor_x = cursor_x.saturating_add(w + 1);
    }

    let titles: Vec<Line> = dynamic_labels
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if i == state.active_tab {
                Line::from(Span::styled(t.clone(), theme::tab_active_style()))
            } else if i == 2 && snap.errors.grand_total > 0 {
                Line::from(Span::styled(t.clone(), theme::err_style()))
            } else {
                Line::from(Span::styled(t.clone(), theme::tab_inactive_style()))
            }
        })
        .collect();

    let tabs = Tabs::new(titles)
        .select(state.active_tab)
        .padding("", "")
        .divider(Span::styled("│", theme::muted_style()))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme::border_style())
                .title(Span::styled(" ◆ bettermon (btrmon) ", theme::title_style())),
        );
    f.render_widget(tabs, header_chunks[0]);

    let status_txt = if state.paused {
        Span::styled("● PAUSED", theme::warn_style())
    } else if snap.ebpf_status.active {
        Span::styled("● eBPF LIVE", theme::ok_style())
    } else {
        Span::styled("● LIMITED", theme::warn_style())
    };
    let right_info = Paragraph::new(Line::from(vec![
        Span::raw(" "),
        status_txt,
        Span::styled(format!(" │ {}", snap.hostname), theme::muted_style()),
        Span::styled(format!(" │ {}ms", snap.sample_interval_ms), theme::muted_style()),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(theme::border_style()),
    );
    f.render_widget(right_info, header_chunks[1]);

    // Active Tab Content
    match state.active_tab {
        0 => tabs::overview::render(
            f,
            root[1],
            snap,
            state.selected_iface,
            &mut state.iface_table_state,
            state.display,
        ),
        1 => tabs::rates::render(
            f,
            root[1],
            snap,
            state.selected_iface,
            &mut state.iface_table_state,
            state.display,
        ),
        2 => tabs::errors::render(
            f,
            root[1],
            snap,
            state.selected_iface,
            &mut state.error_table_state,
            state.errors_non_zero_only,
            state.errors_selected_iface_only,
            state.display,
        ),
        3 => tabs::hardware::render(
            f,
            root[1],
            snap,
            state.selected_iface,
            &mut state.hw_table_state,
            state.display,
        ),
        4 => tabs::checksum::render(f, root[1], snap, state.selected_iface, state.display),
        5 => tabs::tuning::render(f, root[1], snap, state.selected_iface, &mut state.tuning),
        _ => {}
    }

    // Bottom minimal key-hint bar
    let extra_hint = match state.active_tab {
        2 => "  [z] Zero/All  [f] Iface/All  [c] Reset  [C] Full",
        4 => "  [r] Repair",
        5 => "  [m] Domain  [h/l] Group  [Enter] Edit  [P] Persist  [R] Revert All",
        _ => "",
    };
    let footer = Paragraph::new(Line::from(vec![
        Span::styled(" [1-6/Tab] ", theme::title_style()),
        Span::styled("Tabs ", theme::text_style()),
        Span::styled("[↑/↓] ", theme::title_style()),
        Span::styled("Iface ", theme::text_style()),
        Span::styled("[j/k] ", theme::title_style()),
        Span::styled("Scroll ", theme::text_style()),
        Span::styled("[u] ", theme::title_style()),
        Span::styled(
            format!("Unit:{} ", state.display.rate_unit.short_label()),
            theme::ok_style(),
        ),
        Span::styled("[n] ", theme::title_style()),
        Span::styled(
            format!("Num:{} ", state.display.number_format.short_label()),
            theme::ok_style(),
        ),
        Span::styled("[p] ", theme::title_style()),
        Span::styled("Pause ", theme::text_style()),
        Span::styled("[q] ", theme::title_style()),
        Span::styled("Quit", theme::text_style()),
        Span::styled(extra_hint, theme::warn_style()),
    ]))
    .style(Style::default().bg(theme::BG_FOOTER));
    f.render_widget(footer, root[2]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn sample_snapshot() -> Snapshot {
        let mut wifi = InterfaceSnapshot::default();
        wifi.link = LinkInfo {
            ifindex: 2,
            name: "wlp2s0".into(),
            kind: "device".into(),
            operstate: "UP".into(),
            is_up: true,
            mac: "64:d6:9a:41:2b:e8".into(),
            mtu: 1500,
            qdisc: "noqueue".into(),
            txqueuelen: 1000,
            carrier: Some(true),
            carrier_changes: Some(2),
            ipv4_addrs: vec!["192.168.1.42/24".into()],
            stats64: KernelStats64 {
                rx_packets: 1423,
                tx_packets: 2850,
                ..Default::default()
            },
            ..Default::default()
        };
        wifi.ethtool.driver = "iwlwifi".into();
        wifi.ethtool.driver_version = "7.3.9-300.fc45".into();
        wifi.ethtool.fw_version = "77.2df8986f.0".into();
        wifi.ethtool.bus_info = "0000:02:00.0".into();
        wifi.ethtool.speed_mbps = Some(866);
        wifi.ethtool.duplex = "Full".into();
        wifi.ethtool.port = "Wi-Fi (802.11)".into();
        wifi.ethtool.is_wireless = true;
        wifi.ethtool.wifi_signal_dbm = Some(-54);
        wifi.ethtool.wifi_rx_bitrate_mbps = Some(866);
        wifi.ethtool.wifi_tx_bitrate_mbps = Some(780);
        wifi.ethtool.offloads.insert("rx-checksum".into(), true);
        wifi.ethtool.offloads.insert("tx-checksumming".into(), true);
        wifi.ethtool.offloads.insert("rx-gro".into(), true);
        wifi.ethtool.offloads.insert("tx-tcp-segmentation".into(), true);
        wifi.ethtool.offloads.insert("rx-fcs".into(), false);
        wifi.ethtool.vendor_stats.push(("rx_packets".into(), 124_800));
        wifi.ethtool.vendor_stats.push(("tx_packets".into(), 82_100));
        wifi.ethtool.vendor_stats.push(("rx_crc_errors".into(), 4));
        wifi.ebpf.xdp_attached = true;
        wifi.ebpf.xdp_mode = "SKB".into();
        wifi.ebpf.tc_attached = true;
        wifi.ebpf.xdp.proto_ipv4 = 98_420;
        wifi.ebpf.xdp.proto_ipv6 = 12_300;
        wifi.ebpf.xdp.proto_tcp = 64_100;
        wifi.ebpf.xdp.proto_udp = 38_200;
        wifi.ebpf.xdp.proto_icmp = 1_450;
        wifi.ebpf.xdp.proto_arp = 820;
        wifi.ebpf.tc.ipv4_checked = 98_420;
        wifi.ebpf.tc.tcp_checked = 62_100;
        wifi.ebpf.tc.tcp_bad = 3;
        wifi.ebpf.tc.udp_checked = 38_100;
        wifi.ebpf.tc.icmp_checked = 1_450;
        wifi.ebpf.tc.l4_skipped_large_or_gso = 2_000;
        wifi.ebpf.drop_count_total = 15;

        let mut wire_hist = Vec::with_capacity(60);
        let mut rx_hist = Vec::with_capacity(60);
        let mut gp_hist = Vec::with_capacity(60);
        let mut tx_hist = Vec::with_capacity(60);
        for i in 0..60 {
            let t = i as f64 * 0.22;
            let wave = (t.sin() * 0.35 + (t * 0.43).cos() * 0.25 + 0.65).max(0.12);
            let burst = if i % 11 == 4 { 1.45 } else { 1.0 };
            let wire = (wave * burst * 42_000_000.0) as u64;
            let rx = (wire as f64 * 0.94) as u64;
            let gp = (rx as f64 * 0.91) as u64;
            let tx = ((t * 0.6).cos().abs() * 0.5 + 0.2) * 14_000_000.0;
            wire_hist.push(wire);
            rx_hist.push(rx);
            gp_hist.push(gp);
            tx_hist.push(tx as u64);
        }
        wifi.rates.l1_wire_rx_bps = *wire_hist.last().unwrap() as f64;
        wifi.rates.l2_xdp_rx_bps = wifi.rates.l1_wire_rx_bps * 0.97;
        wifi.rates.l3_kernel_rx_bps = *rx_hist.last().unwrap() as f64;
        wifi.rates.l4_goodput_rx_bps = *gp_hist.last().unwrap() as f64;
        wifi.rates.rx_with_errors_bps = wifi.rates.l3_kernel_rx_bps * 1.04;
        wifi.rates.rx_without_errors_bps = wifi.rates.l3_kernel_rx_bps * 0.99;
        wifi.rates.rx_error_bps = wifi.rates.rx_with_errors_bps - wifi.rates.rx_without_errors_bps;
        wifi.rates.rx_clean_pct =
            (wifi.rates.rx_without_errors_bps / wifi.rates.rx_with_errors_bps) * 100.0;
        wifi.rates.l3_kernel_tx_bps = *tx_hist.last().unwrap() as f64;
        wifi.rates.l1_wire_rx_pps = 3_950.0;
        wifi.rates.l2_xdp_rx_pps = 3_880.0;
        wifi.rates.l3_kernel_rx_pps = 3_840.0;
        wifi.rates.l1_source = "Wi-Fi PHY (nl80211)".into();
        wifi.rates.avg30_l1_wire_rx_bps = 31_400_000.0;
        wifi.rates.avg30_l2_xdp_rx_bps = 30_200_000.0;
        wifi.rates.avg30_l3_kernel_rx_bps = 29_500_000.0;
        wifi.rates.avg30_l4_goodput_rx_bps = 27_100_000.0;
        wifi.rates.avg30_tx_bps = 6_800_000.0;
        wifi.rates.peak_l1_wire_rx_bps = *wire_hist.iter().max().unwrap() as f64;
        wifi.rates.peak_l2_xdp_rx_bps = wifi.rates.peak_l1_wire_rx_bps * 0.97;
        wifi.rates.peak_l3_kernel_rx_bps = *rx_hist.iter().max().unwrap() as f64;
        wifi.rates.peak_l4_goodput_rx_bps = *gp_hist.iter().max().unwrap() as f64;
        wifi.rates.session_l1_wire_bytes = 248_500_000;
        wifi.rates.session_l2_xdp_bytes = 240_100_000;
        wifi.rates.session_l3_kernel_rx_bytes = 235_000_000;
        wifi.rates.session_l4_goodput_bytes = 216_400_000;
        wifi.rates.session_tx_bytes = 52_300_000;
        wifi.rates.framing_overhead_bps = wifi.rates.l1_wire_rx_bps - wifi.rates.l3_kernel_rx_bps;
        wifi.rates.framing_overhead_pct = 6.0;
        wifi.rates.wire_to_nic_gap_bps = wifi.rates.l1_wire_rx_bps - wifi.rates.l2_xdp_rx_bps;
        wifi.rates.nic_to_kernel_gap_bps = wifi.rates.l2_xdp_rx_bps - wifi.rates.l3_kernel_rx_bps;
        wifi.rates.link_capacity_bps = Some(866_000_000.0);
        wifi.rates.link_utilization_pct = Some((wifi.rates.l1_wire_rx_bps / 866_000_000.0) * 100.0);
        wifi.rates.wire_bps_history = wire_hist;
        wifi.rates.rx_bps_history = rx_hist;
        wifi.rates.goodput_bps_history = gp_hist;
        wifi.rates.tx_bps_history = tx_hist;
        wifi.total_errors = 19;

        let mut eth = InterfaceSnapshot::default();
        eth.link = LinkInfo {
            ifindex: 3,
            name: "docker0".into(),
            kind: "bridge".into(),
            operstate: "DOWN".into(),
            is_up: false,
            mac: "02:42:ac:11:00:01".into(),
            mtu: 1500,
            ipv4_addrs: vec!["172.17.0.1/16".into()],
            ..Default::default()
        };
        eth.rates.l1_source = "Est. L1 (+24B/pkt)".into();
        eth.rates.rx_clean_pct = 100.0;

        let mut errors = ErrorSummary::default();
        errors.grand_total = 19;
        errors.grand_rate_per_sec = 2.4;
        errors.total_nic_hardware = 4;
        errors.total_driver_ring_xdp = 2;
        errors.total_kernel_ram = 13;
        errors.per_protocol_totals.insert(Protocol::Tcp, 13);
        errors.per_protocol_totals.insert(Protocol::Ethernet, 6);
        for i in 0..5u64 {
            errors.entries.push(ErrorEntry {
                interface: "wlp2s0".into(),
                level: ErrorLevel::KernelRam,
                protocol: Protocol::Tcp,
                error_type: format!("DROP:TCP_CSUM_{i}"),
                source: "eBPF kfree_skb".into(),
                count: i + 1,
                rate_per_sec: 0.4 * (i as f64 + 1.0),
                bytes: 360 * (i + 1),
                description: "Kernel rejected TCP segment due to bad checksum.".into(),
                hint: "Check L1 CRC errors first; if clean, suspect offload bug.".into(),
            });
        }

        Snapshot {
            hostname: "ELeMeNT".into(),
            sample_interval_ms: 500,
            is_root: true,
            ebpf_status: EbpfEngineStatus {
                active: true,
                tracepoints_attached: true,
                btf_reasons_loaded: 128,
                xdp_attached_count: 2,
                tc_attached_count: 2,
                status_message: "CO-RE eBPF probes attached (XDP + TC + tp_btf)".into(),
                ..Default::default()
            },
            interfaces: vec![wifi, eth],
            softnet: vec![
                SoftnetCpuStats {
                    cpu: 0,
                    processed: 142_000,
                    dropped: 0,
                    time_squeeze: 2,
                    received_rps: 1_240,
                    ..Default::default()
                },
                SoftnetCpuStats {
                    cpu: 1,
                    processed: 98_500,
                    dropped: 0,
                    time_squeeze: 0,
                    received_rps: 980,
                    ..Default::default()
                },
            ],
            errors,
            ..Default::default()
        }
    }

    fn color_to_rgb(c: ratatui::style::Color, is_fg: bool) -> [u8; 3] {
        use ratatui::style::Color::*;
        match c {
            Rgb(r, g, b) => [r, g, b],
            Reset => if is_fg { [226, 232, 240] } else { [13, 17, 23] },
            Black => [13, 17, 23],
            White => [248, 250, 252],
            Gray => [160, 174, 192],
            DarkGray => [100, 116, 139],
            Red | LightRed => [248, 113, 113],
            Green | LightGreen => [52, 211, 153],
            Blue | LightBlue => [96, 165, 250],
            Cyan | LightCyan => [56, 189, 248],
            Yellow | LightYellow => [251, 191, 36],
            Magenta | LightMagenta => [167, 139, 250],
            Indexed(_) => if is_fg { [226, 232, 240] } else { [13, 17, 23] },
        }
    }

    #[test]
    fn dump_visual_previews_if_requested() {
        let Ok(out_dir) = std::env::var("BTMON_DUMP_PREVIEW_DIR") else {
            return;
        };
        std::fs::create_dir_all(&out_dir).expect("create preview dir");
        let snap = sample_snapshot();
        let w = 138u16;
        let h = 34u16;
        for tab in 0..TAB_TITLES.len() {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            let mut state = AppState {
                active_tab: tab,
                ..Default::default()
            };
            terminal.draw(|f| render(f, &mut state, &snap)).unwrap();
            let buf = terminal.backend().buffer();
            let mut cells = Vec::with_capacity((w as usize) * (h as usize));
            for y in 0..h {
                for x in 0..w {
                    let cell = &buf[(x, y)];
                    let fg = color_to_rgb(cell.fg, true);
                    let bg = color_to_rgb(cell.bg, false);
                    let bold = cell.modifier.contains(ratatui::style::Modifier::BOLD);
                    cells.push(serde_json::json!({
                        "x": x, "y": y, "s": cell.symbol(), "fg": fg, "bg": bg, "b": bold
                    }));
                }
            }
            let payload = serde_json::json!({ "w": w, "h": h, "cells": cells });
            std::fs::write(
                format!("{out_dir}/tab_{tab}.json"),
                serde_json::to_string(&payload).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn scroll_down_clamps_and_single_scroll_up_moves_immediately() {
        let snap = sample_snapshot();
        let mut state = AppState {
            active_tab: 2, // Errors tab (5 rows)
            ..Default::default()
        };
        for _ in 0..50 {
            state.scroll_down(&snap, 1);
        }
        assert_eq!(state.error_scroll, 4, "must clamp at last row (len - 1)");
        state.scroll_up(&snap, 1);
        assert_eq!(
            state.error_scroll, 3,
            "single k press must move up immediately without lag"
        );
    }

    #[test]
    fn renders_all_tabs_at_120x35_and_80x24_without_panicking() {
        let snap = sample_snapshot();
        let empty = Snapshot::default();
        for (w, h) in [(120u16, 35u16), (80u16, 24u16)] {
            for tab in 0..TAB_TITLES.len() {
                for s in [&snap, &empty] {
                    let backend = TestBackend::new(w, h);
                    let mut terminal = Terminal::new(backend).unwrap();
                    let mut state = AppState {
                        active_tab: tab,
                        ..Default::default()
                    };
                    terminal
                        .draw(|f| render(f, &mut state, s))
                        .expect("draw must not panic");
                    let buf = terminal.backend().buffer();
                    let text: String = buf.content().iter().map(|c| c.symbol()).collect();
                    assert!(
                        text.contains("bettermon"),
                        "header missing on tab {tab} ({w}x{h})"
                    );
                    if tab == 2 && s.errors.grand_total > 0 {
                        assert!(
                            text.contains("bad checksum"),
                            "error description missing on Errors tab"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn formats_rates_in_bits_and_bytes() {
        use widgets::{fmt_rate_unit, NumberFormat, RateUnit};
        assert_eq!(
            fmt_rate_unit(8_000.0, RateUnit::Bits, NumberFormat::Approx),
            "8.0 Kbps"
        );
        assert_eq!(
            fmt_rate_unit(8_192.0, RateUnit::Bits, NumberFormat::Exact),
            "8192 bps"
        );
        assert_eq!(
            fmt_rate_unit(800.0, RateUnit::Bytes, NumberFormat::Approx),
            "100 B/s"
        );
        assert_eq!(
            fmt_rate_unit(8_192.0, RateUnit::Bytes, NumberFormat::Approx),
            "1.0 KiB/s"
        );
        assert_eq!(
            fmt_rate_unit(8_192.0, RateUnit::Bytes, NumberFormat::Exact),
            "1024 B/s"
        );
        assert_eq!(
            fmt_rate_unit(8_388_608.0, RateUnit::Bytes, NumberFormat::Approx),
            "1.00 MiB/s"
        );
        assert_eq!(
            fmt_rate_unit(8_589_934_592.0, RateUnit::Bytes, NumberFormat::Approx),
            "1.00 GiB/s"
        );
    }

    #[test]
    fn formats_numbers_approx_and_exact() {
        use widgets::{
            fmt_bytes_mode, fmt_count_mode, fmt_pps_mode, fmt_rate_mode, NumberFormat,
        };
        assert_eq!(fmt_count_mode(999, NumberFormat::Approx), "999");
        assert_eq!(fmt_count_mode(1423, NumberFormat::Approx), "1.4K");
        assert_eq!(fmt_count_mode(1423, NumberFormat::Exact), "1423");
        assert_eq!(fmt_count_mode(1_450_000, NumberFormat::Approx), "1.45M");
        assert_eq!(fmt_count_mode(1_450_000, NumberFormat::Exact), "1450000");
        assert_eq!(fmt_bytes_mode(2048, NumberFormat::Approx), "2.0 KiB");
        assert_eq!(fmt_bytes_mode(2048, NumberFormat::Exact), "2048 B");
        assert_eq!(fmt_pps_mode(3950.0, NumberFormat::Approx), "4.0 Kpps");
        assert_eq!(fmt_pps_mode(3950.0, NumberFormat::Exact), "3950 pps");
        assert_eq!(fmt_rate_mode(1500.0, NumberFormat::Approx), "1.5k/s");
        assert_eq!(fmt_rate_mode(1500.0, NumberFormat::Exact), "1500.0/s");
    }

    #[test]
    fn renders_approx_and_exact_modes() {
        use widgets::{DisplayPrefs, NumberFormat, RateUnit};
        let snap = sample_snapshot();

        // Bits + Approx on Overview
        let mut terminal = Terminal::new(TestBackend::new(138, 34)).unwrap();
        let mut state = AppState {
            active_tab: 0,
            display: DisplayPrefs {
                rate_unit: RateUnit::Bits,
                number_format: NumberFormat::Approx,
            },
            ..Default::default()
        };
        terminal.draw(|f| render(f, &mut state, &snap)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("Num:Approx"), "expected footer Num:Approx");
        assert!(text.contains("1.4K"), "expected approx RX pkts 1.4K");
        assert!(text.contains("Mbps"), "expected approx bit rate Mbps");

        // Bits + Exact on Overview & Rates
        for tab in [0usize, 1usize] {
            let mut terminal = Terminal::new(TestBackend::new(138, 34)).unwrap();
            let mut state = AppState {
                active_tab: tab,
                display: DisplayPrefs {
                    rate_unit: RateUnit::Bits,
                    number_format: NumberFormat::Exact,
                },
                ..Default::default()
            };
            terminal.draw(|f| render(f, &mut state, &snap)).unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains("Num:Exact"), "expected footer Num:Exact");
            assert!(text.contains("1423"), "expected exact RX pkts 1423 on tab {tab}");
            assert!(text.contains(" bps"), "expected exact bps rate on tab {tab}");
        }

        // Bytes + Exact on Overview & Rates
        for tab in [0usize, 1usize] {
            let mut terminal = Terminal::new(TestBackend::new(138, 34)).unwrap();
            let mut state = AppState {
                active_tab: tab,
                display: DisplayPrefs {
                    rate_unit: RateUnit::Bytes,
                    number_format: NumberFormat::Exact,
                },
                ..Default::default()
            };
            terminal.draw(|f| render(f, &mut state, &snap)).unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(text.contains("1423"), "expected exact RX pkts 1423 on tab {tab}");
            assert!(text.contains(" B/s"), "expected exact B/s rate on tab {tab}");
            if tab == 1 {
                assert!(text.contains("248500000 B"), "expected exact session bytes on Rates tab");
            }
        }
    }

    #[test]
    fn renders_tuning_tab_domains_and_modals_without_panicking() {
        use crate::tuning::{TuningDomain, TuningItem, ValueKind};
        use tabs::tuning::TuningModal;

        let snap = sample_snapshot();
        let sys_item = TuningItem {
            id: "net.core.rmem_max".into(),
            domain: TuningDomain::Sysctl,
            group: "Core Buffers & Queues".into(),
            name: "net.core.rmem_max".into(),
            interface: None,
            current: "16777216".into(),
            original: "212992".into(),
            kind: ValueKind::Uint {
                min: 4096,
                max: None,
                unit: "B",
            },
            read_only: false,
            available: true,
            modified: true,
            persisted: true,
            description: "Maximum allowed socket receive buffer size.".into(),
            hint: "Raise for high-BDP links.".into(),
            warning: None,
            ethtool_meta: None,
        };
        let eth_item = TuningItem {
            id: "ethtool:Offloads:generic-receive-offload".into(),
            domain: TuningDomain::Ethtool,
            group: "Offloads & Features".into(),
            name: "generic-receive-offload".into(),
            interface: Some("wlp2s0".into()),
            current: "on".into(),
            original: "on".into(),
            kind: ValueKind::OnOff,
            read_only: false,
            available: true,
            modified: false,
            persisted: false,
            description: "Merges consecutive incoming packets (GRO).".into(),
            hint: "Keep ON for throughput.".into(),
            warning: None,
            ethtool_meta: None,
        };

        for (w, h) in [(120u16, 35u16), (80u16, 24u16)] {
            for (domain, modal) in [
                (TuningDomain::Sysctl, TuningModal::None),
                (TuningDomain::Ethtool, TuningModal::None),
                (
                    TuningDomain::Sysctl,
                    TuningModal::Edit {
                        item_id: "net.core.rmem_max".into(),
                        input: "16777216".into(),
                        error: Some("sample error".into()),
                    },
                ),
                (TuningDomain::Sysctl, TuningModal::ConfirmRevertAll),
            ] {
                let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
                let mut state = AppState {
                    active_tab: 5,
                    ..Default::default()
                };
                state.tuning.domain = domain;
                state.tuning.loaded_once = true;
                state.tuning.sysctl_items = vec![sys_item.clone()];
                state.tuning.ethtool_items = vec![eth_item.clone()];
                state.tuning.modal = modal;
                terminal
                    .draw(|f| render(f, &mut state, &snap))
                    .expect("tuning tab draw must not panic");
                let text: String = terminal
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect();
                assert!(
                    text.contains("6 Tuning") || text.contains("6:Tune"),
                    "expected tab 6 label at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn renders_errors_tab_reset_badge_cleanly() {
        let mut snap = sample_snapshot();
        snap.errors.reset_active = true;
        snap.errors.reset_elapsed_secs = Some(65);
        snap.errors.grand_total = 0;
        snap.errors.grand_rate_per_sec = 0.0;
        snap.errors.total_physical_phy = 0;
        snap.errors.total_nic_hardware = 0;
        snap.errors.total_driver_ring_xdp = 0;
        snap.errors.total_kernel_ram = 0;
        snap.errors.total_socket_protocol = 0;
        snap.errors.per_protocol_totals.clear();
        snap.errors.entries.clear();

        let mut terminal = Terminal::new(TestBackend::new(138, 34)).unwrap();
        let mut state = AppState {
            active_tab: 2,
            ..Default::default()
        };
        terminal
            .draw(|f| render(f, &mut state, &snap))
            .expect("errors tab draw must not panic");
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("TOTAL (RESET)"), "expected TOTAL (RESET) KPI card");
        assert!(text.contains("Since Reset"), "expected Since Reset badge");
        assert!(text.contains("1m05s"), "expected formatted elapsed 1m05s");
        assert!(text.contains("[c] Reset"), "expected footer reset hint");
        assert!(text.contains("[C] Full"), "expected footer restore hint");
    }
}
