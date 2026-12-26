pub mod error_catalog;

use crate::collectors::ethtool::classify_vendor_stat_error;
use crate::ebpf::btf::DropReasonResolver;
use crate::ebpf::{EbpfRawData, IfaceAttachState};
use crate::model::{
    EbpfEngineStatus, EbpfIfaceSnapshot, ErrorEntry, ErrorLevel, ErrorSummary, EthtoolInfo,
    InterfaceSnapshot, LinkInfo, Protocol, RateComparison, Snapshot, SnmpSummary, SoftnetCpuStats,
    TcStats, XdpStats,
};
use std::collections::{HashMap, VecDeque};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_HISTORY: usize = 120;
/// Live smoothing window (seconds) so bursty Wi-Fi/Ethernet traffic never flickers to 0 bps.
const LIVE_WINDOW_SECS: f64 = 3.0;
/// Long-term rolling average window (seconds).
const AVG_WINDOW_SECS: f64 = 30.0;
/// IEEE 802.3 Ethernet L1 framing overhead per frame:
/// 8B Preamble/SFD + 4B FCS + 12B Inter-Frame Gap = 24 bytes.
pub const ETHERNET_L1_OVERHEAD_BYTES: f64 = 24.0;
/// IEEE 802.11 Wi-Fi MAC/FCS/PLCP overhead approximation per frame.
pub const WIFI_L1_OVERHEAD_BYTES: f64 = 36.0;
/// Estimated average L2+L3+L4 header overhead deducted when estimating L4 Goodput.
const ESTIMATED_HEADERS_PER_PKT: f64 = 54.0;

#[derive(Clone, Copy)]
struct SampleWindowPoint {
    ts: Instant,
    dt: f64,
    dl1_bytes: u64,
    dl1_pkts: u64,
    dxdp_bytes: u64,
    dxdp_pkts: u64,
    drx_bytes: u64,
    drx_pkts: u64,
    dtx_bytes: u64,
    dtx_pkts: u64,
    ddrop_bytes: u64,
    dhw_rx_err_pkts: u64,
    drx_dropped_pkts: u64,
    dkfree_drop_pkts: u64,
    dbad_csum_pkts: u64,
    avg_pkt_bytes: f64,
    xdp_attached: bool,
    overhead_per_pkt: f64,
}

#[derive(Default)]
struct PrevIfaceSample {
    rx_bytes: u64,
    rx_packets: u64,
    tx_bytes: u64,
    tx_packets: u64,
    l1_bytes: u64,
    l1_packets: u64,
    l1_source: String,
    xdp_rx_bytes: u64,
    xdp_rx_packets: u64,
    drop_bytes: u64,
    hw_rx_err_pkts: u64,
    rx_dropped_pkts: u64,
    kfree_drop_pkts: u64,
    bad_csum_pkts: u64,
    vendor_stats: HashMap<String, u64>,
    window: VecDeque<SampleWindowPoint>,
    peak_l1_wire_rx_bps: f64,
    peak_l2_xdp_rx_bps: f64,
    peak_l3_kernel_rx_bps: f64,
    peak_l4_goodput_rx_bps: f64,
    peak_tx_bps: f64,
    session_l1_wire_bytes: u64,
    session_l2_xdp_bytes: u64,
    session_l3_kernel_rx_bytes: u64,
    session_l4_goodput_bytes: u64,
    session_tx_bytes: u64,
    session_rx_with_errors_bytes: u64,
    session_rx_without_errors_bytes: u64,
    rx_bps_history: Vec<u64>,
    tx_bps_history: Vec<u64>,
    wire_bps_history: Vec<u64>,
    goodput_bps_history: Vec<u64>,
    err_rate_history: Vec<u64>,
    total_errors: u64,
}

type ErrorKey = (String, ErrorLevel, Protocol, String, String);
type ErrorRateKey = (String, Protocol, String, String);

/// Computes live 3-level data rates, histories, and unified error aggregations across all layers.
pub struct MetricsEngine {
    last_time: Option<Instant>,
    sample_count: u64,
    prev_ifaces: HashMap<u32, PrevIfaceSample>,
    prev_error_counts: HashMap<ErrorRateKey, u64>,
    error_baseline: HashMap<ErrorKey, (u64, u64)>,
    error_reset_time: Option<Instant>,
    pending_error_reset: bool,
    pending_error_restore: bool,
}

impl Default for MetricsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsEngine {
    pub fn new() -> Self {
        Self {
            last_time: None,
            sample_count: 0,
            prev_ifaces: HashMap::new(),
            prev_error_counts: HashMap::new(),
            error_baseline: HashMap::new(),
            error_reset_time: None,
            pending_error_reset: false,
            pending_error_restore: false,
        }
    }

    pub fn reset_error_counters(&mut self) {
        self.pending_error_reset = true;
        self.pending_error_restore = false;
    }

    pub fn restore_cumulative_errors(&mut self) {
        self.error_baseline.clear();
        self.error_reset_time = None;
        self.pending_error_reset = false;
        self.pending_error_restore = true;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_snapshot(
        &mut self,
        now: Instant,
        interval_ms: u64,
        is_root: bool,
        hostname: String,
        kernel_release: String,
        links: Vec<LinkInfo>,
        mut ethtools: HashMap<u32, EthtoolInfo>,
        ebpf_status: EbpfEngineStatus,
        ebpf_raw: &EbpfRawData,
        attached_ifaces: &HashMap<u32, IfaceAttachState>,
        resolver: &DropReasonResolver,
        softnet: Vec<SoftnetCpuStats>,
        snmp: SnmpSummary,
    ) -> Snapshot {
        let dt = self
            .last_time
            .map(|prev| now.duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);
        let valid_dt = dt > 0.001;
        self.last_time = Some(now);
        self.sample_count += 1;

        let mut ifname_by_idx: HashMap<u32, String> = HashMap::new();
        for l in &links {
            ifname_by_idx.insert(l.ifindex, l.name.clone());
        }

        // Pre-sum drop totals per interface from eBPF drop map.
        let mut drop_totals_by_if: HashMap<u32, (u64, u64)> = HashMap::new();
        for (k, v) in &ebpf_raw.drops {
            let entry = drop_totals_by_if.entry(k.ifindex).or_insert((0, 0));
            entry.0 += v.count;
            entry.1 += v.bytes;
        }

        let mut interfaces = Vec::with_capacity(links.len());
        let mut raw_errors: Vec<ErrorEntry> = Vec::new();

        for link in links {
            let idx = link.ifindex;
            let mut eth = ethtools.remove(&idx).unwrap_or_default();
            let ebpf_snap = build_ebpf_iface_snapshot(
                idx,
                ebpf_raw,
                attached_ifaces.get(&idx),
                drop_totals_by_if.get(&idx).copied().unwrap_or((0, 0)),
            );

            // Collect per-interface errors across levels 1..3.
            collect_iface_errors(&link, &eth, &ebpf_snap, &mut raw_errors);

            // Compute vendor stat rates.
            let prev = self.prev_ifaces.entry(idx).or_default();
            if valid_dt {
                for (name, val) in &eth.vendor_stats {
                    let prev_val = prev.vendor_stats.get(name).copied().unwrap_or(*val);
                    let delta = val.saturating_sub(prev_val);
                    eth.vendor_stat_rates
                        .insert(name.clone(), delta as f64 / dt);
                }
            }

            // Pick best L1 (pre-NIC physical/MAC/Wi-Fi) cumulative source.
            let (l1_bytes, l1_packets, l1_source) = select_l1_counters(&link, &eth);
            let overhead_per_pkt = if eth.is_wireless && l1_source.starts_with("Wi-Fi") {
                WIFI_L1_OVERHEAD_BYTES
            } else {
                ETHERNET_L1_OVERHEAD_BYTES
            };

            let hw_rx_err_pkts = link
                .stats64
                .rx_errors
                .max(
                    link.stats64.rx_crc_errors
                        + link.stats64.rx_frame_errors
                        + link.stats64.rx_length_errors
                        + link.stats64.rx_fifo_errors
                        + link.stats64.rx_over_errors
                        + link.stats64.rx_missed_errors,
                )
                .saturating_add(eth.wifi_rx_drop_misc.unwrap_or(0))
                .saturating_add(eth.std_stats.phydev_rx_errors.unwrap_or(0));
            let rx_dropped_pkts = link.stats64.rx_dropped;
            let kfree_drop_pkts = ebpf_snap.drop_count_total;
            let bad_csum_pkts = ebpf_snap.xdp.csum_bad_ipv4
                + ebpf_snap.tc.ipv4_bad
                + ebpf_snap.tc.tcp_bad
                + ebpf_snap.tc.udp_bad
                + ebpf_snap.tc.icmp_bad;

            let rates = if valid_dt {
                let dl1_b = if prev.l1_source == l1_source {
                    l1_bytes.saturating_sub(prev.l1_bytes)
                } else {
                    0
                };
                let dl1_p = if prev.l1_source == l1_source {
                    l1_packets.saturating_sub(prev.l1_packets)
                } else {
                    0
                };
                let drx_bytes = link.stats64.rx_bytes.saturating_sub(prev.rx_bytes);
                let drx_pkts = link.stats64.rx_packets.saturating_sub(prev.rx_packets);
                let raw_avg = if drx_pkts > 0 {
                    drx_bytes as f64 / drx_pkts as f64
                } else if link.stats64.rx_packets > 0 {
                    link.stats64.rx_bytes as f64 / link.stats64.rx_packets as f64
                } else {
                    512.0
                };
                let avg_pkt_bytes = raw_avg.clamp(64.0, link.mtu.max(1500) as f64);

                let pt = SampleWindowPoint {
                    ts: now,
                    dt,
                    dl1_bytes: dl1_b,
                    dl1_pkts: dl1_p,
                    dxdp_bytes: ebpf_snap.xdp.rx_bytes.saturating_sub(prev.xdp_rx_bytes),
                    dxdp_pkts: ebpf_snap.xdp.rx_packets.saturating_sub(prev.xdp_rx_packets),
                    drx_bytes,
                    drx_pkts,
                    dtx_bytes: link.stats64.tx_bytes.saturating_sub(prev.tx_bytes),
                    dtx_pkts: link.stats64.tx_packets.saturating_sub(prev.tx_packets),
                    ddrop_bytes: ebpf_snap.drop_bytes_total.saturating_sub(prev.drop_bytes),
                    dhw_rx_err_pkts: hw_rx_err_pkts.saturating_sub(prev.hw_rx_err_pkts),
                    drx_dropped_pkts: rx_dropped_pkts.saturating_sub(prev.rx_dropped_pkts),
                    dkfree_drop_pkts: kfree_drop_pkts.saturating_sub(prev.kfree_drop_pkts),
                    dbad_csum_pkts: bad_csum_pkts.saturating_sub(prev.bad_csum_pkts),
                    avg_pkt_bytes,
                    xdp_attached: ebpf_snap.xdp_attached,
                    overhead_per_pkt,
                };

                // Update session totals.
                let wire_inc = pt
                    .dl1_bytes
                    .saturating_add((pt.dl1_pkts as f64 * overhead_per_pkt).round() as u64);
                let l2_inc = if pt.xdp_attached && (pt.dxdp_bytes > 0 || pt.dxdp_pkts > 0) {
                    pt.dxdp_bytes
                } else {
                    pt.drx_bytes
                };
                let hdr_inc = (pt.drx_pkts as f64 * ESTIMATED_HEADERS_PER_PKT).round() as u64;
                let gp_inc = pt
                    .drx_bytes
                    .saturating_sub(pt.ddrop_bytes)
                    .saturating_sub(hdr_inc);
                let pre_lost_inc = ((pt.dhw_rx_err_pkts + pt.drx_dropped_pkts) as f64
                    * pt.avg_pkt_bytes)
                    .round() as u64;
                let in_err_inc = pt
                    .ddrop_bytes
                    .max((pt.dbad_csum_pkts as f64 * pt.avg_pkt_bytes).round() as u64)
                    .min(pt.drx_bytes);
                let with_err_inc = pt.drx_bytes.saturating_add(pre_lost_inc);
                let without_err_inc = pt.drx_bytes.saturating_sub(in_err_inc);

                prev.session_l1_wire_bytes = prev.session_l1_wire_bytes.saturating_add(wire_inc);
                prev.session_l2_xdp_bytes = prev.session_l2_xdp_bytes.saturating_add(l2_inc);
                prev.session_l3_kernel_rx_bytes =
                    prev.session_l3_kernel_rx_bytes.saturating_add(pt.drx_bytes);
                prev.session_l4_goodput_bytes =
                    prev.session_l4_goodput_bytes.saturating_add(gp_inc);
                prev.session_tx_bytes = prev.session_tx_bytes.saturating_add(pt.dtx_bytes);
                prev.session_rx_with_errors_bytes =
                    prev.session_rx_with_errors_bytes.saturating_add(with_err_inc);
                prev.session_rx_without_errors_bytes = prev
                    .session_rx_without_errors_bytes
                    .saturating_add(without_err_inc);

                // Push into 30s ring buffer and prune old samples.
                prev.window.push_back(pt);
                while let Some(front) = prev.window.front() {
                    if now.duration_since(front.ts).as_secs_f64() > AVG_WINDOW_SECS {
                        prev.window.pop_front();
                    } else {
                        break;
                    }
                }

                // Compute raw instantaneous, 3s smoothed live, and 30s average rates.
                let inst = compute_rates_from_point(&pt, &l1_source, eth.speed_mbps);
                let mut live =
                    compute_window_rates(&prev.window, now, LIVE_WINDOW_SECS, &l1_source, eth.speed_mbps);
                let avg30 =
                    compute_window_rates(&prev.window, now, AVG_WINDOW_SECS, &l1_source, eth.speed_mbps);

                prev.peak_l1_wire_rx_bps = prev.peak_l1_wire_rx_bps.max(live.l1_wire_rx_bps);
                prev.peak_l2_xdp_rx_bps = prev.peak_l2_xdp_rx_bps.max(live.l2_xdp_rx_bps);
                prev.peak_l3_kernel_rx_bps = prev.peak_l3_kernel_rx_bps.max(live.l3_kernel_rx_bps);
                prev.peak_l4_goodput_rx_bps =
                    prev.peak_l4_goodput_rx_bps.max(live.l4_goodput_rx_bps);
                prev.peak_tx_bps = prev.peak_tx_bps.max(live.l3_kernel_tx_bps);

                live.inst_l1_wire_rx_bps = inst.l1_wire_rx_bps;
                live.inst_l3_kernel_rx_bps = inst.l3_kernel_rx_bps;
                live.avg30_l1_wire_rx_bps = avg30.l1_wire_rx_bps;
                live.avg30_l2_xdp_rx_bps = avg30.l2_xdp_rx_bps;
                live.avg30_l3_kernel_rx_bps = avg30.l3_kernel_rx_bps;
                live.avg30_l4_goodput_rx_bps = avg30.l4_goodput_rx_bps;
                live.avg30_tx_bps = avg30.l3_kernel_tx_bps;
                live.peak_l1_wire_rx_bps = prev.peak_l1_wire_rx_bps;
                live.peak_l2_xdp_rx_bps = prev.peak_l2_xdp_rx_bps;
                live.peak_l3_kernel_rx_bps = prev.peak_l3_kernel_rx_bps;
                live.peak_l4_goodput_rx_bps = prev.peak_l4_goodput_rx_bps;
                live.peak_tx_bps = prev.peak_tx_bps;
                live.session_l1_wire_bytes = prev.session_l1_wire_bytes;
                live.session_l2_xdp_bytes = prev.session_l2_xdp_bytes;
                live.session_l3_kernel_rx_bytes = prev.session_l3_kernel_rx_bytes;
                live.session_l4_goodput_bytes = prev.session_l4_goodput_bytes;
                live.session_tx_bytes = prev.session_tx_bytes;
                live.session_rx_with_errors_bytes = prev.session_rx_with_errors_bytes;
                live.session_rx_without_errors_bytes = prev.session_rx_without_errors_bytes;
                live
            } else {
                RateComparison {
                    l1_source: l1_source.clone(),
                    rx_clean_pct: 100.0,
                    link_capacity_bps: eth.speed_mbps.map(|m| m as f64 * 1_000_000.0),
                    rx_bps_history: prev.rx_bps_history.clone(),
                    tx_bps_history: prev.tx_bps_history.clone(),
                    wire_bps_history: prev.wire_bps_history.clone(),
                    goodput_bps_history: prev.goodput_bps_history.clone(),
                    err_rate_history: prev.err_rate_history.clone(),
                    ..Default::default()
                }
            };

            // Update rolling histories from the 3s smoothed values for continuous curves.
            let mut rx_hist = prev.rx_bps_history.clone();
            let mut tx_hist = prev.tx_bps_history.clone();
            let mut wire_hist = prev.wire_bps_history.clone();
            let mut gp_hist = prev.goodput_bps_history.clone();
            if valid_dt {
                push_history(&mut rx_hist, rates.l3_kernel_rx_bps.round() as u64);
                push_history(&mut tx_hist, rates.l3_kernel_tx_bps.round() as u64);
                push_history(&mut wire_hist, rates.l1_wire_rx_bps.round() as u64);
                push_history(&mut gp_hist, rates.l4_goodput_rx_bps.round() as u64);
            }

            prev.rx_bytes = link.stats64.rx_bytes;
            prev.rx_packets = link.stats64.rx_packets;
            prev.tx_bytes = link.stats64.tx_bytes;
            prev.tx_packets = link.stats64.tx_packets;
            prev.l1_bytes = l1_bytes;
            prev.l1_packets = l1_packets;
            prev.l1_source = l1_source;
            prev.xdp_rx_bytes = ebpf_snap.xdp.rx_bytes;
            prev.xdp_rx_packets = ebpf_snap.xdp.rx_packets;
            prev.drop_bytes = ebpf_snap.drop_bytes_total;
            prev.hw_rx_err_pkts = hw_rx_err_pkts;
            prev.rx_dropped_pkts = rx_dropped_pkts;
            prev.kfree_drop_pkts = kfree_drop_pkts;
            prev.bad_csum_pkts = bad_csum_pkts;
            prev.vendor_stats = eth.vendor_stats.iter().cloned().collect();
            prev.rx_bps_history = rx_hist.clone();
            prev.tx_bps_history = tx_hist.clone();
            prev.wire_bps_history = wire_hist.clone();
            prev.goodput_bps_history = gp_hist.clone();

            let mut final_rates = rates;
            final_rates.rx_bps_history = rx_hist;
            final_rates.tx_bps_history = tx_hist;
            final_rates.wire_bps_history = wire_hist;
            final_rates.goodput_bps_history = gp_hist;

            interfaces.push(InterfaceSnapshot {
                link,
                ethtool: eth,
                ebpf: ebpf_snap,
                rates: final_rates,
                total_errors: 0,
                error_rate_per_sec: 0.0,
            });
        }

        // eBPF skb:kfree_skb drop attribution entries.
        for (key, val) in &ebpf_raw.drops {
            if val.count == 0 {
                continue;
            }
            let iface = ifname_by_idx
                .get(&key.ifindex)
                .cloned()
                .unwrap_or_else(|| {
                    if key.ifindex == 0 {
                        "kernel (unassigned)".to_string()
                    } else {
                        format!("ifindex:{}", key.ifindex)
                    }
                });
            let reason_name = resolver.resolve(key.reason);
            let proto = Protocol::from_eth_and_ip(key.eth_proto, key.ip_proto);
            raw_errors.push(ErrorEntry {
                interface: iface,
                level: ErrorLevel::KernelRam,
                protocol: proto,
                error_type: format!("DROP:{reason_name}"),
                source: "eBPF kfree_skb".to_string(),
                count: val.count,
                rate_per_sec: 0.0,
                bytes: val.bytes,
                description: String::new(),
                hint: String::new(),
            });
        }

        // SoftIRQ /proc/net/softnet_stat errors.
        let softnet_dropped: u64 = softnet.iter().map(|c| c.dropped).sum();
        let softnet_squeeze: u64 = softnet.iter().map(|c| c.time_squeeze).sum();
        raw_errors.push(ErrorEntry {
            interface: "system (SoftIRQ)".to_string(),
            level: ErrorLevel::DriverRingXdp,
            protocol: Protocol::Ethernet,
            error_type: "softnet_dropped".to_string(),
            source: "procfs softnet".to_string(),
            count: softnet_dropped,
            rate_per_sec: 0.0,
            bytes: 0,
            description: String::new(),
            hint: String::new(),
        });
        raw_errors.push(ErrorEntry {
            interface: "system (SoftIRQ)".to_string(),
            level: ErrorLevel::DriverRingXdp,
            protocol: Protocol::Ethernet,
            error_type: "softnet_time_squeeze".to_string(),
            source: "procfs softnet".to_string(),
            count: softnet_squeeze,
            rate_per_sec: 0.0,
            bytes: 0,
            description: String::new(),
            hint: String::new(),
        });

        // L4 Socket / Protocol errors from /proc/net/snmp & /proc/net/netstat.
        collect_snmp_errors(&snmp, &mut raw_errors);

        // Merge duplicate entries sharing the same ErrorKey before baseline handling.
        let mut merged_errors: Vec<ErrorEntry> = Vec::with_capacity(raw_errors.len());
        let mut key_to_idx: HashMap<ErrorKey, usize> = HashMap::with_capacity(raw_errors.len());
        for entry in raw_errors {
            let key = error_key(&entry);
            if let Some(&idx) = key_to_idx.get(&key) {
                let dst = &mut merged_errors[idx];
                dst.count = dst.count.saturating_add(entry.count);
                dst.bytes = dst.bytes.saturating_add(entry.bytes);
            } else {
                key_to_idx.insert(key, merged_errors.len());
                merged_errors.push(entry);
            }
        }
        let mut raw_errors = merged_errors;

        let just_reset = std::mem::take(&mut self.pending_error_reset);
        let just_restored = std::mem::take(&mut self.pending_error_restore);

        if just_reset {
            self.error_baseline.clear();
            self.error_reset_time = Some(now);
            for e in &mut raw_errors {
                self.error_baseline.insert(error_key(e), (e.count, e.bytes));
                e.count = 0;
                e.bytes = 0;
            }
            self.prev_error_counts.clear();
        } else if self.error_reset_time.is_some() {
            for e in &mut raw_errors {
                let key = error_key(e);
                if let Some((base_cnt, base_bytes)) = self.error_baseline.get_mut(&key) {
                    if e.count < *base_cnt {
                        *base_cnt = e.count;
                    }
                    if e.bytes < *base_bytes {
                        *base_bytes = e.bytes;
                    }
                    e.count = e.count.saturating_sub(*base_cnt);
                    e.bytes = e.bytes.saturating_sub(*base_bytes);
                }
            }
        }

        // Compute per-entry rates & aggregate totals.
        let error_rate_valid_dt = valid_dt && !just_reset && !just_restored;
        let mut errors =
            aggregate_errors(raw_errors, &mut self.prev_error_counts, dt, error_rate_valid_dt);
        errors.reset_active = self.error_reset_time.is_some();
        errors.reset_elapsed_secs = self
            .error_reset_time
            .map(|t| now.saturating_duration_since(t).as_secs());

        // Backfill per-interface total_errors and error_rate_per_sec + history.
        for iface in &mut interfaces {
            let total = errors
                .per_interface_totals
                .get(&iface.link.name)
                .copied()
                .unwrap_or(0);
            let prev = self.prev_ifaces.entry(iface.link.ifindex).or_default();
            if just_reset {
                prev.total_errors = 0;
                prev.err_rate_history.clear();
                iface.total_errors = 0;
                iface.error_rate_per_sec = 0.0;
                iface.rates.err_rate_history.clear();
            } else if just_restored {
                prev.total_errors = total;
                iface.total_errors = total;
                iface.error_rate_per_sec = 0.0;
                iface.rates.err_rate_history = prev.err_rate_history.clone();
            } else {
                let err_rate = if valid_dt {
                    total.saturating_sub(prev.total_errors) as f64 / dt
                } else {
                    0.0
                };
                prev.total_errors = total;
                if valid_dt {
                    push_history(&mut prev.err_rate_history, err_rate.round() as u64);
                }
                iface.total_errors = total;
                iface.error_rate_per_sec = err_rate;
                iface.rates.err_rate_history = prev.err_rate_history.clone();
            }
        }

        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);

        Snapshot {
            timestamp_unix_ms: ts_ms,
            sample_interval_ms: interval_ms,
            sample_count: self.sample_count,
            is_root,
            hostname,
            kernel_release,
            ebpf_status,
            interfaces,
            softnet,
            snmp,
            errors,
        }
    }
}

fn push_history(hist: &mut Vec<u64>, val: u64) {
    if hist.len() >= MAX_HISTORY {
        hist.remove(0);
    }
    hist.push(val);
}

fn build_ebpf_iface_snapshot(
    ifindex: u32,
    raw: &EbpfRawData,
    attach: Option<&IfaceAttachState>,
    drops: (u64, u64),
) -> EbpfIfaceSnapshot {
    let xdp_raw = raw.xdp.get(&ifindex).copied().unwrap_or_default();
    let tc_raw = raw.tc.get(&ifindex).copied().unwrap_or_default();
    let k_raw = raw.kernel.get(&ifindex).copied().unwrap_or_default();

    EbpfIfaceSnapshot {
        xdp_attached: attach.map(|a| a.xdp_attached).unwrap_or(false),
        xdp_mode: attach
            .map(|a| a.xdp_mode.clone())
            .unwrap_or_else(|| "OFF".to_string()),
        tc_attached: attach.map(|a| a.tc_attached).unwrap_or(false),
        xdp: XdpStats {
            rx_packets: xdp_raw.rx_packets,
            rx_bytes: xdp_raw.rx_bytes,
            proto_ipv4: xdp_raw.proto_ipv4,
            proto_ipv6: xdp_raw.proto_ipv6,
            proto_arp: xdp_raw.proto_arp,
            proto_vlan: xdp_raw.proto_vlan,
            proto_tcp: xdp_raw.proto_tcp,
            proto_udp: xdp_raw.proto_udp,
            proto_icmp: xdp_raw.proto_icmp,
            proto_icmpv6: xdp_raw.proto_icmpv6,
            proto_other: xdp_raw.proto_other,
            csum_checked_ipv4: xdp_raw.csum_checked_ipv4,
            csum_bad_ipv4: xdp_raw.csum_bad_ipv4,
            csum_repaired_ipv4: xdp_raw.csum_repaired_ipv4,
        },
        tc: TcStats {
            rx_packets: tc_raw.rx_packets,
            rx_bytes: tc_raw.rx_bytes,
            ipv4_checked: tc_raw.ipv4_checked,
            ipv4_bad: tc_raw.ipv4_bad,
            ipv4_repaired: tc_raw.ipv4_repaired,
            tcp_checked: tc_raw.tcp_checked,
            tcp_bad: tc_raw.tcp_bad,
            tcp_repaired: tc_raw.tcp_repaired,
            udp_checked: tc_raw.udp_checked,
            udp_bad: tc_raw.udp_bad,
            udp_repaired: tc_raw.udp_repaired,
            icmp_checked: tc_raw.icmp_checked,
            icmp_bad: tc_raw.icmp_bad,
            icmp_repaired: tc_raw.icmp_repaired,
            l4_skipped_large_or_gso: tc_raw.l4_skipped_large_or_gso,
            hw_csum_unnecessary: tc_raw.hw_csum_unnecessary,
        },
        kernel_rx_packets: k_raw.netif_rx_packets,
        kernel_rx_bytes: k_raw.netif_rx_bytes,
        kernel_tx_packets: k_raw.xmit_packets,
        kernel_tx_bytes: k_raw.xmit_bytes,
        kernel_tx_errors: k_raw.xmit_errors,
        drop_count_total: drops.0,
        drop_bytes_total: drops.1,
    }
}

/// Selects best physical/wire cumulative counters from `ethtool` standard PHY/MAC stats
/// or `nl80211` Wi-Fi station stats, falling back to Kernel `stats64` + error/missed counts.
pub fn select_l1_counters(link: &LinkInfo, eth: &EthtoolInfo) -> (u64, u64, String) {
    if let (Some(bytes), Some(pkts)) = (eth.std_stats.phydev_rx_bytes, eth.std_stats.phydev_rx_pkts)
    {
        if bytes > 0 || pkts > 0 {
            let errs = eth.std_stats.phydev_rx_errors.unwrap_or(0);
            return (bytes, pkts + errs, "PHY HW".to_string());
        }
    }
    if let (Some(bytes), Some(pkts)) = (eth.std_stats.mac_rx_bytes, eth.std_stats.mac_rx_pkts) {
        if bytes > 0 || pkts > 0 {
            let errs = eth.std_stats.mac_fcs_errors.unwrap_or(0)
                + eth.std_stats.mac_align_errors.unwrap_or(0)
                + eth.std_stats.mac_rx_internal_errors.unwrap_or(0);
            return (bytes, pkts + errs, "MAC HW".to_string());
        }
    }
    if eth.is_wireless {
        if let (Some(bytes), Some(pkts)) = (eth.wifi_rx_bytes, eth.wifi_rx_packets) {
            if bytes > 0 || pkts > 0 {
                let drops = eth.wifi_rx_drop_misc.unwrap_or(0);
                return (bytes, pkts + drops, "Wi-Fi PHY (nl80211)".to_string());
            }
        }
    }
    let rx_pkts_total = link.stats64.rx_packets
        + link.stats64.rx_errors
        + link.stats64.rx_missed_errors
        + link.stats64.rx_crc_errors;
    (
        link.stats64.rx_bytes,
        rx_pkts_total,
        "Est. L1 (+24B/pkt)".to_string(),
    )
}

/// Pure rate calculation helper comparing L1 Wire/PHY, L2 XDP, L3 Kernel RAM, and L4 Goodput.
#[allow(clippy::too_many_arguments)]
pub fn compute_rates_math(
    delta_l1_bytes: u64,
    delta_l1_pkts: u64,
    l1_source: &str,
    delta_xdp_bytes: u64,
    delta_xdp_pkts: u64,
    xdp_attached: bool,
    delta_rx_bytes: u64,
    delta_rx_pkts: u64,
    delta_tx_bytes: u64,
    delta_tx_pkts: u64,
    delta_drop_bytes: u64,
    speed_mbps: Option<u32>,
    dt: f64,
) -> RateComparison {
    compute_rates_math_with_overhead(
        delta_l1_bytes,
        delta_l1_pkts,
        l1_source,
        delta_xdp_bytes,
        delta_xdp_pkts,
        xdp_attached,
        delta_rx_bytes,
        delta_rx_pkts,
        delta_tx_bytes,
        delta_tx_pkts,
        delta_drop_bytes,
        speed_mbps,
        dt,
        ETHERNET_L1_OVERHEAD_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_rates_math_with_overhead(
    delta_l1_bytes: u64,
    delta_l1_pkts: u64,
    l1_source: &str,
    delta_xdp_bytes: u64,
    delta_xdp_pkts: u64,
    xdp_attached: bool,
    delta_rx_bytes: u64,
    delta_rx_pkts: u64,
    delta_tx_bytes: u64,
    delta_tx_pkts: u64,
    delta_drop_bytes: u64,
    speed_mbps: Option<u32>,
    dt: f64,
    overhead_per_pkt: f64,
) -> RateComparison {
    let dt = dt.max(0.000_001);
    let l3_kernel_rx_bps = (delta_rx_bytes as f64 * 8.0) / dt;
    let l3_kernel_rx_pps = delta_rx_pkts as f64 / dt;
    let l3_kernel_tx_bps = (delta_tx_bytes as f64 * 8.0) / dt;
    let l3_kernel_tx_pps = delta_tx_pkts as f64 / dt;

    let (l2_xdp_rx_bps, l2_xdp_rx_pps) =
        if xdp_attached && (delta_xdp_bytes > 0 || delta_xdp_pkts > 0) {
            ((delta_xdp_bytes as f64 * 8.0) / dt, delta_xdp_pkts as f64 / dt)
        } else {
            (l3_kernel_rx_bps, l3_kernel_rx_pps)
        };

    let wire_overhead_bytes = delta_l1_pkts as f64 * overhead_per_pkt;
    let l1_wire_rx_bytes = delta_l1_bytes as f64 + wire_overhead_bytes;
    let l1_wire_rx_bps = (l1_wire_rx_bytes * 8.0) / dt;
    let l1_wire_rx_pps = delta_l1_pkts as f64 / dt;

    let framing_overhead_bps = (l1_wire_rx_bps - l3_kernel_rx_bps).max(0.0);
    let framing_overhead_pct = if l1_wire_rx_bps > 0.0 {
        (framing_overhead_bps / l1_wire_rx_bps) * 100.0
    } else {
        0.0
    };

    let drop_bps = (delta_drop_bytes as f64 * 8.0) / dt;
    let est_hdr_bps = (delta_rx_pkts as f64 * ESTIMATED_HEADERS_PER_PKT * 8.0) / dt;
    let l4_goodput_rx_bps = (l3_kernel_rx_bps - drop_bps - est_hdr_bps).max(0.0);

    let link_capacity_bps = speed_mbps.filter(|&s| s > 0).map(|s| s as f64 * 1_000_000.0);
    let link_utilization_pct = link_capacity_bps.map(|cap| ((l1_wire_rx_bps / cap) * 100.0).min(100.0));

    let wire_to_nic_gap_bps = (l1_wire_rx_bps - l2_xdp_rx_bps).max(0.0);
    let nic_to_kernel_gap_bps = (l2_xdp_rx_bps - l3_kernel_rx_bps).max(0.0);

    RateComparison {
        l1_wire_rx_bps,
        l1_wire_rx_pps,
        l1_source: l1_source.to_string(),
        l2_xdp_rx_bps,
        l2_xdp_rx_pps,
        l3_kernel_rx_bps,
        l3_kernel_rx_pps,
        l3_kernel_tx_bps,
        l3_kernel_tx_pps,
        l4_goodput_rx_bps,
        link_capacity_bps,
        link_utilization_pct,
        framing_overhead_bps,
        framing_overhead_pct,
        wire_to_nic_gap_bps,
        nic_to_kernel_gap_bps,
        ..Default::default()
    }
}

fn compute_rates_from_point(
    pt: &SampleWindowPoint,
    l1_source: &str,
    speed_mbps: Option<u32>,
) -> RateComparison {
    let mut r = compute_rates_math_with_overhead(
        pt.dl1_bytes,
        pt.dl1_pkts,
        l1_source,
        pt.dxdp_bytes,
        pt.dxdp_pkts,
        pt.xdp_attached,
        pt.drx_bytes,
        pt.drx_pkts,
        pt.dtx_bytes,
        pt.dtx_pkts,
        pt.ddrop_bytes,
        speed_mbps,
        pt.dt,
        pt.overhead_per_pkt,
    );
    apply_error_split(
        &mut r,
        pt.drx_bytes,
        pt.drx_pkts,
        pt.dhw_rx_err_pkts,
        pt.drx_dropped_pkts,
        pt.dkfree_drop_pkts,
        pt.dbad_csum_pkts,
        pt.ddrop_bytes,
        pt.avg_pkt_bytes,
        pt.dt,
    );
    r
}

#[allow(clippy::too_many_arguments)]
fn apply_error_split(
    r: &mut RateComparison,
    drx_bytes: u64,
    drx_pkts: u64,
    dhw_rx_err_pkts: u64,
    drx_dropped_pkts: u64,
    dkfree_drop_pkts: u64,
    dbad_csum_pkts: u64,
    ddrop_bytes: u64,
    avg_pkt_bytes: f64,
    dt: f64,
) {
    let dt = dt.max(0.000_001);
    let pre_kernel_lost_bytes =
        ((dhw_rx_err_pkts + drx_dropped_pkts) as f64 * avg_pkt_bytes).round() as u64;
    let in_kernel_err_bytes = ddrop_bytes
        .max((dbad_csum_pkts as f64 * avg_pkt_bytes).round() as u64)
        .min(drx_bytes);

    let with_err_bytes = drx_bytes.saturating_add(pre_kernel_lost_bytes);
    let without_err_bytes = drx_bytes.saturating_sub(in_kernel_err_bytes);

    r.rx_with_errors_bps = (with_err_bytes as f64 * 8.0) / dt;
    r.rx_with_errors_pps = (drx_pkts + dhw_rx_err_pkts + drx_dropped_pkts) as f64 / dt;
    r.rx_without_errors_bps = (without_err_bytes as f64 * 8.0) / dt;
    r.rx_without_errors_pps =
        drx_pkts.saturating_sub(dkfree_drop_pkts.max(dbad_csum_pkts)) as f64 / dt;
    r.rx_error_bps = (r.rx_with_errors_bps - r.rx_without_errors_bps).max(0.0);
    r.rx_clean_pct = if r.rx_with_errors_bps > 0.0 {
        ((r.rx_without_errors_bps / r.rx_with_errors_bps) * 100.0).clamp(0.0, 100.0)
    } else {
        100.0
    };
}

fn compute_window_rates(
    window: &VecDeque<SampleWindowPoint>,
    now: Instant,
    window_secs: f64,
    l1_source: &str,
    speed_mbps: Option<u32>,
) -> RateComparison {
    let mut sum_dt = 0.0;
    let mut dl1_bytes = 0u64;
    let mut dl1_pkts = 0u64;
    let mut dxdp_bytes = 0u64;
    let mut dxdp_pkts = 0u64;
    let mut drx_bytes = 0u64;
    let mut drx_pkts = 0u64;
    let mut dtx_bytes = 0u64;
    let mut dtx_pkts = 0u64;
    let mut ddrop_bytes = 0u64;
    let mut dhw_rx_err_pkts = 0u64;
    let mut drx_dropped_pkts = 0u64;
    let mut dkfree_drop_pkts = 0u64;
    let mut dbad_csum_pkts = 0u64;
    let mut avg_pkt_bytes = 512.0;
    let mut xdp_attached = false;
    let mut overhead_per_pkt = ETHERNET_L1_OVERHEAD_BYTES;

    for pt in window.iter().rev() {
        if now.duration_since(pt.ts).as_secs_f64() > window_secs && sum_dt > 0.0 {
            break;
        }
        sum_dt += pt.dt;
        dl1_bytes = dl1_bytes.saturating_add(pt.dl1_bytes);
        dl1_pkts = dl1_pkts.saturating_add(pt.dl1_pkts);
        dxdp_bytes = dxdp_bytes.saturating_add(pt.dxdp_bytes);
        dxdp_pkts = dxdp_pkts.saturating_add(pt.dxdp_pkts);
        drx_bytes = drx_bytes.saturating_add(pt.drx_bytes);
        drx_pkts = drx_pkts.saturating_add(pt.drx_pkts);
        dtx_bytes = dtx_bytes.saturating_add(pt.dtx_bytes);
        dtx_pkts = dtx_pkts.saturating_add(pt.dtx_pkts);
        ddrop_bytes = ddrop_bytes.saturating_add(pt.ddrop_bytes);
        dhw_rx_err_pkts = dhw_rx_err_pkts.saturating_add(pt.dhw_rx_err_pkts);
        drx_dropped_pkts = drx_dropped_pkts.saturating_add(pt.drx_dropped_pkts);
        dkfree_drop_pkts = dkfree_drop_pkts.saturating_add(pt.dkfree_drop_pkts);
        dbad_csum_pkts = dbad_csum_pkts.saturating_add(pt.dbad_csum_pkts);
        avg_pkt_bytes = pt.avg_pkt_bytes;
        xdp_attached |= pt.xdp_attached;
        overhead_per_pkt = pt.overhead_per_pkt;
    }

    if drx_pkts > 0 {
        avg_pkt_bytes = (drx_bytes as f64 / drx_pkts as f64).max(64.0);
    }

    let mut r = compute_rates_math_with_overhead(
        dl1_bytes,
        dl1_pkts,
        l1_source,
        dxdp_bytes,
        dxdp_pkts,
        xdp_attached,
        drx_bytes,
        drx_pkts,
        dtx_bytes,
        dtx_pkts,
        ddrop_bytes,
        speed_mbps,
        sum_dt,
        overhead_per_pkt,
    );
    apply_error_split(
        &mut r,
        drx_bytes,
        drx_pkts,
        dhw_rx_err_pkts,
        drx_dropped_pkts,
        dkfree_drop_pkts,
        dbad_csum_pkts,
        ddrop_bytes,
        avg_pkt_bytes,
        sum_dt,
    );
    r
}

fn collect_iface_errors(
    link: &LinkInfo,
    eth: &EthtoolInfo,
    ebpf: &EbpfIfaceSnapshot,
    out: &mut Vec<ErrorEntry>,
) {
    let iface = &link.name;
    let push = |out: &mut Vec<ErrorEntry>,
                level: ErrorLevel,
                protocol: Protocol,
                error_type: &str,
                source: &str,
                count: u64| {
        out.push(ErrorEntry {
            interface: iface.clone(),
            level,
            protocol,
            error_type: error_type.to_string(),
            source: source.to_string(),
            count,
            rate_per_sec: 0.0,
            bytes: 0,
            description: String::new(),
            hint: String::new(),
        });
    };

    // L1: Physical / PHY (ethtool standard netlink)
    let st = &eth.std_stats;
    if let Some(v) = st.eth_phy_symbol_errors {
        push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "symbol_errors", "ethtool ETH_PHY", v);
    }
    if let Some(v) = st.phydev_rx_errors {
        push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "phy_rx_errors", "ethtool PHY", v);
    }
    if let Some(v) = st.phydev_tx_errors {
        push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "phy_tx_errors", "ethtool PHY", v);
    }
    if let Some(v) = st.fec_uncorrected {
        push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "fec_uncorrected", "ethtool FEC", v);
    }
    if let Some(v) = st.mac_carrier_sense_errors {
        push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "carrier_sense_errors", "ethtool ETH_MAC", v);
    }
    push(
        out,
        ErrorLevel::PhysicalPhy,
        Protocol::Physical,
        "tx_carrier_errors",
        "rtnetlink stats64",
        link.stats64.tx_carrier_errors,
    );

    // L1/L2: NIC Hardware (prefer IEEE 802.3 standard MAC/RMON when available)
    if let Some(v) = st.mac_fcs_errors {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "fcs_crc_errors", "ethtool ETH_MAC", v);
    } else {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rx_crc_errors", "rtnetlink stats64", link.stats64.rx_crc_errors);
    }
    if let Some(v) = st.mac_align_errors {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "alignment_errors", "ethtool ETH_MAC", v);
    } else {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rx_frame_errors", "rtnetlink stats64", link.stats64.rx_frame_errors);
    }
    if let Some(v) = st.mac_rx_internal_errors {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "mac_rx_internal_errors", "ethtool ETH_MAC", v);
    }
    if let Some(v) = st.mac_tx_internal_errors {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "mac_tx_internal_errors", "ethtool ETH_MAC", v);
    }
    if let Some(v) = st.mac_frame_too_long {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "frame_too_long", "ethtool ETH_MAC", v);
    }
    if let Some(v) = st.mac_in_range_len_errors {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "in_range_len_errors", "ethtool ETH_MAC", v);
    }
    if let Some(v) = st.mac_out_of_range_len {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "out_of_range_len", "ethtool ETH_MAC", v);
    }
    if let Some(v) = st.rmon_undersize {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rmon_undersize", "ethtool RMON", v);
    }
    if let Some(v) = st.rmon_oversize {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rmon_oversize", "ethtool RMON", v);
    }
    if let Some(v) = st.rmon_fragments {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rmon_fragments", "ethtool RMON", v);
    }
    if let Some(v) = st.rmon_jabbers {
        push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rmon_jabbers", "ethtool RMON", v);
    }
    push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rx_length_errors", "rtnetlink stats64", link.stats64.rx_length_errors);
    push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rx_fifo_errors", "rtnetlink stats64", link.stats64.rx_fifo_errors);
    push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "rx_over_errors", "rtnetlink stats64", link.stats64.rx_over_errors);
    push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "collisions", "rtnetlink stats64", link.stats64.collisions);

    // Classified vendor `ethtool -S` error counters (only non-zero to avoid noise/duplication).
    for (vname, val) in &eth.vendor_stats {
        if *val == 0 {
            continue;
        }
        if let Some(is_phy) = classify_vendor_stat_error(vname) {
            let lvl = if is_phy {
                ErrorLevel::PhysicalPhy
            } else {
                ErrorLevel::NicHardware
            };
            push(out, lvl, if is_phy { Protocol::Physical } else { Protocol::Ethernet }, vname, "ethtool -S", *val);
        }
    }

    // L2: Driver / Ring / XDP
    push(out, ErrorLevel::DriverRingXdp, Protocol::Ethernet, "rx_missed_errors", "rtnetlink stats64", link.stats64.rx_missed_errors);
    push(out, ErrorLevel::DriverRingXdp, Protocol::Ethernet, "rx_dropped", "rtnetlink stats64", link.stats64.rx_dropped);
    push(out, ErrorLevel::DriverRingXdp, Protocol::Ethernet, "tx_dropped", "rtnetlink stats64", link.stats64.tx_dropped);
    push(out, ErrorLevel::DriverRingXdp, Protocol::Ethernet, "tx_fifo_errors", "rtnetlink stats64", link.stats64.tx_fifo_errors);
    push(out, ErrorLevel::DriverRingXdp, Protocol::Ethernet, "rx_nohandler", "rtnetlink stats64", link.stats64.rx_nohandler);
    if ebpf.xdp_attached {
        push(out, ErrorLevel::DriverRingXdp, Protocol::Ipv4, "xdp_ipv4_csum_bad", "eBPF XDP", ebpf.xdp.csum_bad_ipv4);
    }

    // L3/L4: Kernel RAM (eBPF TC checksums + kernel TX errors)
    if ebpf.tc_attached {
        push(out, ErrorLevel::KernelRam, Protocol::Ipv4, "tc_ipv4_csum_bad", "eBPF TC", ebpf.tc.ipv4_bad);
        push(out, ErrorLevel::KernelRam, Protocol::Tcp, "tc_tcp_csum_bad", "eBPF TC", ebpf.tc.tcp_bad);
        push(out, ErrorLevel::KernelRam, Protocol::Udp, "tc_udp_csum_bad", "eBPF TC", ebpf.tc.udp_bad);
        push(out, ErrorLevel::KernelRam, Protocol::Icmp, "tc_icmp_csum_bad", "eBPF TC", ebpf.tc.icmp_bad);
    }
    if ebpf.kernel_tx_errors > 0 {
        push(out, ErrorLevel::KernelRam, Protocol::Ethernet, "net_dev_xmit_errors", "eBPF tp_btf", ebpf.kernel_tx_errors);
    }

    // Wireless (nl80211) frame retries, failures, and misc RX drops
    if eth.is_wireless {
        if let Some(v) = eth.wifi_tx_retries {
            push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "wifi_tx_retries", "nl80211", v);
        }
        if let Some(v) = eth.wifi_tx_failed {
            push(out, ErrorLevel::PhysicalPhy, Protocol::Physical, "wifi_tx_failed", "nl80211", v);
        }
        if let Some(v) = eth.wifi_rx_drop_misc {
            push(out, ErrorLevel::NicHardware, Protocol::Ethernet, "wifi_rx_drop_misc", "nl80211", v);
        }
    }
}

fn collect_snmp_errors(snmp: &SnmpSummary, out: &mut Vec<ErrorEntry>) {
    let entries: &[(&str, &str, Protocol)] = &[
        ("Ip", "InHdrErrors", Protocol::Ipv4),
        ("Ip", "InAddrErrors", Protocol::Ipv4),
        ("Ip", "InUnknownProtos", Protocol::Ipv4),
        ("Ip", "InDiscards", Protocol::Ipv4),
        ("Ip", "ReasmFails", Protocol::Ipv4),
        ("IpExt", "InCsumErrors", Protocol::Ipv4),
        ("IpExt", "InTruncatedPkts", Protocol::Ipv4),
        ("Icmp", "InErrors", Protocol::Icmp),
        ("Icmp", "InCsumErrors", Protocol::Icmp),
        ("Tcp", "InErrs", Protocol::Tcp),
        ("Tcp", "InCsumErrors", Protocol::Tcp),
        ("Tcp", "RetransSegs", Protocol::Tcp),
        ("TcpExt", "ListenOverflows", Protocol::Tcp),
        ("TcpExt", "ListenDrops", Protocol::Tcp),
        ("TcpExt", "TCPRcvQDrop", Protocol::Tcp),
        ("TcpExt", "TCPBacklogDrop", Protocol::Tcp),
        ("Udp", "InErrors", Protocol::Udp),
        ("Udp", "NoPorts", Protocol::Udp),
        ("Udp", "RcvbufErrors", Protocol::Udp),
        ("Udp", "InCsumErrors", Protocol::Udp),
    ];

    for &(table, key, proto) in entries {
        let count = snmp
            .tables
            .get(table)
            .and_then(|t| t.get(key))
            .copied()
            .unwrap_or(0);
        out.push(ErrorEntry {
            interface: "system (Netstack)".to_string(),
            level: ErrorLevel::SocketProtocol,
            protocol: proto,
            error_type: format!("{table}:{key}"),
            source: "procfs snmp".to_string(),
            count,
            rate_per_sec: 0.0,
            bytes: 0,
            description: String::new(),
            hint: String::new(),
        });
    }
}

fn error_key(e: &ErrorEntry) -> ErrorKey {
    (
        e.interface.clone(),
        e.level,
        e.protocol,
        e.error_type.clone(),
        e.source.clone(),
    )
}

/// Aggregates all error entries into level subtotals, per-interface subtotals, and grand total.
pub fn aggregate_errors(
    mut entries: Vec<ErrorEntry>,
    prev_counts: &mut HashMap<ErrorRateKey, u64>,
    dt: f64,
    valid_dt: bool,
) -> ErrorSummary {
    let mut summary = ErrorSummary::default();

    for e in &mut entries {
        let key = (
            e.interface.clone(),
            e.protocol,
            e.error_type.clone(),
            e.source.clone(),
        );
        if valid_dt {
            let prev = prev_counts.get(&key).copied().unwrap_or(e.count);
            e.rate_per_sec = e.count.saturating_sub(prev) as f64 / dt;
        }
        prev_counts.insert(key, e.count);

        if e.description.is_empty() || e.hint.is_empty() {
            let (desc, hint) = error_catalog::describe_error(&e.error_type, e.level, e.protocol);
            if e.description.is_empty() {
                e.description = desc;
            }
            if e.hint.is_empty() {
                e.hint = hint;
            }
        }

        summary.grand_total = summary.grand_total.saturating_add(e.count);
        summary.grand_rate_per_sec += e.rate_per_sec;
        match e.level {
            ErrorLevel::PhysicalPhy => {
                summary.total_physical_phy = summary.total_physical_phy.saturating_add(e.count)
            }
            ErrorLevel::NicHardware => {
                summary.total_nic_hardware = summary.total_nic_hardware.saturating_add(e.count)
            }
            ErrorLevel::DriverRingXdp => {
                summary.total_driver_ring_xdp = summary.total_driver_ring_xdp.saturating_add(e.count)
            }
            ErrorLevel::KernelRam => {
                summary.total_kernel_ram = summary.total_kernel_ram.saturating_add(e.count)
            }
            ErrorLevel::SocketProtocol => {
                summary.total_socket_protocol = summary.total_socket_protocol.saturating_add(e.count)
            }
        }
        *summary
            .per_interface_totals
            .entry(e.interface.clone())
            .or_insert(0) += e.count;
        if e.count > 0 {
            *summary
                .per_protocol_totals
                .entry(e.protocol)
                .or_insert(0) += e.count;
        }
    }

    entries.sort_by(|a, b| {
        let az = a.count > 0;
        let bz = b.count > 0;
        bz.cmp(&az)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.level.cmp(&b.level))
            .then_with(|| a.interface.cmp(&b.interface))
            .then_with(|| a.error_type.cmp(&b.error_type))
    });
    summary.entries = entries;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_wire_vs_kernel_rates_and_utilization() {
        // 1000 packets of 1000 bytes in 1.0 sec over 1 Gbps link
        let r = compute_rates_math(
            1_000_000,
            1_000,
            "MAC HW",
            1_000_000,
            1_000,
            true,
            1_000_000,
            1_000,
            500_000,
            500,
            10_000,
            Some(1000),
            1.0,
        );
        // L3 RX: 1_000_000 * 8 = 8_000_000 bps
        assert!((r.l3_kernel_rx_bps - 8_000_000.0).abs() < 1.0);
        // L1 Wire RX: (1_000_000 + 24 * 1_000) * 8 = 8_192_000 bps
        assert!((r.l1_wire_rx_bps - 8_192_000.0).abs() < 1.0);
        // Framing overhead = 192_000 bps
        assert!((r.framing_overhead_bps - 192_000.0).abs() < 1.0);
        // Link utilization on 1 Gbps = 0.8192 %
        assert!((r.link_utilization_pct.unwrap() - 0.8192).abs() < 0.001);
        // Goodput = 8_000_000 - 80_000 (drops) - 432_000 (54B * 1000 * 8) = 7_488_000
        assert!((r.l4_goodput_rx_bps - 7_488_000.0).abs() < 1.0);
    }

    #[test]
    fn aggregates_error_totals_across_all_levels() {
        let entries = vec![
            ErrorEntry {
                interface: "eth0".into(),
                level: ErrorLevel::PhysicalPhy,
                protocol: Protocol::Physical,
                error_type: "symbol_errors".into(),
                source: "ethtool".into(),
                count: 5,
                rate_per_sec: 0.0,
                bytes: 0,
                description: String::new(),
                hint: String::new(),
            },
            ErrorEntry {
                interface: "eth0".into(),
                level: ErrorLevel::NicHardware,
                protocol: Protocol::Ethernet,
                error_type: "fcs_crc_errors".into(),
                source: "ethtool".into(),
                count: 10,
                rate_per_sec: 0.0,
                bytes: 0,
                description: String::new(),
                hint: String::new(),
            },
            ErrorEntry {
                interface: "eth0".into(),
                level: ErrorLevel::KernelRam,
                protocol: Protocol::Tcp,
                error_type: "DROP:TCP_CSUM".into(),
                source: "eBPF".into(),
                count: 20,
                rate_per_sec: 0.0,
                bytes: 1200,
                description: String::new(),
                hint: String::new(),
            },
            ErrorEntry {
                interface: "system (Netstack)".into(),
                level: ErrorLevel::SocketProtocol,
                protocol: Protocol::Udp,
                error_type: "Udp:RcvbufErrors".into(),
                source: "procfs".into(),
                count: 3,
                rate_per_sec: 0.0,
                bytes: 0,
                description: String::new(),
                hint: String::new(),
            },
        ];
        let mut prev = HashMap::new();
        let sum = aggregate_errors(entries, &mut prev, 1.0, false);
        assert_eq!(sum.grand_total, 38);
        assert_eq!(sum.total_physical_phy, 5);
        assert_eq!(sum.total_nic_hardware, 10);
        assert_eq!(sum.total_kernel_ram, 20);
        assert_eq!(sum.total_socket_protocol, 3);
        assert_eq!(sum.per_interface_totals["eth0"], 35);
        assert_eq!(sum.per_interface_totals["system (Netstack)"], 3);
        assert_eq!(sum.per_protocol_totals[&Protocol::Tcp], 20);
        assert_eq!(sum.per_protocol_totals[&Protocol::Ethernet], 10);
        assert_eq!(sum.per_protocol_totals[&Protocol::Physical], 5);
        assert_eq!(sum.per_protocol_totals[&Protocol::Udp], 3);
        assert_eq!(sum.entries[0].error_type, "DROP:TCP_CSUM");
        assert!(!sum.entries[0].description.is_empty());
        assert!(!sum.entries[0].hint.is_empty());
    }

    #[test]
    fn sliding_window_smooths_bursty_traffic_and_decays_after_silence() {
        let mut engine = MetricsEngine::new();
        let t0 = Instant::now();
        let mk_link = |rx_bytes: u64, rx_pkts: u64| {
            let mut l = LinkInfo {
                ifindex: 2,
                name: "wlp2s0".into(),
                operstate: "UP".into(),
                is_up: true,
                ..Default::default()
            };
            l.stats64.rx_bytes = rx_bytes;
            l.stats64.rx_packets = rx_pkts;
            l
        };
        let empty_raw = EbpfRawData::default();
        let empty_att = HashMap::new();
        let resolver = DropReasonResolver::load();

        let snap = |eng: &mut MetricsEngine, ts: Instant, b: u64, p: u64| {
            let mut eth = EthtoolInfo::default();
            eth.speed_mbps = Some(866);
            let mut emap = HashMap::new();
            emap.insert(2, eth);
            eng.build_snapshot(
                ts,
                500,
                true,
                "h".into(),
                "k".into(),
                vec![mk_link(b, p)],
                emap,
                EbpfEngineStatus::default(),
                &empty_raw,
                &empty_att,
                &resolver,
                vec![],
                SnmpSummary::default(),
            )
        };

        // Initial baseline at t=0s
        let _ = snap(&mut engine, t0, 0, 0);
        // Burst at t=0.5s: 500 KB received in one burst
        let s1 = snap(&mut engine, t0 + std::time::Duration::from_millis(500), 500_000, 400);
        assert!(s1.interfaces[0].rates.l3_kernel_rx_bps > 1_000_000.0);

        // Quiet ticks at t=1.0s, 1.5s, 2.0s (delta=0): smoothed 3s rate MUST stay non-zero!
        let _ = snap(&mut engine, t0 + std::time::Duration::from_millis(1000), 500_000, 400);
        let _ = snap(&mut engine, t0 + std::time::Duration::from_millis(1500), 500_000, 400);
        let s4 = snap(&mut engine, t0 + std::time::Duration::from_millis(2000), 500_000, 400);
        assert!(
            s4.interfaces[0].rates.l3_kernel_rx_bps > 1_000_000.0,
            "smoothed 3s live rate must not drop to 0 during short quiet interval, got {}",
            s4.interfaces[0].rates.l3_kernel_rx_bps
        );
        assert_eq!(s4.interfaces[0].rates.inst_l3_kernel_rx_bps, 0.0);
        assert!(s4.interfaces[0].rates.peak_l3_kernel_rx_bps >= s4.interfaces[0].rates.l3_kernel_rx_bps);
        assert_eq!(s4.interfaces[0].rates.session_l3_kernel_rx_bytes, 500_000);

        // After >3s of silence, live 3s window decays cleanly to 0 while 30s avg stays positive!
        let mut s_late = s4;
        for step in 5..=12 {
            s_late = snap(
                &mut engine,
                t0 + std::time::Duration::from_millis(step * 500),
                500_000,
                400,
            );
        }
        assert_eq!(s_late.interfaces[0].rates.l3_kernel_rx_bps, 0.0);
        assert!(s_late.interfaces[0].rates.avg30_l3_kernel_rx_bps > 0.0);
    }

    #[test]
    fn computes_rx_with_and_without_errors_accurately() {
        let mut r = compute_rates_math(
            1_000_000,
            1_000,
            "MAC HW",
            1_000_000,
            1_000,
            true,
            1_000_000,
            1_000,
            0,
            0,
            0,
            Some(1000),
            1.0,
        );
        // Zero errors => with == without == kernel RX, 100% clean
        apply_error_split(&mut r, 1_000_000, 1_000, 0, 0, 0, 0, 0, 1000.0, 1.0);
        assert_eq!(r.rx_with_errors_bps, r.l3_kernel_rx_bps);
        assert_eq!(r.rx_without_errors_bps, r.l3_kernel_rx_bps);
        assert_eq!(r.rx_error_bps, 0.0);
        assert_eq!(r.rx_clean_pct, 100.0);

        // 50 pre-kernel CRC/dropped pkts (50 KB) + 100 KB kernel drops
        apply_error_split(
            &mut r,
            1_000_000,
            1_000,
            30,
            20,
            100,
            0,
            100_000,
            1000.0,
            1.0,
        );
        assert!(r.rx_with_errors_bps > r.l3_kernel_rx_bps);
        assert!(r.l3_kernel_rx_bps > r.rx_without_errors_bps);
        assert!(r.rx_error_bps > 0.0);
        assert!(r.rx_clean_pct > 0.0 && r.rx_clean_pct < 100.0);
    }

    #[test]
    fn error_reset_zeroes_all_totals_tracks_new_errors_and_restores_cumulative() {
        use crate::ebpf::types::{BtmonDropKey, BtmonDropVal};
        use std::collections::BTreeMap;

        let mut engine = MetricsEngine::new();
        let t0 = Instant::now();
        let resolver = DropReasonResolver::load();
        let empty_att = HashMap::new();

        let make_snap = |eng: &mut MetricsEngine,
                         ts: Instant,
                         crc_errors: u64,
                         drop_cnt: u64,
                         drop_bytes: u64,
                         softnet_dropped: u64,
                         tcp_retrans: u64| {
            let mut link = LinkInfo {
                ifindex: 2,
                name: "eth0".into(),
                operstate: "UP".into(),
                is_up: true,
                ..Default::default()
            };
            link.stats64.rx_crc_errors = crc_errors;

            let mut emap = HashMap::new();
            emap.insert(2, EthtoolInfo::default());

            let mut raw = EbpfRawData::default();
            raw.drops.insert(
                BtmonDropKey {
                    ifindex: 2,
                    reason: 2,
                    eth_proto: 0x0800,
                    ip_proto: 6,
                    pad: 0,
                },
                BtmonDropVal {
                    count: drop_cnt,
                    bytes: drop_bytes,
                },
            );

            let softnet = vec![SoftnetCpuStats {
                dropped: softnet_dropped,
                ..Default::default()
            }];

            let mut tcp_table = BTreeMap::new();
            tcp_table.insert("RetransSegs".to_string(), tcp_retrans);
            let mut snmp = SnmpSummary::default();
            snmp.tables.insert("Tcp".to_string(), tcp_table);

            eng.build_snapshot(
                ts,
                500,
                true,
                "h".into(),
                "k".into(),
                vec![link],
                emap,
                EbpfEngineStatus::default(),
                &raw,
                &empty_att,
                &resolver,
                softnet,
                snmp,
            )
        };

        // Initial snapshot: 10 CRC + 5 eBPF drops + 3 softnet + 7 TCP retrans = 25 total
        let s0 = make_snap(&mut engine, t0, 10, 5, 600, 3, 7);
        assert!(!s0.errors.reset_active);
        assert_eq!(s0.errors.reset_elapsed_secs, None);
        assert_eq!(s0.errors.grand_total, 25);
        assert_eq!(s0.interfaces[0].total_errors, 15);

        // Reset counters with unchanged raw values -> everything zeroes cleanly
        engine.reset_error_counters();
        let s1 = make_snap(&mut engine, t0 + std::time::Duration::from_secs(1), 10, 5, 600, 3, 7);
        assert!(s1.errors.reset_active);
        assert_eq!(s1.errors.reset_elapsed_secs, Some(0));
        assert_eq!(s1.errors.grand_total, 0);
        assert_eq!(s1.errors.grand_rate_per_sec, 0.0);
        assert_eq!(s1.errors.total_physical_phy, 0);
        assert_eq!(s1.errors.total_nic_hardware, 0);
        assert_eq!(s1.errors.total_driver_ring_xdp, 0);
        assert_eq!(s1.errors.total_kernel_ram, 0);
        assert_eq!(s1.errors.total_socket_protocol, 0);
        assert_eq!(s1.interfaces[0].total_errors, 0);
        assert!(s1.errors.entries.iter().all(|e| e.count == 0 && e.bytes == 0));

        // Increment raw errors by +2 CRC and +1 eBPF drop (+120 bytes)
        let s2 = make_snap(&mut engine, t0 + std::time::Duration::from_secs(2), 12, 6, 720, 3, 7);
        assert!(s2.errors.reset_active);
        assert_eq!(s2.errors.reset_elapsed_secs, Some(1));
        assert_eq!(s2.errors.grand_total, 3);
        assert_eq!(s2.errors.total_nic_hardware, 2);
        assert_eq!(s2.errors.total_kernel_ram, 1);
        assert_eq!(s2.interfaces[0].total_errors, 3);
        let drop_entry = s2
            .errors
            .entries
            .iter()
            .find(|e| e.source == "eBPF kfree_skb")
            .expect("expected eBPF drop entry");
        assert_eq!(drop_entry.count, 1);
        assert_eq!(drop_entry.bytes, 120);

        // Restore cumulative counters -> full totals return with no rate spike
        engine.restore_cumulative_errors();
        let s3 = make_snap(&mut engine, t0 + std::time::Duration::from_secs(3), 12, 6, 720, 3, 7);
        assert!(!s3.errors.reset_active);
        assert_eq!(s3.errors.reset_elapsed_secs, None);
        assert_eq!(s3.errors.grand_total, 28);
        assert_eq!(s3.errors.grand_rate_per_sec, 0.0);
        assert_eq!(s3.interfaces[0].total_errors, 18);
    }
}
