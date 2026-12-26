use serde::Serialize;
use std::collections::BTreeMap;

/// Logical layer in the Linux receive/transmit pipeline where an error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum ErrorLevel {
    PhysicalPhy,
    NicHardware,
    DriverRingXdp,
    KernelRam,
    SocketProtocol,
}

impl ErrorLevel {
    pub fn label(self) -> &'static str {
        match self {
            ErrorLevel::PhysicalPhy => "L1: Physical/PHY",
            ErrorLevel::NicHardware => "L1/L2: NIC HW",
            ErrorLevel::DriverRingXdp => "L2: Ring/XDP",
            ErrorLevel::KernelRam => "L3/L4: Kernel RAM",
            ErrorLevel::SocketProtocol => "L4: Socket/Proto",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            ErrorLevel::PhysicalPhy => "L1-PHY",
            ErrorLevel::NicHardware => "L1/2-NIC",
            ErrorLevel::DriverRingXdp => "L2-RING",
            ErrorLevel::KernelRam => "L3-RAM",
            ErrorLevel::SocketProtocol => "L4-SOCK",
        }
    }
}

/// Network protocol associated with an error or packet counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Protocol {
    Physical,
    Ethernet,
    Arp,
    Ipv4,
    Ipv6,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Physical => "PHY",
            Protocol::Ethernet => "ETH",
            Protocol::Arp => "ARP",
            Protocol::Ipv4 => "IPv4",
            Protocol::Ipv6 => "IPv6",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
            Protocol::Icmpv6 => "ICMPv6",
            Protocol::Other => "OTHER",
        }
    }

    pub fn from_eth_and_ip(eth_proto: u16, ip_proto: u8) -> Self {
        const ETH_P_IP: u16 = 0x0800;
        const ETH_P_ARP: u16 = 0x0806;
        const ETH_P_IPV6: u16 = 0x86DD;
        const IPPROTO_ICMP: u8 = 1;
        const IPPROTO_TCP: u8 = 6;
        const IPPROTO_UDP: u8 = 17;
        const IPPROTO_ICMPV6: u8 = 58;

        match eth_proto {
            ETH_P_IP => match ip_proto {
                IPPROTO_TCP => Protocol::Tcp,
                IPPROTO_UDP => Protocol::Udp,
                IPPROTO_ICMP => Protocol::Icmp,
                _ => Protocol::Ipv4,
            },
            ETH_P_IPV6 => match ip_proto {
                IPPROTO_TCP => Protocol::Tcp,
                IPPROTO_UDP => Protocol::Udp,
                IPPROTO_ICMPV6 => Protocol::Icmpv6,
                _ => Protocol::Ipv6,
            },
            ETH_P_ARP => Protocol::Arp,
            0 => Protocol::Other,
            _ => Protocol::Ethernet,
        }
    }
}

/// Detailed single error counter entry attributed to an interface, level, protocol, and source.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorEntry {
    pub interface: String,
    pub level: ErrorLevel,
    pub protocol: Protocol,
    pub error_type: String,
    pub source: String,
    pub count: u64,
    pub rate_per_sec: f64,
    pub bytes: u64,
    pub description: String,
    pub hint: String,
}

/// Aggregated error breakdown across all pipeline levels, protocols, and interfaces.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ErrorSummary {
    pub grand_total: u64,
    pub grand_rate_per_sec: f64,
    pub total_physical_phy: u64,
    pub total_nic_hardware: u64,
    pub total_driver_ring_xdp: u64,
    pub total_kernel_ram: u64,
    pub total_socket_protocol: u64,
    pub per_interface_totals: BTreeMap<String, u64>,
    pub per_protocol_totals: BTreeMap<Protocol, u64>,
    pub entries: Vec<ErrorEntry>,
    pub reset_active: bool,
    pub reset_elapsed_secs: Option<u64>,
}

/// Mirror of Linux `struct rtnl_link_stats64` (24 x u64 counters).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KernelStats64 {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
    pub collisions: u64,
    pub rx_length_errors: u64,
    pub rx_over_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_frame_errors: u64,
    pub rx_fifo_errors: u64,
    pub rx_missed_errors: u64,
    pub tx_aborted_errors: u64,
    pub tx_carrier_errors: u64,
    pub tx_fifo_errors: u64,
    pub tx_heartbeat_errors: u64,
    pub tx_window_errors: u64,
    pub rx_compressed: u64,
    pub tx_compressed: u64,
    pub rx_nohandler: u64,
}

/// Interface link metadata and addresses collected via `NETLINK_ROUTE`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LinkInfo {
    pub ifindex: u32,
    pub name: String,
    pub kind: String,
    pub operstate: String,
    pub flags: u32,
    pub flag_names: Vec<String>,
    pub is_up: bool,
    pub mac: String,
    pub mtu: u32,
    pub qdisc: String,
    pub txqueuelen: u32,
    pub carrier: Option<bool>,
    pub carrier_changes: Option<u32>,
    pub master_ifindex: Option<u32>,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub stats64: KernelStats64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RingInfo {
    pub rx: Option<u32>,
    pub rx_max: Option<u32>,
    pub tx: Option<u32>,
    pub tx_max: Option<u32>,
    pub rx_mini: Option<u32>,
    pub rx_jumbo: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ChannelInfo {
    pub rx: Option<u32>,
    pub rx_max: Option<u32>,
    pub tx: Option<u32>,
    pub tx_max: Option<u32>,
    pub other: Option<u32>,
    pub other_max: Option<u32>,
    pub combined: Option<u32>,
    pub combined_max: Option<u32>,
}

/// Standardized IEEE 802.3 / RMON / FEC / Pause counters via `ethtool` Generic Netlink.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EthtoolStandardStats {
    /* ETH_PHY */
    pub eth_phy_symbol_errors: Option<u64>,
    /* PHYDEV */
    pub phydev_rx_pkts: Option<u64>,
    pub phydev_rx_bytes: Option<u64>,
    pub phydev_rx_errors: Option<u64>,
    pub phydev_tx_pkts: Option<u64>,
    pub phydev_tx_bytes: Option<u64>,
    pub phydev_tx_errors: Option<u64>,
    /* ETH_MAC */
    pub mac_rx_pkts: Option<u64>,
    pub mac_rx_bytes: Option<u64>,
    pub mac_tx_pkts: Option<u64>,
    pub mac_tx_bytes: Option<u64>,
    pub mac_fcs_errors: Option<u64>,
    pub mac_align_errors: Option<u64>,
    pub mac_rx_internal_errors: Option<u64>,
    pub mac_tx_internal_errors: Option<u64>,
    pub mac_carrier_sense_errors: Option<u64>,
    pub mac_single_collisions: Option<u64>,
    pub mac_multi_collisions: Option<u64>,
    pub mac_late_collisions: Option<u64>,
    pub mac_excessive_collisions: Option<u64>,
    pub mac_in_range_len_errors: Option<u64>,
    pub mac_out_of_range_len: Option<u64>,
    pub mac_frame_too_long: Option<u64>,
    pub mac_rx_mcast: Option<u64>,
    pub mac_rx_bcast: Option<u64>,
    /* ETH_CTRL */
    pub ctrl_rx_pause: Option<u64>,
    pub ctrl_tx_pause: Option<u64>,
    pub ctrl_rx_unsupported_opcodes: Option<u64>,
    /* RMON */
    pub rmon_undersize: Option<u64>,
    pub rmon_oversize: Option<u64>,
    pub rmon_fragments: Option<u64>,
    pub rmon_jabbers: Option<u64>,
    /* FEC */
    pub fec_corrected: Option<u64>,
    pub fec_uncorrected: Option<u64>,
    pub fec_corrected_bits: Option<u64>,
    /* Pause */
    pub pause_rx_frames: Option<u64>,
    pub pause_tx_frames: Option<u64>,
}

/// NIC hardware & PHY diagnostics obtained directly via ethtool Netlink + SIOCETHTOOL ioctl.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EthtoolInfo {
    pub driver: String,
    pub driver_version: String,
    pub fw_version: String,
    pub bus_info: String,
    pub speed_mbps: Option<u32>,
    pub duplex: String,
    pub port: String,
    pub transceiver: String,
    pub autoneg: Option<bool>,
    pub link_detected: Option<bool>,
    pub sqi: Option<u32>,
    pub sqi_max: Option<u32>,
    pub link_down_events: Option<u32>,
    pub rings: RingInfo,
    pub channels: ChannelInfo,
    pub offloads: BTreeMap<String, bool>,
    pub std_stats: EthtoolStandardStats,
    pub vendor_stats: Vec<(String, u64)>,
    pub vendor_stat_rates: BTreeMap<String, f64>,
    /* Wireless (nl80211 / SIOCGIWRATE) fields for Wi-Fi interfaces */
    pub is_wireless: bool,
    pub wifi_signal_dbm: Option<i32>,
    pub wifi_rx_bitrate_mbps: Option<u32>,
    pub wifi_tx_bitrate_mbps: Option<u32>,
    pub wifi_rx_bytes: Option<u64>,
    pub wifi_rx_packets: Option<u64>,
    pub wifi_tx_retries: Option<u64>,
    pub wifi_tx_failed: Option<u64>,
    pub wifi_rx_drop_misc: Option<u64>,
}

/// Mirror of XDP counters summed across all CPUs.
#[derive(Debug, Clone, Default, Serialize)]
pub struct XdpStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub proto_ipv4: u64,
    pub proto_ipv6: u64,
    pub proto_arp: u64,
    pub proto_vlan: u64,
    pub proto_tcp: u64,
    pub proto_udp: u64,
    pub proto_icmp: u64,
    pub proto_icmpv6: u64,
    pub proto_other: u64,
    pub csum_checked_ipv4: u64,
    pub csum_bad_ipv4: u64,
    pub csum_repaired_ipv4: u64,
}

/// Mirror of TC ingress checksum counters summed across all CPUs.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TcStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub ipv4_checked: u64,
    pub ipv4_bad: u64,
    pub ipv4_repaired: u64,
    pub tcp_checked: u64,
    pub tcp_bad: u64,
    pub tcp_repaired: u64,
    pub udp_checked: u64,
    pub udp_bad: u64,
    pub udp_repaired: u64,
    pub icmp_checked: u64,
    pub icmp_bad: u64,
    pub icmp_repaired: u64,
    pub l4_skipped_large_or_gso: u64,
    pub hw_csum_unnecessary: u64,
}

/// Per-interface eBPF probe snapshot.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EbpfIfaceSnapshot {
    pub xdp_attached: bool,
    pub xdp_mode: String,
    pub tc_attached: bool,
    pub xdp: XdpStats,
    pub tc: TcStats,
    pub kernel_rx_packets: u64,
    pub kernel_rx_bytes: u64,
    pub kernel_tx_packets: u64,
    pub kernel_tx_bytes: u64,
    pub kernel_tx_errors: u64,
    pub drop_count_total: u64,
    pub drop_bytes_total: u64,
}

/// Pre-NIC (L1 Wire/PHY) vs L2 XDP vs L3 Kernel RAM vs L4 Goodput rate comparison.
/// Primary `l*_bps` fields use a 3-second sliding window for smooth, accurate live rates.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RateComparison {
    pub l1_wire_rx_bps: f64,
    pub l1_wire_rx_pps: f64,
    pub l1_source: String,
    pub l2_xdp_rx_bps: f64,
    pub l2_xdp_rx_pps: f64,
    pub l3_kernel_rx_bps: f64,
    pub l3_kernel_rx_pps: f64,
    pub l3_kernel_tx_bps: f64,
    pub l3_kernel_tx_pps: f64,
    pub l4_goodput_rx_bps: f64,
    pub rx_with_errors_bps: f64,
    pub rx_with_errors_pps: f64,
    pub rx_without_errors_bps: f64,
    pub rx_without_errors_pps: f64,
    pub rx_error_bps: f64,
    pub rx_clean_pct: f64,
    pub session_rx_with_errors_bytes: u64,
    pub session_rx_without_errors_bytes: u64,
    pub inst_l1_wire_rx_bps: f64,
    pub inst_l3_kernel_rx_bps: f64,
    pub avg30_l1_wire_rx_bps: f64,
    pub avg30_l2_xdp_rx_bps: f64,
    pub avg30_l3_kernel_rx_bps: f64,
    pub avg30_l4_goodput_rx_bps: f64,
    pub avg30_tx_bps: f64,
    pub peak_l1_wire_rx_bps: f64,
    pub peak_l2_xdp_rx_bps: f64,
    pub peak_l3_kernel_rx_bps: f64,
    pub peak_l4_goodput_rx_bps: f64,
    pub peak_tx_bps: f64,
    pub session_l1_wire_bytes: u64,
    pub session_l2_xdp_bytes: u64,
    pub session_l3_kernel_rx_bytes: u64,
    pub session_l4_goodput_bytes: u64,
    pub session_tx_bytes: u64,
    pub link_capacity_bps: Option<f64>,
    pub link_utilization_pct: Option<f64>,
    pub framing_overhead_bps: f64,
    pub framing_overhead_pct: f64,
    pub wire_to_nic_gap_bps: f64,
    pub nic_to_kernel_gap_bps: f64,
    pub rx_bps_history: Vec<u64>,
    pub tx_bps_history: Vec<u64>,
    pub wire_bps_history: Vec<u64>,
    pub goodput_bps_history: Vec<u64>,
    pub err_rate_history: Vec<u64>,
}

/// Combined state for a single network interface.
#[derive(Debug, Clone, Default, Serialize)]
pub struct InterfaceSnapshot {
    pub link: LinkInfo,
    pub ethtool: EthtoolInfo,
    pub ebpf: EbpfIfaceSnapshot,
    pub rates: RateComparison,
    pub total_errors: u64,
    pub error_rate_per_sec: f64,
}

/// Per-CPU SoftIRQ receive statistics from `/proc/net/softnet_stat`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SoftnetCpuStats {
    pub cpu: usize,
    pub processed: u64,
    pub dropped: u64,
    pub time_squeeze: u64,
    pub received_rps: u64,
    pub flow_limit_count: u64,
}

/// Global protocol error counters from `/proc/net/snmp` and `/proc/net/netstat`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SnmpSummary {
    pub tables: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Runtime status of the eBPF subsystem.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EbpfEngineStatus {
    pub active: bool,
    pub tracepoints_attached: bool,
    pub repair_checksum_enabled: bool,
    pub btf_reasons_loaded: usize,
    pub xdp_attached_count: usize,
    pub tc_attached_count: usize,
    pub status_message: String,
    pub last_error: Option<String>,
}

/// Top-level point-in-time snapshot driving both the TUI and `--json` CLI output.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub timestamp_unix_ms: u128,
    pub sample_interval_ms: u64,
    pub sample_count: u64,
    pub is_root: bool,
    pub hostname: String,
    pub kernel_release: String,
    pub ebpf_status: EbpfEngineStatus,
    pub interfaces: Vec<InterfaceSnapshot>,
    pub softnet: Vec<SoftnetCpuStats>,
    pub snmp: SnmpSummary,
    pub errors: ErrorSummary,
}
