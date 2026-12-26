use crate::tuning::ValueKind;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::PathBuf;

pub const SYSCTL_GROUPS: &[&str] = &[
    "Core Buffers & Queues",
    "TCP Performance",
    "TCP Connections",
    "Security & Anti-DDoS",
    "IPv4 Routing & UDP",
    "IPv6 Networking",
    "ARP / Neighbor & Conntrack",
];

#[derive(Clone, Copy)]
pub struct SysctlDef {
    pub key: &'static str,
    pub group: &'static str,
    pub kind_spec: SysctlKindSpec,
    pub description: &'static str,
    pub hint: &'static str,
    pub warning: Option<&'static str>,
}

#[derive(Clone, Copy)]
pub enum SysctlKindSpec {
    Bool01,
    Uint {
        min: u64,
        max: Option<u64>,
        unit: &'static str,
    },
    UintPair,
    UintTriple,
    Enum(&'static [&'static str]),
    DynamicCongestionControl,
    Text,
}

impl SysctlKindSpec {
    pub fn to_value_kind(self) -> ValueKind {
        match self {
            SysctlKindSpec::Bool01 => ValueKind::Bool01,
            SysctlKindSpec::Uint { min, max, unit } => ValueKind::Uint { min, max, unit },
            SysctlKindSpec::UintPair => ValueKind::UintPair,
            SysctlKindSpec::UintTriple => ValueKind::UintTriple,
            SysctlKindSpec::Enum(vals) => {
                ValueKind::Enum(vals.iter().map(|s| (*s).to_string()).collect())
            }
            SysctlKindSpec::DynamicCongestionControl => {
                let choices = read_available_congestion_controls();
                if choices.is_empty() {
                    ValueKind::Text
                } else {
                    ValueKind::Enum(choices)
                }
            }
            SysctlKindSpec::Text => ValueKind::Text,
        }
    }
}

pub const SYSCTL_CATALOG: &[SysctlDef] = &[
    // ── 1. Core Buffers & Queues ─────────────────────────────────────────────
    SysctlDef {
        key: "net.core.rmem_default",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Default socket receive buffer size for all protocols.",
        hint: "Raise (e.g. 262144-1048576) for high-throughput UDP/streaming workloads.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.rmem_max",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Maximum allowed socket receive buffer size (SO_RCVBUF).",
        hint: "Set to 16777216 (16 MiB) or 33554432 (32 MiB) for 10G+/high-BDP links.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.wmem_default",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Default socket send buffer size for all protocols.",
        hint: "Raise moderately to reduce send stalls on bursty applications.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.wmem_max",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Maximum allowed socket send buffer size (SO_SNDBUF).",
        hint: "Match with rmem_max (e.g. 16777216) for fast symmetric links.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.optmem_max",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Maximum ancillary buffer size allowed per socket.",
        hint: "Increase if heavy multicast/control messages hit ENOBUFS.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.netdev_max_backlog",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 100, max: None, unit: "pkts" },
        description: "Max packets queued on CPU input queue before SoftIRQ processes them.",
        hint: "Raise (e.g. 16384 or 32768) if softnet_stat shows rx drops during bursts.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.netdev_budget",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 64, max: None, unit: "pkts" },
        description: "Max packets pulled per NAPI SoftIRQ poll cycle across interfaces.",
        hint: "Raise (e.g. 600) if softnet time_squeeze increments frequently.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.netdev_budget_usecs",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 500, max: None, unit: "us" },
        description: "Max microseconds spent inside a single NAPI SoftIRQ poll cycle.",
        hint: "Balance with netdev_budget; higher values boost throughput but add latency.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.dev_weight",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 16, max: None, unit: "pkts" },
        description: "Max packets processed per driver poll invocation during SoftIRQ.",
        hint: "Default 64 is balanced; increase cautiously on dedicated packet boxes.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.somaxconn",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 128, max: None, unit: "conns" },
        description: "Upper limit for listen() completed-connection accept queue.",
        hint: "Set to 4096-32768 for busy HTTP/reverse-proxy/database servers.",
        warning: None,
    },
    SysctlDef {
        key: "net.core.default_qdisc",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Enum(&["fq_codel", "fq", "cake", "pfifo_fast", "noqueue"]),
        description: "Default queueing discipline attached to new network interfaces.",
        hint: "Use 'fq' when enabling BBR congestion control; 'fq_codel'/'cake' for anti-bufferbloat.",
        warning: Some("Applies to newly created interfaces or after qdisc replacement."),
    },
    SysctlDef {
        key: "net.core.busy_poll",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: Some(5000), unit: "us" },
        description: "Microsecond spin-poll wait for incoming packets on blocking sockets.",
        hint: "Set 0 normally, or 50 for ultra-low-latency trading/HPC workloads.",
        warning: Some("Increases CPU usage while waiting for traffic."),
    },
    SysctlDef {
        key: "net.core.busy_read",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: Some(5000), unit: "us" },
        description: "Microsecond busy-read loop on device RX queue during socket read.",
        hint: "Usually paired with net.core.busy_poll = 50 on low-latency NICs.",
        warning: Some("Increases CPU utilization significantly."),
    },
    SysctlDef {
        key: "net.core.rps_sock_flow_entries",
        group: "Core Buffers & Queues",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: None, unit: "flows" },
        description: "Global flow table size for Receive Flow Steering (RFS).",
        hint: "Set 0 (default) or power-of-2 like 32768 when configuring per-queue RFS.",
        warning: None,
    },

    // ── 2. TCP Performance ───────────────────────────────────────────────────
    SysctlDef {
        key: "net.ipv4.tcp_congestion_control",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::DynamicCongestionControl,
        description: "Active TCP congestion control algorithm.",
        hint: "Use 'bbr' (with fq qdisc) for WAN/lossy links, 'cubic' for general LAN.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_rmem",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::UintTriple,
        description: "TCP receive buffer autotuning: 'min default max' bytes.",
        hint: "Example for 10G/WAN: '4096 131072 16777216'. Must fit within rmem_max.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_wmem",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::UintTriple,
        description: "TCP send buffer autotuning: 'min default max' bytes.",
        hint: "Example for 10G/WAN: '4096 65536 16777216'. Must fit within wmem_max.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_window_scaling",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables RFC 7323 window scaling (>64 KiB TCP windows).",
        hint: "Keep 1 (enabled); disabling severely caps high-bandwidth/high-RTT speed.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_timestamps",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables TCP timestamps for RTT estimation and PAWS protection.",
        hint: "Keep 1 for accurate RTT/high-speed protection.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_sack",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables Selective Acknowledgments (SACK) for efficient loss recovery.",
        hint: "Keep 1 on almost all networks to avoid unnecessary retransmissions.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_dsack",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Reports duplicate received segments to detect spurious retransmits.",
        hint: "Keep 1 alongside tcp_sack for better congestion control recovery.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_ecn",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "Explicit Congestion Notification: 0=off, 1=in+out, 2=inbound only.",
        hint: "2 is safe default; 1 helps on ECN-aware datacenter/FQ-CoDel networks.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_fastopen",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: Some(3), unit: "mask" },
        description: "TCP Fast Open bitmask: 0=off, 1=client, 2=server, 3=both.",
        hint: "Set 3 to send data inside initial SYN on repeat connections.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_mtu_probing",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "TCP Path MTU black-hole discovery: 0=off, 1=on blackhole, 2=always.",
        hint: "Set 1 to recover automatically from broken VPN/PPPoE/GRE PMTUD.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_slow_start_after_idle",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Resets congestion window back to initial value after idle period.",
        hint: "Set 0 for persistent HTTP/2, gRPC, or keep-alive API connections.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_no_metrics_save",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Disables caching past TCP congestion metrics per destination IP.",
        hint: "Usually 0; set 1 if transient packet loss hurts later connections.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_moderate_rcvbuf",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables automatic TCP receive buffer scaling.",
        hint: "Keep 1 so tcp_rmem autotunes dynamically.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_autocorking",
        group: "TCP Performance",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Coalesces small writes into larger TCP segments automatically.",
        hint: "1 improves throughput; 0 may shave microseconds for tiny RPC messages.",
        warning: None,
    },

    // ── 3. TCP Connections ───────────────────────────────────────────────────
    SysctlDef {
        key: "net.ipv4.tcp_max_syn_backlog",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 128, max: None, unit: "syns" },
        description: "Max half-open SYN_RECV connections queued per listening socket.",
        hint: "Raise (e.g. 4096-16384) for high connection-rate servers.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_synack_retries",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: Some(255), unit: "tries" },
        description: "How many times server retransmits SYN-ACK before dropping.",
        hint: "Default 5; lowering to 2-3 speeds cleanup during SYN floods.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_syn_retries",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: Some(127), unit: "tries" },
        description: "How many times client retransmits initial SYN packet.",
        hint: "Lowering from 6 to 3-4 makes dead peers fail faster.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_fin_timeout",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: Some(600), unit: "s" },
        description: "Seconds a socket stays in FIN-WAIT-2 waiting for peer FIN.",
        hint: "Lowering from 60 to 15-30 frees server sockets faster under churn.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_tw_reuse",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "Reuse TIME_WAIT sockets for outgoing connects: 0=off, 1=all, 2=loopback.",
        hint: "Default 2 (loopback only); 1 helps busy outbound proxies with timestamps=1.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_max_tw_buckets",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1024, max: None, unit: "socks" },
        description: "Maximum simultaneous TCP sockets held in TIME_WAIT state.",
        hint: "Raise if kernel logs 'TCP: time wait bucket table overflow'.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_keepalive_time",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: None, unit: "s" },
        description: "Idle seconds before sending first TCP keepalive probe.",
        hint: "Default 7200s (2h); lower to 300-600s to detect silent NAT drops.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_keepalive_intvl",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: None, unit: "s" },
        description: "Interval between unanswered TCP keepalive probes.",
        hint: "Default 75s; 15-30s detects dead peers faster.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_keepalive_probes",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: Some(127), unit: "probes" },
        description: "Unanswered keepalive probes before dropping the connection.",
        hint: "Default 9; 3-5 cleans up dead sessions quickly.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_orphan_retries",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: Some(127), unit: "tries" },
        description: "Retries before closing orphaned (app-closed) TCP sockets.",
        hint: "Default 0 (maps to 8); 2-3 limits memory held by abandoned peers.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_max_orphans",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::Uint { min: 256, max: None, unit: "socks" },
        description: "Maximum orphaned TCP sockets allowed before aggressive reset.",
        hint: "Raise carefully on high-concurrency servers if orphan warnings appear.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.ip_local_port_range",
        group: "TCP Connections",
        kind_spec: SysctlKindSpec::UintPair,
        description: "Ephemeral source port range for outbound TCP/UDP: 'low high'.",
        hint: "Example: '10240 65535' for high-concurrency outbound clients/proxies.",
        warning: None,
    },

    // ── 4. Security & Anti-DDoS ──────────────────────────────────────────────
    SysctlDef {
        key: "net.ipv4.tcp_syncookies",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Generates stateless SYN cookies when SYN backlog fills up.",
        hint: "Keep 1 to stay reachable under SYN flood attacks.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.tcp_rfc1337",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Protects TIME_WAIT sockets against stray RST packets (TIME-WAIT assassination).",
        hint: "Set 1 for stricter TCP connection hardening.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.conf.all.rp_filter",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "Reverse-path spoofing filter (all): 0=off, 1=strict, 2=loose.",
        hint: "Use 2 (loose) on multi-homed/VPN hosts; 1 on simple single-uplink hosts.",
        warning: Some("Strict mode (1) can drop valid asymmetric/VPN return traffic."),
    },
    SysctlDef {
        key: "net.ipv4.conf.default.rp_filter",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "Reverse-path spoofing filter for newly created interfaces.",
        hint: "Match policy with net.ipv4.conf.all.rp_filter.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.conf.all.accept_redirects",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Accept ICMP redirect packets that alter routing table.",
        hint: "Set 0 on servers/routers to prevent route-injection attacks.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.conf.all.send_redirects",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Send ICMP redirects telling hosts about alternative gateways.",
        hint: "Set 0 unless this host is an intentional LAN router.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.conf.all.accept_source_route",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Accept IP packets carrying strict/loose source routing options.",
        hint: "Keep 0 for security hardening.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.conf.all.log_martians",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Log packets arriving with impossible/spoofed source addresses.",
        hint: "Temporarily enable (1) when debugging asymmetric routing or spoofing.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.icmp_echo_ignore_broadcasts",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Ignore ICMP echo requests sent to broadcast/multicast addresses.",
        hint: "Keep 1 to prevent Smurf amplification attacks.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.icmp_ignore_bogus_error_responses",
        group: "Security & Anti-DDoS",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Suppress kernel log spam from malformed ICMP error frames.",
        hint: "Keep 1 on production systems.",
        warning: None,
    },

    // ── 5. IPv4 Routing & UDP ────────────────────────────────────────────────
    SysctlDef {
        key: "net.ipv4.ip_forward",
        group: "IPv4 Routing & UDP",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables IPv4 packet forwarding between interfaces (router/NAT/Docker).",
        hint: "Set 1 for routers, VPN gateways, containers, and VM bridges.",
        warning: Some("Disabling breaks Docker/Podman/VPN routing if currently in use."),
    },
    SysctlDef {
        key: "net.ipv4.ip_default_ttl",
        group: "IPv4 Routing & UDP",
        kind_spec: SysctlKindSpec::Uint { min: 1, max: Some(255), unit: "hops" },
        description: "Default Time-To-Live hop limit placed in outgoing IPv4 packets.",
        hint: "Linux standard default is 64.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.udp_rmem_min",
        group: "IPv4 Routing & UDP",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Minimum guaranteed receive buffer size per UDP socket.",
        hint: "Raise (e.g. 16384) to reduce UDP drops under memory pressure.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.udp_wmem_min",
        group: "IPv4 Routing & UDP",
        kind_spec: SysctlKindSpec::Uint { min: 4096, max: None, unit: "B" },
        description: "Minimum guaranteed send buffer size per UDP socket.",
        hint: "Raise (e.g. 16384) for QUIC, WireGuard, or DNS servers.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.udp_mem",
        group: "IPv4 Routing & UDP",
        kind_spec: SysctlKindSpec::UintTriple,
        description: "Global UDP memory thresholds in pages: 'low pressure max'.",
        hint: "Leave kernel default unless tuning very large QUIC/UDP servers.",
        warning: None,
    },

    // ── 6. IPv6 Networking ───────────────────────────────────────────────────
    SysctlDef {
        key: "net.ipv6.conf.all.disable_ipv6",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Disables IPv6 stack across all interfaces when set to 1.",
        hint: "Keep 0 unless IPv6 must be explicitly disabled.",
        warning: Some("Disabling IPv6 removes existing IPv6 addresses immediately."),
    },
    SysctlDef {
        key: "net.ipv6.conf.all.forwarding",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enables IPv6 packet forwarding between interfaces.",
        hint: "Set 1 on IPv6 routers/gateways; note accept_ra interaction.",
        warning: Some("Enabling forwarding ignores RAs unless accept_ra = 2."),
    },
    SysctlDef {
        key: "net.ipv6.conf.all.accept_ra",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "IPv6 Router Advertisements: 0=off, 1=if not forwarding, 2=always.",
        hint: "Set 2 when IPv6 forwarding is enabled on an uplink host.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv6.conf.all.accept_redirects",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Accept ICMPv6 redirect messages altering routes.",
        hint: "Set 0 for security hardening.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv6.conf.all.autoconf",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Bool01,
        description: "Enable SLAAC automatic IPv6 address configuration from RAs.",
        hint: "1 for desktops/DHCP-less networks; 0 for static server configs.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv6.conf.default.use_tempaddr",
        group: "IPv6 Networking",
        kind_spec: SysctlKindSpec::Enum(&["0", "1", "2"]),
        description: "IPv6 privacy addresses: 0=off, 1=generate, 2=prefer tempaddr.",
        hint: "2 for client privacy; 0 on servers with fixed DNS records.",
        warning: None,
    },

    // ── 7. ARP / Neighbor & Conntrack ────────────────────────────────────────
    SysctlDef {
        key: "net.ipv4.neigh.default.gc_thresh1",
        group: "ARP / Neighbor & Conntrack",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: None, unit: "entries" },
        description: "Minimum ARP/neighbor cache size before garbage collection runs.",
        hint: "Raise (e.g. 1024) on large L2 subnets or Kubernetes nodes.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.neigh.default.gc_thresh2",
        group: "ARP / Neighbor & Conntrack",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: None, unit: "entries" },
        description: "Soft ARP/neighbor cache cap triggering GC after 5 seconds.",
        hint: "Raise (e.g. 4096) alongside gc_thresh1 and gc_thresh3.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.neigh.default.gc_thresh3",
        group: "ARP / Neighbor & Conntrack",
        kind_spec: SysctlKindSpec::Uint { min: 0, max: None, unit: "entries" },
        description: "Hard ARP/neighbor cache limit; new entries trigger immediate GC.",
        hint: "Raise (e.g. 8192) to avoid 'neighbor table overflow' drops.",
        warning: None,
    },
    SysctlDef {
        key: "net.ipv4.neigh.default.base_reachable_time_ms",
        group: "ARP / Neighbor & Conntrack",
        kind_spec: SysctlKindSpec::Uint { min: 1000, max: None, unit: "ms" },
        description: "Base lifetime of confirmed ARP neighbor entries in milliseconds.",
        hint: "Default 30000 ms (30s).",
        warning: None,
    },
    SysctlDef {
        key: "net.netfilter.nf_conntrack_max",
        group: "ARP / Neighbor & Conntrack",
        kind_spec: SysctlKindSpec::Uint { min: 1024, max: None, unit: "flows" },
        description: "Maximum active NAT/firewall connection tracking entries.",
        hint: "Raise (e.g. 262144-1048576) if dmesg logs 'nf_conntrack: table full'.",
        warning: None,
    },
];

pub fn sysctl_key_to_path(key: &str) -> Result<PathBuf> {
    if !key.starts_with("net.") || key.contains("..") || key.contains('/') || key.contains('\\') {
        bail!("refusing unsafe sysctl key: {key}");
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!("invalid characters in sysctl key: {key}");
    }
    let rel = key.replace('.', "/");
    Ok(PathBuf::from("/proc/sys").join(rel))
}

pub fn read_sysctl(key: &str) -> Result<String> {
    let path = sysctl_key_to_path(key)?;
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read {}", path.display()))?;
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    Ok(normalized)
}

pub fn write_sysctl(key: &str, value: &str) -> Result<()> {
    let path = sysctl_key_to_path(key)?;
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    fs::write(&path, format!("{normalized}\n"))
        .with_context(|| format!("write '{normalized}' to {}", path.display()))?;
    Ok(())
}

fn read_available_congestion_controls() -> Vec<String> {
    fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

pub fn validate_value(kind: &ValueKind, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("value cannot be empty");
    }
    match kind {
        ValueKind::Bool01 => match trimmed {
            "0" | "1" => Ok(trimmed.to_string()),
            _ => bail!("expected '0' or '1'"),
        },
        ValueKind::OnOff => match trimmed.to_ascii_lowercase().as_str() {
            "on" | "1" | "true" | "yes" => Ok("on".to_string()),
            "off" | "0" | "false" | "no" => Ok("off".to_string()),
            _ => bail!("expected 'on' or 'off'"),
        },
        ValueKind::Uint { min, max, unit } => {
            let v: u64 = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("expected unsigned integer"))?;
            if v < *min {
                bail!("value {v} is below minimum {min}{}", unit_suffix(unit));
            }
            if let Some(mx) = max {
                if v > *mx {
                    bail!("value {v} exceeds maximum {mx}{}", unit_suffix(unit));
                }
            }
            Ok(v.to_string())
        }
        ValueKind::UintPair => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 2 {
                bail!("expected 2 space-separated integers (e.g. '10240 65535')");
            }
            let a: u64 = parts[0]
                .parse()
                .map_err(|_| anyhow::anyhow!("first value must be an integer"))?;
            let b: u64 = parts[1]
                .parse()
                .map_err(|_| anyhow::anyhow!("second value must be an integer"))?;
            if a > b {
                bail!("first value ({a}) must be <= second value ({b})");
            }
            Ok(format!("{a} {b}"))
        }
        ValueKind::UintTriple => {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 {
                bail!("expected 3 space-separated integers (e.g. '4096 131072 16777216')");
            }
            let a: u64 = parts[0]
                .parse()
                .map_err(|_| anyhow::anyhow!("first value must be an integer"))?;
            let b: u64 = parts[1]
                .parse()
                .map_err(|_| anyhow::anyhow!("second value must be an integer"))?;
            let c: u64 = parts[2]
                .parse()
                .map_err(|_| anyhow::anyhow!("third value must be an integer"))?;
            if !(a <= b && b <= c) {
                bail!("values must satisfy min ({a}) <= default ({b}) <= max ({c})");
            }
            Ok(format!("{a} {b} {c}"))
        }
        ValueKind::Enum(choices) => {
            if let Some(found) = choices
                .iter()
                .find(|c| c.eq_ignore_ascii_case(trimmed))
            {
                Ok(found.clone())
            } else {
                bail!("expected one of: {}", choices.join(", "));
            }
        }
        ValueKind::Text => Ok(trimmed.to_string()),
    }
}

fn unit_suffix(unit: &str) -> String {
    if unit.is_empty() {
        String::new()
    } else {
        format!(" {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_sysctl_key_paths_safely() {
        assert_eq!(
            sysctl_key_to_path("net.core.rmem_max").unwrap(),
            PathBuf::from("/proc/sys/net/core/rmem_max")
        );
        assert!(sysctl_key_to_path("vm.swappiness").is_err());
        assert!(sysctl_key_to_path("net.core/../passwd").is_err());
        assert!(sysctl_key_to_path("net/core/rmem_max").is_err());
    }

    #[test]
    fn validates_all_value_kinds() {
        assert_eq!(validate_value(&ValueKind::Bool01, "1").unwrap(), "1");
        assert!(validate_value(&ValueKind::Bool01, "2").is_err());
        assert_eq!(validate_value(&ValueKind::OnOff, "ON").unwrap(), "on");
        assert_eq!(validate_value(&ValueKind::OnOff, "0").unwrap(), "off");
        assert!(validate_value(&ValueKind::OnOff, "maybe").is_err());

        let u = ValueKind::Uint { min: 10, max: Some(100), unit: "B" };
        assert_eq!(validate_value(&u, "50").unwrap(), "50");
        assert!(validate_value(&u, "5").is_err());
        assert!(validate_value(&u, "200").is_err());

        assert_eq!(
            validate_value(&ValueKind::UintPair, "10240   65535").unwrap(),
            "10240 65535"
        );
        assert!(validate_value(&ValueKind::UintPair, "65535 10240").is_err());

        assert_eq!(
            validate_value(&ValueKind::UintTriple, "4096 87380 6291456").unwrap(),
            "4096 87380 6291456"
        );
        assert!(validate_value(&ValueKind::UintTriple, "87380 4096 6291456").is_err());

        let en = ValueKind::Enum(vec!["cubic".into(), "bbr".into()]);
        assert_eq!(validate_value(&en, "BBR").unwrap(), "bbr");
        assert!(validate_value(&en, "reno").is_err());
    }

    #[test]
    fn reads_real_rmem_max_from_proc_sys() {
        if PathBuf::from("/proc/sys/net/core/rmem_max").exists() {
            let val = read_sysctl("net.core.rmem_max").expect("read rmem_max");
            let parsed: u64 = val.parse().expect("numeric rmem_max");
            assert!(parsed > 0);
        }
    }
}
