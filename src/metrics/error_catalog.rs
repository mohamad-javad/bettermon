use crate::model::{ErrorLevel, Protocol};

/// Returns `(short_description, diagnostic_hint)` for any error counter across all 5 levels.
pub fn describe_error(error_type: &str, level: ErrorLevel, protocol: Protocol) -> (String, String) {
    // 1. Exact matches for known counters across L1-L4.
    let exact: Option<(&str, &str)> = match error_type {
        // L1 Physical / PHY
        "symbol_errors" => Some((
            "Invalid electrical/optical symbol detected on wire during carrier.",
            "Check cable quality, connectors, SFP transceiver, or electromagnetic interference.",
        )),
        "phy_rx_errors" => Some((
            "Receive errors counted directly by the physical layer (PHY) chip.",
            "Inspect physical link media, duplex negotiation, and cable length/integrity.",
        )),
        "phy_tx_errors" => Some((
            "Transmit errors reported directly by the PHY chip.",
            "Verify link partner stability, port speed/duplex, and transceiver power levels.",
        )),
        "fec_uncorrected" => Some((
            "Forward Error Correction could not recover damaged bit blocks.",
            "Link signal margin is degraded; clean/replace fiber or check optic RX power.",
        )),
        "carrier_sense_errors" => Some((
            "Carrier signal lost or never asserted while attempting to transmit.",
            "Check cable seating, switch port flaps, or faulty NIC/transceiver hardware.",
        )),
        "tx_carrier_errors" => Some((
            "Frames failed transmission due to lost carrier on the physical link.",
            "Inspect physical link state, carrier changes, and upstream switch port health.",
        )),

        // L1/L2 NIC Hardware
        "fcs_crc_errors" | "rx_crc_errors" => Some((
            "Ethernet Frame Check Sequence (CRC-32) mismatch — corrupted frame.",
            "Usually caused by bad cable, dirty fiber, loose jack, or duplex mismatch.",
        )),
        "alignment_errors" => Some((
            "Frame had CRC error and non-integer octet count (bit-sync issue).",
            "Check for half/full duplex mismatch, severe noise, or failing cable/PHY.",
        )),
        "rx_frame_errors" => Some((
            "Malformed Ethernet frame received by NIC (alignment/framing error).",
            "Inspect duplex settings, cable shielding, and peer port error counters.",
        )),
        "rx_length_errors" | "in_range_len_errors" | "out_of_range_len" => Some((
            "Frame length field did not match actual received bytes or MTU.",
            "Verify MTU/jumbo frame settings across NIC, switch ports, and remote hosts.",
        )),
        "frame_too_long" => Some((
            "Received frame exceeded the maximum allowed Ethernet frame size.",
            "Align MTU / jumbo frame config end-to-end (e.g. 1500 vs 9000 bytes).",
        )),
        "rx_fifo_errors" => Some((
            "NIC internal RX FIFO buffer overflowed before DMA could drain it.",
            "Increase RX ring size (ethtool -G) or reduce CPU/PCIe interrupt latency.",
        )),
        "rx_over_errors" => Some((
            "NIC hardware ran out of ring buffer space during receive burst.",
            "Check RX ring buffer size, RSS queues, and IRQ affinity across CPU cores.",
        )),
        "mac_rx_internal_errors" => Some((
            "MAC dropped frame internally due to hardware receive error.",
            "Check NIC temperature, firmware version, and hardware FIFO/PCIe health.",
        )),
        "mac_tx_internal_errors" => Some((
            "MAC aborted frame internally due to hardware transmit error.",
            "Check NIC firmware/driver updates and PCIe link stability (dmesg).",
        )),
        "rmon_undersize" => Some((
            "Well-formed frame shorter than 64 bytes (runt with valid CRC).",
            "Check sending host/switch config or faulty network interface.",
        )),
        "rmon_oversize" => Some((
            "Well-formed frame longer than maximum frame size with valid CRC.",
            "Check MTU / VLAN / QinQ tagging overhead along the path.",
        )),
        "rmon_fragments" => Some((
            "Short frame (<64B) with bad CRC — typical collision/wire glitch.",
            "Check for duplex mismatch, failing cabling, or overloaded hub/port.",
        )),
        "rmon_jabbers" => Some((
            "Oversize frame with bad CRC — stuck transmitter or noisy wire.",
            "Identify peer transmitting malformed frames; inspect transceiver/cable.",
        )),
        "collisions" => Some((
            "Ethernet transmit collisions detected (normal only in half-duplex).",
            "Ensure both ends negotiate Full Duplex; check for faulty cabling.",
        )),

        // L2 Driver / Ring / XDP
        "rx_missed_errors" => Some((
            "RX ring buffer full — driver/CPU could not poll frames in time.",
            "Increase RX ring (ethtool -G rx max), enable RSS, or tune SoftIRQ budget.",
        )),
        "rx_dropped" => Some((
            "Frame dropped in driver/kernel before upper-layer delivery.",
            "Check Tab 5 (eBPF/SoftIRQ) and Tab 3 kfree_skb entries for exact cause.",
        )),
        "tx_dropped" => Some((
            "Outgoing frame dropped by qdisc or driver transmit queue.",
            "Check txqueuelen, traffic shaping (tc qdisc), or saturated egress link.",
        )),
        "tx_fifo_errors" => Some((
            "NIC TX FIFO underrun or transmit descriptor stall.",
            "Check system memory/PCIe bandwidth and NIC driver/firmware version.",
        )),
        "rx_nohandler" => Some((
            "No kernel protocol/rx handler registered for this interface/frame.",
            "Common on enslaved bond/bridge ports or unused VLAN/virtual interfaces.",
        )),
        "softnet_dropped" => Some((
            "Per-CPU SoftIRQ backlog queue overflowed (netdev_max_backlog).",
            "Raise sysctl net.core.netdev_max_backlog and balance IRQs across CPUs.",
        )),
        "softnet_time_squeeze" => Some((
            "SoftIRQ hit netdev_budget / time limit before draining RX queue.",
            "Normal under bursts; if rising fast, increase net.core.netdev_budget.",
        )),
        "xdp_ipv4_csum_bad" => Some((
            "Invalid IPv4 header checksum detected at driver XDP entry.",
            "Check RX checksum offload or faulty upstream NAT/tunnel/virtual NIC.",
        )),

        // L3/L4 Kernel RAM (eBPF TC + tx)
        "tc_ipv4_csum_bad" => Some((
            "Invalid IPv4 header checksum caught at TC ingress before routing.",
            "If payload is healthy (virtual NIC bug), Tab 5 [r] can rewrite checksum.",
        )),
        "tc_tcp_csum_bad" => Some((
            "TCP segment failed pseudo-header + payload checksum check in TC.",
            "Often expected with HW offload/veth; otherwise inspect peer or link noise.",
        )),
        "tc_udp_csum_bad" => Some((
            "UDP datagram failed checksum verification in TC ingress.",
            "Check for corrupted middlebox/tunnel encapsulation or wire bit flips.",
        )),
        "tc_icmp_csum_bad" => Some((
            "ICMP/ICMPv6 packet failed checksum verification in TC ingress.",
            "Inspect path MTU, intermediate NAT/proxy, or physical link errors.",
        )),
        "net_dev_xmit_errors" => Some((
            "Driver transmit function returned non-zero error code (eBPF).",
            "Check dmesg, qdisc queue saturation, and link carrier status.",
        )),
        "wifi_tx_retries" => Some((
            "802.11 wireless frames retransmitted after missing ACK (nl80211).",
            "Normal on Wi-Fi; high rate means weak signal, interference, or distance.",
        )),
        "wifi_tx_failed" => Some((
            "802.11 frames dropped after exceeding retry limit (nl80211).",
            "Check Wi-Fi signal strength (dBm), channel congestion, or AP roaming.",
        )),
        "wifi_rx_drop_misc" => Some((
            "802.11 frames dropped by Wi-Fi driver/MAC before delivery.",
            "Often decryption, duplicates, or corrupted radio frames in noisy RF.",
        )),

        // L4 Socket / SNMP / netstat
        "Ip:InHdrErrors" => Some((
            "IPv4 packets dropped due to bad header checksum, TTL, or length.",
            "Inspect peer IP stack, MTU/fragmentation, or checksum offload settings.",
        )),
        "Ip:InAddrErrors" => Some((
            "IPv4 packets dropped due to invalid destination address.",
            "Check routing table, subnet masks, and spoofed/misrouted traffic.",
        )),
        "Ip:InUnknownProtos" => Some((
            "IPv4 packets carrying an unsupported L4 protocol number.",
            "Check for uncommon tunneling protocols (GRE/ESP/SCTP) or scans.",
        )),
        "Ip:InDiscards" => Some((
            "Valid IPv4 packets discarded (e.g. buffer pressure or policy).",
            "Check kernel memory limits, rp_filter, and firewall drop rules.",
        )),
        "Ip:ReasmFails" => Some((
            "IPv4 fragment reassembly failed or timed out.",
            "Check Path MTU Discovery (blocked ICMP) or heavy packet loss.",
        )),
        "IpExt:InCsumErrors" => Some((
            "IPv4 header checksum errors counted by the Linux IP stack.",
            "Verify physical link health (L1 CRC) and NIC rx-checksum offload.",
        )),
        "IpExt:InTruncatedPkts" => Some((
            "IPv4 packets shorter than the length declared in IP header.",
            "Check for link truncation, MTU mismatch, or malformed sender packets.",
        )),
        "Icmp:InErrors" => Some((
            "ICMP packets dropped due to bad length, type, or checksum.",
            "Usually benign external probes; check link errors if spiking.",
        )),
        "Icmp:InCsumErrors" => Some((
            "ICMP packets received with invalid checksum.",
            "Compare against L1 FCS/CRC errors to rule out wire corruption.",
        )),
        "Tcp:InErrs" => Some((
            "TCP segments discarded due to bad checksum or malformed header.",
            "Check TCP/IP offload settings (ethtool -k) and link error counters.",
        )),
        "Tcp:InCsumErrors" => Some((
            "TCP segments received with invalid L4 checksum.",
            "If L1 CRC is 0, suspect broken checksum offload or buggy NAT/tunnel.",
        )),
        "Tcp:RetransSegs" => Some((
            "TCP segments retransmitted after timeout or packet loss.",
            "Track rate/s; high retransmits indicate congestion or link loss.",
        )),
        "TcpExt:ListenOverflows" => Some((
            "Incoming TCP SYNs overflowed socket listen backlog queue.",
            "Application accept() is too slow; raise backlog / net.core.somaxconn.",
        )),
        "TcpExt:ListenDrops" => Some((
            "TCP handshake packets dropped on listening sockets.",
            "Check server saturation, accept queue limits, or memory pressure.",
        )),
        "TcpExt:TCPRcvQDrop" => Some((
            "TCP data dropped because socket receive queue hit memory limit.",
            "Slow reader app or undersized net.ipv4.tcp_rmem / rmem_max.",
        )),
        "TcpExt:TCPBacklogDrop" => Some((
            "TCP segments dropped when socket backlog queue was full.",
            "Increase socket receive buffer or reduce lock contention in receiver.",
        )),
        "Udp:InErrors" => Some((
            "UDP datagrams dropped (buffer overflow, truncation, or bad csum).",
            "Compare with Udp:RcvbufErrors and Udp:InCsumErrors to isolate cause.",
        )),
        "Udp:NoPorts" => Some((
            "UDP packets arrived for a closed port (no listening socket).",
            "Normal for mDNS/broadcast/scans unless expected service is stopped.",
        )),
        "Udp:RcvbufErrors" => Some((
            "UDP datagrams lost because socket receive buffer was full.",
            "Increase app SO_RCVBUF and sysctl net.core.rmem_max / rmem_default.",
        )),
        "Udp:InCsumErrors" => Some((
            "UDP datagrams rejected due to invalid checksum.",
            "Inspect upstream device checksum handling or L1 physical noise.",
        )),
        _ => None,
    };

    if let Some((d, h)) = exact {
        return (d.to_string(), h.to_string());
    }

    // 2. Kernel eBPF `kfree_skb` drop reasons (`DROP:*`).
    if let Some(reason) = error_type.strip_prefix("DROP:") {
        return describe_drop_reason(reason, protocol);
    }

    // 3. Vendor `ethtool -S` or fallback classification.
    describe_vendor_or_fallback(error_type, level, protocol)
}

fn describe_drop_reason(reason: &str, protocol: Protocol) -> (String, String) {
    let exact: Option<(&str, &str)> = match reason {
        "NOT_SPECIFIED" => Some((
            "Packet freed without a specific kernel drop reason tag.",
            "Common in older driver paths; correlate with interface/rate spikes.",
        )),
        "NO_SOCKET" => Some((
            "No matching local socket found for packet destination port.",
            "Expected for closed ports, stray traffic, or terminated connections.",
        )),
        "SOCKET_CLOSE" => Some((
            "Packet arrived for a socket that is currently closing.",
            "Usually harmless during connection teardown or process restart.",
        )),
        "SOCKET_FILTER" => Some((
            "Dropped by attached socket BPF filter (SO_ATTACH_FILTER / libpcap).",
            "Expected if tcpdump, DHCP, or custom BPF filter rejects packets.",
        )),
        "SOCKET_RCVBUFF" => Some((
            "Socket receive buffer full — kernel dropped incoming packet.",
            "Increase app SO_RCVBUF or sysctl rmem_max; check slow consumer.",
        )),
        "SOCKET_BACKLOG" => Some((
            "Socket backlog queue full while socket was locked by user thread.",
            "App read loop stalled or high contention; tune receive buffers.",
        )),
        "PKT_TOO_SMALL" => Some((
            "Packet shorter than required protocol header length.",
            "Possible truncated frame on wire, buggy sender, or tunnel mismatch.",
        )),
        "TCP_CSUM" => Some((
            "Kernel rejected TCP segment due to invalid checksum.",
            "Check L1 CRC first; if clean, suspect offload/virtual NIC checksum bug.",
        )),
        "UDP_CSUM" => Some((
            "Kernel rejected UDP datagram due to invalid checksum.",
            "Check physical errors or upstream tunnel/NAT checksum calculation.",
        )),
        "IP_CSUM" => Some((
            "Kernel rejected IPv4 packet due to invalid header checksum.",
            "Inspect cable/PHY noise or faulty middlebox modifying IP headers.",
        )),
        "NETFILTER_DROP" => Some((
            "Packet explicitly dropped by firewall (nftables / iptables).",
            "Review firewall rules (nft list ruleset) if drop is unexpected.",
        )),
        "OTHERHOST" => Some((
            "L2 frame addressed to another MAC (seen in promiscuous mode).",
            "Normal on bridged, Docker, or promiscuous capture interfaces.",
        )),
        "IP_INHDR" => Some((
            "Invalid IP header field (version, IHL, length, or options).",
            "Sender or middlebox crafted a malformed IP header.",
        )),
        "IP_RPFILTER" => Some((
            "Dropped by Reverse Path Filter (source IP not routable via iface).",
            "Expected with asymmetric routing or spoofed IPs; check rp_filter.",
        )),
        "UNICAST_IN_L2_MULTICAST" => Some((
            "Unicast IP packet arrived inside an L2 multicast/broadcast frame.",
            "Check switch forwarding, ARP spoofing, or misconfigured cluster VIP.",
        )),
        "XFRM_POLICY" => Some((
            "Dropped by IPsec/XFRM security policy check.",
            "Verify IPsec SA/SP rules (ip xfrm policy) if using VPN tunnels.",
        )),
        "IP_NOPROTO" => Some((
            "No kernel handler registered for the IP protocol number.",
            "Check if required tunnel/protocol kernel module is loaded.",
        )),
        "PROTO_MEM" => Some((
            "Protocol memory limit exceeded (e.g. tcp_mem / udp_mem).",
            "Inspect /proc/net/sockstat and tune kernel socket memory limits.",
        )),
        "TCP_FLAGS" => Some((
            "TCP segment dropped due to invalid flag combination (e.g. SYN+FIN).",
            "Often caused by port scans or broken firewall/middlebox state.",
        )),
        "TCP_ABORT_ON_DATA" => Some((
            "TCP socket closed with unread data — sent RST and dropped.",
            "Normal when client/server disconnects before reading final payload.",
        )),
        "TCP_ZEROWINDOW" => Some((
            "TCP segment arrived while advertised receive window was zero.",
            "Receiver app is saturated and cannot drain its receive buffer.",
        )),
        "TCP_OLD_DATA" | "TCP_OLD_SEQUENCE" => Some((
            "Duplicate or already-acknowledged TCP data segment dropped.",
            "Normal during retransmits or packet reordering on lossy links.",
        )),
        "TCP_OVERWINDOW" => Some((
            "TCP segment fell outside the active receive window.",
            "Check for middlebox window scaling bugs or out-of-order bursts.",
        )),
        "TCP_INVALID_SEQUENCE" => Some((
            "TCP sequence number invalid for the current connection state.",
            "Common on half-open resets, NAT timeouts, or injected packets.",
        )),
        "TCP_PAWS" => Some((
            "Dropped by PAWS (old TCP timestamp rejected to prevent wrap).",
            "Usually stale/reordered segment or NAT rewriting TCP timestamps.",
        )),
        "QDISC_DROP" => Some((
            "Dropped by traffic control qdisc (queue limit / shaper).",
            "Check tc -s qdisc show for queue drops or bandwidth shaping.",
        )),
        _ => None,
    };

    if let Some((d, h)) = exact {
        return (d.to_string(), h.to_string());
    }

    let up = reason.to_ascii_uppercase();
    if up.contains("CSUM") {
        (
            format!("{} checksum verification failed in kernel.", protocol.label()),
            "Compare with L1 FCS/CRC errors; check NIC offload or tunnel headers.".to_string(),
        )
    } else if up.starts_with("TCP_") {
        (
            format!("TCP stack dropped packet ({reason})."),
            "Check TCP state, retransmissions, and window/buffer pressure.".to_string(),
        )
    } else if up.starts_with("UDP_") {
        (
            format!("UDP stack dropped packet ({reason})."),
            "Check UDP buffer sizes, closed ports, and packet integrity.".to_string(),
        )
    } else if up.starts_with("ICMP") {
        (
            format!("ICMP handler dropped packet ({reason})."),
            "Check ICMP rate limiting or malformed echo/error replies.".to_string(),
        )
    } else if up.starts_with("NETFILTER_") || up.starts_with("NFT_") {
        (
            format!("Firewall / netfilter rejected packet ({reason})."),
            "Inspect nftables/iptables rules and conntrack table usage.".to_string(),
        )
    } else if up.starts_with("NEIGH_") || up.starts_with("ARP_") {
        (
            format!("Neighbor/ARP resolution dropped packet ({reason})."),
            "Check ARP table saturation (gc_thresh) or unreachable gateway.".to_string(),
        )
    } else if up.starts_with("XFRM_") {
        (
            format!("IPsec/XFRM subsystem dropped packet ({reason})."),
            "Inspect ip xfrm state/policy and MTU overhead for tunnel.".to_string(),
        )
    } else if up.starts_with("BRIDGE_") || up.starts_with("VLAN_") {
        (
            format!("L2 bridge/VLAN filtering dropped packet ({reason})."),
            "Verify VLAN tags, STP state, and bridge forwarding database.".to_string(),
        )
    } else if up.starts_with("SOCKET_") {
        (
            format!("Socket layer dropped packet ({reason})."),
            "Check socket buffers, listener backlog, and app read throughput.".to_string(),
        )
    } else if up.starts_with("QDISC_") || up.starts_with("TC_") {
        (
            format!("Traffic control / qdisc dropped packet ({reason})."),
            "Inspect tc qdisc/filter rules and egress queue depth.".to_string(),
        )
    } else if up.starts_with("IP_") || up.starts_with("IPV6_") {
        (
            format!("IP layer dropped packet ({reason})."),
            "Verify routing table, TTL/hop limit, MTU, and header validity.".to_string(),
        )
    } else {
        (
            format!("Kernel sk_buff drop reason: {reason}."),
            "Check kernel docs (enum skb_drop_reason) for exact trigger.".to_string(),
        )
    }
}

fn describe_vendor_or_fallback(
    error_type: &str,
    level: ErrorLevel,
    protocol: Protocol,
) -> (String, String) {
    let lower = error_type.to_ascii_lowercase();
    if lower.contains("crc") || lower.contains("fcs") {
        (
            format!("NIC vendor CRC/FCS error counter ({error_type})."),
            "Inspect cabling, fiber optics, connectors, and duplex settings.".to_string(),
        )
    } else if lower.contains("miss") || lower.contains("nobuf") || lower.contains("alloc") {
        (
            format!("NIC driver buffer/ring allocation miss ({error_type})."),
            "Enlarge RX ring buffer (ethtool -G) or tune SoftIRQ/RSS queues.".to_string(),
        )
    } else if lower.contains("fifo") || lower.contains("over") || lower.contains("under") {
        (
            format!("NIC hardware FIFO overrun/underrun ({error_type})."),
            "Check PCIe latency, CPU pinning, and burst traffic rate.".to_string(),
        )
    } else if lower.contains("csum") || lower.contains("checksum") {
        (
            format!("NIC reported checksum mismatch ({error_type})."),
            "Verify rx/tx checksum offload or check for corrupted upstream frames.".to_string(),
        )
    } else if lower.contains("align") || lower.contains("runt") || lower.contains("jabber") {
        (
            format!("Malformed frame error reported by NIC ({error_type})."),
            "Check duplex mismatch, cable noise, or peer MTU configuration.".to_string(),
        )
    } else if lower.contains("phy") || lower.contains("fec") || lower.contains("symbol") {
        (
            format!("Physical layer signal error ({error_type})."),
            "Inspect optic power, cable quality, and port auto-negotiation.".to_string(),
        )
    } else if lower.contains("drop") {
        (
            format!("NIC/driver drop counter ({error_type})."),
            "Check queue limits, CPU saturation, or filtering rules.".to_string(),
        )
    } else {
        (
            format!(
                "{} {} counter: {error_type}.",
                level.short_label(),
                protocol.label()
            ),
            "Monitor rate/s; investigate driver docs if increasing continuously.".to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_errors_across_all_five_levels() {
        let cases = [
            ("symbol_errors", ErrorLevel::PhysicalPhy, Protocol::Physical),
            ("fcs_crc_errors", ErrorLevel::NicHardware, Protocol::Ethernet),
            ("softnet_time_squeeze", ErrorLevel::DriverRingXdp, Protocol::Ethernet),
            ("DROP:TCP_CSUM", ErrorLevel::KernelRam, Protocol::Tcp),
            ("DROP:NETFILTER_DROP", ErrorLevel::KernelRam, Protocol::Ipv4),
            ("DROP:TCP_CUSTOM_UNKNOWN", ErrorLevel::KernelRam, Protocol::Tcp),
            ("Udp:RcvbufErrors", ErrorLevel::SocketProtocol, Protocol::Udp),
            ("rx_vendor_crc_fail", ErrorLevel::NicHardware, Protocol::Ethernet),
        ];
        for (name, lvl, proto) in cases {
            let (desc, hint) = describe_error(name, lvl, proto);
            assert!(!desc.is_empty(), "empty desc for {name}");
            assert!(!hint.is_empty(), "empty hint for {name}");
        }
    }
}
