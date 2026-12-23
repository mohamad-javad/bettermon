/* Exact Rust #[repr(C)] mirrors of bpf/bettermon_shared.h */

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BtmonConfig {
    pub repair_checksum: u32,
    pub verify_l4_checksum: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BtmonXdpStats {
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

impl BtmonXdpStats {
    pub fn add_assign(&mut self, o: &Self) {
        self.rx_packets += o.rx_packets;
        self.rx_bytes += o.rx_bytes;
        self.proto_ipv4 += o.proto_ipv4;
        self.proto_ipv6 += o.proto_ipv6;
        self.proto_arp += o.proto_arp;
        self.proto_vlan += o.proto_vlan;
        self.proto_tcp += o.proto_tcp;
        self.proto_udp += o.proto_udp;
        self.proto_icmp += o.proto_icmp;
        self.proto_icmpv6 += o.proto_icmpv6;
        self.proto_other += o.proto_other;
        self.csum_checked_ipv4 += o.csum_checked_ipv4;
        self.csum_bad_ipv4 += o.csum_bad_ipv4;
        self.csum_repaired_ipv4 += o.csum_repaired_ipv4;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BtmonTcStats {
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

impl BtmonTcStats {
    pub fn add_assign(&mut self, o: &Self) {
        self.rx_packets += o.rx_packets;
        self.rx_bytes += o.rx_bytes;
        self.ipv4_checked += o.ipv4_checked;
        self.ipv4_bad += o.ipv4_bad;
        self.ipv4_repaired += o.ipv4_repaired;
        self.tcp_checked += o.tcp_checked;
        self.tcp_bad += o.tcp_bad;
        self.tcp_repaired += o.tcp_repaired;
        self.udp_checked += o.udp_checked;
        self.udp_bad += o.udp_bad;
        self.udp_repaired += o.udp_repaired;
        self.icmp_checked += o.icmp_checked;
        self.icmp_bad += o.icmp_bad;
        self.icmp_repaired += o.icmp_repaired;
        self.l4_skipped_large_or_gso += o.l4_skipped_large_or_gso;
        self.hw_csum_unnecessary += o.hw_csum_unnecessary;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BtmonKernelStats {
    pub netif_rx_packets: u64,
    pub netif_rx_bytes: u64,
    pub xmit_packets: u64,
    pub xmit_bytes: u64,
    pub xmit_errors: u64,
}

impl BtmonKernelStats {
    pub fn add_assign(&mut self, o: &Self) {
        self.netif_rx_packets += o.netif_rx_packets;
        self.netif_rx_bytes += o.netif_rx_bytes;
        self.xmit_packets += o.xmit_packets;
        self.xmit_bytes += o.xmit_bytes;
        self.xmit_errors += o.xmit_errors;
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct BtmonDropKey {
    pub ifindex: u32,
    pub reason: u32,
    pub eth_proto: u16,
    pub ip_proto: u8,
    pub pad: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BtmonDropVal {
    pub count: u64,
    pub bytes: u64,
}

impl BtmonDropVal {
    pub fn add_assign(&mut self, o: &Self) {
        self.count += o.count;
        self.bytes += o.bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn shared_struct_sizes_match_c_abi() {
        assert_eq!(size_of::<BtmonConfig>(), 8);
        assert_eq!(size_of::<BtmonXdpStats>(), 14 * 8);
        assert_eq!(size_of::<BtmonTcStats>(), 16 * 8);
        assert_eq!(size_of::<BtmonKernelStats>(), 5 * 8);
        assert_eq!(size_of::<BtmonDropKey>(), 12);
        assert_eq!(size_of::<BtmonDropVal>(), 16);
    }
}
