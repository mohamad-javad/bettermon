#ifndef __BETTERMON_SHARED_H__
#define __BETTERMON_SHARED_H__

#include <linux/types.h>

/* Runtime control configuration stored in config_map[0]. */
struct btmon_config {
    __u32 repair_checksum;
    __u32 verify_l4_checksum;
};

/* Per-interface XDP counters (Layer 2 / Driver entry, pre-sk_buff). */
struct btmon_xdp_stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 proto_ipv4;
    __u64 proto_ipv6;
    __u64 proto_arp;
    __u64 proto_vlan;
    __u64 proto_tcp;
    __u64 proto_udp;
    __u64 proto_icmp;
    __u64 proto_icmpv6;
    __u64 proto_other;
    __u64 csum_checked_ipv4;
    __u64 csum_bad_ipv4;
    __u64 csum_repaired_ipv4;
};

/* Per-interface TC ingress counters (L3/L4 checksum verification & repair). */
struct btmon_tc_stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 ipv4_checked;
    __u64 ipv4_bad;
    __u64 ipv4_repaired;
    __u64 tcp_checked;
    __u64 tcp_bad;
    __u64 tcp_repaired;
    __u64 udp_checked;
    __u64 udp_bad;
    __u64 udp_repaired;
    __u64 icmp_checked;
    __u64 icmp_bad;
    __u64 icmp_repaired;
    __u64 l4_skipped_large_or_gso;
    __u64 hw_csum_unnecessary;
};

/* Per-interface kernel RAM (sk_buff) receive/transmit tracepoint counters. */
struct btmon_kernel_stats {
    __u64 netif_rx_packets;
    __u64 netif_rx_bytes;
    __u64 xmit_packets;
    __u64 xmit_bytes;
    __u64 xmit_errors;
};

/* Composite key for skb:kfree_skb drop attribution. */
struct btmon_drop_key {
    __u32 ifindex;
    __u32 reason;
    __u16 eth_proto;
    __u8 ip_proto;
    __u8 pad;
};

struct btmon_drop_val {
    __u64 count;
    __u64 bytes;
};

#endif /* __BETTERMON_SHARED_H__ */
