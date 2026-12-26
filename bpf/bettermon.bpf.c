// SPDX-License-Identifier: Dual BSD/GPL
/*
 * bettermon CO-RE eBPF probes (compiled directly with clang -target bpf).
 * No vmlinux.h or bpftool required.
 *
 * Programs:
 *   1. xdp (btmon_xdp)                   - L2/Driver entry counters + IPv4 csum verify/repair
 *   2. tc  (btmon_tc_ingress)            - L3/L4 checksum verify & opt-in repair (IPv4/TCP/UDP/ICMP/ICMPv6)
 *   3. tp_btf/netif_receive_skb          - Kernel RAM sk_buff RX counter
 *   4. tp_btf/net_dev_xmit               - Kernel TX counter + TX error counter
 *   5. tp_btf/kfree_skb                  - Exact drop tracking: (ifindex, reason, eth_proto, ip_proto)
 */

#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "bettermon_shared.h"

#define BTMON_ETH_P_8021Q  0x8100
#define BTMON_ETH_P_8021AD 0x88A8
#define BTMON_MAX_VLAN_DEPTH 2
#define BTMON_MAX_L4_CSUM_LEN 1536
#define BTMON_CHUNK_SIZE 64
#define BTMON_MAX_CHUNKS 24 /* 24 * 64 = 1536 bytes */
#define BTMON_INVALID_HDR_OFF ((__u16)~0U)

#ifndef CHECKSUM_UNNECESSARY
#define CHECKSUM_UNNECESSARY 1
#endif

/* Minimal CO-RE kernel struct definitions matching Linux 5.17 - 7.3+ BTF. */
struct net_device {
    int ifindex;
} __attribute__((preserve_access_index));

struct sk_buff {
    struct net_device *dev;
    unsigned int len;
    __be16 protocol;
    unsigned char *head;
    __u16 network_header;
    __u16 transport_header;
} __attribute__((preserve_access_index));

struct btmon_vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

/* Maps */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct btmon_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct btmon_xdp_stats);
} xdp_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct btmon_tc_stats);
} tc_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct btmon_kernel_stats);
} kernel_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct btmon_drop_key);
    __type(value, struct btmon_drop_val);
} drop_stats_map SEC(".maps");

/* Helpers */
static __always_inline __u16 csum_fold_helper(__u64 csum)
{
    int i;
#pragma unroll
    for (i = 0; i < 4; i++) {
        if (csum >> 16)
            csum = (csum & 0xffff) + (csum >> 16);
    }
    return (__u16)~csum;
}

static __always_inline __u32 csum_add_u16(__u32 sum, __u16 val)
{
    return sum + val;
}

static __always_inline __u16 csum_fold_u32(__u32 sum)
{
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    return (__u16)~sum;
}

static __always_inline struct btmon_config *get_config(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&config_map, &key);
}

static __always_inline struct btmon_xdp_stats *get_or_init_xdp(__u32 ifindex)
{
    struct btmon_xdp_stats *s = bpf_map_lookup_elem(&xdp_stats_map, &ifindex);
    if (!s) {
        struct btmon_xdp_stats zero = {};
        bpf_map_update_elem(&xdp_stats_map, &ifindex, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&xdp_stats_map, &ifindex);
    }
    return s;
}

static __always_inline struct btmon_tc_stats *get_or_init_tc(__u32 ifindex)
{
    struct btmon_tc_stats *s = bpf_map_lookup_elem(&tc_stats_map, &ifindex);
    if (!s) {
        struct btmon_tc_stats zero = {};
        bpf_map_update_elem(&tc_stats_map, &ifindex, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&tc_stats_map, &ifindex);
    }
    return s;
}

static __always_inline struct btmon_kernel_stats *get_or_init_kernel(__u32 ifindex)
{
    struct btmon_kernel_stats *s = bpf_map_lookup_elem(&kernel_stats_map, &ifindex);
    if (!s) {
        struct btmon_kernel_stats zero = {};
        bpf_map_update_elem(&kernel_stats_map, &ifindex, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&kernel_stats_map, &ifindex);
    }
    return s;
}

/*
 * Computes Internet checksum of an IPv4 base header (20 bytes) plus optional
 * IPv4 options (0..=40 bytes) using strictly constant-size BPF helper loads.
 */
static __always_inline __u16 ipv4_hdr_csum_check_skb(
    struct __sk_buff *skb,
    __u32 l3_off,
    const struct iphdr *iph,
    __u32 ihl_bytes,
    __be16 *recomputed)
{
    const __u8 *base = (const __u8 *)iph;
    __u32 sum = 0;
    __u32 sum_no_csum = 0;

#pragma unroll
    for (int i = 0; i < 10; i++) {
        __u32 off = (__u32)i * 2;
        __u16 word = ((__u16)base[off] << 8) | (__u16)base[off + 1];
        sum += word;
        if (off != 10)
            sum_no_csum += word;
    }

    if (ihl_bytes > 20) {
        __u32 opt_off = l3_off + 20;
        for (int i = 0; i < 10; i++) {
            __u32 rel = (__u32)i * 4;
            if (20 + rel >= ihl_bytes)
                break;
            __u8 opt4[4] = {};
            if (bpf_skb_load_bytes(skb, opt_off + rel, opt4, 4) < 0)
                return 0;
            __u16 w0 = ((__u16)opt4[0] << 8) | (__u16)opt4[1];
            __u16 w1 = ((__u16)opt4[2] << 8) | (__u16)opt4[3];
            sum += w0 + w1;
            sum_no_csum += w0 + w1;
        }
    }

    __u16 folded = csum_fold_u32(sum);
    __u16 fixed_h = csum_fold_u32(sum_no_csum);
    *recomputed = bpf_htons(fixed_h);
    return folded;
}

/*
 * 1. XDP probe: fastest software entry point after DMA before sk_buff allocation.
 */
SEC("xdp")
int btmon_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    __u32 ifindex = ctx->ingress_ifindex;
    struct btmon_xdp_stats *s = get_or_init_xdp(ifindex);
    if (!s)
        return XDP_PASS;

    __u64 pkt_len = (__u64)((long)data_end - (long)data);
    s->rx_packets++;
    s->rx_bytes += pkt_len;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        s->proto_other++;
        return XDP_PASS;
    }

    __u16 eth_proto = bpf_ntohs(eth->h_proto);
    __u32 l3_off = sizeof(struct ethhdr);

#pragma unroll
    for (int i = 0; i < BTMON_MAX_VLAN_DEPTH; i++) {
        if (eth_proto != BTMON_ETH_P_8021Q && eth_proto != BTMON_ETH_P_8021AD)
            break;
        s->proto_vlan++;
        struct btmon_vlan_hdr *vh = data + l3_off;
        if ((void *)(vh + 1) > data_end) {
            s->proto_other++;
            return XDP_PASS;
        }
        eth_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
        l3_off += sizeof(struct btmon_vlan_hdr);
    }

    if (eth_proto == ETH_P_IP) {
        s->proto_ipv4++;
        struct iphdr *iph = data + l3_off;
        if ((void *)(iph + 1) > data_end)
            return XDP_PASS;

        __u32 ihl_bytes = (__u32)iph->ihl * 4;
        if (ihl_bytes < sizeof(struct iphdr) || ihl_bytes > 60)
            return XDP_PASS;
        if (data + l3_off + ihl_bytes > data_end)
            return XDP_PASS;

        /* Verify IPv4 header checksum */
        __u32 sum = 0;
        __u32 sum_no_csum = 0;
        __u8 *ptr = (__u8 *)iph;

        /* Bounded word loop safe for BPF verifier with strict end check. */
#pragma unroll
        for (int i = 0; i < 30; i++) {
            __u32 off = (__u32)i * 2;
            if (off + 2 > ihl_bytes)
                break;
            if ((void *)(ptr + off + 2) > data_end)
                break;
            __u16 word = ((__u16)ptr[off] << 8) | (__u16)ptr[off + 1];
            sum = csum_add_u16(sum, word);
            if (off != 10)
                sum_no_csum = csum_add_u16(sum_no_csum, word);
        }

        s->csum_checked_ipv4++;
        if (csum_fold_u32(sum) != 0) {
            s->csum_bad_ipv4++;
            struct btmon_config *cfg = get_config();
            if (cfg && cfg->repair_checksum) {
                iph->check = bpf_htons(csum_fold_u32(sum_no_csum));
                s->csum_repaired_ipv4++;
            }
        }

        __u8 proto = iph->protocol;
        if (proto == IPPROTO_TCP)
            s->proto_tcp++;
        else if (proto == IPPROTO_UDP)
            s->proto_udp++;
        else if (proto == IPPROTO_ICMP)
            s->proto_icmp++;
        else
            s->proto_other++;
    } else if (eth_proto == ETH_P_IPV6) {
        s->proto_ipv6++;
        struct ipv6hdr *ip6 = data + l3_off;
        if ((void *)(ip6 + 1) > data_end)
            return XDP_PASS;
        __u8 proto = ip6->nexthdr;
        if (proto == IPPROTO_TCP)
            s->proto_tcp++;
        else if (proto == IPPROTO_UDP)
            s->proto_udp++;
        else if (proto == IPPROTO_ICMPV6)
            s->proto_icmpv6++;
        else
            s->proto_other++;
    } else if (eth_proto == ETH_P_ARP) {
        s->proto_arp++;
    } else {
        s->proto_other++;
    }

    return XDP_PASS;
}

/*
 * Computes partial checksum of an L4 slice using strictly compile-time constant
 * load/csum sizes (safe for all Linux 5.x-7.x BPF verifiers).
 */
static __always_inline int compute_l4_csum(
    struct __sk_buff *skb,
    __u32 l4_off,
    __u32 l4_len,
    __u64 *csum_acc)
{
    __u8 chunk[BTMON_CHUNK_SIZE] = {};
    __u32 offset = l4_off;
    __u32 remaining = l4_len;
    __wsum acc = (__wsum)(*csum_acc);

    for (int i = 0; i < BTMON_MAX_CHUNKS; i++) {
        if (remaining < BTMON_CHUNK_SIZE)
            break;
        if (bpf_skb_load_bytes(skb, offset, chunk, BTMON_CHUNK_SIZE) < 0)
            return -1;
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)chunk, BTMON_CHUNK_SIZE, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
        offset += BTMON_CHUNK_SIZE;
        remaining -= BTMON_CHUNK_SIZE;
    }

    if (remaining >= 32) {
        if (bpf_skb_load_bytes(skb, offset, chunk, 32) < 0)
            return -1;
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)chunk, 32, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
        offset += 32;
        remaining -= 32;
    }
    if (remaining >= 16) {
        if (bpf_skb_load_bytes(skb, offset, chunk, 16) < 0)
            return -1;
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)chunk, 16, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
        offset += 16;
        remaining -= 16;
    }
    if (remaining >= 8) {
        if (bpf_skb_load_bytes(skb, offset, chunk, 8) < 0)
            return -1;
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)chunk, 8, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
        offset += 8;
        remaining -= 8;
    }
    if (remaining >= 4) {
        if (bpf_skb_load_bytes(skb, offset, chunk, 4) < 0)
            return -1;
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)chunk, 4, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
        offset += 4;
        remaining -= 4;
    }
    if (remaining > 0) {
        __u8 tail4[4] = {0, 0, 0, 0};
        if (remaining == 3) {
            if (bpf_skb_load_bytes(skb, offset, tail4, 3) < 0)
                return -1;
        } else if (remaining == 2) {
            if (bpf_skb_load_bytes(skb, offset, tail4, 2) < 0)
                return -1;
        } else {
            if (bpf_skb_load_bytes(skb, offset, tail4, 1) < 0)
                return -1;
        }
        __s64 diff = bpf_csum_diff(0, 0, (__be32 *)tail4, 4, acc);
        if (diff < 0)
            return -1;
        acc = (__wsum)diff;
    }

    *csum_acc = (__u64)acc;
    return 0;
}

/*
 * 2. TC ingress probe: full L3 & L4 checksum verification + opt-in repair.
 */
SEC("tc")
int btmon_tc_ingress(struct __sk_buff *skb)
{
    __u32 ifindex = skb->ingress_ifindex;
    if (ifindex == 0)
        ifindex = skb->ifindex;

    struct btmon_tc_stats *s = get_or_init_tc(ifindex);
    if (!s)
        return TC_ACT_OK;

    s->rx_packets++;
    s->rx_bytes += skb->len;

    struct btmon_config *cfg = get_config();
    __u32 verify_l4 = cfg ? cfg->verify_l4_checksum : 1;
    __u32 repair = cfg ? cfg->repair_checksum : 0;

    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
        return TC_ACT_OK;

    __u16 eth_proto = bpf_ntohs(eth.h_proto);
    __u32 l3_off = sizeof(struct ethhdr);

#pragma unroll
    for (int i = 0; i < BTMON_MAX_VLAN_DEPTH; i++) {
        if (eth_proto != BTMON_ETH_P_8021Q && eth_proto != BTMON_ETH_P_8021AD)
            break;
        struct btmon_vlan_hdr vh;
        if (bpf_skb_load_bytes(skb, l3_off, &vh, sizeof(vh)) < 0)
            return TC_ACT_OK;
        eth_proto = bpf_ntohs(vh.h_vlan_encapsulated_proto);
        l3_off += sizeof(struct btmon_vlan_hdr);
    }

    __u8 l4_proto = 0;
    __u32 l4_off = 0;
    __u32 l4_len = 0;
    __u64 pseudo_acc = 0;
    int is_ipv6 = 0;

    if (eth_proto == ETH_P_IP) {
        struct iphdr iph;
        if (bpf_skb_load_bytes(skb, l3_off, &iph, sizeof(iph)) < 0)
            return TC_ACT_OK;

        __u32 ihl_bytes = (__u32)iph.ihl * 4;
        if (ihl_bytes < sizeof(struct iphdr) || ihl_bytes > 60)
            return TC_ACT_OK;

        __be16 fixed_ip_csum = 0;
        s->ipv4_checked++;
        if (ipv4_hdr_csum_check_skb(skb, l3_off, &iph, ihl_bytes, &fixed_ip_csum) != 0) {
            s->ipv4_bad++;
            if (repair) {
                if (bpf_skb_store_bytes(skb, l3_off + 10, &fixed_ip_csum, sizeof(fixed_ip_csum), 0) == 0) {
                    s->ipv4_repaired++;
                }
            }
        }

        /* Skip fragmented IPv4 packets for L4 checksum validation. */
        __u16 frag = bpf_ntohs(iph.frag_off);
        if ((frag & 0x3fff) != 0)
            return TC_ACT_OK;

        __u32 tot_len = bpf_ntohs(iph.tot_len);
        if (tot_len < ihl_bytes)
            return TC_ACT_OK;
        l4_proto = iph.protocol;
        l4_off = l3_off + ihl_bytes;
        l4_len = tot_len - ihl_bytes;

        if (l4_proto == IPPROTO_TCP || l4_proto == IPPROTO_UDP) {
            __be32 pseudo[3];
            pseudo[0] = iph.saddr;
            pseudo[1] = iph.daddr;
            pseudo[2] = bpf_htonl(((__u32)l4_proto << 16) | (l4_len & 0xffff));
            __s64 d = bpf_csum_diff(0, 0, pseudo, sizeof(pseudo), 0);
            if (d < 0)
                return TC_ACT_OK;
            pseudo_acc = (__u64)(__u32)d;
        }
    } else if (eth_proto == ETH_P_IPV6) {
        struct ipv6hdr ip6;
        if (bpf_skb_load_bytes(skb, l3_off, &ip6, sizeof(ip6)) < 0)
            return TC_ACT_OK;

        is_ipv6 = 1;
        l4_proto = ip6.nexthdr;
        l4_off = l3_off + sizeof(struct ipv6hdr);
        l4_len = bpf_ntohs(ip6.payload_len);

        if (l4_proto == IPPROTO_TCP || l4_proto == IPPROTO_UDP || l4_proto == IPPROTO_ICMPV6) {
            __be32 pseudo[10];
            __builtin_memcpy(&pseudo[0], &ip6.saddr, 16);
            __builtin_memcpy(&pseudo[4], &ip6.daddr, 16);
            pseudo[8] = bpf_htonl(l4_len);
            pseudo[9] = bpf_htonl((__u32)l4_proto);
            __s64 d = bpf_csum_diff(0, 0, pseudo, sizeof(pseudo), 0);
            if (d < 0)
                return TC_ACT_OK;
            pseudo_acc = (__u64)(__u32)d;
        }
    } else {
        return TC_ACT_OK;
    }

    if (!verify_l4)
        return TC_ACT_OK;

    if (l4_proto != IPPROTO_TCP && l4_proto != IPPROTO_UDP &&
        l4_proto != IPPROTO_ICMP && l4_proto != IPPROTO_ICMPV6)
        return TC_ACT_OK;

    if (l4_len == 0 || l4_len > BTMON_MAX_L4_CSUM_LEN || skb->gso_size > 0) {
        s->l4_skipped_large_or_gso++;
        return TC_ACT_OK;
    }

    __u32 csum_field_off = 0;
    __be16 orig_csum = 0;
    if (l4_proto == IPPROTO_TCP) {
        if (l4_len < sizeof(struct tcphdr))
            return TC_ACT_OK;
        csum_field_off = 16;
    } else if (l4_proto == IPPROTO_UDP) {
        if (l4_len < sizeof(struct udphdr))
            return TC_ACT_OK;
        csum_field_off = 6;
    } else {
        /* ICMP / ICMPv6 */
        if (l4_len < 8)
            return TC_ACT_OK;
        csum_field_off = 2;
    }

    if (bpf_skb_load_bytes(skb, l4_off + csum_field_off, &orig_csum, sizeof(orig_csum)) < 0)
        return TC_ACT_OK;

    /* On IPv4 UDP, checksum 0 indicates optional checksum disabled. */
    if (!is_ipv6 && l4_proto == IPPROTO_UDP && orig_csum == 0)
        return TC_ACT_OK;

    __u64 total_acc = pseudo_acc;
    if (compute_l4_csum(skb, l4_off, l4_len, &total_acc) < 0)
        return TC_ACT_OK;

    __u16 folded = csum_fold_helper(total_acc);
    int bad = (folded != 0);

    if (l4_proto == IPPROTO_TCP)
        s->tcp_checked++;
    else if (l4_proto == IPPROTO_UDP)
        s->udp_checked++;
    else
        s->icmp_checked++;

    if (bad) {
        if (l4_proto == IPPROTO_TCP)
            s->tcp_bad++;
        else if (l4_proto == IPPROTO_UDP)
            s->udp_bad++;
        else
            s->icmp_bad++;

        if (repair) {
            /* Remove old checksum field contribution and fold to obtain exact new checksum. */
            __be32 old_w = (__be32)orig_csum;
            __be32 zero_w = 0;
            __s64 d = bpf_csum_diff(&old_w, sizeof(old_w), &zero_w, sizeof(zero_w), (__wsum)total_acc);
            if (d >= 0) {
                __u16 new_csum_val = csum_fold_helper((__u64)(__u32)d);
                if (l4_proto == IPPROTO_UDP && new_csum_val == 0)
                    new_csum_val = 0xffff;
                __be16 new_csum = (__be16)new_csum_val;
                if (bpf_skb_store_bytes(skb, l4_off + csum_field_off, &new_csum, sizeof(new_csum), 0) == 0) {
                    if (l4_proto == IPPROTO_TCP)
                        s->tcp_repaired++;
                    else if (l4_proto == IPPROTO_UDP)
                        s->udp_repaired++;
                    else
                        s->icmp_repaired++;
                }
            }
        }
    }

    return TC_ACT_OK;
}

/*
 * 3. Kernel RAM RX tracepoint: packet has been allocated as sk_buff and passed to netstack.
 */
SEC("tp_btf/netif_receive_skb")
int BPF_PROG(btmon_netif_rx, struct sk_buff *skb)
{
    if (!skb)
        return 0;
    __u32 ifindex = (__u32)BPF_CORE_READ(skb, dev, ifindex);
    if (ifindex == 0)
        return 0;
    struct btmon_kernel_stats *s = get_or_init_kernel(ifindex);
    if (!s)
        return 0;
    s->netif_rx_packets++;
    s->netif_rx_bytes += (__u64)BPF_CORE_READ(skb, len);
    return 0;
}

/*
 * 4. Kernel TX tracepoint: outgoing packets & driver TX errors.
 */
SEC("tp_btf/net_dev_xmit")
int BPF_PROG(btmon_net_xmit, struct sk_buff *skb, int rc, struct net_device *dev, unsigned int skb_len)
{
    if (!dev)
        return 0;
    __u32 ifindex = (__u32)BPF_CORE_READ(dev, ifindex);
    if (ifindex == 0)
        return 0;
    struct btmon_kernel_stats *s = get_or_init_kernel(ifindex);
    if (!s)
        return 0;
    s->xmit_packets++;
    s->xmit_bytes += (__u64)skb_len;
    if (rc != 0)
        s->xmit_errors++;
    return 0;
}

/*
 * 5. Kernel drop tracepoint: exact (ifindex, skb_drop_reason, eth_proto, ip_proto) accounting.
 */
SEC("tp_btf/kfree_skb")
int BPF_PROG(btmon_kfree_skb, struct sk_buff *skb, void *location, unsigned int reason)
{
    /* Ignore SKB_NOT_DROPPED_YET (0) and SKB_CONSUMED (1). */
    if (!skb || reason <= 1)
        return 0;

    __u32 ifindex = (__u32)BPF_CORE_READ(skb, dev, ifindex);
    __u16 eth_proto = bpf_ntohs(BPF_CORE_READ(skb, protocol));
    __u64 pkt_len = (__u64)BPF_CORE_READ(skb, len);
    __u8 ip_proto = 0;

    unsigned char *head = BPF_CORE_READ(skb, head);
    __u16 net_hdr = BPF_CORE_READ(skb, network_header);
    if (head && net_hdr != BTMON_INVALID_HDR_OFF) {
        if (eth_proto == ETH_P_IP) {
            bpf_probe_read_kernel(&ip_proto, sizeof(ip_proto), head + net_hdr + 9);
        } else if (eth_proto == ETH_P_IPV6) {
            bpf_probe_read_kernel(&ip_proto, sizeof(ip_proto), head + net_hdr + 6);
        }
    }

    struct btmon_drop_key key = {
        .ifindex = ifindex,
        .reason = reason,
        .eth_proto = eth_proto,
        .ip_proto = ip_proto,
        .pad = 0,
    };

    struct btmon_drop_val *val = bpf_map_lookup_elem(&drop_stats_map, &key);
    if (!val) {
        struct btmon_drop_val init = { .count = 1, .bytes = pkt_len };
        bpf_map_update_elem(&drop_stats_map, &key, &init, BPF_NOEXIST);
    } else {
        val->count++;
        val->bytes += pkt_len;
    }

    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
