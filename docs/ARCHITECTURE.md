# bettermon (`btrmon`) Architecture

`bettermon` (short alias: `btrmon`) is a Linux network packet, hardware/PHY error, rate-comparison, and high-rate checksum monitor built with **Rust** (`ratatui` + `crossterm` + `clap`) and **CO-RE eBPF** (`clang -target bpf` + system `libbpf`).

## 1. The Three-Level Receive Pipeline on Linux

Traditional capture tools like Wireshark (`AF_PACKET`) inspect packets **after** NIC DMA has copied them into kernel RAM (`sk_buff`). `bettermon` separates visibility into the three true architectural layers of Linux networking:

```text
  [Wire / Fiber / Radio]
            │
            ▼
  ┌──────────────────────────────────────────────────────────┐
  │ Level 1: Physical / PHY & NIC Hardware (Pre-RAM)         │
  │  Source: ethtool Generic Netlink (ETH_PHY/MAC/CTRL/RMON/ │
  │          PHY/FEC/PAUSE), SIOCETHTOOL ioctl (ethtool -S), │
  │          and nl80211 Generic Netlink (Wi-Fi stations)    │
  │  Tracks: Wire bytes/pkts, Symbol/FCS/CRC/Align/RMON/FEC, │
  │          carrier sense, pause frames, SQI, Wi-Fi bitrate │
  │          & signal dBm, vendor counters                   │
  └──────────────────────────────────────────────────────────┘
            │  DMA into RX ring buffer
            ▼
  ┌──────────────────────────────────────────────────────────┐
  │ Level 2: Driver Entry / Ring Buffer / XDP (Pre-sk_buff)  │
  │  Source: eBPF XDP (btmon_xdp) + rtnetlink stats64 +      │
  │          /proc/net/softnet_stat                          │
  │  Tracks: RX packets/bytes at driver entry, L2/L3/L4      │
  │          protocol counts, IPv4 header checksum verify &  │
  │          opt-in repair, rx_missed, SoftIRQ time_squeeze  │
  └──────────────────────────────────────────────────────────┘
            │  sk_buff allocation & TC / netif_receive_skb
            ▼
  ┌──────────────────────────────────────────────────────────┐
  │ Level 3: Kernel RAM / Protocol Stack / Sockets           │
  │  Source: eBPF TC ingress (btmon_tc_ingress),             │
  │          tp_btf/netif_receive_skb, tp_btf/net_dev_xmit,  │
  │          tp_btf/kfree_skb (BTF skb_drop_reason) +        │
  │          /proc/net/snmp + /proc/net/netstat              │
  │  Tracks: L3/L4 checksum verify & opt-in repair (IPv4,    │
  │          TCP, UDP, ICMP, ICMPv6), exact drop attribution │
  │          (interface x reason x protocol x count x bytes) │
  └──────────────────────────────────────────────────────────┘
```

## 2. Direct Kernel Collectors (No Subprocess Shelling)

Rather than spawning `ip`, `ethtool`, or `iw` on every tick, `src/collectors/` talks directly to the Linux kernel:

1. **`src/collectors/netlink.rs` (`NETLINK_ROUTE`):**
   - Dumps `RTM_GETLINK` (`IFLA_STATS64`, link kind, flags, operstate, carrier, MTU, qdisc, MAC) and `RTM_GETADDR` (IPv4/IPv6 prefixes).
2. **`src/collectors/ethtool.rs` (`NETLINK_GENERIC` `"ethtool"` + `SIOCETHTOOL` ioctl):**
   - Queries `LINKMODES_GET`, `LINKINFO_GET`, `LINKSTATE_GET`, `RINGS_GET`, `CHANNELS_GET`, `FEATURES_GET`, `PAUSE_GET`, `FEC_GET`, and `STATS_GET` (IEEE 802.3 groups `ETH_PHY`, `ETH_MAC`, `ETH_CTRL`, `RMON`, `PHY`).
   - Fetches `ETHTOOL_GDRVINFO`, `ETHTOOL_GSSET_INFO`, `ETHTOOL_GSTRINGS`, and `ETHTOOL_GSTATS` (`ethtool -S`), caching static driver metadata and counter names per `(ifindex, name)`.
   - Falls back to `/sys/class/net/<iface>/speed|duplex` when needed.
3. **`src/collectors/wireless.rs` (`NETLINK_GENERIC` `"nl80211"` + `SIOCGIWRATE`):**
   - Runs only for interfaces with `/sys/class/net/<iface>/wireless` or `phy80211`.
   - Extracts RX/TX bitrate (Mbps), signal strength (dBm), RX bytes/packets, `tx_retries`, `tx_failed`, and `rx_drop_misc`.
4. **`src/collectors/procfs.rs`:**
   - Parses `/proc/net/softnet_stat`, `/proc/net/snmp`, and `/proc/net/netstat`.

Every sub-query degrades gracefully on `EOPNOTSUPP`, `ENODEV`, or `EPERM`, so loopback, bridge, `veth`, `docker0`, `tun`, Wi-Fi, and physical Ethernet NICs all work seamlessly.

## 3. Sliding-Window Rates & With-Errors vs Without-Errors Split

`src/metrics/mod.rs` maintains a 30-second ring buffer per interface:

- **Live rate (3s sliding window):** Smooths bursty desktop/Wi-Fi traffic without dropping to `0 bps` between short quiet intervals.
- **30s average, session peak, and cumulative session bytes** for `L1 Wire/PHY`, `L2 XDP Entry`, `L3 Kernel RX`, `L4 Goodput`, and `TX`.
- **Framing overhead:**
  - IEEE 802.3 Ethernet: `+24 bytes/frame` (`8B` Preamble/SFD + `4B` FCS + `12B` IFG).
  - IEEE 802.11 Wi-Fi (`nl80211`): `+36 bytes/frame` approximation.
- **Total Incoming Rate — With Errors vs Without Errors:**
  - `rx_with_errors_bps`: kernel RX bytes + estimated bytes of pre-kernel hardware RX errors and driver drops.
  - `rx_without_errors_bps`: kernel RX bytes minus in-kernel drop/bad-checksum bytes.
  - `rx_error_bps`: `max(0, rx_with_errors_bps - rx_without_errors_bps)`.
  - `rx_clean_pct`: `(rx_without_errors_bps / rx_with_errors_bps) * 100` (`100%` when idle or clean).

## 4. Error Description & Diagnostic Catalog

`src/metrics/error_catalog.rs` maps every L1 PHY, L1/L2 NIC hardware, L2 Ring/XDP, L3/L4 `skb_drop_reason` (`DROP:*`), L4 SNMP/netstat, Wi-Fi (`nl80211`), and classified vendor `ethtool -S` counter to a concise human-readable explanation and an actionable troubleshooting hint.

## 5. High-Rate eBPF Checksum Verification & Opt-In Repair

- Verification runs entirely inside the kernel (`btmon_xdp` and `btmon_tc_ingress`) using lockless per-CPU hash maps.
- Active checksum rewriting (`--repair-checksum` or key `r` on Tab 5) is strictly **opt-in** and intended only for cases where an intermediate NAT, tunnel, or virtual driver emits valid payloads with stale/incorrect checksums.
- Large/GSO frames (`> 1536` bytes) and IPv4 UDP packets with optional checksum `0` are safely skipped.

## 6. CO-RE eBPF Without `bpftool` or `vmlinux.h`

- `build.rs` compiles `bpf/bettermon.bpf.c` directly using `clang -target bpf -O2 -g` with minimal `__attribute__((preserve_access_index))` structs.
- `src/ebpf/ffi.rs` links directly against system `libbpf.so.1`.
- `src/ebpf/btf.rs` dynamically reads `enum skb_drop_reason` from `/sys/kernel/btf/vmlinux` (with static fallback for older kernels).
- On exit (`q`, `Esc`, `Ctrl+C`, `SIGINT`, `SIGTERM`), `EbpfEngine::drop` detaches all XDP/TC programs and destroys all tracepoint links cleanly.

## 7. Non-Blocking TUI Architecture

- `src/main.rs` runs all Netlink, `ethtool`, `nl80211`, and `procfs` polling on a dedicated background thread communicating with the UI thread via `Arc<Mutex<Option<Snapshot>>>` and a command channel.
- The UI loop runs at ~60 FPS, drains all queued keyboard/mouse events per frame, strictly clamps all scroll indices to active row counts, and persists `TableState` across redraws.
- Charts combine a single vivid, distinct Unicode marker per series (`●`, `◆`, `▪`) with subtle Braille checkerboard area shading and semi-transparent inline meters (`▓`/`▒`/`░`).

## 8. Linux Distribution Packaging Readiness

- Uses **Rust stable** and only 7 widely packaged crates (`anyhow`, `clap`, `crossterm`, `libc`, `ratatui`, `serde`, `serde_json`).
- Zero `build.rs` network access; links dynamically to system `libbpf`.
- Dual-licensed `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
- Fedora RPM spec provided in `packaging/bettermon.spec`.
