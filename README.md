# bettermon (`btrmon`)

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![CI](https://github.com/mohamad-javad/bettermon/actions/workflows/ci.yml/badge.svg)](https://github.com/mohamad-javad/bettermon/actions/workflows/ci.yml)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux%205.17%2B-brightgreen.svg)](#requirements)
[![Built with Rust + eBPF](https://img.shields.io/badge/built%20with-Rust%20%2B%20CO--RE%20eBPF-orange.svg)](#architecture)

**A fast, modern, zero-clutter 3-level Linux network monitor written in Rust + CO-RE eBPF.**

`bettermon` (short alias: `btrmon`) combines what you normally juggle across `ip`, `bmon`, `ethtool`, `iw`, `dropwatch`, and `sysctl` into a single responsive 6-tab terminal UI — tracking every interface from the physical wire/PHY, through DMA rings & XDP, all the way into kernel RAM (`sk_buff`) and sockets, plus live tuning and safe rollback.

![bettermon Overview tab](docs/screenshots/overview.png)

---

## Key Features

- **Three-Level Receive Pipeline Tracking**
  1. **Level 1 — Physical / PHY & NIC Hardware (Pre-RAM):** Direct `ethtool` Generic Netlink (`ETH_PHY`, `ETH_MAC`, `ETH_CTRL`, `RMON`, `PHY`, `FEC`, `PAUSE`, rings, channels, offloads, SQI) + `SIOCETHTOOL` ioctl (`ethtool -S`), plus native **`nl80211`** Wi-Fi station stats (link bitrate, signal dBm, retries, failures, misc drops).
  2. **Level 2 — Driver Entry / Ring Buffer / XDP (Pre-`sk_buff`):** Per-CPU eBPF XDP packet/byte counters, protocol classification, IPv4 header checksum checks, `rx_missed`, and `/proc/net/softnet_stat`.
  3. **Level 3 — Kernel RAM (`sk_buff`) & Sockets:** eBPF TC ingress L3/L4 checksum verification (with opt-in repair), `tp_btf/netif_receive_skb`, `tp_btf/net_dev_xmit`, `tp_btf/kfree_skb` with **dynamic `/sys/kernel/btf/vmlinux` `skb_drop_reason` decoding**, plus `/proc/net/snmp` & `/proc/net/netstat`.
- **Smooth, Accurate Rate Comparisons (With & Without Errors)**
  - **3-second sliding-window live rates**, **30-second averages**, **session peaks**, and **cumulative session bytes** across `L1 Wire/PHY`, `L2 XDP Entry`, `L3 Kernel RX`, and `L4 Goodput`.
  - Per-interface **Total Incoming Data Rate WITH Errors (`RX w/Err`) vs WITHOUT Errors (`RX Clean`)** with **Clean %**, error bps, and **RX/TX packet counts**.
  - Live **Bit vs Byte** rate unit toggle (`u` / `--unit`) and **Approx vs Exact** precision mode (`n` / `--format`) applied consistently across every rate, byte total, packet count, and error counter.
  - Pre-NIC vs post-NIC framing overhead (`+24B/pkt` IEEE 802.3 Ethernet / `+36B/pkt` 802.11 Wi-Fi) and real link utilization % (including Wi-Fi via `nl80211`).
- **Detailed Error Analytics With Plain-English Explanations**
  - Unified grand total, per-level subtotals, per-protocol pills, and per-interface totals.
  - Every error row includes a concise **Explanation** plus an interactive **Selected Error Inspector** showing full meaning, share %, rate/s, lost bytes, and actionable **troubleshooting hint**.
- **High-Rate In-Kernel Checksum Verification & Opt-In Repair**
  - Verifies IPv4, TCP, UDP, ICMP, and ICMPv6 checksums in eBPF per-CPU maps without copying packets to userspace.
  - Opt-in live repair toggle (`--repair-checksum` or key `r` on Tab 5) for faulty virtual drivers or middleboxes.
- **Zero-Lag 60 FPS TUI**
  - Background collector thread keeps scrolling (`j`/`k`/`PgUp`/`PgDn`/`g`/`G`/mouse wheel) instantaneous even while polling Netlink, `ethtool`, and `nl80211`.
  - Distinct single-glyph multi-series charts (`●`, `◆`, `▪`) with subtle shaded area fills and semi-transparent Unicode meters (`▓`/`▒`/`░`).
- **Interactive Network & NIC Tuning (Tab 6)**
  - Categorized **7 `sysctl` groups** (60+ network parameters) and **all 9 `ethtool` groups** (offloads, rings, channels, coalescing, pause, link/WoL, EEE, FEC, private flags) with inline plain-English guides and validation.
  - Records immutable pre-change defaults in `/var/lib/bettermon/baseline.json`, persists overrides via `/etc/sysctl.d/99-bettermon.conf` + `bettermon-tuning.service`, and supports single-item or full rollback (`--revert-all`).
- **Script-Friendly JSON & Text Modes**
  - Run non-interactively with `--once` or `--json` for monitoring pipelines and automation.

---

## Screenshots

| Rates & Wire Comparison | Detailed Error Breakdown & Inspector |
|---|---|
| ![Rates & Wire tab](docs/screenshots/rates.png) | ![Errors tab](docs/screenshots/errors.png) |

---

## Comparison With Existing Tools

| Feature | `bettermon` | `bmon` | `ethtool` | `ip -s link` | `iftop` |
|---|:---:|:---:|:---:|:---:|:---:|
| Live all-interface RX/TX dashboard | ✅ | ✅ | ❌ | ❌ | Single iface |
| L1 Wire vs L2 XDP vs L3 Kernel vs L4 Goodput | ✅ | ❌ | ❌ | ❌ | ❌ |
| RX rate **with errors** vs **without errors** | ✅ | ❌ | ❌ | ❌ | ❌ |
| Direct `ethtool` PHY/MAC/RMON/FEC & `-S` stats | ✅ | ❌ | ✅ | ❌ | ❌ |
| Native Wi-Fi bitrate & signal (`nl80211`) | ✅ | ❌ | ❌ | ❌ | ❌ |
| eBPF `skb:kfree_skb` drop attribution (BTF) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Error explanations & troubleshooting hints | ✅ | ❌ | ❌ | ❌ | ❌ |
| In-kernel high-rate checksum verify/repair | ✅ | ❌ | ❌ | ❌ | ❌ |
| Structured `--json` output | ✅ | Limited | `--json` | `--json` | ❌ |

---

## Requirements

- **OS:** Linux kernel `5.17+` with BTF (`/sys/kernel/btf/vmlinux`) for full eBPF drop attribution (gracefully degrades without `sudo` or on older kernels).
- **Build dependencies:** `rustc`, `cargo`, `clang`, `pkg-config`, `libbpf-devel` (Fedora/RHEL) or `libbpf-dev` (Debian/Ubuntu), `elfutils-libelf-devel` / `libelf-dev`, `zlib-devel` / `zlib1g-dev`.
- **No `bpftool` or `vmlinux.h` required.** `build.rs` compiles `bpf/bettermon.bpf.c` directly with `clang -target bpf` and links dynamically against system `libbpf.so.1`.

### Install Build Dependencies

```bash
# Fedora / RHEL
sudo dnf install rust cargo clang pkgconf-pkg-config libbpf-devel elfutils-libelf-devel zlib-devel

# Ubuntu / Debian
sudo apt install rustc cargo clang pkg-config libbpf-dev libelf-dev zlib1g-dev
```

---

## Installation

### Prebuilt Packages (GitHub Releases)

Download the latest `.deb`, `.rpm`, or `.tar.gz` from the [Releases](https://github.com/mohamad-javad/bettermon/releases) page:

```bash
# Ubuntu 24.04+ / Debian 13+ (requires libbpf1, glibc >= 2.39)
sudo apt install ./bettermon_0.1.4_amd64.deb

# Fedora (requires libbpf)
sudo dnf install ./bettermon-0.1.4-1.fc*.x86_64.rpm

# Portable tarball
tar -xzf bettermon-v0.1.4-linux-x86_64.tar.gz
sudo install -m 0755 bettermon-v0.1.4-linux-x86_64/bettermon /usr/local/bin/bettermon
sudo ln -sf bettermon /usr/local/bin/btrmon
```

### From crates.io

Once published, install via Cargo (requires system `clang`, `pkg-config`, and `libbpf` headers):

```bash
cargo install bettermon
```

See [docs/PACKAGING.md](docs/PACKAGING.md) for building `.deb`/`.rpm` locally, COPR, AUR, and Debian/Ubuntu packaging guides.

---

## Build & Run

```bash
git clone https://github.com/mohamad-javad/bettermon.git
cd bettermon
cargo build --release

# Recommended: run with sudo for full eBPF (XDP + TC + kfree_skb) visibility
sudo ./target/release/bettermon
# (After installing .deb/.rpm, run `sudo bettermon` or the short alias `sudo btrmon`)

# Without root (rtnetlink + ethtool + nl80211 + procfs still work)
./target/release/bettermon

# One-shot JSON snapshot for scripts/monitoring
sudo ./target/release/bettermon --once --json --interval 500
```

---

## Tabs & Controls

| Key | Action |
|---|---|
| `1`–`6`, `Tab`, `Shift+Tab`, `←`/`→`, Mouse Click | Switch tabs (`Overview`, `Rates & Wire`, `Errors`, `Hardware`, `Checksum & eBPF`, `Tuning`) |
| `↑` / `↓` | Select network interface |
| `j` / `k` / `PgUp` / `PgDn` / `g` / `G` / Mouse Wheel | Scroll table smoothly |
| `z` (Errors tab) | Toggle `Non-Zero Only` vs `All Counters` |
| `f` (Errors tab) | Toggle `Selected Interface` vs `All Interfaces` |
| `c` / `C` (Errors tab) | Reset error counters to zero from now (`c`) or restore cumulative totals (`C`) |
| `r` (Checksum tab) | Toggle opt-in eBPF L3/L4 checksum repair (default: **OFF**) |
| `m` / `h` / `l` (Tuning tab) | Switch `Sysctl` vs `Ethtool`, and cycle categories |
| `Space` / `Enter` / `/` (Tuning tab) | Toggle value, open Edit modal, or search parameters |
| `x` / `P` / `R` (Tuning tab) | Revert item, persist overrides, or revert all to defaults |
| `u` | Toggle rate unit (`bit`: bps/Kbps/Mbps vs `byte`: B/s, KiB/s, MiB/s) |
| `n` | Toggle number format (`Approx`: `1.4K` / `Mbps` vs `Exact`: `1423` / `bps` / `B/s`) |
| `p` | Pause / Resume updates |
| `q` / `Esc` / `Ctrl+C` | Quit cleanly (all XDP/TC probes detach automatically) |

---

## CLI Flags

```text
-i, --interface <NAME>     Pre-select an interface (e.g., eth0, wlp2s0)
-t, --interval <MS>        Refresh interval in milliseconds [default: 500]
-u, --unit <UNIT>          Rate display unit: bits or bytes [default: bits]
-f, --format <FORMAT>      Number precision: approx or exact [default: approx]
    --repair-checksum      Enable opt-in eBPF L3/L4 checksum repair on startup
    --no-ebpf              Disable eBPF probes (rtnetlink + ethtool + nl80211 + procfs only)
    --once                 Capture one rate-computed snapshot (2 samples) and exit
    --json                 Output snapshot as JSON (implies --once)
    --apply-persisted      Apply persisted sysctl/ethtool overrides and exit (boot service)
    --revert-all           Revert all modified & persisted tuning to original defaults and exit
```

> **Safety Warning on `--repair-checksum`:** Internet checksums detect corruption and **cannot** reconstruct damaged bits. Enable repair only when troubleshooting a faulty virtual driver or middlebox emitting valid payloads with stale/incorrect checksums — never to hide bad cabling or hardware errors.

---

## Architecture & Packaging

- Full technical design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Packaging & distro guide: [docs/PACKAGING.md](docs/PACKAGING.md)
- Fedora RPM specs: [packaging/bettermon.spec](packaging/bettermon.spec) (source), [packaging/bettermon-bin.spec](packaging/bettermon-bin.spec) (binary)
- Arch Linux AUR PKGBUILD: [packaging/aur/PKGBUILD](packaging/aur/PKGBUILD)
- Debian source templates: [packaging/debian/](packaging/debian/)
- Minimal dependency tree: only 7 standard distro-packaged crates (`anyhow`, `clap`, `crossterm`, `libc`, `ratatui`, `serde`, `serde_json`).

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
