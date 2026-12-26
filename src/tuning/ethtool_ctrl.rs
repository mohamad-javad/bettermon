use crate::tuning::persist::EthtoolSavedEntry;
use crate::tuning::{EthtoolGroup, EthtoolParamMeta, TuningDomain, TuningItem, ValueKind};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::process::Command;

pub const ETHTOOL_GROUPS: &[EthtoolGroup] = &[
    EthtoolGroup::Offloads,
    EthtoolGroup::Rings,
    EthtoolGroup::Channels,
    EthtoolGroup::Coalescing,
    EthtoolGroup::Pause,
    EthtoolGroup::LinkWol,
    EthtoolGroup::Eee,
    EthtoolGroup::Fec,
    EthtoolGroup::PrivFlags,
];

fn run_ethtool(args: &[&str]) -> Result<String> {
    let output = Command::new("ethtool")
        .args(args)
        .output()
        .context("failed to execute ethtool binary")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        bail!("ethtool {} failed: {}", args.join(" "), msg);
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn ethtool_available() -> bool {
    Command::new("ethtool")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn collect_all_ethtool_items(iface: &str) -> (Vec<TuningItem>, Option<String>) {
    if iface.is_empty() {
        return (Vec::new(), Some("No network interface selected.".to_string()));
    }
    if !ethtool_available() {
        return (
            Vec::new(),
            Some("`ethtool` binary not found in PATH — install package `ethtool`.".to_string()),
        );
    }

    let mut items = Vec::new();

    if let Ok(out) = run_ethtool(&["-k", iface]) {
        items.extend(parse_offloads(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["-g", iface]) {
        items.extend(parse_rings(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["-l", iface]) {
        items.extend(parse_channels(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["-c", iface]) {
        items.extend(parse_coalescing(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["-a", iface]) {
        items.extend(parse_pause(iface, &out));
    }
    if let Ok(out) = run_ethtool(&[iface]) {
        items.extend(parse_link_wol(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["--show-eee", iface]) {
        items.extend(parse_eee(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["--show-fec", iface]) {
        items.extend(parse_fec(iface, &out));
    }
    if let Ok(out) = run_ethtool(&["--show-priv-flags", iface]) {
        items.extend(parse_priv_flags(iface, &out));
    }

    let note = if items.is_empty() {
        Some(format!(
            "Interface '{iface}' exposes no tunable ethtool groups (or requires root)."
        ))
    } else {
        None
    };
    (items, note)
}

pub fn apply_ethtool_entry(iface: &str, entry: &EthtoolSavedEntry) -> Result<()> {
    let args: Vec<&str> = match entry.set_flag.as_str() {
        "--set-fec" => vec!["--set-fec", iface, "encoding", entry.value.as_str()],
        flag => vec![flag, iface, entry.param.as_str(), entry.value.as_str()],
    };
    run_ethtool(&args).map(|_| ())
}

fn make_item(
    iface: &str,
    group: EthtoolGroup,
    param: &str,
    set_flag: &str,
    value: String,
    kind: ValueKind,
    read_only: bool,
    description: &str,
    hint: &str,
    warning: Option<&str>,
) -> TuningItem {
    let id = format!("ethtool:{}:{}", group.short_label(), param);
    TuningItem {
        id,
        domain: TuningDomain::Ethtool,
        group: group.label().to_string(),
        name: param.to_string(),
        interface: Some(iface.to_string()),
        original: value.clone(),
        current: value,
        kind,
        read_only,
        available: true,
        modified: false,
        persisted: false,
        description: description.to_string(),
        hint: hint.to_string(),
        warning: warning.map(str::to_string),
        ethtool_meta: Some(EthtoolParamMeta {
            group: group.short_label().to_string(),
            param: param.to_string(),
            set_flag: set_flag.to_string(),
        }),
    }
}

fn offload_docs(name: &str) -> (&'static str, &'static str) {
    match name {
        "rx-checksumming" => (
            "Hardware/driver verification of incoming IP/TCP/UDP checksums.",
            "Keep ON for speed; disable only when diagnosing bad checksum offloads.",
        ),
        "tx-checksumming" => (
            "Offloads outgoing IP/TCP/UDP checksum calculation to the NIC.",
            "Keep ON; disabling may raise CPU usage under high transmit rates.",
        ),
        "scatter-gather" => (
            "Allows NIC DMA to read fragmented socket buffers without copying.",
            "Keep ON; required by TSO and GSO.",
        ),
        "tcp-segmentation-offload" => (
            "Splits large TCP segments into MTU-sized packets in NIC hardware (TSO).",
            "Keep ON for throughput; consider OFF for ultra-low-latency shaping.",
        ),
        "generic-segmentation-offload" => (
            "Software late TCP/UDP segmentation just before driver TX (GSO).",
            "Keep ON normally; disable only for packet-level debugging.",
        ),
        "generic-receive-offload" => (
            "Merges consecutive incoming packets in driver stack (GRO).",
            "Great for throughput; disable on routers/latency-critical bridges if needed.",
        ),
        "large-receive-offload" => (
            "Hardware merging of incoming TCP segments into large buffers (LRO).",
            "Disable on routers/bridges/XDP hosts where packet boundaries matter.",
        ),
        "rx-vlan-offload" => (
            "Hardware stripping of 802.1Q VLAN tags on receive.",
            "Keep ON unless capture tools require raw inline VLAN headers.",
        ),
        "tx-vlan-offload" => (
            "Hardware insertion of 802.1Q VLAN tags on transmit.",
            "Keep ON for VLAN trunk performance.",
        ),
        "ntuple-filters" => (
            "Enables hardware RX flow steering rules via ethtool -N.",
            "Turn ON when pinning specific flows to dedicated RX queues.",
        ),
        "receive-hashing" => (
            "Hardware RSS hashing to spread incoming flows across CPU queues.",
            "Keep ON on multi-core systems for balanced SoftIRQ load.",
        ),
        "rx-fcs" => (
            "Appends raw 4-byte Ethernet Frame Check Sequence (FCS) to received frames.",
            "Enable temporarily when analyzing physical-layer CRC issues in Wireshark.",
        ),
        "rx-all" => (
            "Passes corrupted/error frames up to software instead of dropping in NIC.",
            "Useful temporarily for packet diagnostics; keep OFF in normal operation.",
        ),
        _ => (
            "NIC hardware or kernel netdev feature flag.",
            "Toggle carefully; [fixed] features cannot be changed on this driver/device.",
        ),
    }
}

pub fn parse_offloads(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Features for ") {
            continue;
        }
        let Some((name_raw, rest_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let name = name_raw.trim();
        let rest = rest_raw.trim();
        let val = if rest.starts_with("on") {
            "on"
        } else if rest.starts_with("off") {
            "off"
        } else {
            continue;
        };
        let fixed = rest.contains("[fixed]");
        let (desc, hint) = offload_docs(name);
        out.push(make_item(
            iface,
            EthtoolGroup::Offloads,
            name,
            "-K",
            val.to_string(),
            ValueKind::OnOff,
            fixed,
            desc,
            hint,
            if fixed {
                Some("Marked [fixed] by kernel/driver — read-only.")
            } else {
                None
            },
        ));
    }
    out
}

fn parse_max_and_current_sections(text: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut maxes = BTreeMap::new();
    let mut cur = BTreeMap::new();
    let mut mode = 0u8; // 1 = max, 2 = current

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Pre-set maximums:") {
            mode = 1;
            continue;
        }
        if trimmed.starts_with("Current hardware settings:") {
            mode = 2;
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let k = k_raw.trim().to_ascii_lowercase();
        let v = v_raw.trim();
        if v.eq_ignore_ascii_case("n/a") || v.is_empty() {
            continue;
        }
        if mode == 1 {
            maxes.insert(k, v.to_string());
        } else if mode == 2 {
            cur.insert(k, v.to_string());
        }
    }
    (maxes, cur)
}

pub fn parse_rings(iface: &str, text: &str) -> Vec<TuningItem> {
    let (maxes, cur) = parse_max_and_current_sections(text);
    let mapping = [
        ("rx", "rx", "Receive descriptor ring size."),
        ("rx mini", "rx-mini", "Mini receive descriptor ring size."),
        ("rx jumbo", "rx-jumbo", "Jumbo receive descriptor ring size."),
        ("tx", "tx", "Transmit descriptor ring size."),
    ];
    let mut out = Vec::new();
    for (src_key, cli_key, desc) in mapping {
        let Some(val) = cur.get(src_key) else {
            continue;
        };
        if val.parse::<u64>().is_err() {
            continue;
        }
        let max_val = maxes.get(src_key).and_then(|s| s.parse::<u64>().ok());
        out.push(make_item(
            iface,
            EthtoolGroup::Rings,
            cli_key,
            "-G",
            val.clone(),
            ValueKind::Uint { min: 0, max: max_val, unit: "desc" },
            false,
            desc,
            "Larger rings absorb micro-bursts and cut rx_missed drops; smaller rings reduce latency.",
            Some("Changing ring sizes briefly resets the interface queue."),
        ));
    }
    out
}

pub fn parse_channels(iface: &str, text: &str) -> Vec<TuningItem> {
    let (maxes, cur) = parse_max_and_current_sections(text);
    let mapping = [
        ("rx", "rx", "Dedicated RX hardware queue/channel count."),
        ("tx", "tx", "Dedicated TX hardware queue/channel count."),
        ("other", "other", "Auxiliary/control interrupt channels."),
        ("combined", "combined", "Combined RX+TX hardware queues (RSS)."),
    ];
    let mut out = Vec::new();
    for (src_key, cli_key, desc) in mapping {
        let Some(val) = cur.get(src_key) else {
            continue;
        };
        if val.parse::<u64>().is_err() {
            continue;
        }
        let max_val = maxes.get(src_key).and_then(|s| s.parse::<u64>().ok());
        out.push(make_item(
            iface,
            EthtoolGroup::Channels,
            cli_key,
            "-L",
            val.clone(),
            ValueKind::Uint { min: 0, max: max_val, unit: "ch" },
            max_val == Some(0),
            desc,
            "Match combined channels to CPU cores serving NIC IRQs for optimal scaling.",
            Some("Changing channel count briefly interrupts traffic."),
        ));
    }
    out
}

pub fn parse_coalescing(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Coalesce parameters for") || trimmed.starts_with("Statistics:") {
            continue;
        }
        // Handle "Adaptive RX: off  TX: off"
        if let Some(rest) = trimmed.strip_prefix("Adaptive RX:") {
            let parts: Vec<&str> = rest.split("TX:").collect();
            if let Some(rx_v) = parts.first().map(|s| s.trim()) {
                if matches!(rx_v, "on" | "off") {
                    out.push(make_item(
                        iface,
                        EthtoolGroup::Coalescing,
                        "adaptive-rx",
                        "-C",
                        rx_v.to_string(),
                        ValueKind::OnOff,
                        false,
                        "Dynamically adjusts RX interrupt coalescing based on traffic rate.",
                        "ON balances latency and CPU automatically on modern NICs.",
                        None,
                    ));
                }
            }
            if let Some(tx_v) = parts.get(1).map(|s| s.trim()) {
                if matches!(tx_v, "on" | "off") {
                    out.push(make_item(
                        iface,
                        EthtoolGroup::Coalescing,
                        "adaptive-tx",
                        "-C",
                        tx_v.to_string(),
                        ValueKind::OnOff,
                        false,
                        "Dynamically adjusts TX interrupt coalescing based on traffic rate.",
                        "ON reduces interrupt overhead under high transmit load.",
                        None,
                    ));
                }
            }
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        if v.eq_ignore_ascii_case("n/a") || v.is_empty() {
            continue;
        }
        let (kind, desc, hint) = match v {
            "on" | "off" => (
                ValueKind::OnOff,
                "Interrupt coalescing toggle parameter.",
                "Disable/lower for minimal latency; enable to cut SoftIRQ CPU load.",
            ),
            _ if v.parse::<u64>().is_ok() => {
                let unit = if k.contains("usec") || k.contains("interval") {
                    "us"
                } else if k.contains("nsec") {
                    "ns"
                } else {
                    ""
                };
                (
                    ValueKind::Uint { min: 0, max: None, unit },
                    "Interrupt coalescing delay/frame threshold.",
                    "Lower values reduce packet latency; higher values batch interrupts for higher throughput.",
                )
            }
            _ => continue,
        };
        out.push(make_item(
            iface,
            EthtoolGroup::Coalescing,
            k,
            "-C",
            v.to_string(),
            kind,
            false,
            desc,
            hint,
            None,
        ));
    }
    out
}

pub fn parse_pause(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let cli_key = match k_raw.trim().to_ascii_lowercase().as_str() {
            "autonegotiate" => "autoneg",
            "rx" => "rx",
            "tx" => "tx",
            _ => continue,
        };
        let v = v_raw.trim();
        if !matches!(v, "on" | "off") {
            continue;
        }
        let desc = match cli_key {
            "autoneg" => "Auto-negotiate IEEE 802.3x PAUSE flow control with link partner.",
            "rx" => "Honor incoming PAUSE frames by briefly pausing TX.",
            _ => "Send PAUSE frames to peer when local RX buffers near full.",
        };
        out.push(make_item(
            iface,
            EthtoolGroup::Pause,
            cli_key,
            "-A",
            v.to_string(),
            ValueKind::OnOff,
            false,
            desc,
            "Flow control prevents burst drops but can cause head-of-line blocking on switches.",
            None,
        ));
    }
    out
}

pub fn parse_link_wol(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        match k {
            "Auto-negotiation" => {
                let norm = v.to_ascii_lowercase();
                if matches!(norm.as_str(), "on" | "off") {
                    out.push(make_item(
                        iface,
                        EthtoolGroup::LinkWol,
                        "autoneg",
                        "-s",
                        norm,
                        ValueKind::OnOff,
                        false,
                        "Enable IEEE 802.3 link speed/duplex auto-negotiation.",
                        "Almost always keep ON; disabling requires matching peer settings.",
                        Some("Misconfigured link settings can drop your SSH/remote session!"),
                    ));
                }
            }
            "Speed" => {
                if let Some(mbps) = v.strip_suffix("Mb/s") {
                    if mbps.trim().parse::<u64>().is_ok() {
                        out.push(make_item(
                            iface,
                            EthtoolGroup::LinkWol,
                            "speed",
                            "-s",
                            mbps.trim().to_string(),
                            ValueKind::Enum(vec![
                                "10".into(),
                                "100".into(),
                                "1000".into(),
                                "2500".into(),
                                "5000".into(),
                                "10000".into(),
                                "25000".into(),
                                "40000".into(),
                                "100000".into(),
                            ]),
                            false,
                            "Link speed in Mb/s.",
                            "Force speed only when autoneg is disabled and supported by both ends.",
                            Some("Forcing an unsupported speed will take the link DOWN!"),
                        ));
                    }
                }
            }
            "Duplex" => {
                let norm = v.to_ascii_lowercase();
                if matches!(norm.as_str(), "full" | "half") {
                    out.push(make_item(
                        iface,
                        EthtoolGroup::LinkWol,
                        "duplex",
                        "-s",
                        norm,
                        ValueKind::Enum(vec!["full".into(), "half".into()]),
                        false,
                        "Link duplex mode (full or half).",
                        "Always use 'full' on modern switches; mismatch causes severe collisions/drops.",
                        Some("Changing duplex improperly can break connectivity."),
                    ));
                }
            }
            "Wake-on" => {
                if !v.is_empty() && v != "Unknown!" {
                    out.push(make_item(
                        iface,
                        EthtoolGroup::LinkWol,
                        "wol",
                        "-s",
                        v.to_string(),
                        ValueKind::Enum(vec![
                            "d".into(),
                            "g".into(),
                            "p".into(),
                            "u".into(),
                            "m".into(),
                            "b".into(),
                            "a".into(),
                            "s".into(),
                        ]),
                        false,
                        "Wake-on-LAN mode (d=disable, g=magic packet, p=PHY, u=unicast, b=broadcast).",
                        "Common values: 'g' (enable MagicPacket WoL) or 'd' (disable).",
                        None,
                    ));
                }
            }
            _ => {}
        }
    }
    out
}

pub fn parse_eee(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("EEE status:") {
            let val = if rest.to_ascii_lowercase().contains("enabled") {
                "on"
            } else {
                "off"
            };
            out.push(make_item(
                iface,
                EthtoolGroup::Eee,
                "eee",
                "--set-eee",
                val.to_string(),
                ValueKind::OnOff,
                false,
                "Energy-Efficient Ethernet (IEEE 802.3az) low-power idle state.",
                "Disable ('off') if you see micro-stutters, latency spikes, or link flaps.",
                None,
            ));
        } else if let Some(rest) = trimmed.strip_prefix("Tx LPI:") {
            let lower = rest.trim().to_ascii_lowercase();
            let val = if lower.starts_with("disabled") {
                "off"
            } else {
                "on"
            };
            out.push(make_item(
                iface,
                EthtoolGroup::Eee,
                "tx-lpi",
                "--set-eee",
                val.to_string(),
                ValueKind::OnOff,
                false,
                "Transmit Low Power Idle mode when link is quiet.",
                "Turning off reduces wake-up latency jitter on sensitive links.",
                None,
            ));
            if let Some(us_str) = lower.split_whitespace().find(|t| t.parse::<u64>().is_ok()) {
                out.push(make_item(
                    iface,
                    EthtoolGroup::Eee,
                    "tx-timer",
                    "--set-eee",
                    us_str.to_string(),
                    ValueKind::Uint { min: 0, max: None, unit: "us" },
                    false,
                    "Idle delay before NIC enters Tx Low Power Idle.",
                    "Higher delay trades slightly more power for fewer wake transitions.",
                    None,
                ));
            }
        }
    }
    out
}

pub fn parse_fec(iface: &str, text: &str) -> Vec<TuningItem> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Configured FEC encodings:") {
            let val = rest.trim().split_whitespace().next().unwrap_or("Auto").to_ascii_lowercase();
            return vec![make_item(
                iface,
                EthtoolGroup::Fec,
                "encoding",
                "--set-fec",
                val,
                ValueKind::Enum(vec![
                    "auto".into(),
                    "off".into(),
                    "rs".into(),
                    "baser".into(),
                    "llrs".into(),
                ]),
                false,
                "Forward Error Correction encoding (25G/40G/100G optical/DAC links).",
                "Keep 'auto' unless your switch port requires an explicit RS/BaseR/Off mode.",
                Some("Mismatched FEC encoding prevents the physical link from coming UP."),
            )];
        }
    }
    Vec::new()
}

pub fn parse_priv_flags(iface: &str, text: &str) -> Vec<TuningItem> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Private flags for") {
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        if !matches!(v, "on" | "off") {
            continue;
        }
        out.push(make_item(
            iface,
            EthtoolGroup::PrivFlags,
            k,
            "--set-priv-flags",
            v.to_string(),
            ValueKind::OnOff,
            false,
            "Vendor-specific NIC driver private flag.",
            "Refer to driver documentation (e.g. i40e, ice, mlx5_core) before changing.",
            Some("Private flags alter low-level firmware/driver behavior."),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_offloads_with_fixed_flags() {
        let sample = "\
Features for eth0:
rx-checksumming: on
tx-checksumming: on [fixed]
generic-receive-offload: off
";
        let items = parse_offloads("eth0", sample);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "rx-checksumming");
        assert_eq!(items[0].current, "on");
        assert!(!items[0].read_only);
        assert!(items[1].read_only);
        assert_eq!(items[2].current, "off");
    }

    #[test]
    fn parses_rings_and_channels_with_max_bounds() {
        let rings = "\
Ring parameters for eth0:
Pre-set maximums:
RX:             4096
TX:             4096
Current hardware settings:
RX:             1024
TX:             512
";
        let r_items = parse_rings("eth0", rings);
        assert_eq!(r_items.len(), 2);
        assert_eq!(r_items[0].name, "rx");
        assert_eq!(r_items[0].current, "1024");
        assert_eq!(
            r_items[0].kind,
            ValueKind::Uint { min: 0, max: Some(4096), unit: "desc" }
        );

        let ch = "\
Channel parameters for eth0:
Pre-set maximums:
Combined:       8
Current hardware settings:
Combined:       4
";
        let c_items = parse_channels("eth0", ch);
        assert_eq!(c_items.len(), 1);
        assert_eq!(c_items[0].name, "combined");
        assert_eq!(c_items[0].current, "4");
    }

    #[test]
    fn parses_coalescing_pause_link_eee_fec_and_priv_flags() {
        let coal = "\
Coalesce parameters for eth0:
Adaptive RX: off  TX: on
rx-usecs: 20
rx-frames: n/a
";
        let c_items = parse_coalescing("eth0", coal);
        assert_eq!(c_items.len(), 3);
        assert_eq!(c_items[0].name, "adaptive-rx");
        assert_eq!(c_items[1].name, "adaptive-tx");
        assert_eq!(c_items[2].name, "rx-usecs");

        let pause = "Autonegotiate: on\nRX: off\nTX: on\n";
        assert_eq!(parse_pause("eth0", pause).len(), 3);

        let link = "Auto-negotiation: on\nSpeed: 1000Mb/s\nDuplex: Full\nWake-on: g\n";
        let l_items = parse_link_wol("eth0", link);
        assert_eq!(l_items.len(), 4);
        assert_eq!(l_items[1].current, "1000");

        let eee = "EEE status: enabled - active\nTx LPI: 17 (us)\n";
        let e_items = parse_eee("eth0", eee);
        assert_eq!(e_items.len(), 3);
        assert_eq!(e_items[0].current, "on");
        assert_eq!(e_items[2].current, "17");

        let fec = "Configured FEC encodings: Auto\n";
        assert_eq!(parse_fec("eth0", fec)[0].current, "auto");

        let privf = "Private flags for eth0:\nflow-director-atr: on\n";
        assert_eq!(parse_priv_flags("eth0", privf)[0].name, "flow-director-atr");
    }
}
