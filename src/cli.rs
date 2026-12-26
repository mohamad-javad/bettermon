use crate::ui::widgets::{NumberFormat, RateUnit};
use clap::Parser;

/// Three-level Linux network packet, ethtool PHY/MAC, error, and checksum monitor.
#[derive(Debug, Clone, Parser)]
#[command(name = "bettermon", version, about = "bettermon (alias: btrmon) — 3-level Linux network monitor with eBPF & ethtool")]
pub struct CliArgs {
    /// Pre-select an interface by name (e.g., eth0, wlp2s0)
    #[arg(short = 'i', long = "interface")]
    pub interface: Option<String>,

    /// Refresh interval in milliseconds
    #[arg(short = 't', long = "interval", default_value_t = 500)]
    pub interval_ms: u64,

    /// Bandwidth rate display unit (bits or bytes)
    #[arg(short = 'u', long = "unit", value_enum, default_value_t = RateUnit::Bits)]
    pub rate_unit: RateUnit,

    /// Number display precision (approx like 1.4K / 12.5 Kbps, or exact like 1423 / 12500 bps)
    #[arg(short = 'f', long = "format", alias = "count-format", value_enum, default_value_t = NumberFormat::Approx)]
    pub number_format: NumberFormat,

    /// Enable opt-in eBPF L3/L4 checksum repair (use only when intermediate devices corrupt checksums)
    #[arg(long = "repair-checksum", default_value_t = false)]
    pub repair_checksum: bool,

    /// Disable eBPF probes (run using only rtnetlink, ethtool, and procfs)
    #[arg(long = "no-ebpf", default_value_t = false)]
    pub no_ebpf: bool,

    /// Capture one rate-computed snapshot (2 samples) and exit
    #[arg(long = "once", default_value_t = false)]
    pub once: bool,

    /// Output snapshot as JSON (implies --once)
    #[arg(long = "json", default_value_t = false)]
    pub json: bool,

    /// Apply persisted sysctl/ethtool tuning overrides and exit (used on boot)
    #[arg(long = "apply-persisted", default_value_t = false)]
    pub apply_persisted: bool,

    /// Revert all modified and persisted sysctl/ethtool tuning to original defaults and exit
    #[arg(long = "revert-all", default_value_t = false)]
    pub revert_all: bool,
}
