use clap::Parser;

/// Three-level Linux network packet, ethtool PHY/MAC, error, and checksum monitor.
#[derive(Debug, Clone, Parser)]
#[command(name = "btmon", version, about = "bettermon (btmon) — 3-level Linux network monitor with eBPF & ethtool")]
pub struct CliArgs {
    /// Pre-select an interface by name (e.g., eth0, wlp2s0)
    #[arg(short = 'i', long = "interface")]
    pub interface: Option<String>,

    /// Refresh interval in milliseconds
    #[arg(short = 't', long = "interval", default_value_t = 500)]
    pub interval_ms: u64,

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
}
