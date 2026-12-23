use crate::model::{SnmpSummary, SoftnetCpuStats};
use std::collections::BTreeMap;
use std::fs;

/// Reads `/proc/net/softnet_stat` returning per-CPU SoftIRQ statistics.
pub fn collect_softnet_stat() -> Vec<SoftnetCpuStats> {
    match fs::read_to_string("/proc/net/softnet_stat") {
        Ok(content) => parse_softnet_stat(&content),
        Err(_) => Vec::new(),
    }
}

/// Reads `/proc/net/snmp` and `/proc/net/netstat` into keyed protocol tables.
pub fn collect_snmp_summary() -> SnmpSummary {
    let mut tables = BTreeMap::new();
    if let Ok(snmp) = fs::read_to_string("/proc/net/snmp") {
        tables.extend(parse_proc_kv_table(&snmp));
    }
    if let Ok(netstat) = fs::read_to_string("/proc/net/netstat") {
        tables.extend(parse_proc_kv_table(&netstat));
    }
    SnmpSummary { tables }
}

/// Pure parser for `/proc/net/softnet_stat` hex columns.
pub fn parse_softnet_stat(content: &str) -> Vec<SoftnetCpuStats> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let hex = |i: usize| -> u64 {
            cols.get(i)
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .unwrap_or(0)
        };
        let cpu = cols
            .get(11)
            .and_then(|s| usize::from_str_radix(s, 16).ok())
            .unwrap_or(idx);
        out.push(SoftnetCpuStats {
            cpu,
            processed: hex(0),
            dropped: hex(1),
            time_squeeze: hex(2),
            received_rps: hex(9),
            flow_limit_count: hex(10),
        });
    }
    out
}

/// Pure parser for paired header/value lines in `/proc/net/snmp` and `/proc/net/netstat`.
pub fn parse_proc_kv_table(content: &str) -> BTreeMap<String, BTreeMap<String, u64>> {
    let mut tables: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut pending_headers: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for line in content.lines() {
        let Some((prefix, rest)) = line.split_once(':') else {
            continue;
        };
        let section = prefix.trim().to_string();
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        if let Some(headers) = pending_headers.remove(&section) {
            let entry = tables.entry(section).or_default();
            for (h, v_str) in headers.into_iter().zip(tokens.into_iter()) {
                if let Ok(v) = v_str.parse::<u64>() {
                    entry.insert(h, v);
                }
            }
        } else {
            pending_headers.insert(
                section,
                tokens.into_iter().map(|s| s.to_string()).collect(),
            );
        }
    }

    tables
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_softnet_stat_lines() {
        let sample = "\
000018a2 00000005 00000002 00000000 00000000 00000000 00000000 00000000 00000000 0000000a 00000001 00000000
00001abe 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000003
";
        let rows = parse_softnet_stat(sample);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].cpu, 0);
        assert_eq!(rows[0].processed, 0x18a2);
        assert_eq!(rows[0].dropped, 5);
        assert_eq!(rows[0].time_squeeze, 2);
        assert_eq!(rows[0].received_rps, 10);
        assert_eq!(rows[0].flow_limit_count, 1);
        assert_eq!(rows[1].cpu, 3);
        assert_eq!(rows[1].processed, 0x1abe);
    }

    #[test]
    fn parses_snmp_and_netstat_tables() {
        let sample = "\
Tcp: InSegs OutSegs InErrs InCsumErrors
Tcp: 100 200 3 2
Udp: InDatagrams NoPorts RcvbufErrors InCsumErrors
Udp: 50 4 7 1
TcpExt: ListenOverflows ListenDrops TCPRcvQDrop
TcpExt: 9 11 13
";
        let tables = parse_proc_kv_table(sample);
        assert_eq!(tables["Tcp"]["InErrs"], 3);
        assert_eq!(tables["Tcp"]["InCsumErrors"], 2);
        assert_eq!(tables["Udp"]["RcvbufErrors"], 7);
        assert_eq!(tables["TcpExt"]["TCPRcvQDrop"], 13);
    }
}
