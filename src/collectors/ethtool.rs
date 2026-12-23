use crate::model::{ChannelInfo, EthtoolInfo, EthtoolStandardStats, RingInfo};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/* Generic Netlink constants */
const AF_NETLINK: libc::c_int = 16;
const NETLINK_GENERIC: libc::c_int = 16;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;

/* ethtool Generic Netlink commands (verified from /usr/include/linux/ethtool_netlink_generated.h) */
const ETHTOOL_GENL_NAME: &str = "ethtool";
const ETHTOOL_GENL_VERSION: u8 = 1;

const ETHTOOL_MSG_LINKINFO_GET: u8 = 2;
const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;
const ETHTOOL_MSG_LINKSTATE_GET: u8 = 6;
const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
const ETHTOOL_MSG_RINGS_GET: u8 = 15;
const ETHTOOL_MSG_CHANNELS_GET: u8 = 17;
const ETHTOOL_MSG_PAUSE_GET: u8 = 21;
const ETHTOOL_MSG_FEC_GET: u8 = 29;
const ETHTOOL_MSG_STATS_GET: u8 = 32;

const ETHTOOL_FLAG_STATS: u32 = 4;

/* Common header attributes */
const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_HEADER_FLAGS: u16 = 3;

/* LINKINFO attrs */
const ETHTOOL_A_LINKINFO_PORT: u16 = 2;
const ETHTOOL_A_LINKINFO_TRANSCEIVER: u16 = 6;

/* LINKMODES attrs */
const ETHTOOL_A_LINKMODES_AUTONEG: u16 = 2;
const ETHTOOL_A_LINKMODES_SPEED: u16 = 5;
const ETHTOOL_A_LINKMODES_DUPLEX: u16 = 6;

/* LINKSTATE attrs */
const ETHTOOL_A_LINKSTATE_LINK: u16 = 2;
const ETHTOOL_A_LINKSTATE_SQI: u16 = 3;
const ETHTOOL_A_LINKSTATE_SQI_MAX: u16 = 4;
const ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT: u16 = 7;

/* FEATURES attrs */
const ETHTOOL_A_FEATURES_ACTIVE: u16 = 4;
const ETHTOOL_A_BITSET_BITS: u16 = 3;
const ETHTOOL_A_BITSET_BIT_NAME: u16 = 2;
const ETHTOOL_A_BITSET_BIT_VALUE: u16 = 3;

/* RINGS attrs */
const ETHTOOL_A_RINGS_RX_MAX: u16 = 2;
const ETHTOOL_A_RINGS_TX_MAX: u16 = 5;
const ETHTOOL_A_RINGS_RX: u16 = 6;
const ETHTOOL_A_RINGS_RX_MINI: u16 = 7;
const ETHTOOL_A_RINGS_RX_JUMBO: u16 = 8;
const ETHTOOL_A_RINGS_TX: u16 = 9;

/* CHANNELS attrs */
const ETHTOOL_A_CHANNELS_RX_MAX: u16 = 2;
const ETHTOOL_A_CHANNELS_TX_MAX: u16 = 3;
const ETHTOOL_A_CHANNELS_OTHER_MAX: u16 = 4;
const ETHTOOL_A_CHANNELS_COMBINED_MAX: u16 = 5;
const ETHTOOL_A_CHANNELS_RX_COUNT: u16 = 6;
const ETHTOOL_A_CHANNELS_TX_COUNT: u16 = 7;
const ETHTOOL_A_CHANNELS_OTHER_COUNT: u16 = 8;
const ETHTOOL_A_CHANNELS_COMBINED_COUNT: u16 = 9;

/* PAUSE attrs */
const ETHTOOL_A_PAUSE_STAT_TX_FRAMES: u16 = 2;
const ETHTOOL_A_PAUSE_STAT_RX_FRAMES: u16 = 3;
const ETHTOOL_A_PAUSE_STATS: u16 = 5;

/* FEC attrs */
const ETHTOOL_A_FEC_STAT_CORRECTED: u16 = 2;
const ETHTOOL_A_FEC_STAT_UNCORR: u16 = 3;
const ETHTOOL_A_FEC_STAT_CORR_BITS: u16 = 4;
const ETHTOOL_A_FEC_STATS: u16 = 5;

/* STATS attrs */
const ETHTOOL_A_STATS_GROUPS: u16 = 3;
const ETHTOOL_A_STATS_GRP: u16 = 4;
const ETHTOOL_A_STATS_GRP_ID: u16 = 2;
const ETHTOOL_A_STATS_GRP_STAT: u16 = 4;

/* Standard stats group IDs (from /usr/include/linux/ethtool_netlink.h) */
const ETHTOOL_STATS_ETH_PHY: u32 = 0;
const ETHTOOL_STATS_ETH_MAC: u32 = 1;
const ETHTOOL_STATS_ETH_CTRL: u32 = 2;
const ETHTOOL_STATS_RMON: u32 = 3;
const ETHTOOL_STATS_PHY: u32 = 4;

/* SIOCETHTOOL ioctl constants */
const SIOCETHTOOL: libc::c_ulong = 0x8946;
const ETHTOOL_GDRVINFO: u32 = 0x0000_0003;
const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
const ETHTOOL_GSTATS: u32 = 0x0000_001d;
const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
const ETH_SS_STATS: u32 = 1;
const ETH_GSTRING_LEN: usize = 32;
const IFNAMSIZ: usize = 16;

const KEY_OFFLOADS: &[&str] = &[
    "rx-checksum",
    "tx-checksumming",
    "rx-gro",
    "rx-gro-hw",
    "rx-lro",
    "tx-tcp-segmentation",
    "tx-tcp6-segmentation",
    "rx-vlan-hw-parse",
    "rx-fcs",
    "rx-all",
];

#[repr(C)]
#[derive(Clone, Copy)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NlAttr {
    nla_len: u16,
    nla_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReq {
    ifr_name: [u8; IFNAMSIZ],
    ifr_data: *mut libc::c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EthtoolDrvInfo {
    cmd: u32,
    driver: [u8; 32],
    version: [u8; 32],
    fw_version: [u8; 32],
    bus_info: [u8; 32],
    erom_version: [u8; 32],
    reserved2: [u8; 12],
    n_priv_flags: u32,
    n_stats: u32,
    testinfo_len: u32,
    eedump_len: u32,
    regdump_len: u32,
}

#[repr(C)]
struct EthtoolSsetInfo {
    cmd: u32,
    reserved: u32,
    sset_mask: u64,
    data: [u32; 1],
}

#[derive(Clone)]
struct CachedIfaceStatic {
    name: String,
    driver: String,
    driver_version: String,
    fw_version: String,
    bus_info: String,
    stat_names: Vec<String>,
}

/// Persistent collector mirroring how `ethtool` talks to the Linux kernel:
/// 1) Generic Netlink (`"ethtool"`) for PHY/MAC/RMON/FEC/Pause/Link/Rings/Channels/Features.
/// 2) `SIOCETHTOOL` ioctl for driver info and vendor `ethtool -S` stats (with string caching).
/// 3) `/sys/class/net/<if>/speed|duplex` fallback.
pub struct EthtoolCollector {
    genl_sock: Option<OwnedFd>,
    genl_family_id: Option<u16>,
    ioctl_sock: Option<OwnedFd>,
    wireless: crate::collectors::wireless::WirelessCollector,
    seq: u32,
    static_cache: HashMap<u32, CachedIfaceStatic>,
}

impl Default for EthtoolCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl EthtoolCollector {
    pub fn new() -> Self {
        let genl_sock = open_genl_socket().ok();
        let mut collector = Self {
            genl_sock,
            genl_family_id: None,
            ioctl_sock: open_ioctl_socket().ok(),
            wireless: crate::collectors::wireless::WirelessCollector::new(),
            seq: 1,
            static_cache: HashMap::new(),
        };
        if collector.genl_sock.is_some() {
            collector.genl_family_id = collector.resolve_family_id(ETHTOOL_GENL_NAME);
        }
        collector
    }

    pub fn collect(&mut self, ifindex: u32, name: &str) -> EthtoolInfo {
        let mut info = EthtoolInfo {
            duplex: "Unknown".to_string(),
            port: "Unknown".to_string(),
            ..Default::default()
        };

        // 1. Generic Netlink queries (modern ethtool interface)
        if let Some(fam) = self.genl_family_id {
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_LINKMODES_GET, name, false, None)
            {
                parse_linkmodes_reply(&reply, &mut info);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_LINKINFO_GET, name, false, None)
            {
                parse_linkinfo_reply(&reply, &mut info);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_LINKSTATE_GET, name, false, None)
            {
                parse_linkstate_reply(&reply, &mut info);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_RINGS_GET, name, false, None) {
                parse_rings_reply(&reply, &mut info.rings);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_CHANNELS_GET, name, false, None)
            {
                parse_channels_reply(&reply, &mut info.channels);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_FEATURES_GET, name, false, None)
            {
                parse_features_reply(&reply, &mut info.offloads);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_PAUSE_GET, name, true, None) {
                parse_pause_reply(&reply, &mut info.std_stats);
            }
            if let Some(reply) = self.query_iface(fam, ETHTOOL_MSG_FEC_GET, name, true, None) {
                parse_fec_reply(&reply, &mut info.std_stats);
            }
            let stats_groups_bitset = build_stats_groups_bitset();
            if let Some(reply) = self.query_iface(
                fam,
                ETHTOOL_MSG_STATS_GET,
                name,
                true,
                Some((ETHTOOL_A_STATS_GROUPS, &stats_groups_bitset)),
            ) {
                parse_ethtool_stats_reply(&reply, &mut info.std_stats);
            }
        }

        // 2. SIOCETHTOOL ioctl for drvinfo + vendor stats (`ethtool -S`)
        self.collect_ioctl_info(ifindex, name, &mut info);

        // 3. Wireless (nl80211 / SIOCGIWRATE) stats & bitrate for Wi-Fi interfaces
        if crate::collectors::wireless::is_wireless_interface(name) {
            info.is_wireless = true;
            let ws = self.wireless.collect(ifindex, name);
            info.wifi_signal_dbm = ws.signal_dbm;
            info.wifi_rx_bitrate_mbps = ws.rx_bitrate_mbps;
            info.wifi_tx_bitrate_mbps = ws.tx_bitrate_mbps;
            info.wifi_rx_bytes = ws.rx_bytes;
            info.wifi_rx_packets = ws.rx_packets;
            info.wifi_tx_retries = ws.tx_retries;
            info.wifi_tx_failed = ws.tx_failed;
            info.wifi_rx_drop_misc = ws.rx_drop_misc;
            if info.speed_mbps.is_none() {
                info.speed_mbps = ws.link_speed_mbps();
            }
            if info.port == "Unknown" {
                info.port = "Wi-Fi (802.11)".to_string();
            }
        }

        // 4. Sysfs fallback for speed / duplex
        if info.speed_mbps.is_none() {
            if let Ok(s) = fs::read_to_string(format!("/sys/class/net/{name}/speed")) {
                if let Ok(mbps) = s.trim().parse::<i32>() {
                    if mbps > 0 {
                        info.speed_mbps = Some(mbps as u32);
                    }
                }
            }
        }
        if info.duplex == "Unknown" {
            if let Ok(d) = fs::read_to_string(format!("/sys/class/net/{name}/duplex")) {
                let t = d.trim();
                if !t.is_empty() && t != "unknown" {
                    info.duplex = capitalize_first(t);
                }
            }
        }

        info
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn resolve_family_id(&mut self, name: &str) -> Option<u16> {
        let seq = self.next_seq();
        let sock = self.genl_sock.as_ref()?;
        let mut msg = Vec::with_capacity(64);
        let nl = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: GENL_ID_CTRL,
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        let gn = GenlMsgHdr {
            cmd: CTRL_CMD_GETFAMILY,
            version: 1,
            reserved: 0,
        };
        push_struct(&mut msg, &nl);
        push_struct(&mut msg, &gn);
        let mut cname = name.as_bytes().to_vec();
        cname.push(0);
        push_attr(&mut msg, CTRL_ATTR_FAMILY_NAME, &cname);
        patch_nlmsg_len(&mut msg);

        let reply = genl_transact(sock, &msg, seq).ok()?;
        let genl_sz = mem::size_of::<GenlMsgHdr>();
        if reply.len() < genl_sz {
            return None;
        }
        for (atype, data) in iter_nlattrs(&reply[genl_sz..]) {
            if (atype & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && data.len() >= 2 {
                return Some(u16::from_ne_bytes([data[0], data[1]]));
            }
        }
        None
    }

    fn query_iface(
        &mut self,
        family_id: u16,
        cmd: u8,
        ifname: &str,
        request_stats: bool,
        extra_attr: Option<(u16, &[u8])>,
    ) -> Option<Vec<u8>> {
        let seq = self.next_seq();
        let sock = self.genl_sock.as_ref()?;
        let mut msg = Vec::with_capacity(128);
        let nl = NlMsgHdr {
            nlmsg_len: 0,
            nlmsg_type: family_id,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        let gn = GenlMsgHdr {
            cmd,
            version: ETHTOOL_GENL_VERSION,
            reserved: 0,
        };
        push_struct(&mut msg, &nl);
        push_struct(&mut msg, &gn);

        let mut hdr_attrs = Vec::with_capacity(32);
        let mut cname = ifname.as_bytes().to_vec();
        cname.push(0);
        push_attr(&mut hdr_attrs, ETHTOOL_A_HEADER_DEV_NAME, &cname);
        if request_stats {
            push_attr(
                &mut hdr_attrs,
                ETHTOOL_A_HEADER_FLAGS,
                &ETHTOOL_FLAG_STATS.to_ne_bytes(),
            );
        }
        // Header attribute index is 1 across all ETHTOOL_MSG_*_GET commands.
        push_attr(&mut msg, 1 | NLA_F_NESTED, &hdr_attrs);

        if let Some((etype, ebytes)) = extra_attr {
            push_attr(&mut msg, etype | NLA_F_NESTED, ebytes);
        }

        patch_nlmsg_len(&mut msg);
        let reply = genl_transact(sock, &msg, seq).ok()?;
        let genl_sz = mem::size_of::<GenlMsgHdr>();
        if reply.len() <= genl_sz {
            return None;
        }
        Some(reply[genl_sz..].to_vec())
    }

    fn collect_ioctl_info(&mut self, ifindex: u32, name: &str, info: &mut EthtoolInfo) {
        let Some(sock) = self.ioctl_sock.as_ref() else {
            return;
        };

        let needs_refresh = match self.static_cache.get(&ifindex) {
            Some(c) => c.name != name,
            None => true,
        };

        if needs_refresh {
            let mut drv = unsafe { mem::zeroed::<EthtoolDrvInfo>() };
            drv.cmd = ETHTOOL_GDRVINFO;
            let (driver, driver_version, fw_version, bus_info, mut n_stats) =
                if ethtool_ioctl(sock, name, (&mut drv as *mut EthtoolDrvInfo).cast()).is_ok() {
                    (
                        parse_cstr(&drv.driver),
                        parse_cstr(&drv.version),
                        parse_cstr(&drv.fw_version),
                        parse_cstr(&drv.bus_info),
                        drv.n_stats as usize,
                    )
                } else {
                    (String::new(), String::new(), String::new(), String::new(), 0)
                };

            if n_stats == 0 {
                let mut sset = EthtoolSsetInfo {
                    cmd: ETHTOOL_GSSET_INFO,
                    reserved: 0,
                    sset_mask: 1u64 << ETH_SS_STATS,
                    data: [0],
                };
                if ethtool_ioctl(sock, name, (&mut sset as *mut EthtoolSsetInfo).cast()).is_ok()
                    && (sset.sset_mask & (1u64 << ETH_SS_STATS)) != 0
                {
                    n_stats = sset.data[0] as usize;
                }
            }

            let stat_names = if n_stats > 0 && n_stats <= 4096 {
                fetch_stat_strings(sock, name, n_stats)
            } else {
                Vec::new()
            };

            self.static_cache.insert(
                ifindex,
                CachedIfaceStatic {
                    name: name.to_string(),
                    driver,
                    driver_version,
                    fw_version,
                    bus_info,
                    stat_names,
                },
            );
        }

        if let Some(cached) = self.static_cache.get(&ifindex) {
            info.driver = cached.driver.clone();
            info.driver_version = cached.driver_version.clone();
            info.fw_version = cached.fw_version.clone();
            info.bus_info = cached.bus_info.clone();

            if !cached.stat_names.is_empty() {
                let values = fetch_stat_values(sock, name, cached.stat_names.len());
                if values.len() == cached.stat_names.len() {
                    info.vendor_stats = cached
                        .stat_names
                        .iter()
                        .cloned()
                        .zip(values)
                        .collect();
                }
            }
        }
    }
}

fn open_genl_socket() -> Result<OwnedFd, std::io::Error> {
    let fd = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_GENERIC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&mut addr as *mut SockAddrNl).cast(),
            mem::size_of::<SockAddrNl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Set short receive timeout so an unresponsive driver cannot stall the UI loop.
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 150_000,
    };
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(owned)
}

fn open_ioctl_socket() -> Result<OwnedFd, std::io::Error> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ethtool_ioctl(
    sock: &OwnedFd,
    ifname: &str,
    data: *mut libc::c_void,
) -> Result<(), std::io::Error> {
    let mut ifr = IfReq {
        ifr_name: [0; IFNAMSIZ],
        ifr_data: data,
    };
    let bytes = ifname.as_bytes();
    let copy_len = bytes.len().min(IFNAMSIZ - 1);
    ifr.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCETHTOOL, &mut ifr) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fetch_stat_strings(sock: &OwnedFd, ifname: &str, count: usize) -> Vec<String> {
    let hdr_bytes = 12usize; // cmd(u32) + string_set(u32) + len(u32)
    let total = hdr_bytes + count * ETH_GSTRING_LEN;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
    buf[4..8].copy_from_slice(&ETH_SS_STATS.to_ne_bytes());
    buf[8..12].copy_from_slice(&(count as u32).to_ne_bytes());

    if ethtool_ioctl(sock, ifname, buf.as_mut_ptr().cast()).is_err() {
        return Vec::new();
    }

    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        let start = hdr_bytes + i * ETH_GSTRING_LEN;
        let end = start + ETH_GSTRING_LEN;
        names.push(parse_cstr(&buf[start..end]));
    }
    names
}

fn fetch_stat_values(sock: &OwnedFd, ifname: &str, count: usize) -> Vec<u64> {
    let hdr_bytes = 8usize; // cmd(u32) + n_stats(u32)
    let total = hdr_bytes + count * 8;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&ETHTOOL_GSTATS.to_ne_bytes());
    buf[4..8].copy_from_slice(&(count as u32).to_ne_bytes());

    if ethtool_ioctl(sock, ifname, buf.as_mut_ptr().cast()).is_err() {
        return Vec::new();
    }

    let mut values = Vec::with_capacity(count);
    for i in 0..count {
        let start = hdr_bytes + i * 8;
        values.push(u64::from_ne_bytes(buf[start..start + 8].try_into().unwrap()));
    }
    values
}

fn genl_transact(sock: &OwnedFd, msg: &[u8], expected_seq: u32) -> Result<Vec<u8>, ()> {
    let sent = unsafe { libc::send(sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        return Err(());
    }

    let mut buf = vec![0u8; 32768];
    let hdr_sz = mem::size_of::<NlMsgHdr>();
    let mut saved: Option<Vec<u8>> = None;

    for _ in 0..8 {
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            return saved.ok_or(());
        }
        let received = n as usize;
        let mut offset = 0usize;
        while offset + hdr_sz <= received {
            let hdr: NlMsgHdr = unsafe { (buf[offset..].as_ptr().cast::<NlMsgHdr>()).read_unaligned() };
            let mlen = hdr.nlmsg_len as usize;
            if mlen < hdr_sz || offset + mlen > received {
                break;
            }
            if hdr.nlmsg_seq == expected_seq {
                let payload = &buf[offset + hdr_sz..offset + mlen];
                match hdr.nlmsg_type {
                    NLMSG_ERROR => {
                        if payload.len() >= 4 {
                            let errno = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                            if errno != 0 {
                                return Err(());
                            }
                        }
                        return saved.ok_or(());
                    }
                    NLMSG_DONE => return saved.ok_or(()),
                    _ => {
                        saved = Some(payload.to_vec());
                        // Non-ACK single replies (like CTRL_CMD_GETFAMILY) terminate immediately.
                        if (msg_flags(msg) & NLM_F_ACK) == 0 {
                            return saved.ok_or(());
                        }
                    }
                }
            }
            offset += nl_align(mlen);
        }
    }
    saved.ok_or(())
}

fn msg_flags(msg: &[u8]) -> u16 {
    if msg.len() >= 8 {
        u16::from_ne_bytes([msg[6], msg[7]])
    } else {
        0
    }
}

fn build_stats_groups_bitset() -> Vec<u8> {
    let mut bitset = Vec::new();
    // ETHTOOL_A_BITSET_NOMASK = 1 (flag), ETHTOOL_A_BITSET_SIZE = 2, ETHTOOL_A_BITSET_VALUE = 4
    push_attr(&mut bitset, 1, &[]);
    push_attr(&mut bitset, 2, &5u32.to_ne_bytes());
    let mask: u32 = (1 << ETHTOOL_STATS_ETH_PHY)
        | (1 << ETHTOOL_STATS_ETH_MAC)
        | (1 << ETHTOOL_STATS_ETH_CTRL)
        | (1 << ETHTOOL_STATS_RMON)
        | (1 << ETHTOOL_STATS_PHY);
    push_attr(&mut bitset, 4, &mask.to_ne_bytes());
    bitset
}

fn parse_linkmodes_reply(attrs: &[u8], info: &mut EthtoolInfo) {
    for (atype, data) in iter_nlattrs(attrs) {
        match atype & NLA_TYPE_MASK {
            ETHTOOL_A_LINKMODES_AUTONEG => {
                if let Some(&v) = data.first() {
                    info.autoneg = Some(v != 0);
                }
            }
            ETHTOOL_A_LINKMODES_SPEED => {
                if data.len() >= 4 {
                    let s = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                    if s > 0 && s != u32::MAX {
                        info.speed_mbps = Some(s);
                    }
                }
            }
            ETHTOOL_A_LINKMODES_DUPLEX => {
                if let Some(&d) = data.first() {
                    info.duplex = match d {
                        0 => "Half",
                        1 => "Full",
                        _ => "Unknown",
                    }
                    .to_string();
                }
            }
            _ => {}
        }
    }
}

fn parse_linkinfo_reply(attrs: &[u8], info: &mut EthtoolInfo) {
    for (atype, data) in iter_nlattrs(attrs) {
        match atype & NLA_TYPE_MASK {
            ETHTOOL_A_LINKINFO_PORT => {
                if let Some(&p) = data.first() {
                    info.port = match p {
                        0 => "Twisted Pair",
                        1 => "AUI",
                        2 => "MII",
                        3 => "FIBRE",
                        4 => "BNC",
                        5 => "Direct Attach",
                        0xef => "None",
                        _ => "Other",
                    }
                    .to_string();
                }
            }
            ETHTOOL_A_LINKINFO_TRANSCEIVER => {
                if let Some(&t) = data.first() {
                    info.transceiver = match t {
                        0 => "Internal",
                        1 => "External",
                        _ => "Unknown",
                    }
                    .to_string();
                }
            }
            _ => {}
        }
    }
}

fn parse_linkstate_reply(attrs: &[u8], info: &mut EthtoolInfo) {
    for (atype, data) in iter_nlattrs(attrs) {
        match atype & NLA_TYPE_MASK {
            ETHTOOL_A_LINKSTATE_LINK => {
                if let Some(&v) = data.first() {
                    info.link_detected = Some(v != 0);
                }
            }
            ETHTOOL_A_LINKSTATE_SQI if data.len() >= 4 => {
                info.sqi = Some(u32::from_ne_bytes(data[0..4].try_into().unwrap()));
            }
            ETHTOOL_A_LINKSTATE_SQI_MAX if data.len() >= 4 => {
                info.sqi_max = Some(u32::from_ne_bytes(data[0..4].try_into().unwrap()));
            }
            ETHTOOL_A_LINKSTATE_EXT_DOWN_CNT if data.len() >= 4 => {
                info.link_down_events = Some(u32::from_ne_bytes(data[0..4].try_into().unwrap()));
            }
            _ => {}
        }
    }
}

fn parse_rings_reply(attrs: &[u8], rings: &mut RingInfo) {
    for (atype, data) in iter_nlattrs(attrs) {
        if data.len() < 4 {
            continue;
        }
        let v = u32::from_ne_bytes(data[0..4].try_into().unwrap());
        match atype & NLA_TYPE_MASK {
            ETHTOOL_A_RINGS_RX_MAX => rings.rx_max = Some(v),
            ETHTOOL_A_RINGS_TX_MAX => rings.tx_max = Some(v),
            ETHTOOL_A_RINGS_RX => rings.rx = Some(v),
            ETHTOOL_A_RINGS_RX_MINI => rings.rx_mini = Some(v),
            ETHTOOL_A_RINGS_RX_JUMBO => rings.rx_jumbo = Some(v),
            ETHTOOL_A_RINGS_TX => rings.tx = Some(v),
            _ => {}
        }
    }
}

fn parse_channels_reply(attrs: &[u8], ch: &mut ChannelInfo) {
    for (atype, data) in iter_nlattrs(attrs) {
        if data.len() < 4 {
            continue;
        }
        let v = u32::from_ne_bytes(data[0..4].try_into().unwrap());
        match atype & NLA_TYPE_MASK {
            ETHTOOL_A_CHANNELS_RX_MAX => ch.rx_max = Some(v),
            ETHTOOL_A_CHANNELS_TX_MAX => ch.tx_max = Some(v),
            ETHTOOL_A_CHANNELS_OTHER_MAX => ch.other_max = Some(v),
            ETHTOOL_A_CHANNELS_COMBINED_MAX => ch.combined_max = Some(v),
            ETHTOOL_A_CHANNELS_RX_COUNT => ch.rx = Some(v),
            ETHTOOL_A_CHANNELS_TX_COUNT => ch.tx = Some(v),
            ETHTOOL_A_CHANNELS_OTHER_COUNT => ch.other = Some(v),
            ETHTOOL_A_CHANNELS_COMBINED_COUNT => ch.combined = Some(v),
            _ => {}
        }
    }
}

fn parse_features_reply(attrs: &[u8], offloads: &mut BTreeMap<String, bool>) {
    for (atype, data) in iter_nlattrs(attrs) {
        if (atype & NLA_TYPE_MASK) == ETHTOOL_A_FEATURES_ACTIVE {
            let parsed = parse_ethtool_bitset(data);
            for key in KEY_OFFLOADS {
                if let Some(&val) = parsed.get(*key) {
                    offloads.insert((*key).to_string(), val);
                }
            }
        }
    }
}

/// Parses a verbose `ETHTOOL_A_BITSET_*` attribute into `(feature_name -> active)`.
pub fn parse_ethtool_bitset(bitset_attrs: &[u8]) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for (atype, data) in iter_nlattrs(bitset_attrs) {
        if (atype & NLA_TYPE_MASK) == ETHTOOL_A_BITSET_BITS {
            for (_btype, bit_data) in iter_nlattrs(data) {
                let mut name = String::new();
                let mut active = false;
                for (ft, fd) in iter_nlattrs(bit_data) {
                    match ft & NLA_TYPE_MASK {
                        ETHTOOL_A_BITSET_BIT_NAME => name = parse_cstr(fd),
                        ETHTOOL_A_BITSET_BIT_VALUE => active = true,
                        _ => {}
                    }
                }
                if !name.is_empty() {
                    out.insert(name, active);
                }
            }
        }
    }
    out
}

fn parse_pause_reply(attrs: &[u8], stats: &mut EthtoolStandardStats) {
    for (atype, data) in iter_nlattrs(attrs) {
        if (atype & NLA_TYPE_MASK) == ETHTOOL_A_PAUSE_STATS {
            for (st, sd) in iter_nlattrs(data) {
                let Some(val) = decode_uint(sd) else { continue };
                match st & NLA_TYPE_MASK {
                    ETHTOOL_A_PAUSE_STAT_TX_FRAMES => stats.pause_tx_frames = Some(val),
                    ETHTOOL_A_PAUSE_STAT_RX_FRAMES => stats.pause_rx_frames = Some(val),
                    _ => {}
                }
            }
        }
    }
}

fn parse_fec_reply(attrs: &[u8], stats: &mut EthtoolStandardStats) {
    for (atype, data) in iter_nlattrs(attrs) {
        if (atype & NLA_TYPE_MASK) == ETHTOOL_A_FEC_STATS {
            for (st, sd) in iter_nlattrs(data) {
                let Some(val) = decode_uint(sd) else { continue };
                match st & NLA_TYPE_MASK {
                    ETHTOOL_A_FEC_STAT_CORRECTED => stats.fec_corrected = Some(val),
                    ETHTOOL_A_FEC_STAT_UNCORR => stats.fec_uncorrected = Some(val),
                    ETHTOOL_A_FEC_STAT_CORR_BITS => stats.fec_corrected_bits = Some(val),
                    _ => {}
                }
            }
        }
    }
}

/// Parses an `ETHTOOL_MSG_STATS_GET_REPLY` payload into IEEE 802.3 / RMON / PHY standard stats.
pub fn parse_ethtool_stats_reply(attrs: &[u8], out: &mut EthtoolStandardStats) {
    for (atype, data) in iter_nlattrs(attrs) {
        if (atype & NLA_TYPE_MASK) != ETHTOOL_A_STATS_GRP {
            continue;
        }
        let mut group_id: Option<u32> = None;
        let mut stat_blobs: Vec<(u16, u64)> = Vec::new();
        for (gt, gd) in iter_nlattrs(data) {
            match gt & NLA_TYPE_MASK {
                ETHTOOL_A_STATS_GRP_ID => {
                    if gd.len() >= 4 {
                        group_id = Some(u32::from_ne_bytes(gd[0..4].try_into().unwrap()));
                    }
                }
                ETHTOOL_A_STATS_GRP_STAT => {
                    for (st, sd) in iter_nlattrs(gd) {
                        if let Some(val) = decode_uint(sd) {
                            stat_blobs.push((st & NLA_TYPE_MASK, val));
                        }
                    }
                }
                _ => {}
            }
        }

        let Some(gid) = group_id else { continue };
        match gid {
            ETHTOOL_STATS_ETH_PHY => {
                for (id, val) in stat_blobs {
                    if id == 0 {
                        out.eth_phy_symbol_errors = Some(val);
                    }
                }
            }
            ETHTOOL_STATS_ETH_MAC => {
                for (id, val) in stat_blobs {
                    match id {
                        0 => out.mac_tx_pkts = Some(val),
                        1 => out.mac_single_collisions = Some(val),
                        2 => out.mac_multi_collisions = Some(val),
                        3 => out.mac_rx_pkts = Some(val),
                        4 => out.mac_fcs_errors = Some(val),
                        5 => out.mac_align_errors = Some(val),
                        6 => out.mac_tx_bytes = Some(val),
                        8 => out.mac_late_collisions = Some(val),
                        9 => out.mac_excessive_collisions = Some(val),
                        10 => out.mac_tx_internal_errors = Some(val),
                        11 => out.mac_carrier_sense_errors = Some(val),
                        12 => out.mac_rx_bytes = Some(val),
                        13 => out.mac_rx_internal_errors = Some(val),
                        17 => out.mac_rx_mcast = Some(val),
                        18 => out.mac_rx_bcast = Some(val),
                        19 => out.mac_in_range_len_errors = Some(val),
                        20 => out.mac_out_of_range_len = Some(val),
                        21 => out.mac_frame_too_long = Some(val),
                        _ => {}
                    }
                }
            }
            ETHTOOL_STATS_ETH_CTRL => {
                for (id, val) in stat_blobs {
                    match id {
                        0 => out.ctrl_tx_pause = Some(val),
                        1 => out.ctrl_rx_pause = Some(val),
                        2 => out.ctrl_rx_unsupported_opcodes = Some(val),
                        _ => {}
                    }
                }
            }
            ETHTOOL_STATS_RMON => {
                for (id, val) in stat_blobs {
                    match id {
                        0 => out.rmon_undersize = Some(val),
                        1 => out.rmon_oversize = Some(val),
                        2 => out.rmon_fragments = Some(val),
                        3 => out.rmon_jabbers = Some(val),
                        _ => {}
                    }
                }
            }
            ETHTOOL_STATS_PHY => {
                for (id, val) in stat_blobs {
                    match id {
                        0 => out.phydev_rx_pkts = Some(val),
                        1 => out.phydev_rx_bytes = Some(val),
                        2 => out.phydev_rx_errors = Some(val),
                        3 => out.phydev_tx_pkts = Some(val),
                        4 => out.phydev_tx_bytes = Some(val),
                        5 => out.phydev_tx_errors = Some(val),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// Classifies vendor-specific `ethtool -S` counter names into hardware/driver error categories.
/// Returns `Some(is_phy_level)` if the counter represents an error or drop.
pub fn classify_vendor_stat_error(stat_name: &str) -> Option<bool> {
    let lower = stat_name.to_ascii_lowercase();
    if lower.contains("err")
        || lower.contains("drop")
        || lower.contains("miss")
        || lower.contains("crc")
        || lower.contains("fcs")
        || lower.contains("fail")
        || lower.contains("overrun")
        || lower.contains("underrun")
        || lower.contains("jabber")
        || lower.contains("runt")
        || lower.contains("align")
        || lower.contains("csum")
        || lower.contains("checksum")
        || lower.contains("bad")
        || lower.contains("abort")
        || lower.contains("coll")
        || lower.contains("fifo")
    {
        let is_phy = lower.contains("phy")
            || lower.contains("symbol")
            || lower.contains("fec")
            || lower.contains("carrier")
            || lower.contains("pcs");
        Some(is_phy)
    } else {
        None
    }
}

fn decode_uint(data: &[u8]) -> Option<u64> {
    match data.len() {
        8 => Some(u64::from_ne_bytes(data.try_into().ok()?)),
        4 => Some(u32::from_ne_bytes(data.try_into().ok()?) as u64),
        2 => Some(u16::from_ne_bytes(data.try_into().ok()?) as u64),
        1 => Some(data[0] as u64),
        _ => None,
    }
}

#[inline]
fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_struct<T: Copy>(buf: &mut Vec<u8>, val: &T) {
    let bytes = unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), mem::size_of::<T>()) };
    buf.extend_from_slice(bytes);
}

fn push_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
    let len = (4 + val.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(val);
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn patch_nlmsg_len(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

fn iter_nlattrs(mut data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let hdr_sz = mem::size_of::<NlAttr>();
    while data.len() >= hdr_sz {
        let nla: NlAttr = unsafe { (data.as_ptr().cast::<NlAttr>()).read_unaligned() };
        let len = nla.nla_len as usize;
        if len < hdr_sz || len > data.len() {
            break;
        }
        out.push((nla.nla_type, &data[hdr_sz..len]));
        let aligned = nl_align(len);
        if aligned >= data.len() {
            break;
        }
        data = &data[aligned..];
    }
    out
}

fn parse_cstr(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ethtool_stats_reply_mac_and_phy_groups() {
        let mut mac_stat_inner = Vec::new();
        push_attr(&mut mac_stat_inner, 3, &500u64.to_ne_bytes()); // RX_PKT
        push_attr(&mut mac_stat_inner, 4, &9u64.to_ne_bytes()); // FCS_ERR
        push_attr(&mut mac_stat_inner, 12, &400_000u64.to_ne_bytes()); // RX_BYTES

        let mut mac_grp = Vec::new();
        push_attr(&mut mac_grp, ETHTOOL_A_STATS_GRP_ID, &ETHTOOL_STATS_ETH_MAC.to_ne_bytes());
        push_attr(&mut mac_grp, ETHTOOL_A_STATS_GRP_STAT | NLA_F_NESTED, &mac_stat_inner);

        let mut phy_stat_inner = Vec::new();
        push_attr(&mut phy_stat_inner, 0, &3u64.to_ne_bytes()); // SYM_ERR
        let mut phy_grp = Vec::new();
        push_attr(&mut phy_grp, ETHTOOL_A_STATS_GRP_ID, &ETHTOOL_STATS_ETH_PHY.to_ne_bytes());
        push_attr(&mut phy_grp, ETHTOOL_A_STATS_GRP_STAT | NLA_F_NESTED, &phy_stat_inner);

        let mut reply = Vec::new();
        push_attr(&mut reply, ETHTOOL_A_STATS_GRP | NLA_F_NESTED, &mac_grp);
        push_attr(&mut reply, ETHTOOL_A_STATS_GRP | NLA_F_NESTED, &phy_grp);

        let mut out = EthtoolStandardStats::default();
        parse_ethtool_stats_reply(&reply, &mut out);
        assert_eq!(out.mac_rx_pkts, Some(500));
        assert_eq!(out.mac_fcs_errors, Some(9));
        assert_eq!(out.mac_rx_bytes, Some(400_000));
        assert_eq!(out.eth_phy_symbol_errors, Some(3));
    }

    #[test]
    fn parses_ethtool_verbose_bitset() {
        let mut bit1 = Vec::new();
        push_attr(&mut bit1, ETHTOOL_A_BITSET_BIT_NAME, b"rx-checksum\0");
        push_attr(&mut bit1, ETHTOOL_A_BITSET_BIT_VALUE, &[]);

        let mut bit2 = Vec::new();
        push_attr(&mut bit2, ETHTOOL_A_BITSET_BIT_NAME, b"rx-fcs\0");

        let mut bits = Vec::new();
        push_attr(&mut bits, 1 | NLA_F_NESTED, &bit1);
        push_attr(&mut bits, 1 | NLA_F_NESTED, &bit2);

        let mut bitset = Vec::new();
        push_attr(&mut bitset, ETHTOOL_A_BITSET_BITS | NLA_F_NESTED, &bits);

        let parsed = parse_ethtool_bitset(&bitset);
        assert_eq!(parsed.get("rx-checksum"), Some(&true));
        assert_eq!(parsed.get("rx-fcs"), Some(&false));
    }

    #[test]
    fn classifies_vendor_error_counters() {
        assert_eq!(classify_vendor_stat_error("rx_crc_errors"), Some(false));
        assert_eq!(classify_vendor_stat_error("phy_symbol_err"), Some(true));
        assert_eq!(classify_vendor_stat_error("rx_missed_errors"), Some(false));
        assert_eq!(classify_vendor_stat_error("rx_packets"), None);
    }
}
