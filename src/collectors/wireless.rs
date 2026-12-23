use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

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
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLA_TYPE_MASK: u16 = 0x3fff;

/* nl80211 constants (verified from /usr/include/linux/nl80211.h) */
const NL80211_GENL_NAME: &str = "nl80211";
const NL80211_CMD_GET_STATION: u8 = 19;
const NL80211_ATTR_IFINDEX: u16 = 3;
const NL80211_ATTR_STA_INFO: u16 = 21;

const NL80211_STA_INFO_RX_BYTES: u16 = 2;
const NL80211_STA_INFO_SIGNAL: u16 = 7;
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
const NL80211_STA_INFO_RX_PACKETS: u16 = 9;
const NL80211_STA_INFO_TX_RETRIES: u16 = 11;
const NL80211_STA_INFO_TX_FAILED: u16 = 12;
const NL80211_STA_INFO_RX_BITRATE: u16 = 14;
const NL80211_STA_INFO_RX_BYTES64: u16 = 23;
const NL80211_STA_INFO_RX_DROP_MISC: u16 = 28;

const NL80211_RATE_INFO_BITRATE: u16 = 1; // u16 in 100 kbps units
const NL80211_RATE_INFO_BITRATE32: u16 = 5; // u32 in 100 kbps units

/* Legacy wireless extension fallback */
const SIOCGIWRATE: libc::c_ulong = 0x8b21;
const IFNAMSIZ: usize = 16;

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
struct IwParam {
    value: i32,
    fixed: u8,
    disabled: u8,
    flags: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IwReqRate {
    ifr_name: [u8; IFNAMSIZ],
    bitrate: IwParam,
    _pad: [u8; 16],
}

/// Wireless PHY/station statistics obtained from `nl80211` (with `SIOCGIWRATE` fallback).
#[derive(Debug, Clone, Default)]
pub struct WirelessStats {
    pub signal_dbm: Option<i32>,
    pub rx_bitrate_mbps: Option<u32>,
    pub tx_bitrate_mbps: Option<u32>,
    pub rx_bytes: Option<u64>,
    pub rx_packets: Option<u64>,
    pub tx_retries: Option<u64>,
    pub tx_failed: Option<u64>,
    pub rx_drop_misc: Option<u64>,
}

impl WirelessStats {
    /// Returns the best available link bitrate in Mbps (`max(rx, tx)`).
    pub fn link_speed_mbps(&self) -> Option<u32> {
        match (self.rx_bitrate_mbps, self.tx_bitrate_mbps) {
            (Some(r), Some(t)) => Some(r.max(t)),
            (Some(r), None) => Some(r),
            (None, Some(t)) => Some(t),
            (None, None) => None,
        }
        .filter(|&s| s > 0)
    }
}

pub fn is_wireless_interface(name: &str) -> bool {
    Path::new(&format!("/sys/class/net/{name}/wireless")).exists()
        || Path::new(&format!("/sys/class/net/{name}/phy80211")).exists()
}

pub struct WirelessCollector {
    genl_sock: Option<OwnedFd>,
    nl80211_family_id: Option<u16>,
    ioctl_sock: Option<OwnedFd>,
    seq: u32,
}

impl Default for WirelessCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl WirelessCollector {
    pub fn new() -> Self {
        let genl_sock = open_genl_socket().ok();
        let mut c = Self {
            genl_sock,
            nl80211_family_id: None,
            ioctl_sock: open_ioctl_socket().ok(),
            seq: 1,
        };
        if c.genl_sock.is_some() {
            c.nl80211_family_id = c.resolve_family_id(NL80211_GENL_NAME);
        }
        c
    }

    pub fn collect(&mut self, ifindex: u32, name: &str) -> WirelessStats {
        let mut stats = WirelessStats::default();
        if let Some(fam) = self.nl80211_family_id {
            if let Some(reply_msgs) = self.dump_stations(fam, ifindex) {
                for payload in reply_msgs {
                    let s = parse_nl80211_station_attrs(&payload);
                    if s.signal_dbm.is_some() {
                        stats.signal_dbm = s.signal_dbm;
                    }
                    if s.rx_bitrate_mbps.is_some() {
                        stats.rx_bitrate_mbps = stats
                            .rx_bitrate_mbps
                            .max(s.rx_bitrate_mbps);
                    }
                    if s.tx_bitrate_mbps.is_some() {
                        stats.tx_bitrate_mbps = stats
                            .tx_bitrate_mbps
                            .max(s.tx_bitrate_mbps);
                    }
                    if let Some(b) = s.rx_bytes {
                        *stats.rx_bytes.get_or_insert(0) += b;
                    }
                    if let Some(p) = s.rx_packets {
                        *stats.rx_packets.get_or_insert(0) += p;
                    }
                    if let Some(v) = s.tx_retries {
                        *stats.tx_retries.get_or_insert(0) += v;
                    }
                    if let Some(v) = s.tx_failed {
                        *stats.tx_failed.get_or_insert(0) += v;
                    }
                    if let Some(v) = s.rx_drop_misc {
                        *stats.rx_drop_misc.get_or_insert(0) += v;
                    }
                }
            }
        }

        // Legacy ioctl fallback if nl80211 did not report bitrate (e.g. non-standard driver).
        if stats.link_speed_mbps().is_none() {
            if let Some(sock) = self.ioctl_sock.as_ref() {
                if let Some(mbps) = fetch_legacy_iwrate(sock, name) {
                    stats.rx_bitrate_mbps = Some(mbps);
                }
            }
        }

        stats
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
        push_struct(
            &mut msg,
            &NlMsgHdr {
                nlmsg_len: 0,
                nlmsg_type: GENL_ID_CTRL,
                nlmsg_flags: NLM_F_REQUEST,
                nlmsg_seq: seq,
                nlmsg_pid: 0,
            },
        );
        push_struct(
            &mut msg,
            &GenlMsgHdr {
                cmd: CTRL_CMD_GETFAMILY,
                version: 1,
                reserved: 0,
            },
        );
        let mut cname = name.as_bytes().to_vec();
        cname.push(0);
        push_attr(&mut msg, CTRL_ATTR_FAMILY_NAME, &cname);
        patch_nlmsg_len(&mut msg);

        let replies = genl_dump(sock, &msg, seq, false)?;
        let first = replies.first()?;
        for (atype, data) in iter_nlattrs(first) {
            if (atype & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && data.len() >= 2 {
                return Some(u16::from_ne_bytes([data[0], data[1]]));
            }
        }
        None
    }

    fn dump_stations(&mut self, family_id: u16, ifindex: u32) -> Option<Vec<Vec<u8>>> {
        let seq = self.next_seq();
        let sock = self.genl_sock.as_ref()?;
        let mut msg = Vec::with_capacity(64);
        push_struct(
            &mut msg,
            &NlMsgHdr {
                nlmsg_len: 0,
                nlmsg_type: family_id,
                nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
                nlmsg_seq: seq,
                nlmsg_pid: 0,
            },
        );
        push_struct(
            &mut msg,
            &GenlMsgHdr {
                cmd: NL80211_CMD_GET_STATION,
                version: 1,
                reserved: 0,
            },
        );
        push_attr(&mut msg, NL80211_ATTR_IFINDEX, &ifindex.to_ne_bytes());
        patch_nlmsg_len(&mut msg);

        genl_dump(sock, &msg, seq, true)
    }
}

/// Pure parser for `NL80211_CMD_NEW_STATION` netlink attributes (after `genlmsghdr`).
pub fn parse_nl80211_station_attrs(attrs: &[u8]) -> WirelessStats {
    let mut stats = WirelessStats::default();
    let mut rx_bytes_32: Option<u64> = None;

    for (atype, data) in iter_nlattrs(attrs) {
        if (atype & NLA_TYPE_MASK) != NL80211_ATTR_STA_INFO {
            continue;
        }
        for (st, sd) in iter_nlattrs(data) {
            match st & NLA_TYPE_MASK {
                NL80211_STA_INFO_SIGNAL => {
                    if let Some(&b) = sd.first() {
                        stats.signal_dbm = Some((b as i8) as i32);
                    }
                }
                NL80211_STA_INFO_RX_BITRATE => {
                    stats.rx_bitrate_mbps = parse_rate_info_mbps(sd);
                }
                NL80211_STA_INFO_TX_BITRATE => {
                    stats.tx_bitrate_mbps = parse_rate_info_mbps(sd);
                }
                NL80211_STA_INFO_RX_BYTES64 if sd.len() >= 8 => {
                    stats.rx_bytes = Some(u64::from_ne_bytes(sd[0..8].try_into().unwrap()));
                }
                NL80211_STA_INFO_RX_BYTES if sd.len() >= 4 => {
                    rx_bytes_32 = Some(u32::from_ne_bytes(sd[0..4].try_into().unwrap()) as u64);
                }
                NL80211_STA_INFO_RX_PACKETS if sd.len() >= 4 => {
                    stats.rx_packets = Some(u32::from_ne_bytes(sd[0..4].try_into().unwrap()) as u64);
                }
                NL80211_STA_INFO_TX_RETRIES if sd.len() >= 4 => {
                    stats.tx_retries = Some(u32::from_ne_bytes(sd[0..4].try_into().unwrap()) as u64);
                }
                NL80211_STA_INFO_TX_FAILED if sd.len() >= 4 => {
                    stats.tx_failed = Some(u32::from_ne_bytes(sd[0..4].try_into().unwrap()) as u64);
                }
                NL80211_STA_INFO_RX_DROP_MISC if sd.len() >= 8 => {
                    stats.rx_drop_misc = Some(u64::from_ne_bytes(sd[0..8].try_into().unwrap()));
                }
                _ => {}
            }
        }
    }

    if stats.rx_bytes.is_none() {
        stats.rx_bytes = rx_bytes_32;
    }
    stats
}

fn parse_rate_info_mbps(rate_attrs: &[u8]) -> Option<u32> {
    let mut rate_100k: Option<u32> = None;
    for (rt, rd) in iter_nlattrs(rate_attrs) {
        match rt & NLA_TYPE_MASK {
            NL80211_RATE_INFO_BITRATE32 if rd.len() >= 4 => {
                rate_100k = Some(u32::from_ne_bytes(rd[0..4].try_into().unwrap()));
            }
            NL80211_RATE_INFO_BITRATE if rd.len() >= 2 && rate_100k.is_none() => {
                rate_100k = Some(u16::from_ne_bytes([rd[0], rd[1]]) as u32);
            }
            _ => {}
        }
    }
    rate_100k.filter(|&r| r > 0).map(|r| (r / 10).max(1))
}

fn fetch_legacy_iwrate(sock: &OwnedFd, ifname: &str) -> Option<u32> {
    let mut req: IwReqRate = unsafe { mem::zeroed() };
    let bytes = ifname.as_bytes();
    let copy_len = bytes.len().min(IFNAMSIZ - 1);
    req.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), SIOCGIWRATE, &mut req) };
    if rc == 0 && req.bitrate.value > 0 {
        Some(((req.bitrate.value as u64) / 1_000_000).max(1) as u32)
    } else {
        None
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
    if unsafe {
        libc::bind(
            owned.as_raw_fd(),
            (&mut addr as *mut SockAddrNl).cast(),
            mem::size_of::<SockAddrNl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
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

fn genl_dump(sock: &OwnedFd, msg: &[u8], expected_seq: u32, is_dump: bool) -> Option<Vec<Vec<u8>>> {
    let sent = unsafe { libc::send(sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        return None;
    }

    let mut buf = vec![0u8; 32768];
    let hdr_sz = mem::size_of::<NlMsgHdr>();
    let genl_sz = mem::size_of::<GenlMsgHdr>();
    let mut out = Vec::new();

    for _ in 0..8 {
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let received = n as usize;
        let mut offset = 0usize;
        while offset + hdr_sz <= received {
            let hdr: NlMsgHdr =
                unsafe { (buf[offset..].as_ptr().cast::<NlMsgHdr>()).read_unaligned() };
            let mlen = hdr.nlmsg_len as usize;
            if mlen < hdr_sz || offset + mlen > received {
                break;
            }
            if hdr.nlmsg_seq == expected_seq {
                let payload = &buf[offset + hdr_sz..offset + mlen];
                match hdr.nlmsg_type {
                    NLMSG_DONE => return Some(out),
                    NLMSG_ERROR => return if out.is_empty() { None } else { Some(out) },
                    _ => {
                        if payload.len() >= genl_sz {
                            out.push(payload[genl_sz..].to_vec());
                            if !is_dump {
                                return Some(out);
                            }
                        }
                    }
                }
            }
            offset += nl_align(mlen);
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[inline]
fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

fn push_struct<T: Copy>(buf: &mut Vec<u8>, val: &T) {
    let bytes = unsafe {
        std::slice::from_raw_parts((val as *const T).cast::<u8>(), mem::size_of::<T>())
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nl80211_station_signal_bitrate_and_counters() {
        let mut rx_rate = Vec::new();
        push_attr(&mut rx_rate, NL80211_RATE_INFO_BITRATE32, &8667u32.to_ne_bytes()); // 866.7 Mbps

        let mut tx_rate = Vec::new();
        push_attr(&mut tx_rate, NL80211_RATE_INFO_BITRATE, &4333u16.to_ne_bytes()); // 433.3 Mbps

        let mut sta_info = Vec::new();
        push_attr(&mut sta_info, NL80211_STA_INFO_SIGNAL, &[(-54i8) as u8]);
        push_attr(&mut sta_info, NL80211_STA_INFO_RX_BITRATE, &rx_rate);
        push_attr(&mut sta_info, NL80211_STA_INFO_TX_BITRATE, &tx_rate);
        push_attr(&mut sta_info, NL80211_STA_INFO_RX_BYTES64, &99_000_000u64.to_ne_bytes());
        push_attr(&mut sta_info, NL80211_STA_INFO_RX_PACKETS, &75_000u32.to_ne_bytes());
        push_attr(&mut sta_info, NL80211_STA_INFO_TX_RETRIES, &42u32.to_ne_bytes());
        push_attr(&mut sta_info, NL80211_STA_INFO_TX_FAILED, &3u32.to_ne_bytes());
        push_attr(&mut sta_info, NL80211_STA_INFO_RX_DROP_MISC, &9u64.to_ne_bytes());

        let mut msg = Vec::new();
        push_attr(&mut msg, NL80211_ATTR_STA_INFO, &sta_info);

        let parsed = parse_nl80211_station_attrs(&msg);
        assert_eq!(parsed.signal_dbm, Some(-54));
        assert_eq!(parsed.rx_bitrate_mbps, Some(866));
        assert_eq!(parsed.tx_bitrate_mbps, Some(433));
        assert_eq!(parsed.link_speed_mbps(), Some(866));
        assert_eq!(parsed.rx_bytes, Some(99_000_000));
        assert_eq!(parsed.rx_packets, Some(75_000));
        assert_eq!(parsed.tx_retries, Some(42));
        assert_eq!(parsed.tx_failed, Some(3));
        assert_eq!(parsed.rx_drop_misc, Some(9));
    }
}
