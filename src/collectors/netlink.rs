use crate::model::{KernelStats64, LinkInfo};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/* Netlink constants from linux/netlink.h, linux/rtnetlink.h, linux/if_link.h */
const AF_NETLINK: libc::c_int = 16;
const NETLINK_ROUTE: libc::c_int = 0;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

const RTM_GETLINK: u16 = 18;
const RTM_NEWLINK: u16 = 16;
const RTM_GETADDR: u16 = 22;
const RTM_NEWADDR: u16 = 20;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_QDISC: u16 = 6;
const IFLA_STATS: u16 = 7;
const IFLA_MASTER: u16 = 10;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKINFO: u16 = 18;
const IFLA_STATS64: u16 = 23;
const IFLA_CARRIER: u16 = 33;
const IFLA_CARRIER_CHANGES: u16 = 35;

const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;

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
struct IfInfoMsg {
    ifi_family: u8,
    __ifi_pad: u8,
    ifi_type: u16,
    ifi_index: i32,
    ifi_flags: u32,
    ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfAddrMsg {
    ifa_family: u8,
    ifa_prefixlen: u8,
    ifa_flags: u8,
    ifa_scope: u8,
    ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtAttr {
    rta_len: u16,
    rta_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[inline]
fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Collects all network interfaces, `rtnl_link_stats64`, and IPv4/IPv6 addresses via `NETLINK_ROUTE`.
pub fn collect_links_and_addrs() -> Result<Vec<LinkInfo>> {
    let sock = open_netlink_route_socket()?;
    let mut links = BTreeMap::<u32, LinkInfo>::new();

    let link_msgs = netlink_dump(&sock, RTM_GETLINK, 1)?;
    for (msg_type, payload) in link_msgs {
        if msg_type == RTM_NEWLINK {
            if let Some(info) = parse_link_message(&payload) {
                links.insert(info.ifindex, info);
            }
        }
    }

    let addr_msgs = netlink_dump(&sock, RTM_GETADDR, 2)?;
    for (msg_type, payload) in addr_msgs {
        if msg_type == RTM_NEWADDR {
            if let Some((ifindex, is_v6, addr_cidr)) = parse_addr_message(&payload) {
                if let Some(link) = links.get_mut(&ifindex) {
                    if is_v6 {
                        if !link.ipv6_addrs.contains(&addr_cidr) {
                            link.ipv6_addrs.push(addr_cidr);
                        }
                    } else if !link.ipv4_addrs.contains(&addr_cidr) {
                        link.ipv4_addrs.push(addr_cidr);
                    }
                }
            }
        }
    }

    let mut result: Vec<LinkInfo> = links.into_values().collect();
    result.sort_by(|a, b| a.ifindex.cmp(&b.ifindex));
    Ok(result)
}

fn open_netlink_route_socket() -> Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open NETLINK_ROUTE socket");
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
            (&mut addr as *mut SockAddrNl).cast::<libc::sockaddr>(),
            mem::size_of::<SockAddrNl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error()).context("bind NETLINK_ROUTE socket");
    }

    // Increase receive buffer so large interface lists never truncate.
    let rcvbuf: libc::c_int = 1 << 20;
    unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf as *const libc::c_int).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    Ok(owned)
}

fn netlink_dump(sock: &OwnedFd, msg_type: u16, seq: u32) -> Result<Vec<(u16, Vec<u8>)>> {
    #[repr(C)]
    struct Req {
        hdr: NlMsgHdr,
        family: u8,
        pad: [u8; 3],
    }

    let req = Req {
        hdr: NlMsgHdr {
            nlmsg_len: mem::size_of::<Req>() as u32,
            nlmsg_type: msg_type,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        },
        family: libc::AF_UNSPEC as u8,
        pad: [0; 3],
    };

    let sent = unsafe {
        libc::send(
            sock.as_raw_fd(),
            (&req as *const Req).cast(),
            mem::size_of::<Req>(),
            0,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error()).context("send netlink dump request");
    }

    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    let hdr_sz = mem::size_of::<NlMsgHdr>();

    loop {
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("recv netlink dump reply");
        }
        let mut offset = 0usize;
        let received = n as usize;
        while offset + hdr_sz <= received {
            let hdr = read_unaligned::<NlMsgHdr>(&buf[offset..]);
            let mlen = hdr.nlmsg_len as usize;
            if mlen < hdr_sz || offset + mlen > received {
                break;
            }
            let payload = &buf[offset + hdr_sz..offset + mlen];
            match hdr.nlmsg_type {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    if payload.len() >= 4 {
                        let errno = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                        if errno != 0 {
                            bail!("netlink error: {}", std::io::Error::from_raw_os_error(-errno));
                        }
                    }
                    return Ok(out);
                }
                NLMSG_NOOP => {}
                t => out.push((t, payload.to_vec())),
            }
            offset += nlmsg_align(mlen);
        }
    }
}

/// Parses an `RTM_NEWLINK` payload (`ifinfomsg` + `rtattr` stream).
pub fn parse_link_message(payload: &[u8]) -> Option<LinkInfo> {
    let hdr_sz = mem::size_of::<IfInfoMsg>();
    if payload.len() < hdr_sz {
        return None;
    }
    let ifi = read_unaligned::<IfInfoMsg>(payload);
    if ifi.ifi_index <= 0 {
        return None;
    }

    let mut info = LinkInfo {
        ifindex: ifi.ifi_index as u32,
        flags: ifi.ifi_flags,
        flag_names: decode_ifi_flags(ifi.ifi_flags),
        is_up: (ifi.ifi_flags & (libc::IFF_UP as u32)) != 0,
        operstate: "UNKNOWN".to_string(),
        kind: "device".to_string(),
        ..Default::default()
    };

    let mut has_stats64 = false;
    for (rta_type, data) in iter_rtattrs(&payload[hdr_sz..]) {
        match rta_type & NLA_TYPE_MASK {
            IFLA_IFNAME => info.name = parse_cstr(data),
            IFLA_ADDRESS => info.mac = format_mac(data),
            IFLA_MTU => {
                if data.len() >= 4 {
                    info.mtu = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                }
            }
            IFLA_QDISC => info.qdisc = parse_cstr(data),
            IFLA_TXQLEN => {
                if data.len() >= 4 {
                    info.txqueuelen = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                }
            }
            IFLA_MASTER => {
                if data.len() >= 4 {
                    let m = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                    if m != 0 {
                        info.master_ifindex = Some(m);
                    }
                }
            }
            IFLA_OPERSTATE => {
                if let Some(&state) = data.first() {
                    info.operstate = decode_operstate(state).to_string();
                }
            }
            IFLA_CARRIER => {
                if let Some(&c) = data.first() {
                    info.carrier = Some(c != 0);
                }
            }
            IFLA_CARRIER_CHANGES => {
                if data.len() >= 4 {
                    info.carrier_changes = Some(u32::from_ne_bytes(data[0..4].try_into().unwrap()));
                }
            }
            IFLA_LINKINFO => {
                if (rta_type & NLA_F_NESTED) != 0 || !data.is_empty() {
                    for (sub_type, sub_data) in iter_rtattrs(data) {
                        if (sub_type & NLA_TYPE_MASK) == IFLA_INFO_KIND {
                            let kind = parse_cstr(sub_data);
                            if !kind.is_empty() {
                                info.kind = kind;
                            }
                        }
                    }
                }
            }
            IFLA_STATS64 => {
                if data.len() >= 23 * 8 {
                    info.stats64 = parse_stats64(data);
                    has_stats64 = true;
                }
            }
            IFLA_STATS if !has_stats64 => {
                if data.len() >= 23 * 4 {
                    info.stats64 = parse_stats32(data);
                }
            }
            _ => {}
        }
    }

    if info.name.is_empty() {
        return None;
    }
    if info.kind == "device" && info.name == "lo" {
        info.kind = "loopback".to_string();
    }
    if info.mac.is_empty() {
        info.mac = "00:00:00:00:00:00".to_string();
    }
    Some(info)
}

/// Parses an `RTM_NEWADDR` payload (`ifaddrmsg` + `rtattr` stream).
/// Returns `(ifindex, is_ipv6, "addr/prefix")`.
pub fn parse_addr_message(payload: &[u8]) -> Option<(u32, bool, String)> {
    let hdr_sz = mem::size_of::<IfAddrMsg>();
    if payload.len() < hdr_sz {
        return None;
    }
    let ifa = read_unaligned::<IfAddrMsg>(payload);
    let mut local_addr: Option<&[u8]> = None;
    let mut peer_addr: Option<&[u8]> = None;

    for (rta_type, data) in iter_rtattrs(&payload[hdr_sz..]) {
        match rta_type & NLA_TYPE_MASK {
            IFA_LOCAL => local_addr = Some(data),
            IFA_ADDRESS => peer_addr = Some(data),
            _ => {}
        }
    }

    let raw = local_addr.or(peer_addr)?;
    match ifa.ifa_family as i32 {
        libc::AF_INET if raw.len() == 4 => {
            let octets: [u8; 4] = raw.try_into().ok()?;
            Some((
                ifa.ifa_index,
                false,
                format!("{}/{}", Ipv4Addr::from(octets), ifa.ifa_prefixlen),
            ))
        }
        libc::AF_INET6 if raw.len() == 16 => {
            let octets: [u8; 16] = raw.try_into().ok()?;
            Some((
                ifa.ifa_index,
                true,
                format!("{}/{}", Ipv6Addr::from(octets), ifa.ifa_prefixlen),
            ))
        }
        _ => None,
    }
}

fn iter_rtattrs(mut data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    let hdr_sz = mem::size_of::<RtAttr>();
    while data.len() >= hdr_sz {
        let rta = read_unaligned::<RtAttr>(data);
        let len = rta.rta_len as usize;
        if len < hdr_sz || len > data.len() {
            break;
        }
        attrs.push((rta.rta_type, &data[hdr_sz..len]));
        let aligned = nlmsg_align(len);
        if aligned >= data.len() {
            break;
        }
        data = &data[aligned..];
    }
    attrs
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= mem::size_of::<T>());
    unsafe { (bytes.as_ptr().cast::<T>()).read_unaligned() }
}

fn parse_cstr(data: &[u8]) -> String {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end]).into_owned()
}

fn format_mac(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn parse_stats64(data: &[u8]) -> KernelStats64 {
    let get = |idx: usize| -> u64 {
        let off = idx * 8;
        if off + 8 <= data.len() {
            u64::from_ne_bytes(data[off..off + 8].try_into().unwrap())
        } else {
            0
        }
    };
    KernelStats64 {
        rx_packets: get(0),
        tx_packets: get(1),
        rx_bytes: get(2),
        tx_bytes: get(3),
        rx_errors: get(4),
        tx_errors: get(5),
        rx_dropped: get(6),
        tx_dropped: get(7),
        multicast: get(8),
        collisions: get(9),
        rx_length_errors: get(10),
        rx_over_errors: get(11),
        rx_crc_errors: get(12),
        rx_frame_errors: get(13),
        rx_fifo_errors: get(14),
        rx_missed_errors: get(15),
        tx_aborted_errors: get(16),
        tx_carrier_errors: get(17),
        tx_fifo_errors: get(18),
        tx_heartbeat_errors: get(19),
        tx_window_errors: get(20),
        rx_compressed: get(21),
        tx_compressed: get(22),
        rx_nohandler: get(23),
    }
}

fn parse_stats32(data: &[u8]) -> KernelStats64 {
    let get = |idx: usize| -> u64 {
        let off = idx * 4;
        if off + 4 <= data.len() {
            u32::from_ne_bytes(data[off..off + 4].try_into().unwrap()) as u64
        } else {
            0
        }
    };
    KernelStats64 {
        rx_packets: get(0),
        tx_packets: get(1),
        rx_bytes: get(2),
        tx_bytes: get(3),
        rx_errors: get(4),
        tx_errors: get(5),
        rx_dropped: get(6),
        tx_dropped: get(7),
        multicast: get(8),
        collisions: get(9),
        rx_length_errors: get(10),
        rx_over_errors: get(11),
        rx_crc_errors: get(12),
        rx_frame_errors: get(13),
        rx_fifo_errors: get(14),
        rx_missed_errors: get(15),
        tx_aborted_errors: get(16),
        tx_carrier_errors: get(17),
        tx_fifo_errors: get(18),
        tx_heartbeat_errors: get(19),
        tx_window_errors: get(20),
        rx_compressed: get(21),
        tx_compressed: get(22),
        rx_nohandler: 0,
    }
}

fn decode_operstate(state: u8) -> &'static str {
    match state {
        0 => "UNKNOWN",
        1 => "NOTPRESENT",
        2 => "DOWN",
        3 => "LOWERLAYERDOWN",
        4 => "TESTING",
        5 => "DORMANT",
        6 => "UP",
        _ => "UNKNOWN",
    }
}

fn decode_ifi_flags(flags: u32) -> Vec<String> {
    let table: &[(u32, &str)] = &[
        (libc::IFF_UP as u32, "UP"),
        (libc::IFF_BROADCAST as u32, "BROADCAST"),
        (libc::IFF_LOOPBACK as u32, "LOOPBACK"),
        (libc::IFF_POINTOPOINT as u32, "POINTOPOINT"),
        (libc::IFF_RUNNING as u32, "RUNNING"),
        (libc::IFF_NOARP as u32, "NOARP"),
        (libc::IFF_PROMISC as u32, "PROMISC"),
        (libc::IFF_MULTICAST as u32, "MULTICAST"),
        (0x10000, "LOWER_UP"),
    ];
    let mut out = Vec::new();
    for &(mask, name) in table {
        if (flags & mask) != 0 {
            out.push(name.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
        let len = (4 + val.len()) as u16;
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&attr_type.to_ne_bytes());
        buf.extend_from_slice(val);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    #[test]
    fn parses_rtm_newlink_with_stats64_and_kind() {
        let mut msg = Vec::new();
        let ifi = IfInfoMsg {
            ifi_family: 0,
            __ifi_pad: 0,
            ifi_type: 1,
            ifi_index: 3,
            ifi_flags: (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_BROADCAST) as u32 | 0x10000,
            ifi_change: 0,
        };
        let ifi_bytes: &[u8] =
            unsafe { std::slice::from_raw_parts((&ifi as *const IfInfoMsg).cast(), mem::size_of::<IfInfoMsg>()) };
        msg.extend_from_slice(ifi_bytes);
        push_attr(&mut msg, IFLA_IFNAME, b"eth0\0");
        push_attr(&mut msg, IFLA_ADDRESS, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        push_attr(&mut msg, IFLA_MTU, &1500u32.to_ne_bytes());
        push_attr(&mut msg, IFLA_OPERSTATE, &[6u8]);
        push_attr(&mut msg, IFLA_CARRIER, &[1u8]);
        push_attr(&mut msg, IFLA_CARRIER_CHANGES, &2u32.to_ne_bytes());
        push_attr(&mut msg, IFLA_QDISC, b"fq_codel\0");
        push_attr(&mut msg, IFLA_TXQLEN, &1000u32.to_ne_bytes());

        let mut linkinfo = Vec::new();
        push_attr(&mut linkinfo, IFLA_INFO_KIND, b"veth\0");
        push_attr(&mut msg, IFLA_LINKINFO | NLA_F_NESTED, &linkinfo);

        let mut stats = [0u64; 24];
        stats[0] = 1234; // rx_packets
        stats[2] = 987654; // rx_bytes
        stats[6] = 7; // rx_dropped
        stats[12] = 3; // rx_crc_errors
        stats[23] = 1; // rx_nohandler
        let mut sbytes = Vec::new();
        for v in stats {
            sbytes.extend_from_slice(&v.to_ne_bytes());
        }
        push_attr(&mut msg, IFLA_STATS64, &sbytes);

        let info = parse_link_message(&msg).expect("should parse link");
        assert_eq!(info.ifindex, 3);
        assert_eq!(info.name, "eth0");
        assert_eq!(info.kind, "veth");
        assert_eq!(info.mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(info.mtu, 1500);
        assert_eq!(info.operstate, "UP");
        assert_eq!(info.carrier, Some(true));
        assert_eq!(info.carrier_changes, Some(2));
        assert_eq!(info.qdisc, "fq_codel");
        assert_eq!(info.stats64.rx_packets, 1234);
        assert_eq!(info.stats64.rx_bytes, 987654);
        assert_eq!(info.stats64.rx_dropped, 7);
        assert_eq!(info.stats64.rx_crc_errors, 3);
        assert_eq!(info.stats64.rx_nohandler, 1);
    }

    #[test]
    fn parses_rtm_newaddr_ipv4_and_ipv6() {
        let mut msg4 = Vec::new();
        let ifa4 = IfAddrMsg {
            ifa_family: libc::AF_INET as u8,
            ifa_prefixlen: 24,
            ifa_flags: 0,
            ifa_scope: 0,
            ifa_index: 2,
        };
        let b4: &[u8] =
            unsafe { std::slice::from_raw_parts((&ifa4 as *const IfAddrMsg).cast(), mem::size_of::<IfAddrMsg>()) };
        msg4.extend_from_slice(b4);
        push_attr(&mut msg4, IFA_LOCAL, &[192, 168, 1, 42]);
        assert_eq!(
            parse_addr_message(&msg4),
            Some((2, false, "192.168.1.42/24".to_string()))
        );

        let mut msg6 = Vec::new();
        let ifa6 = IfAddrMsg {
            ifa_family: libc::AF_INET6 as u8,
            ifa_prefixlen: 128,
            ifa_flags: 0,
            ifa_scope: 0,
            ifa_index: 1,
        };
        let b6: &[u8] =
            unsafe { std::slice::from_raw_parts((&ifa6 as *const IfAddrMsg).cast(), mem::size_of::<IfAddrMsg>()) };
        msg6.extend_from_slice(b6);
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        push_attr(&mut msg6, IFA_ADDRESS, &lo6);
        assert_eq!(
            parse_addr_message(&msg6),
            Some((1, true, "::1/128".to_string()))
        );
    }
}
