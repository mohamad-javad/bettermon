use crate::ebpf::ffi::{
    btf__find_by_name, btf__free, btf__name_by_offset, btf__parse, btf__type_by_id, BtfEnum,
    BtfType, BTF_KIND_ENUM,
};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::mem;
use std::ptr;

/// Resolves numeric `enum skb_drop_reason` codes dynamically from `/sys/kernel/btf/vmlinux`
/// with a static fallback for kernels where BTF is unavailable.
#[derive(Debug, Clone)]
pub struct DropReasonResolver {
    map: HashMap<u32, String>,
}

impl Default for DropReasonResolver {
    fn default() -> Self {
        Self::load()
    }
}

impl DropReasonResolver {
    pub fn load() -> Self {
        let mut map = static_fallback_reasons();
        if let Some(btf_map) = load_from_vmlinux_btf("/sys/kernel/btf/vmlinux") {
            map.extend(btf_map);
        }
        Self { map }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns a clean human-readable drop reason name (strips `SKB_DROP_REASON_` prefix).
    pub fn resolve(&self, reason: u32) -> String {
        if let Some(name) = self.map.get(&reason) {
            name.strip_prefix("SKB_DROP_REASON_")
                .unwrap_or(name)
                .to_string()
        } else {
            format!("UNKNOWN_REASON_{reason}")
        }
    }
}

fn load_from_vmlinux_btf(path: &str) -> Option<HashMap<u32, String>> {
    let c_path = CString::new(path).ok()?;
    let btf = unsafe { btf__parse(c_path.as_ptr(), ptr::null_mut()) };
    if btf.is_null() {
        return None;
    }

    let enum_name = CString::new("skb_drop_reason").ok()?;
    let tid = unsafe { btf__find_by_name(btf, enum_name.as_ptr()) };
    let mut out = HashMap::new();

    if tid > 0 {
        let tptr = unsafe { btf__type_by_id(btf, tid as u32) };
        if !tptr.is_null() {
            let t = unsafe { *tptr };
            let kind = (t.info >> 24) & 0x1f;
            let vlen = (t.info & 0xffff) as usize;
            if kind == BTF_KIND_ENUM {
                let entries = unsafe {
                    let base = (tptr as *const u8).add(mem::size_of::<BtfType>()) as *const BtfEnum;
                    std::slice::from_raw_parts(base, vlen)
                };
                for e in entries {
                    if e.val >= 0 {
                        let name_ptr = unsafe { btf__name_by_offset(btf, e.name_off) };
                        if !name_ptr.is_null() {
                            let s = unsafe { CStr::from_ptr(name_ptr) }
                                .to_string_lossy()
                                .into_owned();
                            if !s.is_empty() {
                                out.insert(e.val as u32, s);
                            }
                        }
                    }
                }
            }
        }
    }

    unsafe { btf__free(btf) };
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn static_fallback_reasons() -> HashMap<u32, String> {
    let pairs: &[(u32, &str)] = &[
        (0, "SKB_NOT_DROPPED_YET"),
        (1, "SKB_CONSUMED"),
        (2, "SKB_DROP_REASON_NOT_SPECIFIED"),
        (3, "SKB_DROP_REASON_NO_SOCKET"),
        (4, "SKB_DROP_REASON_SOCKET_CLOSE"),
        (5, "SKB_DROP_REASON_SOCKET_FILTER"),
        (6, "SKB_DROP_REASON_SOCKET_RCVBUFF"),
        (7, "SKB_DROP_REASON_UNIX_DISCONNECT"),
        (8, "SKB_DROP_REASON_UNIX_SKIP_OOB"),
        (9, "SKB_DROP_REASON_PKT_TOO_SMALL"),
        (10, "SKB_DROP_REASON_TCP_CSUM"),
        (11, "SKB_DROP_REASON_UDP_CSUM"),
        (12, "SKB_DROP_REASON_NETFILTER_DROP"),
        (13, "SKB_DROP_REASON_OTHERHOST"),
        (14, "SKB_DROP_REASON_IP_CSUM"),
        (15, "SKB_DROP_REASON_IP_INHDR"),
        (16, "SKB_DROP_REASON_IP_RPFILTER"),
        (17, "SKB_DROP_REASON_UNICAST_IN_L2_MULTICAST"),
        (18, "SKB_DROP_REASON_XFRM_POLICY"),
        (19, "SKB_DROP_REASON_IP_NOPROTO"),
        (20, "SKB_DROP_REASON_PROTO_MEM"),
        (29, "SKB_DROP_REASON_SOCKET_BACKLOG"),
        (30, "SKB_DROP_REASON_TCP_FLAGS"),
        (31, "SKB_DROP_REASON_TCP_ABORT_ON_DATA"),
        (32, "SKB_DROP_REASON_TCP_ZEROWINDOW"),
        (33, "SKB_DROP_REASON_TCP_OLD_DATA"),
        (34, "SKB_DROP_REASON_TCP_OVERWINDOW"),
    ];
    pairs
        .iter()
        .map(|&(k, v)| (k, v.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_skb_drop_reasons_from_vmlinux_btf() {
        let resolver = DropReasonResolver::load();
        assert!(
            resolver.len() >= 100,
            "expected >= 100 drop reasons from vmlinux BTF, got {}",
            resolver.len()
        );
        assert_eq!(resolver.resolve(10), "TCP_CSUM");
        assert_eq!(resolver.resolve(11), "UDP_CSUM");
        assert_eq!(resolver.resolve(14), "IP_CSUM");
        assert_eq!(resolver.resolve(6), "SOCKET_RCVBUFF");
    }
}
