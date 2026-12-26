pub mod btf;
pub mod ffi;
pub mod types;

use anyhow::{bail, Result};
use btf::DropReasonResolver;
use ffi::*;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::ptr;
use types::*;

const BPF_OBJ_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/bettermon.bpf.o"));

#[derive(Debug, Clone, Default)]
pub struct EbpfRawData {
    pub xdp: HashMap<u32, BtmonXdpStats>,
    pub tc: HashMap<u32, BtmonTcStats>,
    pub kernel: HashMap<u32, BtmonKernelStats>,
    pub drops: HashMap<BtmonDropKey, BtmonDropVal>,
}

#[derive(Debug, Clone)]
pub struct IfaceAttachState {
    pub xdp_attached: bool,
    pub xdp_mode: String,
    pub xdp_flags: u32,
    pub tc_attached: bool,
    pub tc_handle: u32,
    pub tc_priority: u32,
}

unsafe extern "C" fn silent_libbpf_print(
    _level: libc::c_int,
    _format: *const libc::c_char,
    _args: *mut libc::c_void,
) -> libc::c_int {
    0
}

/// Validates that the embedded CO-RE BPF object opens cleanly via `libbpf` without root
/// and exposes all expected programs and maps.
pub fn validate_embedded_bpf_object() -> Result<Vec<String>> {
    let prev = unsafe { libbpf_set_print(Some(silent_libbpf_print)) };
    let obj = unsafe { bpf_object__open_mem(BPF_OBJ_BYTES.as_ptr().cast(), BPF_OBJ_BYTES.len(), ptr::null()) };
    let err = libbpf_get_error_raw(obj.cast());
    if obj.is_null() || err != 0 {
        unsafe { libbpf_set_print(prev) };
        bail!("bpf_object__open_mem failed (err={err})");
    }

    let expected_progs = [
        "btmon_xdp",
        "btmon_tc_ingress",
        "btmon_netif_rx",
        "btmon_net_xmit",
        "btmon_kfree_skb",
    ];
    let expected_maps = [
        "config_map",
        "xdp_stats_map",
        "tc_stats_map",
        "kernel_stats_map",
        "drop_stats_map",
    ];

    let mut found = Vec::new();
    for p in expected_progs {
        let cname = CString::new(p)?;
        let ptr = unsafe { bpf_object__find_program_by_name(obj, cname.as_ptr()) };
        if ptr.is_null() {
            unsafe {
                bpf_object__close(obj);
                libbpf_set_print(prev);
            }
            bail!("missing BPF program: {p}");
        }
        found.push(format!("prog:{p}"));
    }
    for m in expected_maps {
        let cname = CString::new(m)?;
        let ptr = unsafe { bpf_object__find_map_by_name(obj, cname.as_ptr()) };
        if ptr.is_null() {
            unsafe {
                bpf_object__close(obj);
                libbpf_set_print(prev);
            }
            bail!("missing BPF map: {m}");
        }
        found.push(format!("map:{m}"));
    }

    unsafe {
        bpf_object__close(obj);
        libbpf_set_print(prev);
    }
    Ok(found)
}

/// Manages lifecycle of all bettermon eBPF probes (XDP, TC ingress, `tp_btf/*`).
/// Automatically detaches every probe cleanly on `Drop`.
pub struct EbpfEngine {
    obj: *mut BpfObject,
    links: Vec<*mut BpfLink>,
    xdp_prog_fd: i32,
    tc_prog_fd: i32,
    config_map_fd: i32,
    xdp_map_fd: i32,
    tc_map_fd: i32,
    kernel_map_fd: i32,
    drop_map_fd: i32,
    num_cpus: usize,
    pub tracepoints_attached: bool,
    pub repair_checksum: bool,
    pub attached_ifaces: HashMap<u32, IfaceAttachState>,
    pub resolver: DropReasonResolver,
    pub load_warning: Option<String>,
    prev_print: LibbpfPrintFn,
}

unsafe impl Send for EbpfEngine {}

fn bump_memlock_limit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
}

fn extract_verifier_summary(log_buf: &[u8]) -> Option<String> {
    let nul = log_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(log_buf.len());
    if nul == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&log_buf[..nul]);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(3);
    let mut summary = lines[start..].join(" | ");
    if summary.len() > 240 {
        let cut = summary.floor_char_boundary(237);
        summary.truncate(cut);
        summary.push_str("...");
    }
    Some(summary)
}

fn try_open_and_load(
    disable_progs: &[&str],
) -> std::result::Result<*mut BpfObject, (i32, Option<String>)> {
    let mut log_buf = vec![0u8; 256 * 1024];
    let opts = BpfObjectOpenOpts::with_log_buf(&mut log_buf);

    let obj = unsafe {
        bpf_object__open_mem(
            BPF_OBJ_BYTES.as_ptr().cast(),
            BPF_OBJ_BYTES.len(),
            (&opts as *const BpfObjectOpenOpts).cast(),
        )
    };
    let open_err = libbpf_get_error_raw(obj.cast());
    if obj.is_null() || open_err != 0 {
        return Err((open_err, Some(format!("bpf_object__open_mem failed ({open_err})"))));
    }

    for &name in disable_progs {
        if let Ok(cname) = CString::new(name) {
            let p = unsafe { bpf_object__find_program_by_name(obj, cname.as_ptr()) };
            if !p.is_null() {
                unsafe {
                    let _ = bpf_program__set_autoload(p, false);
                }
            }
        }
    }

    let load_rc = unsafe { bpf_object__load(obj) };
    if load_rc != 0 {
        let summary = extract_verifier_summary(&log_buf);
        unsafe {
            bpf_object__close(obj);
        }
        return Err((load_rc, summary));
    }
    Ok(obj)
}

impl EbpfEngine {
    pub fn start(ifaces: &[(u32, String)], repair_checksum: bool) -> Result<Self> {
        bump_memlock_limit();
        let prev_print = unsafe { libbpf_set_print(Some(silent_libbpf_print)) };
        let is_root = unsafe { libc::geteuid() == 0 };

        let (obj, disabled_progs, load_warning) = match try_open_and_load(&[]) {
            Ok(obj) => (obj, &[][..], None),
            Err((primary_rc, primary_log)) => {
                // Retry progressively with smaller subsets so one rejected probe does not
                // disable the entire eBPF engine on stricter or older kernels.
                let fallbacks: &[(&[&str], &str)] = &[
                    (
                        &["btmon_tc_ingress"],
                        "TC ingress probe disabled (fallback: XDP + tracepoints active)",
                    ),
                    (
                        &[
                            "btmon_tc_ingress",
                            "btmon_netif_rx",
                            "btmon_net_xmit",
                            "btmon_kfree_skb",
                        ],
                        "TC & tp_btf probes disabled (fallback: XDP only)",
                    ),
                ];

                let mut recovered = None;
                for &(disabled, msg) in fallbacks {
                    if let Ok(obj) = try_open_and_load(disabled) {
                        let warn = if let Some(ref detail) = primary_log {
                            format!("{msg} — {detail}")
                        } else {
                            msg.to_string()
                        };
                        recovered = Some((obj, disabled, Some(warn)));
                        break;
                    }
                }

                match recovered {
                    Some(res) => res,
                    None => {
                        unsafe { libbpf_set_print(prev_print) };
                        let os_err = std::io::Error::from_raw_os_error(-primary_rc);
                        if !is_root {
                            bail!("Failed to load eBPF programs (run with sudo / CAP_BPF): {os_err}");
                        }
                        if let Some(detail) = primary_log {
                            bail!("eBPF verifier/kernel rejected load ({os_err}): {detail}");
                        }
                        bail!(
                            "Failed to load eBPF as root ({os_err}) — check CAP_BPF, AppArmor/SELinux, container --privileged, or kernel lockdown"
                        );
                    }
                }
            }
        };

        let is_disabled = |name: &str| disabled_progs.contains(&name);

        let num_cpus_raw = unsafe { libbpf_num_possible_cpus() };
        let num_cpus = if num_cpus_raw > 0 {
            num_cpus_raw as usize
        } else {
            1
        };

        let find_prog_fd = |name: &str| -> Result<Option<(*mut BpfProgram, i32)>> {
            if is_disabled(name) {
                return Ok(None);
            }
            let c = CString::new(name)?;
            let p = unsafe { bpf_object__find_program_by_name(obj, c.as_ptr()) };
            if p.is_null() {
                bail!("BPF program not found: {name}");
            }
            let fd = unsafe { bpf_program__fd(p) };
            if fd < 0 {
                bail!("Invalid fd for BPF program: {name}");
            }
            Ok(Some((p, fd)))
        };

        let find_map_fd = |name: &str| -> Result<i32> {
            let c = CString::new(name)?;
            let m = unsafe { bpf_object__find_map_by_name(obj, c.as_ptr()) };
            if m.is_null() {
                bail!("BPF map not found: {name}");
            }
            let fd = unsafe { bpf_map__fd(m) };
            if fd < 0 {
                bail!("Invalid fd for BPF map: {name}");
            }
            Ok(fd)
        };

        let init_res = (|| -> Result<Self> {
            let xdp_prog_fd = find_prog_fd("btmon_xdp")?
                .map(|(_, fd)| fd)
                .unwrap_or(-1);
            let tc_prog_fd = find_prog_fd("btmon_tc_ingress")?
                .map(|(_, fd)| fd)
                .unwrap_or(-1);
            let tp_rx = find_prog_fd("btmon_netif_rx")?.map(|(p, _)| p);
            let tp_xmit = find_prog_fd("btmon_net_xmit")?.map(|(p, _)| p);
            let tp_drop = find_prog_fd("btmon_kfree_skb")?.map(|(p, _)| p);

            let config_map_fd = find_map_fd("config_map")?;
            let xdp_map_fd = find_map_fd("xdp_stats_map")?;
            let tc_map_fd = find_map_fd("tc_stats_map")?;
            let kernel_map_fd = find_map_fd("kernel_stats_map")?;
            let drop_map_fd = find_map_fd("drop_stats_map")?;

            let mut links = Vec::new();
            for (tp_opt, label) in [
                (tp_rx, "netif_receive_skb"),
                (tp_xmit, "net_dev_xmit"),
                (tp_drop, "kfree_skb"),
            ] {
                let Some(tp_prog) = tp_opt else {
                    continue;
                };
                let link = unsafe { bpf_program__attach(tp_prog) };
                if !link.is_null() && libbpf_get_error_raw(link.cast()) == 0 {
                    links.push(link);
                } else {
                    // Continue with remaining probes if a specific tracepoint fails.
                    let _ = label;
                }
            }

            let tracepoints_attached = !links.is_empty();
            let mut engine = Self {
                obj,
                links,
                xdp_prog_fd,
                tc_prog_fd,
                config_map_fd,
                xdp_map_fd,
                tc_map_fd,
                kernel_map_fd,
                drop_map_fd,
                num_cpus,
                tracepoints_attached,
                repair_checksum,
                attached_ifaces: HashMap::new(),
                resolver: DropReasonResolver::load(),
                load_warning,
                prev_print,
            };
            engine.set_repair_checksum(repair_checksum)?;
            engine.sync_interfaces(ifaces);
            Ok(engine)
        })();

        if init_res.is_err() {
            unsafe {
                bpf_object__close(obj);
                libbpf_set_print(prev_print);
            }
        }
        init_res
    }

    pub fn set_repair_checksum(&mut self, enabled: bool) -> Result<()> {
        let key: u32 = 0;
        let cfg = BtmonConfig {
            repair_checksum: u32::from(enabled),
            verify_l4_checksum: 1,
        };
        let rc = unsafe {
            bpf_map_update_elem(
                self.config_map_fd,
                (&key as *const u32).cast(),
                (&cfg as *const BtmonConfig).cast(),
                BPF_ANY,
            )
        };
        if rc != 0 {
            bail!(
                "Failed to update eBPF config_map: {}",
                std::io::Error::from_raw_os_error(-rc)
            );
        }
        self.repair_checksum = enabled;
        Ok(())
    }

    /// Dynamically attaches XDP + TC ingress to any newly discovered interfaces.
    pub fn sync_interfaces(&mut self, ifaces: &[(u32, String)]) {
        let live_set: HashSet<u32> = ifaces.iter().map(|(idx, _)| *idx).collect();
        self.attached_ifaces.retain(|idx, _| live_set.contains(idx));

        for &(ifindex, _) in ifaces {
            if self.attached_ifaces.contains_key(&ifindex) {
                continue;
            }
            let (xdp_attached, xdp_mode, xdp_flags) = self.attach_xdp(ifindex as i32);
            let (tc_attached, tc_handle, tc_priority) = self.attach_tc_ingress(ifindex as i32);
            self.attached_ifaces.insert(
                ifindex,
                IfaceAttachState {
                    xdp_attached,
                    xdp_mode,
                    xdp_flags,
                    tc_attached,
                    tc_handle,
                    tc_priority,
                },
            );
        }
    }

    fn attach_xdp(&self, ifindex: i32) -> (bool, String, u32) {
        if self.xdp_prog_fd < 0 {
            return (false, "OFF".to_string(), 0);
        }
        // Try native driver mode first for minimal overhead, then fall back to generic SKB mode.
        let rc_drv = unsafe {
            bpf_xdp_attach(
                ifindex,
                self.xdp_prog_fd,
                XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST,
                ptr::null(),
            )
        };
        if rc_drv == 0 {
            return (
                true,
                "DRV".to_string(),
                XDP_FLAGS_DRV_MODE,
            );
        }

        let rc_skb = unsafe {
            bpf_xdp_attach(
                ifindex,
                self.xdp_prog_fd,
                XDP_FLAGS_SKB_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST,
                ptr::null(),
            )
        };
        if rc_skb == 0 {
            return (
                true,
                "SKB".to_string(),
                XDP_FLAGS_SKB_MODE,
            );
        }

        (false, "OFF".to_string(), 0)
    }

    fn attach_tc_ingress(&self, ifindex: i32) -> (bool, u32, u32) {
        if self.tc_prog_fd < 0 {
            return (false, 0, 0);
        }
        let mut hook = BpfTcHook::ingress(ifindex);
        let create_rc = unsafe { bpf_tc_hook_create(&mut hook) };
        // Ignore -EEXIST when clsact qdisc already exists on the interface.
        if create_rc != 0 && create_rc != -libc::EEXIST {
            return (false, 0, 0);
        }

        let mut opts = BpfTcOpts::new(self.tc_prog_fd, 0x424d, 1);
        let attach_rc = unsafe { bpf_tc_attach(&hook, &mut opts) };
        if attach_rc == 0 {
            (true, opts.handle, opts.priority)
        } else {
            (false, 0, 0)
        }
    }

    pub fn read_snapshot(&self) -> EbpfRawData {
        EbpfRawData {
            xdp: read_percpu_hash::<u32, BtmonXdpStats>(
                self.xdp_map_fd,
                self.num_cpus,
                |acc, v| acc.add_assign(v),
            ),
            tc: read_percpu_hash::<u32, BtmonTcStats>(
                self.tc_map_fd,
                self.num_cpus,
                |acc, v| acc.add_assign(v),
            ),
            kernel: read_percpu_hash::<u32, BtmonKernelStats>(
                self.kernel_map_fd,
                self.num_cpus,
                |acc, v| acc.add_assign(v),
            ),
            drops: read_percpu_hash::<BtmonDropKey, BtmonDropVal>(
                self.drop_map_fd,
                self.num_cpus,
                |acc, v| acc.add_assign(v),
            ),
        }
    }
}

impl Drop for EbpfEngine {
    fn drop(&mut self) {
        for (&ifindex, state) in &self.attached_ifaces {
            if state.xdp_attached {
                unsafe {
                    bpf_xdp_detach(ifindex as i32, state.xdp_flags, ptr::null());
                }
            }
            if state.tc_attached {
                let hook = BpfTcHook::ingress(ifindex as i32);
                let mut opts = BpfTcOpts::new(0, state.tc_handle, state.tc_priority);
                opts.prog_fd = 0;
                unsafe {
                    bpf_tc_detach(&hook, &mut opts);
                }
            }
        }
        for link in self.links.drain(..) {
            if !link.is_null() {
                unsafe {
                    bpf_link__destroy(link);
                }
            }
        }
        if !self.obj.is_null() {
            unsafe {
                bpf_object__close(self.obj);
            }
            self.obj = ptr::null_mut();
        }
        unsafe {
            libbpf_set_print(self.prev_print);
        }
    }
}

fn read_percpu_hash<K, V>(fd: i32, num_cpus: usize, add: fn(&mut V, &V)) -> HashMap<K, V>
where
    K: Copy + Default + Eq + std::hash::Hash,
    V: Copy + Default,
{
    let mut out = HashMap::new();
    let mut cur_key: Option<K> = None;
    let mut next_key = K::default();
    let mut per_cpu = vec![V::default(); num_cpus.max(1)];

    // Guard against pathological loops if keys mutate rapidly during iteration.
    for _ in 0..8192 {
        let key_ptr = match &cur_key {
            Some(k) => (k as *const K).cast(),
            None => ptr::null(),
        };
        let rc = unsafe { bpf_map_get_next_key(fd, key_ptr, (&mut next_key as *mut K).cast()) };
        if rc != 0 {
            break;
        }
        let lookup_rc = unsafe {
            bpf_map_lookup_elem(
                fd,
                (&next_key as *const K).cast(),
                per_cpu.as_mut_ptr().cast(),
            )
        };
        if lookup_rc == 0 {
            let mut sum = V::default();
            for cpu_val in &per_cpu {
                add(&mut sum, cpu_val);
            }
            out.insert(next_key, sum);
        }
        cur_key = Some(next_key);
    }
    out
}

/// Utility helper returning current process name for diagnostics (used in tests).
#[allow(dead_code)]
pub fn bpf_prog_object_size() -> usize {
    BPF_OBJ_BYTES.len()
}

#[allow(dead_code)]
fn _keep_cstr_used(_p: *const libc::c_char) -> String {
    if _p.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(_p) }.to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_bpf_object_validates_with_libbpf() {
        let found = validate_embedded_bpf_object().expect("embedded BPF ELF should open cleanly");
        assert!(found.contains(&"prog:btmon_xdp".to_string()));
        assert!(found.contains(&"prog:btmon_tc_ingress".to_string()));
        assert!(found.contains(&"prog:btmon_netif_rx".to_string()));
        assert!(found.contains(&"prog:btmon_net_xmit".to_string()));
        assert!(found.contains(&"prog:btmon_kfree_skb".to_string()));
        assert!(found.contains(&"map:config_map".to_string()));
        assert!(found.contains(&"map:xdp_stats_map".to_string()));
        assert!(found.contains(&"map:tc_stats_map".to_string()));
        assert!(found.contains(&"map:kernel_stats_map".to_string()));
        assert!(found.contains(&"map:drop_stats_map".to_string()));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn bpf_object_open_opts_abi_matches_libbpf() {
        assert_eq!(std::mem::size_of::<BpfObjectOpenOpts>(), 80);
    }

    #[test]
    fn extracts_tail_lines_from_verifier_log() {
        let raw = b"0: (b7) r1 = 0\n\ninvalid access to stack\nprocessed 12 insns\0ignored";
        assert_eq!(
            extract_verifier_summary(raw),
            Some("0: (b7) r1 = 0 | invalid access to stack | processed 12 insns".to_string())
        );
        assert_eq!(extract_verifier_summary(b"\0"), None);
    }
}
