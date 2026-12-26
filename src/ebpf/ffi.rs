/* Minimal direct FFI bindings to system libbpf.so.1 (no bindgen/bpftool required). */
#![allow(non_camel_case_types, dead_code)]

use libc::{c_char, c_int, c_uint, c_void, size_t};

pub enum BpfObject {}
pub enum BpfProgram {}
pub enum BpfMap {}
pub enum BpfLink {}
pub enum Btf {}

pub const BPF_ANY: u64 = 0;

/* XDP attach flags from linux/if_link.h */
pub const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
pub const XDP_FLAGS_SKB_MODE: u32 = 1 << 1;
pub const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;

/* enum bpf_tc_attach_point from bpf/libbpf.h */
pub const BPF_TC_INGRESS: c_int = 1 << 0;
pub const BPF_TC_EGRESS: c_int = 1 << 1;

/* struct bpf_object_open_opts prefix through kernel_log_level (libbpf 0.7 - 1.7+). */
#[repr(C)]
pub struct BpfObjectOpenOpts {
    pub sz: size_t,
    pub object_name: *const c_char,
    pub relaxed_maps: bool,
    pub pin_root_path: *const c_char,
    pub attach_prog_fd_stub: u32,
    pub kconfig: *const c_char,
    pub btf_custom_path: *const c_char,
    pub kernel_log_buf: *mut c_char,
    pub kernel_log_size: size_t,
    pub kernel_log_level: u32,
    pub _pad: u32,
}

impl BpfObjectOpenOpts {
    pub fn with_log_buf(buf: &mut [u8]) -> Self {
        Self {
            sz: std::mem::size_of::<Self>(),
            object_name: std::ptr::null(),
            relaxed_maps: false,
            pin_root_path: std::ptr::null(),
            attach_prog_fd_stub: 0,
            kconfig: std::ptr::null(),
            btf_custom_path: std::ptr::null(),
            kernel_log_buf: buf.as_mut_ptr().cast(),
            kernel_log_size: buf.len(),
            kernel_log_level: 0,
            _pad: 0,
        }
    }
}

/* struct bpf_tc_hook (from /usr/include/bpf/libbpf.h, libbpf 1.7.0+) */
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfTcHook {
    pub sz: size_t,
    pub ifindex: c_int,
    pub attach_point: c_int,
    pub parent: u32,
    pub handle: u32,
    pub qdisc: *const c_char,
}

impl BpfTcHook {
    pub fn ingress(ifindex: i32) -> Self {
        Self {
            sz: std::mem::size_of::<Self>(),
            ifindex,
            attach_point: BPF_TC_INGRESS,
            parent: 0,
            handle: 0,
            qdisc: std::ptr::null(),
        }
    }
}

/* struct bpf_tc_opts (from /usr/include/bpf/libbpf.h) */
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfTcOpts {
    pub sz: size_t,
    pub prog_fd: c_int,
    pub flags: u32,
    pub prog_id: u32,
    pub handle: u32,
    pub priority: u32,
    pub _pad: u32,
}

impl BpfTcOpts {
    pub fn new(prog_fd: c_int, handle: u32, priority: u32) -> Self {
        Self {
            sz: std::mem::size_of::<Self>(),
            prog_fd,
            flags: 0,
            prog_id: 0,
            handle,
            priority,
            _pad: 0,
        }
    }
}

/* BTF raw type definitions from linux/btf.h */
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BtfType {
    pub name_off: u32,
    pub info: u32,
    pub size_or_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BtfEnum {
    pub name_off: u32,
    pub val: i32,
}

pub const BTF_KIND_ENUM: u32 = 6;
pub const BTF_KIND_ENUM64: u32 = 19;

pub type LibbpfPrintFn =
    Option<unsafe extern "C" fn(level: c_int, format: *const c_char, args: *mut c_void) -> c_int>;

extern "C" {
    pub fn bpf_object__open_mem(
        obj_buf: *const c_void,
        obj_buf_sz: size_t,
        opts: *const c_void,
    ) -> *mut BpfObject;
    pub fn bpf_object__load(obj: *mut BpfObject) -> c_int;
    pub fn bpf_object__close(obj: *mut BpfObject);
    pub fn bpf_object__find_program_by_name(
        obj: *const BpfObject,
        name: *const c_char,
    ) -> *mut BpfProgram;
    pub fn bpf_object__find_map_by_name(obj: *const BpfObject, name: *const c_char) -> *mut BpfMap;

    pub fn bpf_program__fd(prog: *const BpfProgram) -> c_int;
    pub fn bpf_program__set_autoload(prog: *mut BpfProgram, autoload: bool) -> c_int;
    pub fn bpf_program__attach(prog: *const BpfProgram) -> *mut BpfLink;
    pub fn bpf_link__destroy(link: *mut BpfLink) -> c_int;

    pub fn bpf_xdp_attach(
        ifindex: c_int,
        prog_fd: c_int,
        flags: u32,
        opts: *const c_void,
    ) -> c_int;
    pub fn bpf_xdp_detach(ifindex: c_int, flags: u32, opts: *const c_void) -> c_int;

    pub fn bpf_tc_hook_create(hook: *mut BpfTcHook) -> c_int;
    pub fn bpf_tc_hook_destroy(hook: *mut BpfTcHook) -> c_int;
    pub fn bpf_tc_attach(hook: *const BpfTcHook, opts: *mut BpfTcOpts) -> c_int;
    pub fn bpf_tc_detach(hook: *const BpfTcHook, opts: *mut BpfTcOpts) -> c_int;

    pub fn bpf_map__fd(map: *const BpfMap) -> c_int;
    pub fn bpf_map_lookup_elem(fd: c_int, key: *const c_void, value: *mut c_void) -> c_int;
    pub fn bpf_map_update_elem(
        fd: c_int,
        key: *const c_void,
        value: *const c_void,
        flags: u64,
    ) -> c_int;
    pub fn bpf_map_get_next_key(fd: c_int, key: *const c_void, next_key: *mut c_void) -> c_int;

    pub fn btf__parse(path: *const c_char, log_buf: *mut c_void) -> *mut Btf;
    pub fn btf__free(btf: *mut Btf);
    pub fn btf__find_by_name(btf: *const Btf, type_name: *const c_char) -> c_int;
    pub fn btf__type_by_id(btf: *const Btf, id: c_uint) -> *const BtfType;
    pub fn btf__name_by_offset(btf: *const Btf, offset: u32) -> *const c_char;

    pub fn libbpf_num_possible_cpus() -> c_int;
    pub fn libbpf_set_print(fn_: LibbpfPrintFn) -> LibbpfPrintFn;
}

/// Checks pointer error encoding used by libbpf (`ERR_PTR(-errno)`).
pub fn libbpf_get_error_raw(ptr: *const c_void) -> i32 {
    let val = ptr as isize;
    if (-4095..0).contains(&val) {
        val as i32
    } else {
        0
    }
}
