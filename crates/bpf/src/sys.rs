//! Thin wrappers around the `bpf` system call.

use aya_obj::generated::{bpf_attr, bpf_map_info};
use std::ffi::CString;
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

const MAP_CREATE: libc::c_long = 0;
const MAP_UPDATE_ELEM: libc::c_long = 2;
const MAP_DELETE_ELEM: libc::c_long = 3;
const PROG_LOAD: libc::c_long = 5;
const OBJ_PIN: libc::c_long = 6;
const OBJ_GET: libc::c_long = 7;
const PROG_ATTACH: libc::c_long = 8;
const PROG_DETACH: libc::c_long = 9;
const PROG_TEST_RUN: libc::c_long = 10;
const OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BTF_LOAD: libc::c_long = 18;
const MAP_FREEZE: libc::c_long = 22;
const LINK_CREATE: libc::c_long = 28;

pub const MAP_TYPE_STRUCT_OPS: u32 = 26;
pub const PROG_TYPE_SCHED_CLS: u32 = 3;
pub const PROG_TYPE_CGROUP_SOCK: u32 = 9;
pub const PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const PROG_TYPE_CGROUP_SOCKOPT: u32 = 25;
pub const PROG_TYPE_STRUCT_OPS: u32 = 27;
pub const ATTACH_CGROUP_SOCK_CREATE: u32 = 2;
pub const ATTACH_CGROUP_CONNECT4: u32 = 10;
pub const ATTACH_CGROUP_CONNECT6: u32 = 11;
pub const ATTACH_CGROUP_SENDMSG4: u32 = 14;
pub const ATTACH_CGROUP_SENDMSG6: u32 = 15;
pub const ATTACH_CGROUP_SETSOCKOPT: u32 = 22;
const ATTACH_STRUCT_OPS: u32 = 44;
/// The struct_ops map is registered by a link instead of by its update (Linux 6.4).
pub const MAP_FLAG_LINK: u32 = 1 << 13;
const FLAG_ALLOW_MULTI: u32 = 2;

fn zeroed() -> bpf_attr {
    // SAFETY: bpf_attr is a union of plain integers.
    unsafe { std::mem::zeroed() }
}

fn call(command: libc::c_long, attr: &mut bpf_attr) -> Result<i32> {
    // SAFETY: attr is valid for its full size. The callers keep every buffer it points to alive.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_mut(attr),
            size_of::<bpf_attr>(),
        )
    };
    if result < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(result as i32)
    }
}

fn call_fd(command: libc::c_long, attr: &mut bpf_attr) -> Result<OwnedFd> {
    let fd = call(command, attr)?;
    // SAFETY: these commands return a new descriptor, which nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn raw(fd: &impl AsRawFd) -> u32 {
    fd.as_raw_fd() as u32
}

fn address<T>(data: &[T]) -> u64 {
    if data.is_empty() {
        0
    } else {
        data.as_ptr() as u64
    }
}

/// Kernel object names hold 15 characters.
fn object_name(name: &str) -> [libc::c_char; 16] {
    let mut out = [0; 16];
    for (slot, byte) in out.iter_mut().zip(name.bytes().take(15)) {
        *slot = byte as libc::c_char;
    }
    out
}

fn path(path: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    Ok(CString::new(path.as_os_str().as_bytes())?)
}

fn log_text(log: &[u8]) -> String {
    let end = log.iter().position(|b| *b == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]);
    let lines: Vec<_> = text.lines().collect();
    lines[lines.len().saturating_sub(12)..].join("\n")
}

/// Loads with `load(log)`. Runs it once more with a log buffer to explain a failure.
fn with_log(mut load: impl FnMut(&mut [u8]) -> Result<OwnedFd>) -> anyhow::Result<OwnedFd> {
    load(&mut []).or_else(|error| {
        // Permission errors have nothing to do with the program.
        if error.raw_os_error() == Some(libc::EPERM) {
            return Err(error.into());
        }
        let mut log = vec![0; 4 << 20];
        load(&mut log).map_err(|_| {
            let text = log_text(&log);
            let error = anyhow::Error::from(error);
            if text.is_empty() {
                error
            } else {
                error.context(text)
            }
        })
    })
}

pub fn load_btf(data: &[u8]) -> anyhow::Result<OwnedFd> {
    with_log(|log| {
        let mut attr = zeroed();
        // SAFETY: every union field is plain data.
        let a = unsafe { &mut attr.__bindgen_anon_7 };
        a.btf = address(data);
        a.btf_size = data.len() as u32;
        a.btf_log_buf = address(log);
        a.btf_log_size = log.len() as u32;
        a.btf_log_level = u32::from(!log.is_empty());
        call_fd(BTF_LOAD, &mut attr)
    })
}

#[derive(Clone, Copy, Default)]
pub struct MapSpec<'a> {
    pub name: &'a str,
    pub kind: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub key_type: u32,
    pub value_type: u32,
    pub kernel_value_type: u32,
}

pub fn create_map(spec: &MapSpec<'_>, btf: Option<&OwnedFd>) -> Result<OwnedFd> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.__bindgen_anon_1 };
    a.map_type = spec.kind;
    a.key_size = spec.key_size;
    a.value_size = spec.value_size;
    a.max_entries = spec.max_entries;
    a.map_flags = spec.flags;
    a.map_name = object_name(spec.name);
    if let Some(btf) = btf {
        a.btf_fd = raw(btf);
        a.btf_key_type_id = spec.key_type;
        a.btf_value_type_id = spec.value_type;
        a.btf_vmlinux_value_type_id = spec.kernel_value_type;
    }
    call_fd(MAP_CREATE, &mut attr)
}

/// Whether an existing map has the layout of `spec`.
pub fn map_matches(map: &OwnedFd, spec: &MapSpec<'_>) -> Result<bool> {
    // SAFETY: bpf_map_info is plain data.
    let mut info: bpf_map_info = unsafe { std::mem::zeroed() };
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.info };
    a.bpf_fd = raw(map);
    a.info = std::ptr::from_mut(&mut info) as u64;
    a.info_len = size_of::<bpf_map_info>() as u32;
    call(OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok((
        info.type_,
        info.key_size,
        info.value_size,
        info.max_entries,
        info.map_flags,
    ) == (
        spec.kind,
        spec.key_size,
        spec.value_size,
        spec.max_entries,
        spec.flags,
    ))
}

/// Writes the only element of an array or struct_ops map.
pub fn set_map_value(map: &OwnedFd, value: &[u8]) -> Result<()> {
    let key = [0_u32];
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.__bindgen_anon_2 };
    a.map_fd = raw(map);
    a.key = address(&key);
    a.__bindgen_anon_1.value = address(value);
    call(MAP_UPDATE_ELEM, &mut attr).map(drop)
}

/// Unregisters a struct_ops map that has no link.
pub fn clear_map_value(map: &OwnedFd) -> Result<()> {
    let key = [0_u32];
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.__bindgen_anon_2 };
    a.map_fd = raw(map);
    a.key = address(&key);
    call(MAP_DELETE_ELEM, &mut attr).map(drop)
}

pub fn freeze_map(map: &OwnedFd) -> Result<()> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    unsafe { &mut attr.__bindgen_anon_2 }.map_fd = raw(map);
    call(MAP_FREEZE, &mut attr).map(drop)
}

pub struct ProgramSpec<'a> {
    pub function: &'a aya_obj::Function,
    pub license: &'a std::ffi::CStr,
    pub kind: u32,
    pub attach_type: u32,
    pub attach_type_id: u32,
}

pub fn load_program(spec: &ProgramSpec<'_>, btf: &OwnedFd) -> anyhow::Result<OwnedFd> {
    let function = spec.function;
    let functions = function.func_info.func_info_bytes();
    let lines = function.line_info.line_info_bytes();
    with_log(|log| {
        let mut attr = zeroed();
        // SAFETY: every union field is plain data.
        let a = unsafe { &mut attr.__bindgen_anon_3 };
        a.prog_type = spec.kind;
        a.insns = address(&function.instructions);
        a.insn_cnt = function.instructions.len() as u32;
        a.license = spec.license.as_ptr() as u64;
        a.log_buf = address(log);
        a.log_size = log.len() as u32;
        a.log_level = u32::from(!log.is_empty());
        a.prog_name = object_name(&function.name);
        a.expected_attach_type = spec.attach_type;
        a.prog_btf_fd = raw(btf);
        a.func_info = address(&functions);
        a.func_info_cnt = function.func_info.len() as u32;
        a.func_info_rec_size = function.func_info_rec_size as u32;
        a.line_info = address(&lines);
        a.line_info_cnt = function.line_info.len() as u32;
        a.line_info_rec_size = function.line_info_rec_size as u32;
        a.attach_btf_id = spec.attach_type_id;
        call_fd(PROG_LOAD, &mut attr)
    })
}

pub fn link_struct_ops(map: &OwnedFd) -> Result<OwnedFd> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.link_create };
    a.__bindgen_anon_1.map_fd = raw(map);
    a.attach_type = ATTACH_STRUCT_OPS;
    call_fd(LINK_CREATE, &mut attr)
}

/// Attaches to a cgroup, beside the programs of others, until the returned link is closed.
pub fn link_cgroup(cgroup: &impl AsRawFd, program: &OwnedFd, attach_type: u32) -> Result<OwnedFd> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.link_create };
    a.__bindgen_anon_1.prog_fd = raw(program);
    a.__bindgen_anon_2.target_fd = raw(cgroup);
    a.attach_type = attach_type;
    call_fd(LINK_CREATE, &mut attr)
}

/// Runs a program once on a packet, which it can change.
pub fn test_run(program: &OwnedFd, packet: &mut [u8]) -> Result<()> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.test };
    a.prog_fd = raw(program);
    a.data_in = packet.as_ptr() as u64;
    a.data_size_in = packet.len() as u32;
    a.data_out = packet.as_mut_ptr() as u64;
    a.data_size_out = packet.len() as u32;
    call(PROG_TEST_RUN, &mut attr).map(drop)
}

fn cgroup_program(
    command: libc::c_long,
    cgroup: &impl AsRawFd,
    program: &OwnedFd,
    flags: u32,
) -> Result<()> {
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.__bindgen_anon_5 };
    a.__bindgen_anon_1.target_fd = raw(cgroup);
    a.attach_bpf_fd = raw(program);
    a.attach_type = ATTACH_CGROUP_SETSOCKOPT;
    a.attach_flags = flags;
    call(command, &mut attr).map(drop)
}

pub fn attach_hook(cgroup: &impl AsRawFd, program: &OwnedFd) -> Result<()> {
    cgroup_program(PROG_ATTACH, cgroup, program, FLAG_ALLOW_MULTI)
}

pub fn detach_hook(cgroup: &impl AsRawFd, program: &OwnedFd) -> Result<()> {
    cgroup_program(PROG_DETACH, cgroup, program, 0)
}

pub fn pin(object: &OwnedFd, target: &Path) -> Result<()> {
    let target = path(target)?;
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    let a = unsafe { &mut attr.__bindgen_anon_4 };
    a.pathname = target.as_ptr() as u64;
    a.bpf_fd = raw(object);
    call(OBJ_PIN, &mut attr).map(drop)
}

pub fn open_pin(source: &Path) -> Result<OwnedFd> {
    let source = path(source)?;
    let mut attr = zeroed();
    // SAFETY: every union field is plain data.
    unsafe { &mut attr.__bindgen_anon_4 }.pathname = source.as_ptr() as u64;
    call_fd(OBJ_GET, &mut attr)
}
