//! Blocking VpnService entry point. See include/calibox.h for the ownership contract.
use crate::{
    VpnFds,
    platform::{Inspect, Native, Platform},
};
use anyhow::{Result, bail, ensure};
use calibox_config::Config;
use calibox_linux::SocketOwner;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    io,
    net::SocketAddr,
    os::fd::{FromRawFd, OwnedFd},
    path::Path,
    sync::Arc,
};

type ResolveUid = unsafe extern "C" fn(*mut c_void, i32, *const c_char, *const c_char) -> i32;
type ResolvePackage = unsafe extern "C" fn(*mut c_void, u32, *mut u8, usize) -> usize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostV1 {
    context: *mut c_void,
    protect: Option<unsafe extern "C" fn(*mut c_void, i32) -> i32>,
    resolve_uid: Option<ResolveUid>,
    resolve_package: Option<ResolvePackage>,
    release: Option<unsafe extern "C" fn(*mut c_void)>,
}

struct Host(HostV1);
// SAFETY: calibox_run_v1 requires a thread-safe context valid until release.
// The table is copied, immutable and kept alive by each callback's Arc.
unsafe impl Send for Host {}
unsafe impl Sync for Host {}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(release) = self.0.release {
            // SAFETY: the last Host reference has exclusive ownership of the context.
            unsafe { release(self.0.context) };
        }
    }
}

impl Platform for Host {
    fn system_hosts(&self) -> Result<String> {
        Native.system_hosts()
    }
    fn system_proxy(
        &self,
        _: &str,
        _: SocketAddr,
    ) -> Result<Box<dyn crate::platform::SystemProxy>> {
        bail!("VpnService manages routing")
    }
    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner> {
        let inspect_process = inspect != Inspect::Nothing;
        let protocol = match network {
            "tcp" => 6,
            "udp" => 17,
            _ => return None,
        };
        let host_uid = target.and_then(|dst| {
            let source = CString::new(source.to_string()).ok()?;
            let target = CString::new(dst.to_string()).ok()?;
            let lookup = self.0.resolve_uid?;
            // SAFETY: both NUL-terminated endpoint strings live through this call.
            let uid = unsafe { lookup(self.0.context, protocol, source.as_ptr(), target.as_ptr()) };
            u32::try_from(uid).ok()
        });
        if let Some(uid) = host_uid {
            let name = inspect_process
                .then(|| {
                    resolve_package_cb(self.0.resolve_package, self.0.context, uid)
                        .or_else(|| calibox_linux::android_package_for_uid(uid))
                })
                .flatten();
            return Some(SocketOwner {
                uid,
                name,
                path: None,
                gid: None,
                mark: None,
            });
        }
        let mut info = calibox_linux::socket_owner(source, target, network, inspect_process)?;
        if inspect_process && info.name.is_none() {
            info.name = resolve_package_cb(self.0.resolve_package, self.0.context, info.uid)
                .or_else(|| calibox_linux::android_package_for_uid(info.uid));
        }
        Some(info)
    }
}

fn resolve_package_cb(
    cb: Option<ResolvePackage>,
    context: *mut c_void,
    uid: u32,
) -> Option<String> {
    let lookup = cb?;
    let mut buffer = [0u8; 512];
    // SAFETY: buffer is writable and the host respects the supplied capacity.
    let len = unsafe { lookup(context, uid, buffer.as_mut_ptr(), buffer.len()) };
    let name = std::str::from_utf8(buffer.get(..len)?).ok()?;
    (!name.is_empty() && !name.contains('\0')).then(|| name.to_owned())
}

fn duplicate(fd: i32) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC only operates on the descriptor number and checks validity.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl just returned a fresh descriptor owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

fn serve(path: &Path, fds: VpnFds, host: Arc<Host>) -> Result<()> {
    let cfg = Config::load(path)?;
    ensure!(
        cfg.proxy.tun.is_some() && cfg.proxy.system_proxy.is_none(),
        "VpnService needs proxy.tun only"
    );
    let protect = host
        .0
        .protect
        .ok_or_else(|| anyhow::anyhow!("missing protect"))?;
    let owner = host.clone();
    // Drop the runtime (including blocking owner lookups) before unregistering the callback.
    let _guard = calibox_transport::net::install_protection(Arc::new(move |fd| {
        // SAFETY: fd is borrowed for this call, owner retains the callback context.
        if unsafe { protect(owner.0.context, fd) } != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService protect failed",
            ));
        }
        Ok(())
    }))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(crate::run(path, cfg, host, false, Some(fds)))
}

/// # Safety
/// `path` must be a valid C string and `host` a readable HostV1. The caller must
/// uphold the callback, context and descriptor contract in include/calibox.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn calibox_run_v1(
    path: *const c_char,
    tun: i32,
    stop: i32,
    host: *const HostV1,
) -> i32 {
    if host.is_null() {
        return -1;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: the caller guarantees readable arguments. Copy before taking ownership.
        let host = Arc::new(Host(unsafe { *host }));
        if path.is_null() || tun == stop || host.0.protect.is_none() {
            return -1;
        }
        // SAFETY: the non-null path is NUL-terminated by contract.
        let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str() else {
            return -1;
        };
        let (Ok(tun), Ok(stop)) = (duplicate(tun), duplicate(stop)) else {
            return -1;
        };
        match serve(Path::new(path), VpnFds { tun, stop }, host) {
            Ok(()) => 0,
            Err(error) => {
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::AlreadyExists)
                {
                    return -2;
                }
                -3
            }
        }
    })
    .unwrap_or(-4)
}
