//! The application depends on these capabilities, not on /proc or gsettings.
use anyhow::Result;
#[cfg(any(target_os = "linux", target_os = "android"))]
use calibox_linux::SocketOwner;
#[cfg(target_os = "macos")]
use calibox_macos::SocketOwner;
#[cfg(windows)]
use calibox_windows::SocketOwner;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub struct SocketOwner {
    pub uid: u32,
    pub name: Option<String>,
    pub path: Option<std::path::PathBuf>,
    pub gid: Option<u32>,
    pub mark: Option<u32>,
}
use std::net::SocketAddr;

#[cfg(unix)]
pub fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
    })
}

/// Pure-Rust systemd `sd_notify` client over `$NOTIFY_SOCKET` (supports filesystem & Linux abstract sockets).
pub fn sd_notify(state: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::UnixDatagram;
        use std::sync::OnceLock;

        static SOCKET_ADDR: OnceLock<Option<Vec<u8>>> = OnceLock::new();
        let Some(raw) = SOCKET_ADDR
            .get_or_init(|| {
                std::env::var_os("NOTIFY_SOCKET")
                    .map(|v| v.as_bytes().to_vec())
                    .filter(|b| !b.is_empty() && matches!(b[0], b'/' | b'@'))
            })
            .as_deref()
        else {
            return;
        };
        let Ok(sock) = UnixDatagram::unbound() else {
            return;
        };
        if raw[0] == b'@' {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                #[cfg(target_os = "android")]
                use std::os::android::net::SocketAddrExt;
                #[cfg(target_os = "linux")]
                use std::os::linux::net::SocketAddrExt;
                if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(&raw[1..]) {
                    let _ = sock.send_to_addr(state.as_bytes(), &addr);
                }
            }
        } else {
            let path = std::ffi::OsStr::from_bytes(raw);
            let _ = sock.send_to(state.as_bytes(), path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = state;
    }
}

pub fn notify_ready() {
    #[cfg(windows)]
    calibox_windows::service::notify_ready();
    sd_notify("READY=1\nSTATUS=Running\n");
}

pub fn notify_reloading() {
    #[cfg(windows)]
    calibox_windows::service::notify_reloading();
    #[cfg(unix)]
    {
        // Include MONOTONIC_USEC for full systemd Type=notify / Type=notify-reload compatibility.
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid mutable timespec pointer for CLOCK_MONOTONIC.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let usec = (ts.tv_sec as u128) * 1_000_000 + (ts.tv_nsec as u128) / 1_000;
            sd_notify(&format!(
                "RELOADING=1\nMONOTONIC_USEC={usec}\nSTATUS=Reloading configuration\n"
            ));
            return;
        }
    }
    sd_notify("RELOADING=1\nSTATUS=Reloading configuration\n");
}

pub fn notify_stopping() {
    #[cfg(windows)]
    calibox_windows::service::notify_stopping();
    sd_notify("STOPPING=1\nSTATUS=Shutting down\n");
}

/// What to find out besides the socket itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inspect {
    Nothing,
    /// Known without the process if eBPF recorded it.
    Gid,
    Process,
}

/// Whether sockets belong to a user and can carry a mark. Otherwise `UID`, `GID` and `FWMARK` rules
/// never match, and nothing is searched for them.
pub const SOCKETS_HAVE_IDS: bool = !cfg!(windows);

/// Handle keeping the desktop system proxy active until dropped.
pub trait SystemProxy: Send {
    fn refresh_handle(&self) -> Option<std::sync::Arc<dyn Fn() + Send + Sync>> {
        None
    }
}

#[cfg(target_os = "linux")]
impl SystemProxy for calibox_linux::Guard {}

#[cfg(windows)]
impl SystemProxy for calibox_windows::Guard {}

#[cfg(target_os = "macos")]
struct MacosSystemProxy(std::sync::Arc<calibox_macos::Guard>);

#[cfg(target_os = "macos")]
impl SystemProxy for MacosSystemProxy {
    fn refresh_handle(&self) -> Option<std::sync::Arc<dyn Fn() + Send + Sync>> {
        let guard = self.0.clone();
        Some(std::sync::Arc::new(move || guard.refresh()))
    }
}

#[cfg(target_os = "macos")]
impl Drop for MacosSystemProxy {
    fn drop(&mut self) {
        self.0.restore_and_close();
    }
}

pub trait Platform: Send + Sync {
    fn system_hosts(&self) -> Result<String>;
    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner>;
    /// The same if it is known within microseconds, so that no other thread has to do it.
    fn owner_quick(
        &self,
        _source: SocketAddr,
        _target: Option<SocketAddr>,
        _network: &str,
        _inspect: Inspect,
    ) -> Option<SocketOwner> {
        None
    }
    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn SystemProxy>>;
}
#[cfg(windows)]
pub fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let scm_stop = std::sync::Arc::new(tokio::sync::Notify::new());
    let stop_for_cb = scm_stop.clone();
    let reload_notify = windows_reload_notify();
    calibox_windows::service::set_control_callbacks(
        std::sync::Arc::new(move || stop_for_cb.notify_one()),
        std::sync::Arc::new(move || reload_notify.notify_one()),
    );
    let mut c = ctrl_c()?;
    let mut brk = ctrl_break()?;
    let mut close = ctrl_close()?;
    let mut logoff = ctrl_logoff()?;
    let mut shutdown = ctrl_shutdown()?;
    Ok(async move {
        tokio::select! {
            _ = scm_stop.notified() => {},
            _ = c.recv() => {},
            _ = brk.recv() => {},
            _ = close.recv() => {},
            _ = logoff.recv() => {},
            _ = shutdown.recv() => {},
        }
    })
}

#[cfg(windows)]
pub(crate) fn windows_reload_notify() -> std::sync::Arc<tokio::sync::Notify> {
    static RELOAD: std::sync::OnceLock<std::sync::Arc<tokio::sync::Notify>> =
        std::sync::OnceLock::new();
    RELOAD
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Notify::new()))
        .clone()
}

pub struct Native;
#[cfg(any(target_os = "linux", target_os = "android"))]
impl Platform for Native {
    fn system_hosts(&self) -> Result<String> {
        #[cfg(target_os = "android")]
        let path = "/system/etc/hosts";
        #[cfg(target_os = "linux")]
        let path = "/etc/hosts";
        Ok(std::fs::read_to_string(path)?)
    }
    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner> {
        #[cfg(target_os = "linux")]
        {
            let process = inspect == Inspect::Process;
            let owner = calibox_sock_owner::lookup(source, target, network, process);
            if owner.is_some() {
                return owner;
            }
        }
        calibox_linux::socket_owner(source, target, network, inspect != Inspect::Nothing)
    }
    #[cfg(target_os = "linux")]
    fn owner_quick(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner> {
        let process = inspect == Inspect::Process;
        calibox_sock_owner::lookup(source, target, network, process).or_else(|| {
            calibox_linux::socket_owner_quick(source, target?, network, inspect != Inspect::Nothing)
        })
    }
    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn SystemProxy>> {
        #[cfg(target_os = "linux")]
        return Ok(Box::new(calibox_linux::system_proxy(kind, address)?));
        #[cfg(target_os = "android")]
        {
            let _ = (kind, address);
            anyhow::bail!("system proxy is unavailable in the Android CLI")
        }
    }
}

#[cfg(target_os = "macos")]
impl Platform for Native {
    fn system_hosts(&self) -> Result<String> {
        Ok(std::fs::read_to_string("/etc/hosts")?)
    }

    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner> {
        calibox_macos::socket_owner(source, target, network, inspect != Inspect::Nothing)
    }

    fn owner_quick(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect: Inspect,
    ) -> Option<SocketOwner> {
        calibox_macos::socket_owner_quick(source, target, network, inspect != Inspect::Nothing)
    }

    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn SystemProxy>> {
        Ok(Box::new(MacosSystemProxy(std::sync::Arc::new(
            calibox_macos::system_proxy(kind, address)?,
        ))))
    }
}

#[cfg(windows)]
impl Platform for Native {
    fn system_hosts(&self) -> Result<String> {
        let path = std::path::PathBuf::from(std::env::var("SystemRoot")?)
            .join("System32/drivers/etc/hosts");
        Ok(std::fs::read_to_string(path)?)
    }

    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        _: Inspect,
    ) -> Option<SocketOwner> {
        calibox_windows::socket_owner(source, target, network)
    }

    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn SystemProxy>> {
        Ok(Box::new(calibox_windows::system_proxy(kind, address)?))
    }
}

/// Loads the eBPF congestion controls, or on Android the kernel module of this build, if a node uses
/// them. Without them connections fall back to the kernel's own, so a failure is only a warning.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn load_congestion_controls(
    cfg: &calibox_config::Config,
) -> Option<calibox_transport::privilege::RuntimeWarning> {
    let (scope, node) = cfg
        .inbounds
        .iter()
        .map(|inbound| ("inbound", &inbound.node))
        .chain(cfg.outbounds.iter().map(|node| ("outbound", node)))
        .find(|(_, node)| node.uses_ebpf_congestion())?;
    let error = load(cfg).err()?;
    let message =
        format!("cb_bbr and cb_brutal are not loaded, connections use the kernel's: {error:#}");
    tracing::warn!(code = "tcp_cc.not_loaded", "{message}");
    return Some(calibox_transport::privilege::RuntimeWarning::privilege(
        "tcp_cc.not_loaded",
        "tcp-cc",
        format!("{scope}:{}", node.name),
        [],
        "kernel-default",
        Some("ebpf".to_owned()),
        Some("kernel".to_owned()),
        message,
    ));

    #[cfg(target_os = "linux")]
    fn load(_: &calibox_config::Config) -> Result<()> {
        let status = calibox_tcp_cc::ensure_loaded()?;
        if status != calibox_tcp_cc::Status::Present {
            tracing::info!(?status, "eBPF TCP congestion control loaded");
        }
        Ok(())
    }

    #[cfg(target_os = "android")]
    fn load(cfg: &calibox_config::Config) -> Result<()> {
        use anyhow::Context as _;
        let data_dir = cfg.config.data_dir.as_ref().context("missing data-dir")?;
        let status = calibox_kernel_module::ensure_loaded(data_dir)?;
        if status == calibox_kernel_module::Status::Loaded {
            tracing::info!("TCP congestion control module loaded");
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn load_congestion_controls(
    _: &calibox_config::Config,
) -> Option<calibox_transport::privilege::RuntimeWarning> {
    None
}

/// Stops the driver for `tcp-congestion` when calibox exits, if it was in use.
#[cfg(windows)]
pub(crate) struct CongestionDriver;

#[cfg(windows)]
impl Drop for CongestionDriver {
    fn drop(&mut self) {
        if calibox_transport::net::set_congestion_driver(None)
            && let Err(error) = calibox_windows::tcp_cc_driver::stop()
        {
            tracing::warn!("cannot stop tcp-cc-win.sys: {error}");
        }
    }
}

/// Loads the eBPF process lookup. Without it, lookups search `/proc`.
pub(crate) fn start_process_lookup() {
    #[cfg(target_os = "linux")]
    calibox_sock_owner::start();
}

pub(crate) fn stop_process_lookup() {
    #[cfg(target_os = "linux")]
    calibox_sock_owner::stop();
}
