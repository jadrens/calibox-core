#![recursion_limit = "256"]

mod accounting;
pub mod add_nodes_cli;
#[cfg(unix)]
mod android_bridge;
mod capture;
mod config_file;
pub mod convert_cli;
mod delay;
mod dialer;
mod engine;
mod fullcone;
pub mod keygen_cli;
mod mem;
mod pipeline;
mod platform;
mod privilege;
mod reload;
mod sniff;
mod stat_history;
mod state;
mod stats;
mod switch;
mod upgrade;
use anyhow::{Context, Result, ensure};
use calibox_config::Config;
use calibox_inbound::Listener;
use platform::Platform;
use std::sync::Arc;
use tokio::task::JoinSet;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod vpn;

pub use mem::{configure_allocator, configure_allocator_with};

/// Apply resolved `perf` parameters to process-wide runtime subsystems (kernel socket
/// buffers/backlog/keepalive/nodelay, and UDP session idle/queue defaults).
/// Does NOT touch glibc `mallopt`; allocator tuning is strictly a one-time pre-Tokio step.
pub fn apply_runtime_perf(perf: &calibox_config::ResolvedPerf) {
    calibox_transport::net::configure_socket_tuning(calibox_transport::net::SocketTuning {
        tcp_nodelay: perf.tcp_nodelay,
        tcp_listen_backlog: perf.tcp_listen_backlog,
        tcp_keepalive_secs: perf.tcp_keepalive_secs,
        tcp_recv_buffer_bytes: perf.tcp_recv_buffer_bytes,
        tcp_send_buffer_bytes: perf.tcp_send_buffer_bytes,
        udp_recv_buffer_bytes: perf.udp_recv_buffer_bytes,
        udp_send_buffer_bytes: perf.udp_send_buffer_bytes,
        udp_recv_buffer_fixed: perf.udp_recv_buffer_fixed,
        udp_send_buffer_fixed: perf.udp_send_buffer_fixed,
    });
    calibox_transport::net::configure_udp_batch(perf.win.udp_segmentation, perf.win.udp_coalescing);
    calibox_transport::timer::allow_precise(perf.win.precise_timer);
    calibox_transport::udp::configure_udp_session_defaults(
        std::time::Duration::from_secs(perf.udp_session_idle_secs),
        perf.udp_channel_capacity,
    );
}

/// Best-effort read of `perf` from `path` before Tokio spawns worker threads, configuring
/// process-wide runtime tuning and returning the resolved `ResolvedPerf` for the Tokio builder.
pub fn startup_perf_for_config(path: &std::path::Path) -> calibox_config::ResolvedPerf {
    if let Ok(cfg) = Config::load_unvalidated(path)
        && cfg.perf.validate().is_ok()
    {
        let perf = cfg.perf.resolve();
        apply_runtime_perf(&perf);
        perf
    } else {
        let perf = calibox_config::PerfConfig::default().resolve();
        apply_runtime_perf(&perf);
        perf
    }
}

/// Best-effort read of `perf` from `path` to configure glibc allocator arenas and trim
/// thresholds before Tokio spawns worker threads. Falls back to default tuning on error.
pub fn configure_allocator_for_config(path: &std::path::Path) {
    let perf = startup_perf_for_config(path);
    mem::configure_allocator_with(perf.linux.allocator_arenas, perf.linux.allocator_trim);
}

pub fn maybe_handle_env_commands() -> Result<bool> {
    #[cfg(unix)]
    {
        android_bridge::maybe_handle_env_commands()
    }
    #[cfg(not(unix))]
    {
        Ok(false)
    }
}

pub async fn run_cli(path: &std::path::Path, check: bool) -> Result<()> {
    run_cli_with(path, check, None, None).await
}

#[derive(Clone, Debug)]
pub struct ExecContext {
    pub exe_path: std::path::PathBuf,
    pub config_path: std::path::PathBuf,
    pub data_dir: Option<std::path::PathBuf>,
    pub ext_ctl: Option<String>,
}

/// Build CLI arguments passed when restarting the core executable.
pub fn build_restart_args(ctx: &ExecContext) -> Vec<std::ffi::OsString> {
    let mut args = Vec::with_capacity(6);
    if let Some(dir) = &ctx.data_dir {
        args.push(std::ffi::OsString::from("-d"));
        args.push(dir.as_os_str().to_owned());
    }
    args.push(std::ffi::OsString::from("-c"));
    args.push(ctx.config_path.as_os_str().to_owned());
    if let Some(ctl) = &ctx.ext_ctl {
        args.push(std::ffi::OsString::from("-ext-ctl"));
        args.push(std::ffi::OsString::from(ctl));
    }
    args
}

/// Remove leftover `.core-backup-*` sibling files from a prior Windows self-upgrade.
pub fn cleanup_stale_core_backups(exe_path: &std::path::Path) {
    let Some(parent) = exe_path.parent() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".core-backup-") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(unix)]
pub fn exec_replace(ctx: &ExecContext) -> Result<std::convert::Infallible> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let exe_c = CString::new(ctx.exe_path.as_os_str().as_bytes())
        .context("executable path contains interior NUL")?;
    let mut argv_owned: Vec<CString> = Vec::with_capacity(7);
    argv_owned.push(exe_c.clone());
    if let Some(dir) = &ctx.data_dir {
        argv_owned.push(CString::new("-d").unwrap());
        argv_owned.push(
            CString::new(dir.as_os_str().as_bytes())
                .context("workdir path contains interior NUL")?,
        );
    }
    argv_owned.push(CString::new("-c").unwrap());
    argv_owned.push(
        CString::new(ctx.config_path.as_os_str().as_bytes())
            .context("config path contains interior NUL")?,
    );
    if let Some(ctl) = &ctx.ext_ctl {
        argv_owned.push(CString::new("-ext-ctl").unwrap());
        argv_owned.push(CString::new(ctl.as_bytes()).context("-ext-ctl contains interior NUL")?);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_owned.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    // SAFETY: exe_c and argv_ptrs are valid NUL-terminated C strings and argv_ptrs ends with NULL.
    unsafe {
        libc::execv(exe_c.as_ptr(), argv_ptrs.as_ptr());
    }
    Err(std::io::Error::last_os_error())
        .with_context(|| format!("execv({}) failed", ctx.exe_path.display()))
}

#[cfg(windows)]
pub fn exec_replace(ctx: &ExecContext) -> Result<std::convert::Infallible> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let mut cmd = std::process::Command::new(&ctx.exe_path);
    if let Some(svc_name) = calibox_windows::service::active_service_name() {
        cmd.args([
            "--service-restart",
            &svc_name,
            &std::process::id().to_string(),
        ])
        .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    } else {
        cmd.args(build_restart_args(ctx))
            .creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn().with_context(|| {
        format!(
            "failed to spawn replacement core {}",
            ctx.exe_path.display()
        )
    })?;
    std::process::exit(0);
}

#[cfg(not(any(unix, windows)))]
pub fn exec_replace(ctx: &ExecContext) -> Result<std::convert::Infallible> {
    anyhow::bail!(
        "in-place exec restart is unsupported on this platform ({})",
        ctx.exe_path.display()
    )
}

pub async fn run_cli_with(
    path: &std::path::Path,
    check: bool,
    data_dir: Option<&std::path::Path>,
    ext_ctl: Option<&str>,
) -> Result<()> {
    let _ = run_cli_with_exec(path, check, data_dir, ext_ctl, None).await?;
    Ok(())
}

pub async fn run_cli_with_exec(
    path: &std::path::Path,
    check: bool,
    data_dir: Option<&std::path::Path>,
    ext_ctl: Option<&str>,
    exec_ctx: Option<ExecContext>,
) -> Result<Option<ExecContext>> {
    #[cfg(unix)]
    let _protect_guard = android_bridge::install_protect_from_env()?;

    let mut cfg = Config::load_unvalidated(path)?;
    let cli_data_dir = data_dir.map(std::path::Path::to_path_buf);
    let cli_ext_ctl = ext_ctl.map(parse_ext_ctl_addr).transpose()?;
    apply_cli_overrides(&mut cfg, cli_data_dir.as_deref(), cli_ext_ctl)?;
    cfg.validate()?;

    let inherited_tun_fd = if let Some(tun) = &mut cfg.proxy.tun {
        if let Some(fd) = std::env::var("CALIBOX_TUN_FD")
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            tun.options.file_descriptor = Some(fd);
            Some(fd)
        } else {
            tun.options.file_descriptor
        }
    } else {
        None
    };

    #[cfg(target_os = "android")]
    ensure!(
        cfg.proxy.system_proxy.is_none(),
        "system proxy is unavailable in the Android CLI"
    );

    let vpn = if let Some(fd) = inherited_tun_fd {
        ensure!(fd >= 0, "invalid inherited TUN file descriptor {fd}");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if check {
                None
            } else {
                Some(InheritedTun {
                    tun: duplicate_nonblocking_fd(fd)?,
                    stop: None,
                })
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            anyhow::bail!("inherited TUN file descriptors are supported only on Linux and Android");
        }
    } else {
        None
    };

    #[cfg(unix)]
    let os = android_bridge::platform_from_env();
    #[cfg(not(unix))]
    let os: Arc<dyn Platform> = Arc::new(platform::Native);

    run_with_cli_overrides(
        path,
        cfg,
        os,
        check,
        vpn,
        cli_data_dir,
        cli_ext_ctl,
        exec_ctx,
    )
    .await
}

fn apply_cli_overrides(
    cfg: &mut Config,
    data_dir: Option<&std::path::Path>,
    ext_ctl: Option<std::net::SocketAddr>,
) -> Result<()> {
    if let Some(dir) = data_dir {
        cfg.config.data_dir = Some(dir.to_path_buf());
    }
    if let Some(listen) = ext_ctl {
        ensure!(
            listen.ip().is_loopback() || cfg.api.has_secret(),
            "non-loopback API requires secret"
        );
        cfg.api.enable = true;
        cfg.api.listen = listen;
    }
    Ok(())
}

fn parse_ext_ctl_addr(raw: &str) -> Result<std::net::SocketAddr> {
    let trimmed = raw.trim();
    if let Some(port) = trimmed.strip_prefix(':') {
        let port: u16 = port.parse().context("invalid -ext-ctl port")?;
        ensure!(port != 0, "-ext-ctl port must be nonzero");
        return Ok(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    }
    let addr: std::net::SocketAddr = trimmed.parse().context("invalid -ext-ctl address")?;
    ensure!(addr.port() != 0, "-ext-ctl port must be nonzero");
    Ok(addr)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn duplicate_nonblocking_fd(fd: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: F_DUPFD_CLOEXEC validates fd and returns a fresh descriptor owned by us.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: copy is a newly created descriptor owned exclusively by `owned`.
    let owned = unsafe { OwnedFd::from_raw_fd(copy) };
    // SAFETY: owned is live for F_GETFL.
    let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0 {
        // SAFETY: owned is live and O_NONBLOCK is a valid status flag.
        if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(owned)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct VpnFds {
    tun: std::os::fd::OwnedFd,
    stop: std::os::fd::OwnedFd,
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
enum VpnFds {}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct InheritedTun {
    tun: std::os::fd::OwnedFd,
    stop: Option<std::os::fd::OwnedFd>,
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
enum InheritedTun {}

use calibox_webapi::ControlError;
use engine::Engine;
use std::path::{Path, PathBuf};
use upgrade::Upgrade;

#[derive(Clone)]
struct RuntimePaths {
    data_dir: PathBuf,
    ui_dir: PathBuf,
}

fn resolve_runtime_paths(cfg: &Config) -> Result<RuntimePaths> {
    let data_dir = cfg.config.data_dir.clone().context("missing data-dir")?;
    let ui_dir = cfg.api.ui.clone().unwrap_or_else(|| data_dir.join("ui"));
    Ok(RuntimePaths { data_dir, ui_dir })
}

fn select_default_tun_inbound(cfg: &Config) -> Option<String> {
    for preferred in ["mixed", "socks5", "http", "tproxy"] {
        if let Some(ib) = cfg.inbounds.iter().find(|i| i.node.kind == preferred) {
            return Some(ib.node.name.clone());
        }
    }
    None
}

fn apply_tun_override(
    cfg: &mut Config,
    enable: bool,
    template: &Option<calibox_config::Tun>,
) -> Result<()> {
    if !enable {
        cfg.proxy.tun = None;
        return Ok(());
    }
    if cfg.proxy.tun.is_some() {
        return Ok(());
    }
    if let Some(saved) = template {
        let inbound = if cfg.inbounds.iter().any(|i| i.node.name == saved.inbound) {
            saved.inbound.clone()
        } else {
            select_default_tun_inbound(cfg)
                .context("enabling TUN requires a mixed, socks5, http, or tproxy inbound")?
        };
        cfg.proxy.tun = Some(calibox_config::Tun {
            inbound,
            options: saved.options.clone(),
        });
        return Ok(());
    }
    let inbound = select_default_tun_inbound(cfg)
        .context("enabling TUN requires a mixed, socks5, http, or tproxy inbound")?;
    let addresses = if calibox_tun::ipv6_available() {
        vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()]
    } else {
        vec!["172.19.0.1/30".into()]
    };
    cfg.proxy.tun = Some(calibox_config::Tun {
        inbound,
        options: calibox_tun::Config {
            stack: calibox_tun::Stack::Mixed,
            addresses,
            auto_route: true,
            endpoint_independent_nat: true,
            ..calibox_tun::Config::default()
        },
    });
    Ok(())
}

struct Runtime {
    path: PathBuf,
    os: Arc<dyn Platform>,
    vpn: Option<InheritedTun>,
    exec_ctx: Option<ExecContext>,
    restart_requested: std::sync::atomic::AtomicBool,
    restart_signal: tokio::sync::Notify,
    updates: parking_lot::RwLock<calibox_config::Updates>,
    updates_schedule: tokio::sync::watch::Sender<Option<calibox_config::Updates>>,
    cli_data_dir: Option<PathBuf>,
    cli_ext_ctl: Option<std::net::SocketAddr>,
    paths: parking_lot::RwLock<RuntimePaths>,
    tun_override: parking_lot::RwLock<Option<bool>>,
    tun_template: parking_lot::RwLock<Option<calibox_config::Tun>>,
    dns_patch: parking_lot::RwLock<crate::state::DnsRuntimePatch>,
    tun_patch: parking_lot::RwLock<crate::state::TunRuntimePatch>,
    allow_lan: parking_lot::RwLock<Option<bool>>,
    tun_cache: calibox_tun::TunCache,
    handle: reload::Handle,
    operation: tokio::sync::Mutex<()>,
    current: parking_lot::RwLock<std::sync::Weak<Engine>>,
}

struct ReloadNotifyGuard;

impl ReloadNotifyGuard {
    fn begin() -> Self {
        platform::notify_reloading();
        Self
    }
}

impl Drop for ReloadNotifyGuard {
    fn drop(&mut self) {
        platform::notify_ready();
    }
}

struct Services {
    cfg: Config,
    engine: Arc<Engine>,
    published: std::sync::atomic::AtomicBool,
}

impl Runtime {
    fn prepare(self: &Arc<Self>, cfg: Config, check: bool) -> Result<Services> {
        self.prepare_with_mode(cfg, check, true)
    }

    fn prepare_with_mode(
        self: &Arc<Self>,
        mut cfg: Config,
        check: bool,
        emit_warnings: bool,
    ) -> Result<Services> {
        ensure!(
            cfg.config
                .updates
                .same_program_sources(&self.updates.read()),
            "update sources of the core and the dashboard are fixed at startup"
        );
        upgrade::validate(&cfg.config.updates)?;
        #[cfg(target_os = "macos")]
        ensure!(
            cfg.proxy.system_proxy.is_none(),
            "unsupported system proxy platform"
        );
        let inherited_tun_mode = self.vpn.is_some()
            || cfg
                .proxy
                .tun
                .as_ref()
                .is_some_and(|t| t.options.file_descriptor.is_some());
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut caps = calibox_transport::privilege::Capabilities::detect(inherited_tun_mode);
        #[cfg(windows)]
        if !check {
            privilege::probe_windows_drivers(&cfg, &mut caps)?;
        }
        let mut warnings = privilege::apply_unprivileged_policy(&mut cfg, &caps)?;
        if emit_warnings {
            for w in &warnings {
                tracing::warn!(
                    code = %w.code,
                    feature = %w.feature,
                    target = %w.target,
                    action = %w.action,
                    "{}",
                    w.message
                );
            }
            if check && !warnings.is_empty() {
                eprintln!("Warnings ({} privilege degradation(s)):", warnings.len());
                for w in &warnings {
                    eprintln!("  [WARN {}] {}: {}", w.code, w.target, w.message);
                }
            }
        }
        if inherited_tun_mode {
            let tun = cfg
                .proxy
                .tun
                .as_ref()
                .context("invalid VPN configuration")?;
            ensure!(
                cfg.proxy.system_proxy.is_none(),
                "invalid VPN configuration"
            );
            if let Some(fd) = tun.options.file_descriptor {
                ensure!(fd >= 0, "invalid inherited TUN file descriptor {fd}");
            }
            ensure!(
                !tun.options.auto_route
                    && !tun.options.linux.auto_redirect
                    && !tun.options.strict_route
                    && !tun.options.auto_route_lan
                    && tun.options.route_exclude_address.is_empty()
                    && tun.options.linux.exclude_interface.is_empty()
                    && tun.options.linux.include_interface.is_empty()
                    && tun.options.linux.exclude_uid.is_empty()
                    && tun.options.linux.exclude_uid_range.is_empty(),
                "VpnService requires host-managed routing"
            );
        } else if cfg!(target_os = "android") {
            ensure!(
                cfg.proxy.system_proxy.is_none(),
                "unsupported Android CLI settings"
            );
        }
        resolve_runtime_paths(&cfg)?;
        #[cfg(windows)]
        if !check {
            calibox_windows::set_recovery_dir(cfg.config.data_dir.as_deref());
            calibox_windows::recover_stale_system_proxy(cfg.config.data_dir.as_deref());
        }
        let previous = self.current.read().upgrade();
        let mut engine = upgrade::build_engine(&cfg, self.os.clone(), check, previous.as_deref())?;
        if !check {
            warnings.extend(platform::load_congestion_controls(&cfg));
        }
        engine.set_privilege_report(caps, warnings);
        if cfg.proxy.tun.is_none() {
            let tmpl_guard = self.tun_template.read();
            let patch_guard = self.tun_patch.read();
            if tmpl_guard.is_some() || !patch_guard.is_empty() {
                let mut opts = tmpl_guard
                    .as_ref()
                    .map(|t| t.options.clone())
                    .unwrap_or_default();
                patch_guard.apply_to(&mut opts);
                engine.set_inactive_tun_template(&opts);
            }
        }
        engine.runtime = Some(self.clone());
        let perf = cfg.perf.resolve();
        for inbound in &cfg.inbounds {
            Listener::new_with_perf(inbound, perf)?;
        }
        if let Some(tun) = &cfg.proxy.tun {
            for ip in tun.options.addresses()? {
                ensure!(
                    !engine
                        .dns
                        .pool
                        .as_ref()
                        .is_some_and(|pool| pool.contains(ip)),
                    "TUN address overlaps Fake-IP pool"
                );
            }
        }
        // Before any traffic arrives, because it does not know sockets that are older.
        if !check && engine.needs_owner() {
            platform::start_process_lookup();
        }
        Ok(Services {
            cfg,
            engine: Arc::new(engine),
            published: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn can_exec_restart(&self) -> bool {
        cfg!(unix) && self.exec_ctx.is_some() && self.vpn.is_none()
    }

    fn schedule_process_restart(self: &Arc<Self>, delay: std::time::Duration) {
        if self
            .restart_requested
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let rt = self.clone();
        tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            rt.restart_signal.notify_waiters();
        });
    }

    pub(crate) fn has_inherited_vpn(&self) -> bool {
        self.vpn.is_some()
    }

    fn base_dir(&self) -> &Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    }

    fn apply_allow_lan(&self, cfg: &mut Config) {
        if let Some(allow) = *self.allow_lan.read() {
            cfg.set_allow_lan(allow);
        }
    }

    pub(crate) fn load_baseline_config(&self) -> Result<Config> {
        let mut cfg = Config::load_unvalidated(&self.path)?;
        apply_cli_overrides(&mut cfg, self.cli_data_dir.as_deref(), self.cli_ext_ctl)?;
        Ok(cfg)
    }

    pub(crate) fn replace_runtime_patches_locked(
        self: &Arc<Self>,
        caller: &Engine,
        next_tun_override: Option<bool>,
        exact_dns_patch: crate::state::DnsRuntimePatch,
        exact_tun_patch: crate::state::TunRuntimePatch,
        exact_allow_lan: Option<bool>,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> std::result::Result<Arc<Engine>, ControlError> {
        if !std::ptr::eq(self.current.read().as_ptr(), caller)
            || caller.stats.retired.is_cancelled()
        {
            return Err(ControlError::Invalid);
        }
        if self.vpn.is_some()
            && let Some(enable) = next_tun_override
            && !enable
        {
            return Err(ControlError::Unsupported);
        }

        let effective_tun_override = if self.vpn.is_none() {
            next_tun_override
        } else {
            None
        };

        caller.flush_stats_sync();
        let _notify = ReloadNotifyGuard::begin();
        let mut cfg = self.load_baseline_config().map_err(|err| {
            tracing::warn!(%err, "runtime override reset failed loading startup config");
            ControlError::Invalid
        })?;
        let mut candidate_template = self.tun_template.read().clone();
        if let Some(tun) = &cfg.proxy.tun {
            candidate_template = Some(tun.clone());
        }
        if !exact_dns_patch.is_empty() {
            exact_dns_patch
                .apply_to(&mut cfg.dns, self.base_dir())
                .map_err(|err| {
                    tracing::warn!(%err, "runtime override reset failed applying remaining dns patch");
                    ControlError::Invalid
                })?;
        }
        if let Some(enable) = effective_tun_override {
            apply_tun_override(&mut cfg, enable, &candidate_template).map_err(|err| {
                tracing::warn!(%err, "runtime override reset failed applying remaining tun override");
                ControlError::Invalid
            })?;
        }
        if !exact_tun_patch.is_empty() {
            if let Some(tun) = &mut cfg.proxy.tun {
                exact_tun_patch.apply_to(&mut tun.options);
            } else if let Some(tmpl) = &mut candidate_template {
                let mut probe = tmpl.options.clone();
                exact_tun_patch.apply_to(&mut probe);
                probe.addresses().map_err(|err| {
                    tracing::warn!(%err, "runtime override reset invalid tun addresses");
                    ControlError::Invalid
                })?;
            }
        }
        if let Some(allow) = exact_allow_lan {
            cfg.set_allow_lan(allow);
        }
        cfg.validate().map_err(|err| {
            tracing::warn!(%err, "runtime override reset failed config validation");
            ControlError::Invalid
        })?;

        let prev_dns_patch = std::mem::replace(&mut *self.dns_patch.write(), exact_dns_patch);
        let prev_tun_patch = std::mem::replace(&mut *self.tun_patch.write(), exact_tun_patch);
        let prev_allow_lan = std::mem::replace(&mut *self.allow_lan.write(), exact_allow_lan);
        let prev_template = std::mem::replace(&mut *self.tun_template.write(), candidate_template);
        let prev_tun_override =
            std::mem::replace(&mut *self.tun_override.write(), effective_tun_override);

        let next = match self.prepare(cfg, false) {
            Ok(services) => services,
            Err(err) => {
                tracing::warn!(%err, "runtime override reset failed during prepare");
                *self.dns_patch.write() = prev_dns_patch;
                *self.tun_patch.write() = prev_tun_patch;
                *self.allow_lan.write() = prev_allow_lan;
                *self.tun_template.write() = prev_template;
                *self.tun_override.write() = prev_tun_override;
                return Err(ControlError::Invalid);
            }
        };
        next.engine.copy_routing_from(caller);
        let next_engine = next.engine.clone();
        if self.handle.replace_blocking(Arc::new(next)).is_err() {
            *self.dns_patch.write() = prev_dns_patch;
            *self.tun_patch.write() = prev_tun_patch;
            *self.allow_lan.write() = prev_allow_lan;
            *self.tun_template.write() = prev_template;
            *self.tun_override.write() = prev_tun_override;
            return Err(ControlError::Internal);
        }
        Ok(next_engine)
    }

    pub(crate) fn apply_runtime_patches_locked(
        self: &Arc<Self>,
        caller: &Engine,
        tun_wanted: Option<bool>,
        new_dns_patch: Option<&crate::state::DnsRuntimePatch>,
        new_tun_patch: Option<&crate::state::TunRuntimePatch>,
        new_allow_lan: Option<bool>,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
    ) -> std::result::Result<Arc<Engine>, ControlError> {
        if !std::ptr::eq(self.current.read().as_ptr(), caller)
            || caller.stats.retired.is_cancelled()
        {
            return Err(ControlError::Invalid);
        }
        if self.vpn.is_some()
            && let Some(enable) = tun_wanted
            && !enable
        {
            return Err(ControlError::Unsupported);
        }

        let no_extra_patches =
            new_dns_patch.is_none() && new_tun_patch.is_none() && new_allow_lan.is_none();
        if no_extra_patches
            && let Some(enable) = tun_wanted
            && (self.vpn.is_some() || caller.has_active_tun() == enable)
        {
            if self.vpn.is_none() {
                *self.tun_override.write() = Some(enable);
            }
            if let Some(active) = self.current.read().upgrade() {
                return Ok(active);
            }
            return Err(ControlError::Internal);
        }

        let mut merged_dns = self.dns_patch.read().clone();
        if let Some(dp) = new_dns_patch {
            merged_dns.merge_from(dp);
        }
        let mut merged_tun = self.tun_patch.read().clone();
        if let Some(tp) = new_tun_patch {
            merged_tun.merge_from(tp);
        }
        let next_tun_override = if self.vpn.is_none() {
            tun_wanted.or(*self.tun_override.read())
        } else {
            None
        };

        caller.flush_stats_sync();
        let _notify = ReloadNotifyGuard::begin();
        let mut cfg = Config::load_unvalidated(&self.path).map_err(|err| {
            tracing::warn!(%err, "runtime config patch failed loading startup config");
            ControlError::Invalid
        })?;
        apply_cli_overrides(&mut cfg, self.cli_data_dir.as_deref(), self.cli_ext_ctl).map_err(
            |err| {
                tracing::warn!(%err, "runtime config patch failed applying CLI overrides");
                ControlError::Invalid
            },
        )?;
        let mut candidate_template = self.tun_template.read().clone();
        if let Some(tun) = &cfg.proxy.tun {
            candidate_template = Some(tun.clone());
        }
        if !merged_dns.is_empty() {
            merged_dns
                .apply_to(&mut cfg.dns, self.base_dir())
                .map_err(|err| {
                    tracing::warn!(%err, "runtime config patch failed applying dns patch");
                    ControlError::Invalid
                })?;
        }
        if let Some(enable) = next_tun_override {
            apply_tun_override(&mut cfg, enable, &candidate_template).map_err(|err| {
                tracing::warn!(%err, "runtime config patch failed applying tun override");
                ControlError::Invalid
            })?;
        }
        if !merged_tun.is_empty() {
            if let Some(tun) = &mut cfg.proxy.tun {
                merged_tun.apply_to(&mut tun.options);
            } else if let Some(tmpl) = &mut candidate_template {
                let mut probe = tmpl.options.clone();
                merged_tun.apply_to(&mut probe);
                probe.addresses().map_err(|err| {
                    tracing::warn!(%err, "runtime config patch invalid tun addresses");
                    ControlError::Invalid
                })?;
            }
        }
        if new_allow_lan.is_some() && cfg.allow_lan().is_none() {
            tracing::warn!("allow-lan needs an http, socks5 or mixed inbound");
            return Err(ControlError::Invalid);
        }
        let next_allow_lan = new_allow_lan.or(*self.allow_lan.read());
        if let Some(allow) = next_allow_lan {
            cfg.set_allow_lan(allow);
        }
        cfg.validate().map_err(|err| {
            tracing::warn!(%err, "runtime config patch failed config validation");
            ControlError::Invalid
        })?;

        // Commit patches to Runtime prior to prepare() so inactive TUN template snapshot sees merged_tun.
        let prev_dns_patch = std::mem::replace(&mut *self.dns_patch.write(), merged_dns);
        let prev_tun_patch = std::mem::replace(&mut *self.tun_patch.write(), merged_tun);
        let prev_allow_lan = std::mem::replace(&mut *self.allow_lan.write(), next_allow_lan);
        let prev_template = std::mem::replace(&mut *self.tun_template.write(), candidate_template);

        let next = match self.prepare(cfg, false) {
            Ok(services) => services,
            Err(err) => {
                tracing::warn!(%err, "runtime config patch failed during prepare");
                *self.dns_patch.write() = prev_dns_patch;
                *self.tun_patch.write() = prev_tun_patch;
                *self.allow_lan.write() = prev_allow_lan;
                *self.tun_template.write() = prev_template;
                return Err(ControlError::Invalid);
            }
        };
        next.engine.copy_routing_from(caller);
        let next_engine = next.engine.clone();
        if self.handle.replace_blocking(Arc::new(next)).is_err() {
            *self.dns_patch.write() = prev_dns_patch;
            *self.tun_patch.write() = prev_tun_patch;
            *self.allow_lan.write() = prev_allow_lan;
            *self.tun_template.write() = prev_template;
            return Err(ControlError::Internal);
        }
        if self.vpn.is_none() && next_tun_override.is_some() {
            *self.tun_override.write() = next_tun_override;
        }
        Ok(next_engine)
    }

    async fn manage(
        self: &Arc<Self>,
        caller: &Engine,
        action: &str,
        body: serde_json::Value,
    ) -> Result<(), ControlError> {
        let _guard = self.operation.lock().await;
        if !std::ptr::eq(self.current.read().as_ptr(), caller) {
            return Err(ControlError::Invalid);
        }
        let fields = body.as_object().ok_or(ControlError::Invalid)?;
        if action != "/configs" {
            let only_empty_reload_fields = fields.iter().all(|(k, v)| {
                matches!(k.as_str(), "path" | "payload") && v.as_str().is_some_and(str::is_empty)
            });
            if !fields.is_empty() && !only_empty_reload_fields {
                return Err(ControlError::Invalid);
            }
        }
        let kind = match action {
            "/upgrade" if self.vpn.is_none() && self.updates.read().core.is_some() => "core",
            "/upgrade/geo"
                if self
                    .updates
                    .read()
                    .sources()
                    .any(|(kind, _)| upgrade::is_geo(kind)) =>
            {
                "geo"
            }
            "/upgrade/ui" if self.updates.read().ui.is_some() => "ui",
            "/network/changed" => {
                caller.on_network_changed();
                return Ok(());
            }
            "/restart" if self.can_exec_restart() => {
                let runtime = self.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let mut cfg = Config::load_unvalidated(&runtime.path)?;
                    apply_cli_overrides(
                        &mut cfg,
                        runtime.cli_data_dir.as_deref(),
                        runtime.cli_ext_ctl,
                    )?;
                    let dp = runtime.dns_patch.read().clone();
                    if !dp.is_empty() {
                        dp.apply_to(&mut cfg.dns, runtime.base_dir())?;
                    }
                    if let Some(ov) = *runtime.tun_override.read() {
                        apply_tun_override(&mut cfg, ov, &runtime.tun_template.read())?;
                    }
                    let tp = runtime.tun_patch.read().clone();
                    if !tp.is_empty()
                        && let Some(tun) = &mut cfg.proxy.tun
                    {
                        tp.apply_to(&mut tun.options);
                    }
                    runtime.apply_allow_lan(&mut cfg);
                    cfg.validate()?;
                    Ok(())
                })
                .await
                .map_err(|_| ControlError::Internal)?
                .map_err(|_| ControlError::Invalid)?;
                self.schedule_process_restart(std::time::Duration::from_millis(60));
                return Ok(());
            }
            "/configs" | "/restart" => {
                caller.flush_stats_sync();
                let _notify = ReloadNotifyGuard::begin();
                let runtime = self.clone();
                let (next, inline_tun) = tokio::task::spawn_blocking(move || -> Result<_> {
                    let obj = body.as_object().context("expected JSON object")?;
                    ensure!(
                        obj.keys()
                            .all(|k| matches!(k.as_str(), "path" | "payload" | "force")),
                        "unexpected field in reload request"
                    );
                    let payload = obj
                        .get("payload")
                        .map(|v| v.as_str().context("expected string payload"))
                        .transpose()?
                        .filter(|s| !s.is_empty());
                    let path = obj
                        .get("path")
                        .map(|v| v.as_str().context("expected string path"))
                        .transpose()?
                        .filter(|s| !s.is_empty());
                    let has_inline_payload = payload.is_some();
                    let mut cfg = match (payload, path) {
                        (Some(_), Some(_)) => anyhow::bail!("expected either path or payload"),
                        (Some(payload), None) => Config::parse_unvalidated(&runtime.path, payload)?,
                        (None, Some(path)) => {
                            ensure!(
                                Path::new(path).canonicalize()? == runtime.path.canonicalize()?,
                                "expected startup file"
                            );
                            Config::load_unvalidated(&runtime.path)?
                        }
                        (None, None) => Config::load_unvalidated(&runtime.path)?,
                    };
                    apply_cli_overrides(
                        &mut cfg,
                        runtime.cli_data_dir.as_deref(),
                        runtime.cli_ext_ctl,
                    )?;
                    if !has_inline_payload {
                        let dp = runtime.dns_patch.read().clone();
                        if !dp.is_empty() {
                            dp.apply_to(&mut cfg.dns, runtime.base_dir())?;
                        }
                    }
                    let inline_tun = if runtime.vpn.is_none() {
                        if has_inline_payload {
                            *runtime.tun_template.write() = cfg.proxy.tun.clone();
                            Some(cfg.proxy.tun.is_some())
                        } else {
                            if let Some(tun) = &cfg.proxy.tun {
                                *runtime.tun_template.write() = Some(tun.clone());
                            }
                            if let Some(ov) = *runtime.tun_override.read() {
                                apply_tun_override(&mut cfg, ov, &runtime.tun_template.read())?;
                            }
                            let tp = runtime.tun_patch.read().clone();
                            if !tp.is_empty()
                                && let Some(tun) = &mut cfg.proxy.tun
                            {
                                tp.apply_to(&mut tun.options);
                            }
                            None
                        }
                    } else {
                        if !has_inline_payload {
                            let tp = runtime.tun_patch.read().clone();
                            if !tp.is_empty()
                                && let Some(tun) = &mut cfg.proxy.tun
                            {
                                tp.apply_to(&mut tun.options);
                            }
                        }
                        None
                    };
                    if !has_inline_payload {
                        runtime.apply_allow_lan(&mut cfg);
                    }
                    cfg.validate()?;
                    let prepared = runtime.prepare(cfg, false)?;
                    Ok((prepared, inline_tun))
                })
                .await
                .map_err(|_| ControlError::Internal)?
                .map_err(|error| {
                    tracing::error!(error = %format!("{error:#}"), "configuration reload rejected");
                    ControlError::Invalid
                })?;
                self.handle.replace(Arc::new(next)).await.map_err(|error| {
                    tracing::error!(error = %format!("{error:#}"), "failed to apply the new configuration");
                    ControlError::Internal
                })?;
                if let Some(tun_state) = inline_tun {
                    *self.tun_override.write() = None;
                    *self.dns_patch.write() = Default::default();
                    *self.tun_patch.write() = Default::default();
                    *self.allow_lan.write() = None;
                    if let Some(active) = self.current.read().upgrade() {
                        let _ = active.persist_runtime_config(&crate::state::SavedRuntimeConfig {
                            tun_enable: Some(tun_state),
                            ..Default::default()
                        });
                    }
                }
                return Ok(());
            }
            _ => return Err(ControlError::Unsupported),
        };
        self.execute_upgrade_locked(kind, true)
            .await
            .map_err(|_| ControlError::Internal)?;
        Ok(())
    }

    pub(crate) fn get_config_file(
        &self,
    ) -> std::result::Result<calibox_webapi::ConfigFileSnapshot, calibox_webapi::ConfigFileError>
    {
        config_file::read_startup_file(&self.path)
    }

    pub(crate) fn check_config_file(
        self: &Arc<Self>,
        content: &str,
    ) -> std::result::Result<(), calibox_webapi::ConfigFileError> {
        self.validate_managed_config(content)
    }

    fn validate_managed_config(
        self: &Arc<Self>,
        content: &str,
    ) -> std::result::Result<(), calibox_webapi::ConfigFileError> {
        use calibox_webapi::{ConfigFileError, sanitize_error_message};
        let bad = |err: anyhow::Error| {
            ConfigFileError::BadRequest(sanitize_error_message(&format!("{err:#}")))
        };
        let mut cfg = Config::parse_unvalidated(&self.path, content).map_err(bad)?;
        if !cfg.api.enable {
            return Err(ConfigFileError::BadRequest(
                "refusing to disable api.enable; edit the configuration file on disk to turn off the API"
                    .into(),
            ));
        }
        if !cfg.api.has_secret() {
            return Err(ConfigFileError::BadRequest(
                "refusing to remove api.secret; remote configuration management requires api.secret"
                    .into(),
            ));
        }
        if !cfg.api.manage {
            return Err(ConfigFileError::BadRequest(
                "refusing to disable api.manage; edit the configuration file on disk to turn off remote configuration management"
                    .into(),
            ));
        }
        apply_cli_overrides(&mut cfg, self.cli_data_dir.as_deref(), self.cli_ext_ctl)
            .map_err(bad)?;
        cfg.validate().map_err(bad)?;
        let _ = self.prepare_with_mode(cfg, true, false).map_err(bad)?;
        Ok(())
    }

    pub(crate) async fn put_config_file(
        self: &Arc<Self>,
        caller: &Engine,
        req: calibox_webapi::PutConfigFileRequest,
    ) -> std::result::Result<calibox_webapi::PutConfigFileResponse, calibox_webapi::ConfigFileError>
    {
        use calibox_webapi::ConfigFileError;
        let caller = self
            .current
            .read()
            .upgrade()
            .filter(|cur| std::ptr::eq(Arc::as_ptr(cur), caller))
            .ok_or_else(|| {
                ConfigFileError::Conflict(
                    "configuration generation was replaced; reload before saving".into(),
                )
            })?;
        // The HTTP server drops the handler when the client disconnects. A separate task still
        // finishes the write, the reload and, after a failure, the rollback.
        let runtime = self.clone();
        tokio::spawn(async move { runtime.write_config_file(caller, req).await })
            .await
            .map_err(|_| ConfigFileError::Internal("configuration write task panicked".into()))?
    }

    async fn write_config_file(
        self: Arc<Self>,
        caller: Arc<Engine>,
        req: calibox_webapi::PutConfigFileRequest,
    ) -> std::result::Result<calibox_webapi::PutConfigFileResponse, calibox_webapi::ConfigFileError>
    {
        use calibox_webapi::{ConfigFileError, PutConfigFileResponse, sanitize_error_message};
        let _guard = self.operation.lock().await;
        if caller.stats.retired.is_cancelled()
            || !std::ptr::eq(self.current.read().as_ptr(), Arc::as_ptr(&caller))
        {
            return Err(ConfigFileError::Conflict(
                "configuration generation was replaced; reload before saving".into(),
            ));
        }
        let runtime = self.clone();
        let revision = req.revision;
        let content = req.content;
        let written = tokio::task::spawn_blocking(move || {
            let rt_for_check = runtime.clone();
            config_file::write_with_backup(&runtime.path, &revision, &content, || {
                rt_for_check.validate_managed_config(&content)
            })
        })
        .await
        .map_err(|_| ConfigFileError::Internal("configuration write task panicked".into()))??;

        if req.apply {
            caller.flush_stats_sync();
            let _notify = ReloadNotifyGuard::begin();
            let runtime = self.clone();
            let prepared = tokio::task::spawn_blocking(
                move || -> Result<(Services, Option<calibox_config::Tun>)> {
                    let mut cfg = Config::load_unvalidated(&runtime.path)?;
                    apply_cli_overrides(
                        &mut cfg,
                        runtime.cli_data_dir.as_deref(),
                        runtime.cli_ext_ctl,
                    )?;
                    let dp = runtime.dns_patch.read().clone();
                    if !dp.is_empty() {
                        dp.apply_to(&mut cfg.dns, runtime.base_dir())?;
                    }
                    let mut next_template = runtime.tun_template.read().clone();
                    if runtime.vpn.is_none() {
                        if let Some(tun) = &cfg.proxy.tun {
                            next_template = Some(tun.clone());
                        }
                        if let Some(ov) = *runtime.tun_override.read() {
                            apply_tun_override(&mut cfg, ov, &next_template)?;
                        }
                        let tp = runtime.tun_patch.read().clone();
                        if !tp.is_empty()
                            && let Some(tun) = &mut cfg.proxy.tun
                        {
                            tp.apply_to(&mut tun.options);
                        }
                    } else {
                        let tp = runtime.tun_patch.read().clone();
                        if !tp.is_empty()
                            && let Some(tun) = &mut cfg.proxy.tun
                        {
                            tp.apply_to(&mut tun.options);
                        }
                    }
                    runtime.apply_allow_lan(&mut cfg);
                    cfg.validate()?;
                    let prev_template =
                        std::mem::replace(&mut *runtime.tun_template.write(), next_template);
                    match runtime.prepare(cfg, false) {
                        Ok(services) => Ok((services, prev_template)),
                        Err(err) => {
                            *runtime.tun_template.write() = prev_template;
                            Err(err)
                        }
                    }
                },
            )
            .await
            .map_err(|_| anyhow::anyhow!("configuration reload task panicked"))
            .and_then(|r| r);

            let reload_outcome = match prepared {
                Ok((next, prev_template)) => match self.handle.replace(Arc::new(next)).await {
                    Ok(()) => Ok(()),
                    Err(err) => {
                        *self.tun_template.write() = prev_template;
                        Err(err)
                    }
                },
                Err(err) => Err(err),
            };

            if let Err(reload_err) = reload_outcome {
                let sanitized = sanitize_error_message(&format!("{reload_err:#}"));
                let restore_res = tokio::task::spawn_blocking(move || written.rollback())
                    .await
                    .map_err(|_| std::io::Error::other("rollback task panicked"))
                    .and_then(|r| r);
                return match restore_res {
                    Ok(()) => {
                        tracing::error!(
                            error = %sanitized,
                            "configuration file reload failed; restored previous file"
                        );
                        Err(ConfigFileError::Internal(format!(
                            "reload failed, restored previous configuration file: {sanitized}"
                        )))
                    }
                    Err(restore_err) => {
                        tracing::error!(
                            error = %sanitized,
                            restore_kind = ?restore_err.kind(),
                            "configuration file reload failed and restoring previous file failed"
                        );
                        Err(ConfigFileError::Internal(format!(
                            "reload failed ({sanitized}) and restoring previous file failed ({})",
                            restore_err.kind()
                        )))
                    }
                };
            }
        }

        Ok(PutConfigFileResponse {
            revision: written.new_revision,
        })
    }

    async fn execute_upgrade_locked(
        self: &Arc<Self>,
        kind: &str,
        force_geo_reload: bool,
    ) -> Result<bool> {
        let resolver = self
            .current
            .read()
            .upgrade()
            .map(|engine| engine.dns.clone());
        let paths = self.paths.read().clone();
        let geo_snapshot = if upgrade::is_geo(kind) {
            Some(crate::upgrade::GeoSnapshot::take(&paths.data_dir)?)
        } else {
            None
        };
        let updates = self.updates.read().clone();
        let changed = updates
            .apply_checked(
                kind,
                &paths.data_dir,
                Some(&paths.ui_dir),
                Some(&self.path),
                resolver.as_ref(),
            )
            .await?;
        let engine = if upgrade::is_geo(kind) && (changed || force_geo_reload) {
            self.current.read().upgrade()
        } else {
            None
        };
        if let Some(engine) = engine {
            let reloaded = tokio::task::spawn_blocking(move || engine.reload_router())
                .await
                .context("geo router reload task failed")
                .and_then(|result| result);
            if let Err(error) = reloaded {
                tracing::error!(error = %format!("{error:#}"), "failed to reload router after geo update");
                // Keep the files the running router was built from: the new ones would also
                // fail the next start, and an "already up to date" retry would hide that.
                if changed && let Some(snapshot) = geo_snapshot {
                    match snapshot.restore() {
                        Ok(()) => tracing::warn!("restored previous geo files"),
                        Err(error) => {
                            tracing::error!(%error, "failed to restore previous geo files");
                        }
                    }
                }
                return Err(error);
            }
        }
        if changed {
            tracing::info!(kind, "update installed");
            if kind == "core" && self.can_exec_restart() {
                tracing::info!(
                    "scheduling in-place process restart into newly verified core binary"
                );
                self.schedule_process_restart(std::time::Duration::from_millis(80));
            }
        } else {
            tracing::debug!(kind, "update already up to date");
        }
        Ok(changed)
    }

    async fn run_auto_upgrade_once(self: &Arc<Self>, kind: &'static str) -> Result<bool> {
        let _guard = self.operation.lock().await;
        self.execute_upgrade_locked(kind, false).await
    }

    async fn run_auto_updates(
        self: Arc<Self>,
        mut rx: tokio::sync::watch::Receiver<Option<calibox_config::Updates>>,
    ) {
        let mut workers = JoinSet::new();
        loop {
            let current = rx.borrow_and_update().clone();
            workers.abort_all();
            while workers.join_next().await.is_some() {}

            if let Some(updates) = current {
                for (kind, interval) in updates.schedules() {
                    if kind == "core" && self.vpn.is_some() {
                        continue;
                    }
                    let rt = self.clone();
                    workers.spawn(async move {
                        let initial = {
                            let paths = rt.paths.read().clone();
                            upgrade::initial_delay(
                                kind,
                                interval,
                                &paths.data_dir,
                                Some(&paths.ui_dir),
                            )
                        };
                        if !initial.is_zero() {
                            tokio::time::sleep(initial).await;
                        }
                        let mut retry_backoff = std::time::Duration::from_secs(60);
                        loop {
                            match rt.run_auto_upgrade_once(kind).await {
                                Ok(_) => {
                                    retry_backoff = std::time::Duration::from_secs(60);
                                    tokio::time::sleep(interval).await;
                                }
                                Err(error) => {
                                    let delay = interval.min(retry_backoff);
                                    tracing::warn!(
                                        kind,
                                        %error,
                                        retry_in_secs = delay.as_secs(),
                                        "automatic update failed"
                                    );
                                    retry_backoff = retry_backoff.saturating_mul(2).min(interval);
                                    tokio::time::sleep(delay).await;
                                }
                            }
                        }
                    });
                }
            }

            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    #[cfg(any(unix, windows))]
    async fn reload_from_sighup(self: &Arc<Self>) {
        let _guard = self.operation.lock().await;
        if let Some(active) = self.current.read().upgrade() {
            active.flush_stats_sync();
        }
        let _notify = ReloadNotifyGuard::begin();
        let runtime = self.clone();
        let prepared = tokio::task::spawn_blocking(move || -> Result<Services> {
            let mut cfg = Config::load_unvalidated(&runtime.path)?;
            apply_cli_overrides(
                &mut cfg,
                runtime.cli_data_dir.as_deref(),
                runtime.cli_ext_ctl,
            )?;
            let dp = runtime.dns_patch.read().clone();
            if !dp.is_empty() {
                dp.apply_to(&mut cfg.dns, runtime.base_dir())?;
            }
            if runtime.vpn.is_none() {
                if let Some(tun) = &cfg.proxy.tun {
                    *runtime.tun_template.write() = Some(tun.clone());
                }
                if let Some(ov) = *runtime.tun_override.read() {
                    apply_tun_override(&mut cfg, ov, &runtime.tun_template.read())?;
                }
            }
            let tp = runtime.tun_patch.read().clone();
            if !tp.is_empty()
                && let Some(tun) = &mut cfg.proxy.tun
            {
                tp.apply_to(&mut tun.options);
            }
            runtime.apply_allow_lan(&mut cfg);
            cfg.validate()?;
            runtime.prepare(cfg, false)
        })
        .await;
        match prepared {
            Ok(Ok(next)) => match self.handle.replace(Arc::new(next)).await {
                Ok(()) => tracing::info!("reloaded configuration on SIGHUP"),
                Err(error) => {
                    tracing::error!(%error, "failed to apply SIGHUP generation replacement")
                }
            },
            Ok(Err(error)) => tracing::error!(%error, "SIGHUP configuration reload rejected"),
            Err(error) => tracing::error!(%error, "SIGHUP reload task panicked"),
        }
    }
}

struct RoutingMarkRollback<F: FnOnce(u32)> {
    prev: Option<u32>,
    restore: Option<F>,
}

impl<F: FnOnce(u32)> RoutingMarkRollback<F> {
    fn new(prev: u32, restore: F) -> Self {
        Self {
            prev: Some(prev),
            restore: Some(restore),
        }
    }

    fn disarm(&mut self) {
        self.prev = None;
        self.restore = None;
    }
}

impl<F: FnOnce(u32)> Drop for RoutingMarkRollback<F> {
    fn drop(&mut self) {
        if let (Some(prev), Some(restore)) = (self.prev.take(), self.restore.take()) {
            restore(prev);
        }
    }
}

fn build_tun_settings(
    tun: &calibox_config::Tun,
    cfg: &Config,
    perf: calibox_config::ResolvedPerf,
    dns_to_system: bool,
) -> calibox_tun::Config {
    // Without a pool or an upstream, the answers would come from the resolver that is redirected.
    let hijack = cfg.dns.dns_hijack && (cfg.dns.enable || !dns_to_system);
    tun.options
        .clone()
        .with_perf(
            perf.tun_tcp_buffer_bytes,
            perf.relay_buffer_bytes,
            calibox_tun::checksum::select_checksum_fn(
                perf.checksum == calibox_config::ResolvedSimd::Simd,
            ),
        )
        .with_icmp_concurrency(perf.tun_icmp_concurrency)
        .with_dns_enabled(cfg.dns.enable)
        .with_dns_hijack(hijack)
        .with_fake_ip_ranges(cfg.dns.fake_ip.all_ranges())
        .with_allow_lan(cfg.allow_lan().unwrap_or_else(|| {
            cfg.inbound(&tun.inbound)
                .is_ok_and(|inbound| !inbound.listen.ip().is_loopback())
        }))
}

#[async_trait::async_trait]
impl reload::Generation for Services {
    async fn start_classified(&self, tasks: &mut reload::GenerationTasks) -> Result<()> {
        let cfg = &self.cfg;
        let engine = &self.engine;
        let runtime = engine.runtime.as_ref().unwrap();
        let mut mark_rollback = None;
        if runtime.vpn.is_none() {
            let prev_mark = calibox_transport::net::routing_mark();
            let mark = cfg
                .proxy
                .tun
                .as_ref()
                .filter(|tun| tun.options.auto_route || tun.options.linux.auto_redirect)
                .map_or(0, |tun| tun.options.linux.routing_mark);
            calibox_transport::net::set_routing_mark(mark)?;
            mark_rollback = Some(RoutingMarkRollback::new(prev_mark, |prev| {
                if let Err(err) = calibox_transport::net::set_routing_mark(prev) {
                    tracing::warn!(%err, prev, "failed to restore previous routing mark on rollback");
                }
            }));
        }
        // Hold the bound services unpolled until the last fallible setup operation succeeds.
        let mut servers: Vec<(&'static str, calibox_tun::Service)> = Vec::new();
        if cfg.api.enable {
            let listener =
                calibox_transport::net::listen_tcp_with_interface(cfg.api.listen, false, None)?;
            let ui_dir = cfg.api.ui.clone().or_else(|| {
                let default_ui = cfg.config.data_dir.as_ref()?.join("ui");
                (cfg.config.updates.ui.is_some() || default_ui.is_dir()).then_some(default_ui)
            });
            servers.push((
                "api",
                Box::pin(calibox_webapi::serve_with_ui(
                    listener,
                    cfg.api.secret.clone(),
                    ui_dir,
                    engine.clone(),
                )),
            ));
        }
        if cfg.dns.enable {
            servers.push((
                "dns",
                Box::pin(calibox_dns::prepare(engine.dns.clone(), cfg.dns.listen).await?),
            ));
        }
        let perf = cfg.perf.resolve();
        for inbound in &cfg.inbounds {
            let use_nat = inbound
                .node
                .option("fullcone")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let service = Listener::new_with_perf(inbound, perf)?
                .start(packet_handler(engine.clone(), use_nat))
                .await?;
            servers.push(("inbound", Box::pin(service)));
        }
        if let Some(tun) = &cfg.proxy.tun {
            let settings = build_tun_settings(tun, cfg, perf, engine.dns.hijacks_to_system());
            let name = tun.inbound.clone();
            let handler = calibox_transport::Tagged::wrap(
                packet_handler(engine.clone(), settings.endpoint_independent_nat),
                calibox_transport::Ingress {
                    interface: Some(settings.device.as_str().into()),
                    ..Default::default()
                },
            );
            servers.push((
                "tun",
                match &runtime.vpn {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    Some(fds) => {
                        calibox_tun::prepare_fd(fds.tun.try_clone()?, settings, name, handler)?
                    }
                    _ => {
                        calibox_tun::prepare_cached(
                            settings,
                            name,
                            handler,
                            Some(&runtime.tun_cache),
                        )
                        .await?
                    }
                },
            ));
        }
        let guard = if let Some(binding) = &cfg.proxy.system_proxy {
            let inbound = cfg.inbound(&binding.inbound)?;
            Some(
                runtime
                    .os
                    .system_proxy(&inbound.node.kind, inbound.listen)?,
            )
        } else {
            None
        };
        if let Some(proxy_guard) = guard {
            tasks.spawn_auxiliary("system-proxy-guard", async move {
                let _guard = proxy_guard;
                std::future::pending::<Result<()>>().await
            });
        }
        let stats_engine = engine.clone();
        tasks.spawn_auxiliary("stats-loop", async move {
            stats_engine.run_stats_loop().await;
            Ok(())
        });
        if engine.has_auto_groups() {
            let hc_engine = engine.clone();
            tasks.spawn_auxiliary("group-healthcheck", async move {
                hc_engine.run_group_healthcheck_loop().await;
                Ok(())
            });
        }
        for (name, server) in servers {
            tasks.spawn_critical(name, server);
        }
        if let Some(guard) = mark_rollback.as_mut() {
            guard.disarm();
        }
        Ok(())
    }
    fn publish(&self) {
        self.published
            .store(true, std::sync::atomic::Ordering::Release);
        self.engine.apply_published_perf();
        let runtime = self.engine.runtime.as_ref().unwrap();
        if let Ok(paths) = resolve_runtime_paths(&self.cfg) {
            *runtime.paths.write() = paths;
        }
        let mut current = runtime.current.write();
        if let Some(old) = current.upgrade()
            && !Arc::ptr_eq(&old, &self.engine)
        {
            old.stats.retired.cancel();
            old.flush_stats_sync();
        }
        if self.cfg.proxy.tun.is_none() {
            runtime.tun_cache.clear();
        }
        *current = Arc::downgrade(&self.engine);
        drop(current);
        if !self.engine.needs_owner() {
            platform::stop_process_lookup();
        }
        *runtime.updates.write() = self.cfg.config.updates.clone();
        let next_updates = Some(self.cfg.config.updates.clone());
        runtime.updates_schedule.send_if_modified(|cur| {
            if *cur != next_updates {
                *cur = next_updates;
                true
            } else {
                false
            }
        });
        calibox_webapi::monitor::set_redact_logs(self.cfg.api.redact_logs);
        calibox_webapi::monitor::set_log_level(self.engine.log_level().as_str());
        platform::notify_ready();
        tracing::info!(
            dns = self.cfg.dns.enable,
            inbounds = self.cfg.inbounds.len(),
            "calibox-core starting"
        );
    }
    fn prepare_shutdown(&self) {
        self.engine.stats.retired.cancel();
    }
    fn retire(&self) {
        self.engine.stats.retired.cancel();
        if let Some(runtime) = &self.engine.runtime {
            runtime.tun_cache.clear();
        }
        self.engine.flush_stats_sync();
        if self.published.load(std::sync::atomic::Ordering::Acquire) {
            self.engine.save_fakeip_restart_snapshot();
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
async fn run(
    path: &Path,
    cfg: Config,
    os: Arc<dyn Platform>,
    check: bool,
    vpn: Option<VpnFds>,
) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let inherited = vpn.map(|fds| InheritedTun {
        tun: fds.tun,
        stop: Some(fds.stop),
    });
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let inherited = vpn.map(|fds| match fds {});
    run_with_inherited(path, cfg, os, check, inherited).await
}

async fn run_with_inherited(
    path: &Path,
    cfg: Config,
    os: Arc<dyn Platform>,
    check: bool,
    vpn: Option<InheritedTun>,
) -> Result<()> {
    let _ = run_with_cli_overrides(path, cfg, os, check, vpn, None, None, None).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_with_cli_overrides(
    path: &Path,
    mut cfg: Config,
    os: Arc<dyn Platform>,
    check: bool,
    vpn: Option<InheritedTun>,
    cli_data_dir: Option<PathBuf>,
    cli_ext_ctl: Option<std::net::SocketAddr>,
    exec_ctx: Option<ExecContext>,
) -> Result<Option<ExecContext>> {
    let (handle, supervisor) = reload::channel();
    let paths = resolve_runtime_paths(&cfg)?;
    let initial_template = cfg.proxy.tun.clone();
    let mut initial_override = None;
    let mut initial_dns_patch = crate::state::DnsRuntimePatch::default();
    let mut initial_tun_patch = crate::state::TunRuntimePatch::default();
    let mut initial_allow_lan = None;
    #[cfg(unix)]
    let host_vpn = android_bridge::has_host_vpn_control();
    #[cfg(not(unix))]
    let host_vpn = false;
    let effective_persist_runtime = if check {
        cfg.config.persist.runtime_config
    } else {
        crate::state::RuntimeConfigStore::effective_persist_enabled(
            cfg.config.data_dir.as_deref(),
            cfg.config.persist.runtime_config,
        )?
    };
    if !check
        && effective_persist_runtime
        && let Some(data_dir) = cfg.config.data_dir.as_deref()
    {
        let saved = match crate::state::RuntimeConfigStore::open_for_startup(data_dir)? {
            Some(store) => store.load()?,
            None => Default::default(),
        };
        let base_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut modified = false;
        if let Some(dp) = saved.dns_patch {
            if let Err(err) = dp.apply_to(&mut cfg.dns, base_dir) {
                tracing::warn!(%err, "ignoring incompatible persisted dns-patch on startup");
            } else {
                initial_dns_patch = dp;
                modified = true;
            }
        }
        if vpn.is_none()
            && !host_vpn
            && let Some(ov) = saved.tun_enable
        {
            initial_override = Some(ov);
            apply_tun_override(&mut cfg, ov, &initial_template)?;
            modified = true;
        }
        if let Some(tp) = saved.tun_patch {
            if let Some(tun) = &mut cfg.proxy.tun {
                tp.apply_to(&mut tun.options);
                modified = true;
            }
            initial_tun_patch = tp;
        }
        if modified {
            cfg.validate()?;
        }
        if let Some(allow) = saved.allow_lan {
            let configured: Vec<_> = cfg.inbounds.iter().map(|i| i.listen).collect();
            cfg.set_allow_lan(allow);
            if let Err(err) = cfg.validate() {
                tracing::warn!(%err, "ignoring incompatible persisted allow-lan on startup");
                for (inbound, listen) in cfg.inbounds.iter_mut().zip(configured) {
                    inbound.listen = listen;
                }
            } else {
                initial_allow_lan = Some(allow);
            }
        }
    }
    let (updates_schedule, updates_rx) = tokio::sync::watch::channel(None);
    let runtime = Arc::new(Runtime {
        path: path.to_owned(),
        os,
        vpn,
        exec_ctx: exec_ctx.clone(),
        restart_requested: std::sync::atomic::AtomicBool::new(false),
        restart_signal: tokio::sync::Notify::new(),
        handle,
        updates: parking_lot::RwLock::new(cfg.config.updates.clone()),
        updates_schedule,
        cli_data_dir,
        cli_ext_ctl,
        paths: parking_lot::RwLock::new(paths),
        tun_override: parking_lot::RwLock::new(initial_override),
        tun_template: parking_lot::RwLock::new(initial_template),
        dns_patch: parking_lot::RwLock::new(initial_dns_patch),
        tun_patch: parking_lot::RwLock::new(initial_tun_patch),
        allow_lan: parking_lot::RwLock::new(initial_allow_lan),
        tun_cache: Default::default(),
        operation: Default::default(),
        current: Default::default(),
    });
    #[cfg(windows)]
    let _congestion_driver = platform::CongestionDriver;
    let initial = runtime.prepare(cfg, check)?;
    if check {
        println!("configuration valid");
        return Ok(None);
    }
    let auto_update_task = tokio::spawn(runtime.clone().run_auto_updates(updates_rx));
    let net_change_task = {
        let mut net_rx = calibox_transport::net::subscribe_network_changes();
        let rt = runtime.clone();
        tokio::spawn(async move {
            while net_rx.changed().await.is_ok() {
                if let Some(active) = rt.current.read().upgrade() {
                    tracing::info!(
                        "physical network change or wake detected; invalidating stale upstream sessions"
                    );
                    active.on_network_changed();
                }
            }
        })
    };
    #[cfg(unix)]
    let sighup_task = if runtime.vpn.is_none() {
        use tokio::signal::unix::{SignalKind, signal};
        let mut hup = signal(SignalKind::hangup())?;
        let rt = runtime.clone();
        Some(tokio::spawn(async move {
            while hup.recv().await.is_some() {
                rt.reload_from_sighup().await;
            }
        }))
    } else {
        None
    };
    #[cfg(windows)]
    let paramchange_task = {
        let notify = platform::windows_reload_notify();
        let rt = runtime.clone();
        tokio::spawn(async move {
            loop {
                notify.notified().await;
                rt.reload_from_sighup().await;
            }
        })
    };
    let rt_shutdown = runtime.clone();
    let shutdown = async move {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(fds) = &rt_shutdown.vpn
            && let Some(stop_fd) = &fds.stop
        {
            let fd = stop_fd.try_clone()?;
            // SAFETY: the registration owns the duplicated descriptor until drop.
            let stop = unsafe { tokio::io::unix::AsyncFd::register(fd) }?;
            let _ready = stop.readable().await?;
            platform::notify_stopping();
            return Ok::<_, anyhow::Error>(());
        }
        let sig = platform::shutdown_signal()?;
        tokio::select! {
            _ = sig => {
                platform::notify_stopping();
            }
            _ = rt_shutdown.restart_signal.notified() => {
                platform::notify_reloading();
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let res = supervisor.run_until(Arc::new(initial), shutdown).await;
    auto_update_task.abort();
    net_change_task.abort();
    #[cfg(unix)]
    if let Some(task) = sighup_task {
        task.abort();
    }
    #[cfg(windows)]
    paramchange_task.abort();
    runtime.tun_cache.clear();
    res?;
    if runtime
        .restart_requested
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Ok(exec_ctx);
    }
    Ok(None)
}

fn packet_handler(engine: Arc<Engine>, use_nat: bool) -> Arc<dyn calibox_transport::Handler> {
    if use_nat {
        let mappings = engine.udp_endpoints.clone();
        Arc::new(fullcone::PacketHandler {
            endpoint: None,
            engine,
            mappings,
        })
    } else {
        engine
    }
}

#[cfg(test)]
pub(crate) async fn spawn_test_supervised_runtime(
    path: &Path,
) -> Result<(
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<()>>,
)> {
    let cfg = Config::load(path)?;
    let (handle, supervisor) = reload::channel();
    let paths = resolve_runtime_paths(&cfg)?;
    let initial_template = cfg.proxy.tun.clone();
    let (updates_schedule, _updates_rx) = tokio::sync::watch::channel(None);
    let runtime = Arc::new(Runtime {
        path: path.to_owned(),
        os: Arc::new(platform::Native),
        vpn: None,
        exec_ctx: None,
        restart_requested: std::sync::atomic::AtomicBool::new(false),
        restart_signal: tokio::sync::Notify::new(),
        handle,
        updates: parking_lot::RwLock::new(cfg.config.updates.clone()),
        updates_schedule,
        cli_data_dir: None,
        cli_ext_ctl: None,
        paths: parking_lot::RwLock::new(paths),
        tun_override: parking_lot::RwLock::new(None),
        tun_template: parking_lot::RwLock::new(initial_template),
        dns_patch: parking_lot::RwLock::new(Default::default()),
        tun_patch: parking_lot::RwLock::new(Default::default()),
        allow_lan: parking_lot::RwLock::new(None),
        tun_cache: Default::default(),
        operation: Default::default(),
        current: Default::default(),
    });
    let initial = runtime.prepare(cfg, false)?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        supervisor
            .run_until(Arc::new(initial), async move {
                let _ = stop_rx.await;
                Ok(())
            })
            .await
    });
    Ok((stop_tx, join))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reload::Generation;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn m6_routing_mark_rollback_and_check_mode_never_mutates_mark() -> Result<()> {
        // 1. Verify RoutingMarkRollback restores previous mark on drop unless disarmed.
        let simulated_mark = Arc::new(AtomicU32::new(0x51a7));
        {
            let prev = simulated_mark.load(Ordering::Acquire);
            simulated_mark.store(0x9999, Ordering::Release);
            let m = simulated_mark.clone();
            let _guard = RoutingMarkRollback::new(prev, move |p| {
                m.store(p, Ordering::Release);
            });
            // Drop without disarming simulates early error return.
        }
        assert_eq!(simulated_mark.load(Ordering::Acquire), 0x51a7);
        {
            let prev = simulated_mark.load(Ordering::Acquire);
            simulated_mark.store(0x2222, Ordering::Release);
            let m = simulated_mark.clone();
            let mut guard = RoutingMarkRollback::new(prev, move |p| {
                m.store(p, Ordering::Release);
            });
            guard.disarm();
        }
        assert_eq!(simulated_mark.load(Ordering::Acquire), 0x2222);

        // 2. Verify `run_cli_with_exec(..., check = true)` does not set process routing_mark
        //    and `start_classified` fails cleanly on an occupied WebAPI port (using listen_tcp_with_interface).
        let dir = tempfile::tempdir()?;
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let api_port = occupied.local_addr()?.port();
        let probe_in = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let in_port = probe_in.local_addr()?.port();
        drop(probe_in);

        let cfg_path = dir.path().join("config.yaml");
        let yaml = format!(
            r#"
config:
  data-dir: "{}"
  on-unprivileged:
    default: degrade
api:
  enable: true
  listen: "127.0.0.1:{api_port}"
dns:
  enable: false
inbounds:
  - {{ name: mixed-in, type: mixed, listen: "127.0.0.1:{in_port}" }}
proxy:
  tun:
    inbound: mixed-in
    auto-route: true
    linux: {{ routing-mark: 1234 }}
route: ['MATCH,DIRECT']
"#,
            dir.path().display()
        );
        std::fs::write(&cfg_path, &yaml)?;

        let mark_before = calibox_transport::net::routing_mark();
        let check_res = run_cli_with_exec(&cfg_path, true, None, None, None).await?;
        assert!(check_res.is_none());
        assert_eq!(
            calibox_transport::net::routing_mark(),
            mark_before,
            "check=true must never call set_routing_mark"
        );

        let cfg = Config::parse(&cfg_path, &yaml)?;
        let (handle, _supervisor) = reload::channel();
        let paths = resolve_runtime_paths(&cfg)?;
        let (updates_schedule, _updates_rx) = tokio::sync::watch::channel(None);
        let runtime = Arc::new(Runtime {
            path: cfg_path,
            os: Arc::new(platform::Native),
            vpn: None,
            exec_ctx: None,
            restart_requested: std::sync::atomic::AtomicBool::new(false),
            restart_signal: tokio::sync::Notify::new(),
            handle,
            updates: parking_lot::RwLock::new(cfg.config.updates.clone()),
            updates_schedule,
            cli_data_dir: None,
            cli_ext_ctl: None,
            paths: parking_lot::RwLock::new(paths),
            tun_override: parking_lot::RwLock::new(None),
            tun_template: parking_lot::RwLock::new(None),
            dns_patch: parking_lot::RwLock::new(Default::default()),
            tun_patch: parking_lot::RwLock::new(Default::default()),
            allow_lan: parking_lot::RwLock::new(None),
            tun_cache: Default::default(),
            operation: Default::default(),
            current: Default::default(),
        });
        let services = runtime.prepare(cfg, false)?;
        let mut tasks = reload::GenerationTasks::new();
        let res = services.start_classified(&mut tasks).await;
        assert!(res.is_err(), "API port conflict must fail start_classified");
        assert_eq!(calibox_transport::net::routing_mark(), mark_before);

        drop(occupied);
        Ok(())
    }

    #[test]
    fn restart_args_and_stale_backup_cleanup() {
        let ctx = ExecContext {
            exe_path: PathBuf::from("/opt/calibox/calibox-core"),
            config_path: PathBuf::from("/etc/calibox/config.yaml"),
            data_dir: Some(PathBuf::from("/var/lib/calibox")),
            ext_ctl: Some("127.0.0.1:9090".to_owned()),
        };
        let args: Vec<String> = build_restart_args(&ctx)
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-d",
                "/var/lib/calibox",
                "-c",
                "/etc/calibox/config.yaml",
                "-ext-ctl",
                "127.0.0.1:9090"
            ]
        );

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("calibox-core.exe");
        let stale = dir.path().join(".core-backup-1234");
        let keep = dir.path().join("config.yaml");
        std::fs::write(&exe, b"bin").unwrap();
        std::fs::write(&stale, b"old").unwrap();
        std::fs::write(&keep, b"cfg").unwrap();
        cleanup_stale_core_backups(&exe);
        assert!(exe.exists());
        assert!(keep.exists());
        assert!(!stale.exists());
    }

    #[test]
    fn tun_settings_preserve_dns_hijack_independently_of_dns_enable() {
        for (enable, hijack) in [(true, true), (true, false), (false, true), (false, false)] {
            let yaml = format!(
                r#"
dns:
  enable: {enable}
  hijack-dns: {hijack}
  ns: ['1.1.1.1']
proxy:
  tun:
    inbound: local
    auto-route: true
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
route:
  - MATCH,DIRECT
"#
            );
            let cfg = Config::parse(Path::new("test.yaml"), &yaml).unwrap();
            let tun = cfg.proxy.tun.as_ref().unwrap();
            let settings = build_tun_settings(tun, &cfg, cfg.perf.resolve(), false);
            assert_eq!(settings.dns_enabled, enable);
            assert_eq!(settings.dns_hijack, hijack);
            let settings = build_tun_settings(tun, &cfg, cfg.perf.resolve(), true);
            assert_eq!(settings.dns_hijack, enable && hijack);
        }
    }

    #[tokio::test]
    async fn engine_startup_path_check_and_tun_lan_settings() -> Result<()> {
        use calibox_webapi::Control as _;

        let dir = tempfile::tempdir()?;
        let startup_cfg = dir.path().join("startup.yaml");
        let other_cfg = dir.path().join("other.yaml");
        let data_dir_json = serde_json::to_string(dir.path())?;
        let tun_extra = if cfg!(target_os = "linux") {
            "linux: { auto-redirect: true, include-interface: ['docker0'] }"
        } else {
            "auto-route: true"
        };
        let yaml_local = format!(
            r#"
config:
  data-dir: {data_dir_json}
  on-unprivileged:
    default: degrade
dns:
  enable: false
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:1080' }}
proxy:
  tun:
    inbound: local
    {tun_extra}
route:
  - MATCH,DIRECT
"#
        );
        std::fs::write(&startup_cfg, &yaml_local)?;
        std::fs::write(&other_cfg, &yaml_local)?;

        let mut cfg = Config::parse(&startup_cfg, &yaml_local)?;
        let tun = cfg.proxy.tun.as_ref().unwrap();
        let local_settings = build_tun_settings(tun, &cfg, cfg.perf.resolve(), false);
        assert!(!local_settings.allow_lan);
        #[cfg(target_os = "linux")]
        assert_eq!(local_settings.linux.include_interface, vec!["docker0"]);

        cfg.set_allow_lan(true);
        let lan_settings = build_tun_settings(
            cfg.proxy.tun.as_ref().unwrap(),
            &cfg,
            cfg.perf.resolve(),
            false,
        );
        assert!(lan_settings.allow_lan);

        let (handle, _supervisor) = reload::channel();
        let paths = resolve_runtime_paths(&cfg)?;
        let (updates_schedule, _updates_rx) = tokio::sync::watch::channel(None);
        let runtime = Arc::new(Runtime {
            path: startup_cfg.clone(),
            os: Arc::new(platform::Native),
            vpn: None,
            exec_ctx: None,
            restart_requested: std::sync::atomic::AtomicBool::new(false),
            restart_signal: tokio::sync::Notify::new(),
            handle,
            updates: parking_lot::RwLock::new(cfg.config.updates.clone()),
            updates_schedule,
            cli_data_dir: None,
            cli_ext_ctl: None,
            paths: parking_lot::RwLock::new(paths),
            tun_override: parking_lot::RwLock::new(None),
            tun_template: parking_lot::RwLock::new(None),
            dns_patch: parking_lot::RwLock::new(Default::default()),
            tun_patch: parking_lot::RwLock::new(Default::default()),
            allow_lan: parking_lot::RwLock::new(None),
            tun_cache: Default::default(),
            operation: Default::default(),
            current: Default::default(),
        });
        let services = runtime.prepare(cfg, false)?;
        assert!(
            services
                .engine
                .is_startup_config_path(startup_cfg.to_str().unwrap())
        );
        assert!(
            !services
                .engine
                .is_startup_config_path(other_cfg.to_str().unwrap())
        );
        assert!(!services.engine.is_startup_config_path("/nonexistent.yaml"));
        Ok(())
    }
}
