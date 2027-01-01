//! macOS desktop system proxy configuration via `/usr/sbin/networksetup`.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(target_os = "macos")]
use std::ffi::CStr;
use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const BACKUP_FILE_NAME: &str = ".system-proxy-backup.json";
const DEFAULT_BYPASS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "::1",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "*.local",
];

static ACTIVE: AtomicBool = AtomicBool::new(false);

fn recovery_dir() -> &'static Mutex<Option<PathBuf>> {
    static DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    DIR.get_or_init(Default::default)
}

/// Configure the directory storing the crash-recovery proxy backup file.
pub fn set_recovery_dir(dir: Option<&Path>) {
    *recovery_dir().lock() = dir.map(Path::to_path_buf);
}

fn backup_path(dir: &Path) -> PathBuf {
    dir.join(BACKUP_FILE_NAME)
}

/// An enabled macOS network service discovered from `networksetup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkService {
    pub name: String,
    pub device: Option<String>,
}

trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
}

struct NetworksetupRunner;

impl Runner for NetworksetupRunner {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(NETWORKSETUP)
            .args(args)
            .output()
            .with_context(|| format!("failed to execute {NETWORKSETUP}"))?;
        ensure!(
            output.status.success(),
            "networksetup {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ProxyState {
    enabled: bool,
    server: String,
    port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceSnapshot {
    name: String,
    web: ProxyState,
    secure_web: ProxyState,
    socks: ProxyState,
    bypass_domains: Vec<String>,
}

fn is_virtual_device(dev: &str) -> bool {
    let lower = dev.to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("gif")
        || lower.starts_with("stf")
        || lower.starts_with("lo")
}

/// Parse `networksetup -listnetworkserviceorder`, returning enabled hardware-backed services.
fn parse_network_service_order(text: &str) -> Vec<NetworkService> {
    let mut services = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('(') {
            if let Some(after) = rest.strip_prefix("*)") {
                let _ = after;
                current = None;
                continue;
            }
            if let Some((index, name)) = rest.split_once(')') {
                let idx = index.trim();
                if !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit()) {
                    let svc = name.trim();
                    current = (!svc.is_empty()).then(|| svc.to_owned());
                    continue;
                }
                if let Some(dev_part) = trimmed.split_once("Device:").map(|(_, d)| d) {
                    let dev = dev_part.trim().trim_end_matches(')').trim();
                    if let Some(name) = current.take()
                        && !is_virtual_device(dev)
                    {
                        services.push(NetworkService {
                            name,
                            device: Some(dev.to_owned()),
                        });
                    }
                }
            }
        }
    }
    services
}

/// Parse `networksetup -listallnetworkservices`, skipping header and disabled `*` services.
fn parse_all_network_services(text: &str) -> Vec<NetworkService> {
    let mut services = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("An asterisk (*)") || trimmed.starts_with('*')
        {
            continue;
        }
        services.push(NetworkService {
            name: trimmed.to_owned(),
            device: None,
        });
    }
    services
}

#[cfg(target_os = "macos")]
fn active_bsd_interfaces() -> HashSet<String> {
    let mut out = HashSet::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list of interface addresses into `addrs`.
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return out;
    }
    let mut cur = addrs;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node returned by getifaddrs.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let flags = ifa.ifa_flags as i32;
            let up_running = (flags & libc::IFF_UP) != 0 && (flags & libc::IFF_RUNNING) != 0;
            // SAFETY: `ifa_addr` is non-null.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
            if up_running && matches!(family, libc::AF_INET | libc::AF_INET6) {
                // SAFETY: `ifa_name` is a NUL-terminated C string.
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                if !is_virtual_device(&name) {
                    out.insert(name);
                }
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `addrs` was allocated by getifaddrs.
    unsafe { libc::freeifaddrs(addrs) };
    out
}

fn active_services_with(
    runner: &dyn Runner,
    active_devs: &HashSet<String>,
) -> Result<Vec<NetworkService>> {
    let order = runner
        .run(&["-listnetworkserviceorder"])
        .map(|s| parse_network_service_order(&s))
        .unwrap_or_default();
    if !order.is_empty() {
        let preferred: Vec<NetworkService> = order
            .iter()
            .filter(|svc| {
                svc.device
                    .as_deref()
                    .is_some_and(|dev| active_devs.contains(dev))
            })
            .cloned()
            .collect();
        if !preferred.is_empty() {
            return Ok(preferred);
        }
        return Ok(order);
    }
    let fallback = runner
        .run(&["-listallnetworkservices"])
        .map(|s| parse_all_network_services(&s))
        .unwrap_or_default();
    if fallback.is_empty() {
        bail!("no enabled macOS network service found via networksetup");
    }
    Ok(fallback)
}

/// Discover active physical macOS network services via `networksetup`.
#[cfg(target_os = "macos")]
pub fn list_active_network_services() -> Result<Vec<NetworkService>> {
    active_services_with(&NetworksetupRunner, &active_bsd_interfaces())
}

fn parse_proxy_state(text: &str) -> ProxyState {
    let mut state = ProxyState::default();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Enabled:") {
            state.enabled = val.trim().eq_ignore_ascii_case("yes");
        } else if let Some(val) = trimmed.strip_prefix("Server:") {
            state.server = val.trim().to_owned();
        } else if let Some(val) = trimmed.strip_prefix("Port:") {
            state.port = val.trim().parse::<u16>().unwrap_or(0);
        }
    }
    state
}

fn parse_bypass_domains(text: &str) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with("There aren't any Bypass Domains") {
        return Vec::new();
    }
    trimmed
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn normalize_host(address: SocketAddr) -> Result<String> {
    ensure!(address.port() != 0, "system proxy port must be non-zero");
    let ip = match address.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    Ok(ip.to_string())
}

fn snapshot_service(runner: &dyn Runner, name: &str) -> Result<ServiceSnapshot> {
    let web = parse_proxy_state(&runner.run(&["-getwebproxy", name])?);
    let secure_web = parse_proxy_state(&runner.run(&["-getsecurewebproxy", name])?);
    let socks = parse_proxy_state(&runner.run(&["-getsocksfirewallproxy", name])?);
    let bypass_domains = runner
        .run(&["-getproxybypassdomains", name])
        .map(|s| parse_bypass_domains(&s))
        .unwrap_or_default();
    Ok(ServiceSnapshot {
        name: name.to_owned(),
        web,
        secure_web,
        socks,
        bypass_domains,
    })
}

fn restore_one(
    runner: &dyn Runner,
    service: &str,
    set_cmd: &str,
    state_cmd: &str,
    prev: &ProxyState,
) -> Result<()> {
    if !prev.server.is_empty() && prev.port != 0 {
        let port = prev.port.to_string();
        runner.run(&[set_cmd, service, &prev.server, &port])?;
    }
    let state = if prev.enabled { "on" } else { "off" };
    runner.run(&[state_cmd, service, state])?;
    Ok(())
}

fn restore_snapshot(runner: &dyn Runner, snap: &ServiceSnapshot) -> Result<()> {
    restore_one(
        runner,
        &snap.name,
        "-setwebproxy",
        "-setwebproxystate",
        &snap.web,
    )?;
    restore_one(
        runner,
        &snap.name,
        "-setsecurewebproxy",
        "-setsecurewebproxystate",
        &snap.secure_web,
    )?;
    restore_one(
        runner,
        &snap.name,
        "-setsocksfirewallproxy",
        "-setsocksfirewallproxystate",
        &snap.socks,
    )?;
    if snap.bypass_domains.is_empty() {
        runner.run(&["-setproxybypassdomains", &snap.name, "Empty"])?;
    } else {
        let mut args = Vec::with_capacity(2 + snap.bypass_domains.len());
        args.push("-setproxybypassdomains");
        args.push(&snap.name);
        for d in &snap.bypass_domains {
            args.push(d);
        }
        runner.run(&args)?;
    }
    Ok(())
}

fn save_proxy_backup(path: &Path, snaps: &[ServiceSnapshot]) -> Result<()> {
    if snaps.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("remove macOS system proxy backup file"),
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let json = serde_json::to_vec(snaps)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, json).context("write temporary macOS system proxy backup file")?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).context("commit macOS system proxy backup file");
    }
    Ok(())
}

fn restore_all(runner: &dyn Runner, snaps: &[ServiceSnapshot]) -> Vec<ServiceSnapshot> {
    let mut remaining = Vec::new();
    for snap in snaps {
        if let Err(error) = restore_snapshot(runner, snap) {
            tracing::warn!(service = %snap.name, %error, "failed to restore macOS system proxy");
            remaining.push(snap.clone());
        }
    }
    remaining
}

/// Restore a previous system proxy snapshot if an earlier process crashed before `Guard::drop`.
pub fn recover_stale_system_proxy(data_dir: Option<&Path>) {
    recover_stale_with(&NetworksetupRunner, data_dir);
}

/// Whether `networksetup -listnetworkserviceorder` knows the service, disabled or not.
fn service_exists(order: &str, name: &str) -> bool {
    order.lines().any(|line| {
        line.trim()
            .strip_prefix('(')
            .and_then(|line| line.split_once(") "))
            .is_some_and(|(_, listed)| listed == name)
    })
}

fn recover_stale_file(runner: &dyn Runner, path: &Path) -> Result<Vec<ServiceSnapshot>> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).context("read macOS system proxy backup file"),
    };
    match serde_json::from_str::<Vec<ServiceSnapshot>>(&raw) {
        Ok(snaps) => {
            let mut remaining = restore_all(runner, &snaps);
            // A service that was deleted since then must not block the system proxy for good.
            if !remaining.is_empty()
                && let Ok(order) = runner.run(&["-listnetworkserviceorder"])
                && !order.trim().is_empty()
            {
                remaining.retain(|snap| service_exists(&order, &snap.name));
            }
            let _ = save_proxy_backup(path, &remaining);
            ensure!(
                remaining.is_empty(),
                "failed to restore stale macOS system proxy backup"
            );
            tracing::info!("recovered stale macOS system proxy from crash backup");
            Ok(snaps)
        }
        Err(error) => {
            tracing::warn!(%error, "removing corrupted macOS system proxy backup file");
            let _ = fs::remove_file(path);
            Ok(Vec::new())
        }
    }
}

fn recover_stale_with(runner: &dyn Runner, data_dir: Option<&Path>) {
    if ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let Some(dir) = data_dir else {
        return;
    };
    let _ = recover_stale_file(runner, &backup_path(dir));
}

struct GuardState {
    closed: bool,
    previous: Vec<ServiceSnapshot>,
}

/// RAII guard restoring the previous macOS `networksetup` proxy settings on drop.
pub struct Guard {
    runner: Box<dyn Runner>,
    enable_http: bool,
    enable_socks: bool,
    host: String,
    port: String,
    backup_file: Option<PathBuf>,
    state: Mutex<GuardState>,
}

fn apply_proxy_to_service(
    runner: &dyn Runner,
    snap: &ServiceSnapshot,
    enable_http: bool,
    enable_socks: bool,
    host: &str,
    port: &str,
) -> Result<()> {
    if enable_http {
        runner.run(&["-setwebproxy", &snap.name, host, port])?;
        runner.run(&["-setwebproxystate", &snap.name, "on"])?;
        runner.run(&["-setsecurewebproxy", &snap.name, host, port])?;
        runner.run(&["-setsecurewebproxystate", &snap.name, "on"])?;
    }
    if enable_socks {
        runner.run(&["-setsocksfirewallproxy", &snap.name, host, port])?;
        runner.run(&["-setsocksfirewallproxystate", &snap.name, "on"])?;
    }
    if snap.bypass_domains.is_empty() {
        let mut args = Vec::with_capacity(2 + DEFAULT_BYPASS.len());
        args.push("-setproxybypassdomains");
        args.push(&snap.name);
        args.extend_from_slice(DEFAULT_BYPASS);
        runner.run(&args)?;
    }
    Ok(())
}

impl Guard {
    /// Apply the active system proxy to any newly active macOS network services.
    #[cfg(target_os = "macos")]
    pub fn refresh(&self) {
        self.refresh_with(&active_bsd_interfaces());
    }

    fn refresh_with(&self, active_devs: &HashSet<String>) {
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        let Ok(services) = active_services_with(self.runner.as_ref(), active_devs) else {
            return;
        };
        for svc in services {
            if state.previous.iter().any(|s| s.name == svc.name) {
                continue;
            }
            let snap = match snapshot_service(self.runner.as_ref(), &svc.name) {
                Ok(snap) => snap,
                Err(error) => {
                    tracing::warn!(
                        service = %svc.name,
                        %error,
                        "failed to snapshot macOS network service proxy"
                    );
                    continue;
                }
            };
            state.previous.push(snap.clone());
            if let Some(ref path) = self.backup_file
                && let Err(error) = save_proxy_backup(path, &state.previous)
            {
                tracing::warn!(%error, "failed to update macOS system proxy backup file");
                state.previous.pop();
                continue;
            }
            if let Err(error) = apply_proxy_to_service(
                self.runner.as_ref(),
                &snap,
                self.enable_http,
                self.enable_socks,
                &self.host,
                &self.port,
            ) {
                tracing::warn!(
                    service = %svc.name,
                    %error,
                    "failed to apply macOS system proxy to network service"
                );
                let _ = restore_snapshot(self.runner.as_ref(), &snap);
                state.previous.pop();
                if let Some(ref path) = self.backup_file {
                    let _ = save_proxy_backup(path, &state.previous);
                }
            }
        }
    }

    /// Synchronously restore all modified network services and mark this guard closed.
    pub fn restore_and_close(&self) {
        let snaps = {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.closed = true;
            std::mem::take(&mut state.previous)
        };
        let remaining = restore_all(self.runner.as_ref(), &snaps);
        if let Some(ref path) = self.backup_file {
            let _ = save_proxy_backup(path, &remaining);
        }
        ACTIVE.store(false, Ordering::Release);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.restore_and_close();
    }
}

/// Enable the macOS system proxy for `address` via `networksetup` and restore it when dropped.
#[cfg(target_os = "macos")]
pub fn system_proxy(kind: &str, address: SocketAddr) -> Result<Guard> {
    let backup_file = recovery_dir().lock().clone().map(|d| backup_path(&d));
    enable_with(
        Box::new(NetworksetupRunner),
        &active_bsd_interfaces(),
        kind,
        address,
        backup_file,
    )
}

fn enable_with(
    runner: Box<dyn Runner>,
    active_devs: &HashSet<String>,
    kind: &str,
    address: SocketAddr,
    backup_file: Option<PathBuf>,
) -> Result<Guard> {
    let (enable_http, enable_socks) = match kind {
        "http" => (true, false),
        "socks" | "socks5" => (false, true),
        "mixed" => (true, true),
        _ => bail!("unsupported system proxy inbound type '{kind}'"),
    };
    let host = normalize_host(address)?;
    let port = address.port().to_string();

    ensure!(
        !ACTIVE.swap(true, Ordering::AcqRel),
        "system proxy already active"
    );
    let res = (|| -> Result<Guard> {
        let recovered = match backup_file {
            Some(ref path) => recover_stale_file(runner.as_ref(), path)?,
            None => Vec::new(),
        };
        let services = active_services_with(runner.as_ref(), active_devs)?;
        let mut previous = Vec::with_capacity(services.len());
        for svc in &services {
            if let Some(orig) = recovered.iter().find(|s| s.name == svc.name) {
                previous.push(orig.clone());
            } else {
                previous.push(snapshot_service(runner.as_ref(), &svc.name)?);
            }
        }
        if let Some(ref path) = backup_file {
            save_proxy_backup(path, &previous)?;
        }
        let mut applied = Vec::new();
        for snap in &previous {
            let step = apply_proxy_to_service(
                runner.as_ref(),
                snap,
                enable_http,
                enable_socks,
                &host,
                &port,
            );
            if let Err(err) = step {
                applied.push(snap.clone());
                let remaining = restore_all(runner.as_ref(), &applied);
                if let Some(ref path) = backup_file {
                    let _ = save_proxy_backup(path, &remaining);
                }
                return Err(err);
            }
            applied.push(snap.clone());
        }
        Ok(Guard {
            runner,
            enable_http,
            enable_socks,
            host,
            port,
            backup_file,
            state: Mutex::new(GuardState {
                closed: false,
                previous,
            }),
        })
    })();
    if res.is_err() {
        ACTIVE.store(false, Ordering::Release);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashMap, sync::Arc};

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[derive(Default)]
    struct MockRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        responses: HashMap<String, String>,
    }

    impl Runner for MockRunner {
        fn run(&self, args: &[&str]) -> Result<String> {
            self.calls
                .lock()
                .push(args.iter().map(|s| (*s).to_owned()).collect());
            let key = args.join(" ");
            Ok(self.responses.get(&key).cloned().unwrap_or_default())
        }
    }

    fn sample_order() -> &'static str {
        r#"An asterisk (*) denotes that a network service is disabled.
(1) Ethernet
(Hardware Port: Ethernet, Device: en0)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en1)

(*) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(3) WireGuard
(Hardware Port: VPN, Device: utun4)
"#
    }

    #[test]
    fn parses_service_order_and_skips_disabled_and_virtual() {
        let parsed = parse_network_service_order(sample_order());
        assert_eq!(
            parsed,
            vec![
                NetworkService {
                    name: "Ethernet".into(),
                    device: Some("en0".into()),
                },
                NetworkService {
                    name: "Wi-Fi".into(),
                    device: Some("en1".into()),
                },
            ]
        );
    }

    #[test]
    fn normalizes_hosts_and_parses_bypass_domains() {
        assert_eq!(
            normalize_host("0.0.0.0:7890".parse().unwrap()).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(normalize_host("[::]:7890".parse().unwrap()).unwrap(), "::1");
        assert_eq!(
            normalize_host("[2001:db8::1]:7890".parse().unwrap()).unwrap(),
            "2001:db8::1"
        );
        assert!(normalize_host("127.0.0.1:0".parse().unwrap()).is_err());

        assert!(parse_bypass_domains("There aren't any Bypass Domains set on Wi-Fi.").is_empty());
        assert_eq!(
            parse_bypass_domains("localhost\n*.local\n"),
            vec!["localhost", "*.local"]
        );
    }

    #[test]
    fn enables_restores_and_recovers_stale_backup() {
        let _serial = TEST_LOCK.lock();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut responses = HashMap::new();
        responses.insert("-listnetworkserviceorder".into(), sample_order().into());
        responses.insert(
            "-getwebproxy Wi-Fi".into(),
            "Enabled: No\nServer:\nPort: 0\n".into(),
        );
        responses.insert(
            "-getsecurewebproxy Wi-Fi".into(),
            "Enabled: Yes\nServer: proxy.local\nPort: 8080\n".into(),
        );
        responses.insert(
            "-getsocksfirewallproxy Wi-Fi".into(),
            "Enabled: No\nServer:\nPort: 0\n".into(),
        );
        responses.insert(
            "-getproxybypassdomains Wi-Fi".into(),
            "There aren't any Bypass Domains set on Wi-Fi.\n".into(),
        );

        let dir =
            std::env::temp_dir().join(format!("calibox-macos-proxy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = backup_path(&dir);
        let active_devs = HashSet::from(["en1".to_owned()]);

        {
            let runner = Box::new(MockRunner {
                calls: calls.clone(),
                responses: responses.clone(),
            });
            let _guard = enable_with(
                runner,
                &active_devs,
                "mixed",
                "[::]:7890".parse().unwrap(),
                Some(backup.clone()),
            )
            .unwrap();
            assert!(backup.exists());
            let recorded = calls.lock().clone();
            assert!(recorded.contains(&vec![
                "-setwebproxy".into(),
                "Wi-Fi".into(),
                "::1".into(),
                "7890".into()
            ]));
            assert!(recorded.contains(&vec![
                "-setsocksfirewallproxy".into(),
                "Wi-Fi".into(),
                "::1".into(),
                "7890".into()
            ]));
            assert!(recorded.iter().any(|c| c[0] == "-setproxybypassdomains"));
        }

        assert!(!backup.exists());
        let recorded = calls.lock().clone();
        assert!(recorded.contains(&vec![
            "-setwebproxystate".into(),
            "Wi-Fi".into(),
            "off".into()
        ]));
        assert!(recorded.contains(&vec![
            "-setsecurewebproxy".into(),
            "Wi-Fi".into(),
            "proxy.local".into(),
            "8080".into()
        ]));
        assert!(recorded.contains(&vec![
            "-setsecurewebproxystate".into(),
            "Wi-Fi".into(),
            "on".into()
        ]));
        assert!(recorded.contains(&vec![
            "-setproxybypassdomains".into(),
            "Wi-Fi".into(),
            "Empty".into()
        ]));

        // Crash recovery test
        let stale = vec![ServiceSnapshot {
            name: "Wi-Fi".into(),
            web: ProxyState::default(),
            secure_web: ProxyState::default(),
            socks: ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 1080,
            },
            bypass_domains: vec!["example.local".into()],
        }];
        fs::write(&backup, serde_json::to_vec(&stale).unwrap()).unwrap();
        let rec_calls = Arc::new(Mutex::new(Vec::new()));
        let rec_runner = MockRunner {
            calls: rec_calls.clone(),
            responses: HashMap::new(),
        };
        recover_stale_with(&rec_runner, Some(&dir));
        assert!(!backup.exists());
        let rec = rec_calls.lock().clone();
        assert!(rec.contains(&vec![
            "-setsocksfirewallproxy".into(),
            "Wi-Fi".into(),
            "127.0.0.1".into(),
            "1080".into()
        ]));
        assert!(rec.contains(&vec![
            "-setproxybypassdomains".into(),
            "Wi-Fi".into(),
            "example.local".into()
        ]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[derive(Clone)]
    struct StatefulProxyRunner {
        services: Arc<Mutex<HashMap<String, ServiceSnapshot>>>,
        order: String,
        fail_writes: Arc<AtomicBool>,
    }

    impl StatefulProxyRunner {
        fn new(initial: Vec<ServiceSnapshot>, order: &str) -> Self {
            let map = initial.into_iter().map(|s| (s.name.clone(), s)).collect();
            Self {
                services: Arc::new(Mutex::new(map)),
                order: order.to_owned(),
                fail_writes: Arc::new(AtomicBool::new(false)),
            }
        }

        fn fmt_state(s: &ProxyState) -> String {
            format!(
                "Enabled: {}\nServer: {}\nPort: {}\n",
                if s.enabled { "Yes" } else { "No" },
                s.server,
                s.port
            )
        }
    }

    impl Runner for StatefulProxyRunner {
        fn run(&self, args: &[&str]) -> Result<String> {
            match args {
                ["-listnetworkserviceorder"] => Ok(self.order.clone()),
                ["-getwebproxy", svc] => {
                    let map = self.services.lock();
                    Ok(Self::fmt_state(&map[*svc].web))
                }
                ["-getsecurewebproxy", svc] => {
                    let map = self.services.lock();
                    Ok(Self::fmt_state(&map[*svc].secure_web))
                }
                ["-getsocksfirewallproxy", svc] => {
                    let map = self.services.lock();
                    Ok(Self::fmt_state(&map[*svc].socks))
                }
                ["-getproxybypassdomains", svc] => {
                    let map = self.services.lock();
                    let b = &map[*svc].bypass_domains;
                    if b.is_empty() {
                        Ok(format!("There aren't any Bypass Domains set on {svc}.\n"))
                    } else {
                        Ok(format!("{}\n", b.join("\n")))
                    }
                }
                _ => {
                    ensure!(
                        !self.fail_writes.load(Ordering::Acquire),
                        "Error: Command requires admin privileges."
                    );
                    let mut map = self.services.lock();
                    match args {
                        ["-setwebproxy", svc, host, port] => {
                            let st = &mut map.get_mut(*svc).unwrap().web;
                            st.server = (*host).to_owned();
                            st.port = port.parse().unwrap();
                            st.enabled = true;
                        }
                        ["-setwebproxystate", svc, on_off] => {
                            map.get_mut(*svc).unwrap().web.enabled = *on_off == "on";
                        }
                        ["-setsecurewebproxy", svc, host, port] => {
                            let st = &mut map.get_mut(*svc).unwrap().secure_web;
                            st.server = (*host).to_owned();
                            st.port = port.parse().unwrap();
                            st.enabled = true;
                        }
                        ["-setsecurewebproxystate", svc, on_off] => {
                            map.get_mut(*svc).unwrap().secure_web.enabled = *on_off == "on";
                        }
                        ["-setsocksfirewallproxy", svc, host, port] => {
                            let st = &mut map.get_mut(*svc).unwrap().socks;
                            st.server = (*host).to_owned();
                            st.port = port.parse().unwrap();
                            st.enabled = true;
                        }
                        ["-setsocksfirewallproxystate", svc, on_off] => {
                            map.get_mut(*svc).unwrap().socks.enabled = *on_off == "on";
                        }
                        ["-setproxybypassdomains", svc, rest @ ..] => {
                            let entry = map.get_mut(*svc).unwrap();
                            if rest == ["Empty"] {
                                entry.bypass_domains.clear();
                            } else {
                                entry.bypass_domains =
                                    rest.iter().map(|s| (*s).to_owned()).collect();
                            }
                        }
                        _ => {}
                    }
                    Ok(String::new())
                }
            }
        }
    }

    #[test]
    fn failed_restore_and_preexisting_backup_preserve_user_proxy() {
        let _serial = TEST_LOCK.lock();
        let dir =
            std::env::temp_dir().join(format!("calibox-macos-proxy-backup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = backup_path(&dir);

        let user_orig = ServiceSnapshot {
            name: "Wi-Fi".into(),
            web: ProxyState {
                enabled: false,
                server: "corp.local".into(),
                port: 3128,
            },
            secure_web: ProxyState::default(),
            socks: ProxyState::default(),
            bypass_domains: vec!["intra.local".into()],
        };
        let crashed_ours = ServiceSnapshot {
            name: "Wi-Fi".into(),
            web: ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 7890,
            },
            secure_web: ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 7890,
            },
            socks: ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 7890,
            },
            bypass_domains: vec!["intra.local".into()],
        };

        // Simulate crash after Run 1: backup holds user_orig, OS holds crashed_ours.
        fs::write(
            &backup,
            serde_json::to_vec(&vec![user_orig.clone()]).unwrap(),
        )
        .unwrap();
        let runner = StatefulProxyRunner::new(vec![crashed_ours], sample_order());

        // Run 2 starts unprivileged: networksetup writes fail with exit code 14.
        runner.fail_writes.store(true, Ordering::Release);
        recover_stale_with(&runner, Some(&dir));
        assert!(
            backup.exists(),
            "failed stale recovery must not delete user's proxy backup"
        );

        // Run 3 starts privileged and calls enable_with directly while backup still exists.
        runner.fail_writes.store(false, Ordering::Release);
        let active_devs = HashSet::from(["en1".to_owned()]);
        {
            let _guard = enable_with(
                Box::new(runner.clone()),
                &active_devs,
                "mixed",
                "127.0.0.1:7891".parse().unwrap(),
                Some(backup.clone()),
            )
            .unwrap();
            let saved: Vec<ServiceSnapshot> =
                serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
            assert_eq!(saved, vec![user_orig.clone()]);
            assert_eq!(runner.services.lock()["Wi-Fi"].web.port, 7891);
        }

        // Clean drop must restore user_orig (disabled corp.local:3128 and disabled secure/socks),
        // never leaving our proxy enabled.
        let check_restored = |snap: &ServiceSnapshot| {
            assert_eq!(snap.web, user_orig.web);
            assert!(!snap.secure_web.enabled);
            assert!(!snap.socks.enabled);
            assert_eq!(snap.bypass_domains, user_orig.bypass_domains);
        };
        check_restored(&runner.services.lock()["Wi-Fi"]);
        assert!(!backup.exists());

        // Failed restore during Drop (e.g. reload contention) must also keep backup file.
        {
            let _guard = enable_with(
                Box::new(runner.clone()),
                &active_devs,
                "http",
                "127.0.0.1:7892".parse().unwrap(),
                Some(backup.clone()),
            )
            .unwrap();
            runner.fail_writes.store(true, Ordering::Release);
        }
        assert!(
            backup.exists(),
            "failed restore on drop must preserve backup for recovery"
        );
        runner.fail_writes.store(false, Ordering::Release);
        recover_stale_with(&runner, Some(&dir));
        check_restored(&runner.services.lock()["Wi-Fi"]);
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_backup_of_a_deleted_service_does_not_block_the_proxy() {
        let _serial = TEST_LOCK.lock();
        assert!(service_exists(sample_order(), "Thunderbolt Bridge"));
        let dir =
            std::env::temp_dir().join(format!("calibox-macos-proxy-gone-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = backup_path(&dir);
        let service = |name: &str| ServiceSnapshot {
            name: name.into(),
            web: ProxyState::default(),
            secure_web: ProxyState::default(),
            socks: ProxyState::default(),
            bypass_domains: Vec::new(),
        };
        let saved = vec![service("USB Ethernet"), service("Wi-Fi")];
        fs::write(&backup, serde_json::to_vec(&saved).unwrap()).unwrap();

        /// Like `networksetup`, it knows only the services that exist.
        struct Strict(StatefulProxyRunner);
        impl Runner for Strict {
            fn run(&self, args: &[&str]) -> Result<String> {
                ensure!(
                    args.get(1) != Some(&"USB Ethernet"),
                    "not a network service"
                );
                self.0.run(args)
            }
        }
        let runner = StatefulProxyRunner::new(vec![service("Wi-Fi")], sample_order());
        let guard = enable_with(
            Box::new(Strict(runner.clone())),
            &HashSet::from(["en1".to_owned()]),
            "mixed",
            "127.0.0.1:7890".parse().unwrap(),
            Some(backup.clone()),
        )
        .unwrap();
        assert!(runner.services.lock()["Wi-Fi"].web.enabled);
        drop(guard);
        assert!(!runner.services.lock()["Wi-Fi"].web.enabled);
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn switching_from_wifi_to_ethernet_applies_proxy_and_restores_both() {
        let _serial = TEST_LOCK.lock();
        let dir =
            std::env::temp_dir().join(format!("calibox-macos-proxy-switch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = backup_path(&dir);

        let wifi_orig = ServiceSnapshot {
            name: "Wi-Fi".into(),
            web: ProxyState::default(),
            secure_web: ProxyState::default(),
            socks: ProxyState::default(),
            bypass_domains: Vec::new(),
        };
        let eth_orig = ServiceSnapshot {
            name: "Ethernet".into(),
            web: ProxyState::default(),
            secure_web: ProxyState::default(),
            socks: ProxyState {
                enabled: true,
                server: "127.0.0.1".into(),
                port: 1080,
            },
            bypass_domains: vec!["corp.internal".into()],
        };

        let runner =
            StatefulProxyRunner::new(vec![wifi_orig.clone(), eth_orig.clone()], sample_order());

        {
            // Startup on Wi-Fi (`en1` active, Ethernet `en0` unplugged).
            let guard = enable_with(
                Box::new(runner.clone()),
                &HashSet::from(["en1".to_owned()]),
                "mixed",
                "127.0.0.1:7890".parse().unwrap(),
                Some(backup.clone()),
            )
            .unwrap();
            assert!(runner.services.lock()["Wi-Fi"].web.enabled);
            assert_eq!(runner.services.lock()["Wi-Fi"].web.port, 7890);
            assert_eq!(runner.services.lock()["Ethernet"], eth_orig);

            // Switch from Wi-Fi (`en1`) to Ethernet (`en0`).
            guard.refresh_with(&HashSet::from(["en0".to_owned()]));
            {
                let services = runner.services.lock();
                assert!(services["Ethernet"].web.enabled);
                assert_eq!(services["Ethernet"].web.port, 7890);
                assert!(services["Ethernet"].secure_web.enabled);
                assert_eq!(services["Ethernet"].socks.port, 7890);
                assert_eq!(
                    services["Ethernet"].bypass_domains,
                    vec!["corp.internal".to_owned()]
                );
            }

            // Crash backup on disk must include both Wi-Fi and Ethernet pre-proxy snapshots.
            let saved: Vec<ServiceSnapshot> =
                serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
            assert_eq!(saved, vec![wifi_orig.clone(), eth_orig.clone()]);
        }

        // Clean exit restores both Wi-Fi and Ethernet.
        {
            let services = runner.services.lock();
            assert!(!services["Wi-Fi"].web.enabled);
            assert!(!services["Wi-Fi"].secure_web.enabled);
            assert!(!services["Wi-Fi"].socks.enabled);
            assert!(services["Wi-Fi"].bypass_domains.is_empty());

            assert!(!services["Ethernet"].web.enabled);
            assert!(!services["Ethernet"].secure_web.enabled);
            assert_eq!(services["Ethernet"].socks, eth_orig.socks);
            assert_eq!(services["Ethernet"].bypass_domains, eth_orig.bypass_domains);
        }
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
