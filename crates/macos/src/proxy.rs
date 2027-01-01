//! macOS desktop system proxy configuration via `/usr/sbin/networksetup`.

use std::{
    collections::HashSet,
    ffi::CStr,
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

fn restore_all(runner: &dyn Runner, snaps: &[ServiceSnapshot]) {
    for snap in snaps {
        if let Err(error) = restore_snapshot(runner, snap) {
            tracing::warn!(service = %snap.name, %error, "failed to restore macOS system proxy");
        }
    }
}

/// Restore a previous system proxy snapshot if an earlier process crashed before `Guard::drop`.
pub fn recover_stale_system_proxy(data_dir: Option<&Path>) {
    recover_stale_with(&NetworksetupRunner, data_dir);
}

fn recover_stale_with(runner: &dyn Runner, data_dir: Option<&Path>) {
    if ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let Some(dir) = data_dir else {
        return;
    };
    let path = backup_path(dir);
    let Ok(raw) = fs::read_to_string(&path) else {
        return;
    };
    match serde_json::from_str::<Vec<ServiceSnapshot>>(&raw) {
        Ok(snaps) => {
            restore_all(runner, &snaps);
            let _ = fs::remove_file(&path);
            tracing::info!("recovered stale macOS system proxy from crash backup");
        }
        Err(error) => {
            tracing::warn!(%error, "removing corrupted macOS system proxy backup file");
            let _ = fs::remove_file(&path);
        }
    }
}

/// RAII guard restoring the previous macOS `networksetup` proxy settings on drop.
pub struct Guard {
    runner: Box<dyn Runner>,
    previous: Vec<ServiceSnapshot>,
    backup_file: Option<PathBuf>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        restore_all(self.runner.as_ref(), &self.previous);
        if let Some(ref path) = self.backup_file {
            let _ = fs::remove_file(path);
        }
        ACTIVE.store(false, Ordering::Release);
    }
}

/// Enable the macOS system proxy for `address` via `networksetup` and restore it when dropped.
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
        let services = active_services_with(runner.as_ref(), active_devs)?;
        let mut previous = Vec::with_capacity(services.len());
        for svc in &services {
            previous.push(snapshot_service(runner.as_ref(), &svc.name)?);
        }
        if let Some(ref path) = backup_file
            && !path.exists()
        {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let json = serde_json::to_vec(&previous)?;
            fs::write(path, json).context("write macOS system proxy backup file")?;
        }
        let mut applied = Vec::new();
        for snap in &previous {
            let step = (|| -> Result<()> {
                if enable_http {
                    runner.run(&["-setwebproxy", &snap.name, &host, &port])?;
                    runner.run(&["-setwebproxystate", &snap.name, "on"])?;
                    runner.run(&["-setsecurewebproxy", &snap.name, &host, &port])?;
                    runner.run(&["-setsecurewebproxystate", &snap.name, "on"])?;
                }
                if enable_socks {
                    runner.run(&["-setsocksfirewallproxy", &snap.name, &host, &port])?;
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
            })();
            if let Err(err) = step {
                applied.push(snap.clone());
                restore_all(runner.as_ref(), &applied);
                if let Some(ref path) = backup_file {
                    let _ = fs::remove_file(path);
                }
                return Err(err);
            }
            applied.push(snap.clone());
        }
        Ok(Guard {
            runner,
            previous,
            backup_file,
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
}
