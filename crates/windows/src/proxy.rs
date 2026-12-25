//! Windows desktop system proxy configuration via WinINET registry settings.

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, NO_ERROR},
    Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    },
    System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    },
};

const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
const BACKUP_FILE_NAME: &str = ".system-proxy-backup.json";

static ACTIVE: AtomicBool = AtomicBool::new(false);

fn recovery_dir() -> &'static Mutex<Option<PathBuf>> {
    static DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    DIR.get_or_init(Default::default)
}

/// Configure the directory storing the crash-recovery proxy backup file.
pub fn set_recovery_dir(dir: Option<&Path>) {
    if let Ok(mut guard) = recovery_dir().lock() {
        *guard = dir.map(Path::to_path_buf);
    }
}

fn backup_path(dir: &Path) -> PathBuf {
    dir.join(BACKUP_FILE_NAME)
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct RegKeyGuard(HKEY);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: key handle was opened by RegOpenKeyExW / RegCreateKeyExW.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ProxySnapshot {
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

fn open_settings_key(subkey: &str, write: bool) -> Result<RegKeyGuard> {
    let wide = to_wide_nul(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    let access = if write {
        KEY_QUERY_VALUE | KEY_SET_VALUE
    } else {
        KEY_QUERY_VALUE
    };
    let rc = if write {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `hkey` is a valid output pointer.
        unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                std::ptr::null(),
                0,
                access,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        }
    } else {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `hkey` is a valid output pointer.
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide.as_ptr(), 0, access, &mut hkey) }
    };
    ensure!(rc == NO_ERROR, "open HKCU\\{subkey} failed (win32={rc})");
    Ok(RegKeyGuard(hkey))
}

fn reg_get_dword(key: HKEY, name: &str) -> Result<Option<u32>> {
    let wname = to_wide_nul(name);
    let mut ty: u32 = 0;
    let mut val: u32 = 0;
    let mut len: u32 = size_of::<u32>() as u32;
    // SAFETY: `wname` is NUL-terminated UTF-16 and output buffers match `len`.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::from_mut(&mut val).cast(),
            &mut len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        rc == NO_ERROR,
        "read registry value {name} failed (win32={rc})"
    );
    Ok((ty == REG_DWORD && len == size_of::<u32>() as u32).then_some(val))
}

fn reg_get_sz(key: HKEY, name: &str) -> Result<Option<String>> {
    let wname = to_wide_nul(name);
    let mut ty: u32 = 0;
    let mut len: u32 = 0;
    // SAFETY: size query with null output buffer.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        rc == NO_ERROR,
        "query registry size {name} failed (win32={rc})"
    );
    if ty != REG_SZ || len == 0 {
        return Ok(None);
    }
    let mut buf = vec![0u16; (len as usize).div_ceil(2)];
    let mut actual_len = (buf.len() * 2) as u32;
    // SAFETY: `buf` holds at least `actual_len` writable bytes.
    let rc = unsafe {
        RegQueryValueExW(
            key,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut actual_len,
        )
    };
    ensure!(
        rc == NO_ERROR,
        "read registry string {name} failed (win32={rc})"
    );
    let units = (actual_len as usize) / 2;
    let slice = &buf[..units.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Ok(Some(String::from_utf16_lossy(&slice[..end])))
}

fn reg_set_dword(key: HKEY, name: &str, value: u32) -> Result<()> {
    let wname = to_wide_nul(name);
    // SAFETY: `wname` is NUL-terminated UTF-16 and `value` lives across the call.
    let rc = unsafe {
        RegSetValueExW(
            key,
            wname.as_ptr(),
            0,
            REG_DWORD,
            std::ptr::from_ref(&value).cast(),
            size_of::<u32>() as u32,
        )
    };
    ensure!(
        rc == NO_ERROR,
        "write registry dword {name} failed (win32={rc})"
    );
    Ok(())
}

fn reg_set_sz(key: HKEY, name: &str, value: &str) -> Result<()> {
    let wname = to_wide_nul(name);
    let wval = to_wide_nul(value);
    let bytes = (wval.len() * 2) as u32;
    // SAFETY: `wname` and `wval` are NUL-terminated UTF-16 slices.
    let rc = unsafe { RegSetValueExW(key, wname.as_ptr(), 0, REG_SZ, wval.as_ptr().cast(), bytes) };
    ensure!(
        rc == NO_ERROR,
        "write registry string {name} failed (win32={rc})"
    );
    Ok(())
}

fn reg_delete_value(key: HKEY, name: &str) -> Result<()> {
    let wname = to_wide_nul(name);
    // SAFETY: `wname` is NUL-terminated UTF-16.
    let rc = unsafe { RegDeleteValueW(key, wname.as_ptr()) };
    ensure!(
        rc == NO_ERROR || rc == ERROR_FILE_NOT_FOUND,
        "delete registry value {name} failed (win32={rc})"
    );
    Ok(())
}

fn snapshot_key(subkey: &str) -> Result<ProxySnapshot> {
    let key = open_settings_key(subkey, false)?;
    Ok(ProxySnapshot {
        proxy_enable: reg_get_dword(key.0, "ProxyEnable")?,
        proxy_server: reg_get_sz(key.0, "ProxyServer")?,
        proxy_override: reg_get_sz(key.0, "ProxyOverride")?,
    })
}

fn apply_snapshot(subkey: &str, snap: &ProxySnapshot) -> Result<()> {
    let key = open_settings_key(subkey, true)?;
    match snap.proxy_enable {
        Some(v) => reg_set_dword(key.0, "ProxyEnable", v)?,
        None => reg_delete_value(key.0, "ProxyEnable")?,
    }
    match snap.proxy_server.as_deref() {
        Some(s) => reg_set_sz(key.0, "ProxyServer", s)?,
        None => reg_delete_value(key.0, "ProxyServer")?,
    }
    match snap.proxy_override.as_deref() {
        Some(s) => reg_set_sz(key.0, "ProxyOverride", s)?,
        None => reg_delete_value(key.0, "ProxyOverride")?,
    }
    Ok(())
}

fn notify_wininet() {
    // SAFETY: null handle broadcasts proxy settings refresh process/system-wide.
    unsafe {
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

fn format_proxy_server(kind: &str, address: SocketAddr) -> Result<String> {
    let endpoint = match address {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    };
    match kind {
        "http" | "mixed" => Ok(endpoint),
        "socks" | "socks5" => Ok(format!("socks={endpoint}")),
        _ => bail!("unsupported system proxy inbound type '{kind}'"),
    }
}

/// Restore a previous system proxy snapshot if an earlier process crashed before `Guard::drop`.
pub fn recover_stale_system_proxy(data_dir: Option<&Path>) {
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
    match serde_json::from_str::<ProxySnapshot>(&raw) {
        Ok(snap) => {
            if let Err(error) = apply_snapshot(INTERNET_SETTINGS_SUBKEY, &snap) {
                tracing::warn!(%error, "failed to recover stale Windows system proxy");
                return;
            }
            notify_wininet();
            let _ = fs::remove_file(&path);
            tracing::info!("recovered stale Windows system proxy from crash backup");
        }
        Err(error) => {
            tracing::warn!(%error, "removing corrupted system proxy backup file");
            let _ = fs::remove_file(&path);
        }
    }
}

/// RAII guard restoring the previous Windows system proxy settings on drop.
pub struct Guard {
    subkey: String,
    previous: ProxySnapshot,
    backup_file: Option<PathBuf>,
    notify: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(error) = apply_snapshot(&self.subkey, &self.previous) {
            tracing::warn!(%error, "failed to restore Windows system proxy settings");
        }
        if self.notify {
            notify_wininet();
        }
        if let Some(ref path) = self.backup_file {
            let _ = fs::remove_file(path);
        }
        ACTIVE.store(false, Ordering::Release);
    }
}

/// Enable the Windows HKCU WinINET system proxy for `address` and restore it when the guard drops.
pub fn system_proxy(kind: &str, address: SocketAddr) -> Result<Guard> {
    let backup_file = recovery_dir()
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .map(|d| backup_path(&d));
    enable_in_subkey(INTERNET_SETTINGS_SUBKEY, kind, address, backup_file, true)
}

fn enable_in_subkey(
    subkey: &str,
    kind: &str,
    address: SocketAddr,
    backup_file: Option<PathBuf>,
    notify: bool,
) -> Result<Guard> {
    ensure!(
        !ACTIVE.swap(true, Ordering::AcqRel),
        "system proxy already active"
    );
    let res = (|| -> Result<Guard> {
        let server = format_proxy_server(kind, address)?;
        let previous = snapshot_key(subkey)?;
        if let Some(ref path) = backup_file
            && !path.exists()
        {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let json = serde_json::to_vec(&previous)?;
            fs::write(path, json).context("write Windows system proxy backup file")?;
        }
        let target = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some(server),
            proxy_override: previous
                .proxy_override
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some(DEFAULT_BYPASS.to_owned())),
        };
        apply_snapshot(subkey, &target)?;
        if notify {
            notify_wininet();
        }
        Ok(Guard {
            subkey: subkey.to_owned(),
            previous,
            backup_file,
            notify,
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

    #[test]
    fn formats_http_mixed_socks_and_ipv6_proxy_strings() {
        let v4: SocketAddr = "127.0.0.1:7890".parse().unwrap();
        let v6: SocketAddr = "[::1]:7890".parse().unwrap();
        assert_eq!(format_proxy_server("http", v4).unwrap(), "127.0.0.1:7890");
        assert_eq!(format_proxy_server("mixed", v4).unwrap(), "127.0.0.1:7890");
        assert_eq!(
            format_proxy_server("socks5", v4).unwrap(),
            "socks=127.0.0.1:7890"
        );
        assert_eq!(format_proxy_server("mixed", v6).unwrap(), "[::1]:7890");
        assert_eq!(
            format_proxy_server("socks", v6).unwrap(),
            "socks=[::1]:7890"
        );
        assert!(format_proxy_server("tproxy", v4).is_err());
    }

    #[test]
    fn registry_snapshot_set_backup_and_restore_roundtrip() {
        const TEST_KEY: &str = r"Software\CaliboxTest\Internet Settings";
        let orig = ProxySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: Some("example.local;<local>".to_owned()),
        };
        apply_snapshot(TEST_KEY, &orig).unwrap();

        let dir =
            std::env::temp_dir().join(format!("calibox-win-proxy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let backup = backup_path(&dir);

        {
            let _guard = enable_in_subkey(
                TEST_KEY,
                "mixed",
                "127.0.0.1:7890".parse().unwrap(),
                Some(backup.clone()),
                false,
            )
            .unwrap();
            let active = snapshot_key(TEST_KEY).unwrap();
            assert_eq!(active.proxy_enable, Some(1));
            assert_eq!(active.proxy_server.as_deref(), Some("127.0.0.1:7890"));
            assert_eq!(
                active.proxy_override.as_deref(),
                Some("example.local;<local>")
            );
            assert!(backup.exists());
            let saved: ProxySnapshot = serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
            assert_eq!(saved, orig);
        }

        let restored = snapshot_key(TEST_KEY).unwrap();
        assert_eq!(restored, orig);
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
