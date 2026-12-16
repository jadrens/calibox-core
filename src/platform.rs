//! The application depends on these capabilities, not on /proc or gsettings.
use anyhow::Result;
#[cfg(any(target_os = "linux", target_os = "android"))]
use calibox_linux::SocketOwner;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub struct SocketOwner {
    pub uid: u32,
    pub name: Option<String>,
    pub path: Option<std::path::PathBuf>,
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

pub trait Platform: Send + Sync {
    fn system_hosts(&self) -> Result<String>;
    fn owner(
        &self,
        source: SocketAddr,
        target: Option<SocketAddr>,
        network: &str,
        inspect_process: bool,
    ) -> Option<SocketOwner>;
    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn Send>>;
}
#[cfg(windows)]
pub fn shutdown_signal() -> Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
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
        _target: Option<SocketAddr>,
        network: &str,
        inspect_process: bool,
    ) -> Option<SocketOwner> {
        calibox_linux::socket_owner(source, network, inspect_process)
    }
    fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn Send>> {
        #[cfg(target_os = "linux")]
        return Ok(Box::new(calibox_linux::system_proxy(kind, address)?));
        #[cfg(target_os = "android")]
        {
            let _ = (kind, address);
            anyhow::bail!("system proxy is unavailable in the Android CLI")
        }
    }
}

#[cfg(any(target_os = "macos", windows))]
impl Platform for Native {
    fn system_hosts(&self) -> Result<String> {
        #[cfg(target_os = "macos")]
        let path = "/etc/hosts";
        #[cfg(windows)]
        let path = std::path::PathBuf::from(std::env::var("SystemRoot")?)
            .join("System32/drivers/etc/hosts");
        Ok(std::fs::read_to_string(path)?)
    }

    fn owner(&self, _: SocketAddr, _: Option<SocketAddr>, _: &str, _: bool) -> Option<SocketOwner> {
        None
    }

    fn system_proxy(&self, _: &str, _: SocketAddr) -> Result<Box<dyn Send>> {
        anyhow::bail!("system proxy is unavailable on this platform")
    }
}
