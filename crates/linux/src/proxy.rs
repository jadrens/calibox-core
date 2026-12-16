use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail, ensure};

const ROOT: &str = "org.gnome.system.proxy";
const HTTP: &str = "org.gnome.system.proxy.http";
const HTTPS: &str = "org.gnome.system.proxy.https";
const FTP: &str = "org.gnome.system.proxy.ftp";
const SOCKS: &str = "org.gnome.system.proxy.socks";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Key(&'static str, &'static str);

trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
}

// Avoid two guards in this process restoring each other's snapshots.
static ACTIVE: AtomicBool = AtomicBool::new(false);

struct GSettings;

impl Runner for GSettings {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new("gsettings")
            .args(args)
            .output()
            .context("could not run gsettings")?;
        ensure!(
            output.status.success(),
            "gsettings returned {}",
            output.status
        );
        Ok(String::from_utf8(output.stdout)?.trim_end().to_owned())
    }
}

impl Drop for GSettings {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

/// Temporarily point GNOME's manual proxy at an HTTP or SOCKS5 listener.
/// Keep the returned guard alive until shutdown.
pub fn system_proxy(kind: &str, listen: SocketAddr) -> Result<Guard> {
    ensure!(
        !ACTIVE.swap(true, Ordering::Acquire),
        "system proxy is already active"
    );
    Guard::apply(kind, listen, Box::new(GSettings))
}

fn settings(kind: &str, listen: SocketAddr) -> Result<Vec<(Key, String)>> {
    ensure!(listen.port() != 0, "system proxy needs a bound port");
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let host = format!("'{ip}'");
    let port = listen.port().to_string();
    // In GNOME, per-protocol hosts override the SOCKS fallback.
    let mut changes = match kind {
        "http" => vec![
            (Key(HTTP, "use-authentication"), "false".into()),
            (Key(HTTP, "host"), host.clone()),
            (Key(HTTP, "port"), port.clone()),
            (Key(HTTPS, "host"), host),
            (Key(HTTPS, "port"), port),
            (Key(SOCKS, "host"), "''".into()),
        ],
        "socks5" | "mixed" => vec![
            (Key(SOCKS, "host"), host),
            (Key(SOCKS, "port"), port),
            (Key(HTTP, "host"), "''".into()),
            (Key(HTTPS, "host"), "''".into()),
        ],
        _ => bail!("unsupported proxy kind, expected http, socks5 or mixed"),
    };
    changes.push((Key(FTP, "host"), "''".into()));
    changes.push((Key(ROOT, "mode"), "'manual'".into()));
    Ok(changes)
}

/// Restores the prior GVariant values on drop, including during error unwinding.
#[must_use = "dropping the guard restores the previous system proxy"]
pub struct Guard {
    runner: Box<dyn Runner>,
    undo: Vec<(Key, String)>,
}

impl Guard {
    fn apply(kind: &str, listen: SocketAddr, runner: Box<dyn Runner>) -> Result<Self> {
        let mut guard = Self {
            runner,
            undo: Vec::new(),
        };
        let mut changes = Vec::new();
        for (key, next) in settings(kind, listen)? {
            let previous = guard.get(key)?;
            if next != previous {
                changes.push((key, previous, next));
            }
        }

        for (key, previous, next) in changes {
            // A failed command may already have changed the backend.
            guard.undo.push((key, previous));
            guard.set(key, &next)?;
        }
        Ok(guard)
    }

    fn get(&self, Key(schema, key): Key) -> Result<String> {
        let value = self
            .runner
            .run(&["get", schema, key])
            .with_context(|| format!("gsettings get {schema} {key}"))?;
        ensure!(
            !value.is_empty(),
            "missing gsettings value for {schema} {key}"
        );
        Ok(value)
    }

    fn set(&self, setting @ Key(schema, key): Key, value: &str) -> Result<()> {
        self.runner
            .run(&["set", schema, key, value])
            .with_context(|| format!("gsettings set {schema} {key}"))?;
        // A broken dconf session can report success without persisting a write.
        ensure!(
            self.get(setting)? == value,
            "gsettings did not persist {schema} {key}"
        );
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        while let Some((key, previous)) = self.undo.pop() {
            if let Err(error) = self.set(key, &previous) {
                let _ = writeln!(
                    std::io::stderr(),
                    "calibox-core: proxy restore failed: {error:#}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
