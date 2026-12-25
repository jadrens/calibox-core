//! What the system says about this boot and the end of the last one.

use anyhow::{Context, Result};

/// `uname -r`.
pub fn release() -> Result<String> {
    read("/proc/sys/kernel/osrelease")
}

/// Differs in every boot.
pub fn id() -> Result<String> {
    read("/proc/sys/kernel/random/boot_id")
}

fn read(path: &str) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    Ok(text.trim().to_owned())
}

/// Whether the last boot ended in a way nobody asked for. Without an answer it counts as a crash.
pub fn crashed() -> bool {
    !reason().is_some_and(|reason| is_normal(&reason))
}

/// Android checks the log of the last kernel for a panic before it sets `sys.boot.reason`.
#[cfg(target_os = "android")]
fn reason() -> Option<String> {
    let mut value = [0u8; libc::PROP_VALUE_MAX as usize];
    // SAFETY: the name is a C string, and `value` has the size that bionic asks for.
    let length = unsafe {
        libc::__system_property_get(c"sys.boot.reason".as_ptr(), value.as_mut_ptr().cast())
    };
    let value = value.get(..usize::try_from(length).ok()?)?;
    (!value.is_empty()).then(|| String::from_utf8_lossy(value).into_owned())
}

/// Only for the tests in an emulator.
#[cfg(not(target_os = "android"))]
fn reason() -> Option<String> {
    std::env::var("CALIBOX_BOOT_REASON").ok()
}

fn is_normal(reason: &str) -> bool {
    let mut parts = reason.split(',');
    match parts.next() {
        // Holding the power button is what one does when the phone hangs.
        Some("reboot") => parts.next() != Some("longkey"),
        Some("shutdown" | "cold" | "recovery" | "bootloader") => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_normal;

    #[test]
    fn only_wanted_restarts_are_normal() {
        for reason in [
            "reboot",
            "reboot,userrequested",
            "reboot,ota",
            "shutdown,battery",
            "cold",
            "cold,powerkey",
        ] {
            assert!(is_normal(reason), "{reason}");
        }
        for reason in [
            "kernel_panic",
            "kernel_panic,sysrq",
            "watchdog",
            "reboot,longkey",
            "hard",
            "warm",
            "unknown",
            "",
        ] {
            assert!(!is_normal(reason), "{reason}");
        }
    }
}
