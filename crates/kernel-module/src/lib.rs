//! Loads the kernel module with `cb_bbr*` and `cb_brutal` on Android phones whose kernel cannot run
//! the eBPF version. The module is built from `tools/kernel/module/tcp-cc`, and only embedded when
//! `CALIBOX_KERNEL_MODULES` is set for the build.
//!
//! A module that crashes the kernel reboots the phone. What happened to the last load is kept in a
//! file, and after a crash the same module is not loaded again.
#![cfg(any(target_os = "linux", target_os = "android"))]

mod boot;
mod record;

use anyhow::{Context, Result, bail};
use record::{Next, Record, Stage};
use std::path::Path;

/// Name of the record in the data directory. Removing the file allows another try.
pub const RECORD: &str = "kernel-module";

struct Module {
    /// `uname -r` of the only kernel it is for.
    release: &'static str,
    data: &'static [u8],
}

static MODULES: &[Module] = include!(concat!(env!("OUT_DIR"), "/modules.rs"));

#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    /// This build has no kernel module.
    NotBuiltIn,
    /// `cb_bbr` is already there.
    Present,
    Loaded,
}

/// Loads the module for this kernel. It stays loaded when the process exits.
pub fn ensure_loaded(data_dir: &Path) -> Result<Status> {
    if MODULES.is_empty() {
        return Ok(Status::NotBuiltIn);
    }
    let release = boot::release()?;
    let module = MODULES.iter().find(|module| module.release == release);
    let path = data_dir.join(RECORD);
    if registered() {
        return Ok(Status::Present);
    }
    let module = module.with_context(|| {
        let built: Vec<_> = MODULES.iter().map(|module| module.release).collect();
        format!(
            "the kernel module is for {}, this kernel is {release}",
            built.join(", ")
        )
    })?;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("loading the kernel module needs root");
    }
    let mut record = Record {
        boot: boot::id()?,
        module: hash(module.data),
        stage: Stage::Loading,
    };
    match record::next(Record::read(&path)?, &record, boot::crashed) {
        Next::Load => {}
        Next::Unloaded => bail!("the kernel module was unloaded, it stays so until the next boot"),
        Next::Crashed => {
            record.stage = Stage::Crashed;
            record.write(&path)?;
            bail!(
                "the phone restarted unexpectedly with the kernel module, so it is no longer loaded; remove {} to try again",
                path.display()
            );
        }
    }
    // On disk before the kernel runs any of the module.
    record.write(&path)?;
    if let Err(error) = init_module(module.data) {
        // The kernel refused it and goes on.
        std::fs::remove_file(&path)?;
        return Err(error).context("loading the kernel module");
    }
    record.stage = Stage::Loaded;
    record.write(&path)?;
    if !registered() {
        bail!("the kernel module is loaded, but cb_bbr is missing");
    }
    Ok(Status::Loaded)
}

fn registered() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .is_ok_and(|list| list.split_whitespace().any(|name| name == "cb_bbr"))
}

fn init_module(data: &[u8]) -> std::io::Result<()> {
    // SAFETY: the kernel copies `data` and the empty parameter string.
    let result = unsafe {
        libc::syscall(
            libc::SYS_init_module,
            data.as_ptr(),
            data.len(),
            c"".as_ptr(),
        )
    };
    if result == 0 {
        return Ok(());
    }
    match std::io::Error::last_os_error() {
        // Another process was faster.
        error if error.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        error => Err(error),
    }
}

/// FNV-1a.
fn hash(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
    })
}
