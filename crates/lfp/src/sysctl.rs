//! Lets the kernel forward packets, and puts the old settings back in the end.
use anyhow::{Context, Result};
use parking_lot::Mutex;
use std::{
    fs,
    path::{Path, PathBuf},
};

struct Changes {
    users: usize,
    /// Files with their old content, in the order in which they were changed.
    old: Vec<(PathBuf, String)>,
}

static CHANGES: Mutex<Changes> = Mutex::new(Changes {
    users: 0,
    old: Vec::new(),
});

pub(crate) struct Forwarding;

impl Forwarding {
    pub(crate) fn enable(ipv6: bool) -> Result<Self> {
        CHANGES.lock().users += 1;
        // Undoes the changes if there is an error.
        let forwarding = Self;
        set(Path::new("/proc/sys/net/ipv4/ip_forward"), "1")?;
        let all = Path::new("/proc/sys/net/ipv6/conf/all/forwarding");
        if ipv6 && fs::read_to_string(all).is_ok_and(|now| now.trim() == "0") {
            // A router ignores the announcements of other routers, unless this is 2. Without
            // it, a server that has its IPv6 address from them would lose it.
            for interface in fs::read_dir("/proc/sys/net/ipv6/conf")? {
                let path = interface?.path().join("accept_ra");
                if fs::read_to_string(&path).is_ok_and(|now| now.trim() == "1") {
                    set(&path, "2")?;
                }
            }
        }
        if ipv6 {
            set(all, "1")?;
        }
        Ok(forwarding)
    }
}

fn set(path: &Path, value: &str) -> Result<()> {
    let old = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if old.trim() == value {
        return Ok(());
    }
    fs::write(path, value).with_context(|| {
        let path = path.display();
        format!("cannot set {path} to {value}, which lfp needs to forward packets")
    })?;
    CHANGES.lock().old.push((path.to_owned(), old));
    Ok(())
}

impl Drop for Forwarding {
    fn drop(&mut self) {
        let mut changes = CHANGES.lock();
        changes.users -= 1;
        if changes.users > 0 {
            return;
        }
        for (path, old) in changes.old.drain(..).rev() {
            if let Err(error) = fs::write(&path, old) {
                tracing::debug!(%error, path = %path.display(), "cannot restore a setting");
            }
        }
    }
}
