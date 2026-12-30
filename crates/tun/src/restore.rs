//! Changes to the host that must not outlive the TUN.
use std::{fs, io, path::Path};

type Undo = Box<dyn FnOnce() -> io::Result<()> + Send + Sync>;

/// Undoes changes to the host in reverse order when it is dropped. A failed start undoes what it
/// already did. A killed process undoes nothing.
#[derive(Default)]
pub(crate) struct Restore(Vec<(String, Undo)>);

impl Restore {
    /// Registers how to undo a change. `what` names it in the log if that fails.
    pub(crate) fn on_drop(
        &mut self,
        what: impl Into<String>,
        undo: impl FnOnce() -> io::Result<()> + Send + Sync + 'static,
    ) {
        self.0.push((what.into(), Box::new(undo)));
    }

    /// Writes a kernel setting. The old value comes back later, unless someone else changed the
    /// setting in the meantime.
    pub(crate) fn sysctl(&mut self, path: impl AsRef<Path>, value: &str) -> io::Result<()> {
        let path = path.as_ref().to_owned();
        let old = read(&path)?;
        if old == value {
            return Ok(());
        }
        fs::write(&path, value)?;
        let value = value.to_owned();
        self.on_drop(path.display().to_string(), move || {
            if read(&path)? == value {
                fs::write(&path, old)?;
            }
            Ok(())
        });
        Ok(())
    }

    /// Puts the current value of a setting back that another change is about to overwrite.
    #[cfg(target_os = "linux")]
    fn keep(&mut self, path: &Path) -> io::Result<()> {
        let path = path.to_owned();
        let old = read(&path)?;
        self.on_drop(path.display().to_string(), move || {
            // The interface can be gone by now.
            if !path.exists() || read(&path)? == old {
                return Ok(());
            }
            fs::write(&path, old)
        });
        Ok(())
    }

    /// Lets the kernel forward packets between interfaces.
    #[cfg(target_os = "linux")]
    pub(crate) fn forwarding(&mut self, ipv4: bool) -> anyhow::Result<()> {
        use anyhow::Context;

        let family = if ipv4 { "ipv4" } else { "ipv6" };
        self.enable_forwarding(Path::new("/proc/sys/net").join(family).join("conf"), ipv4)
            .with_context(|| {
                format!(
                    "cannot set net.{family}.conf.all.forwarding=1, which linux.route-mode all-tun needs"
                )
            })
    }

    #[cfg(target_os = "linux")]
    fn enable_forwarding(&mut self, conf: std::path::PathBuf, ipv4: bool) -> io::Result<()> {
        let all = conf.join("all/forwarding");
        if read(&all)? != "0" {
            return Ok(());
        }
        let mut interfaces = Vec::new();
        for entry in fs::read_dir(&conf)? {
            let entry = entry?;
            if entry.file_name() != "all" {
                interfaces.push(entry.path());
            }
        }
        if !ipv4 {
            // A router ignores router advertisements and drops the default route it learned from
            // them, unless accept_ra is 2.
            for interface in &interfaces {
                let accept = interface.join("accept_ra");
                if read(&accept)? == "1" && read(&interface.join("forwarding"))? == "0" {
                    self.sysctl(accept, "2")?;
                }
            }
        }
        // Writing `all` overwrites these, both now and when it is restored.
        for interface in &interfaces {
            self.keep(&interface.join("forwarding"))?;
        }
        if ipv4 {
            self.keep(&conf.join("all/accept_redirects"))?;
        }
        self.sysctl(all, "1")
    }
}

fn read(path: &Path) -> io::Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

impl Drop for Restore {
    fn drop(&mut self) {
        while let Some((what, undo)) = self.0.pop() {
            if let Err(error) = undo() {
                tracing::warn!(%error, what, "cannot restore a host setting");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn undoes_in_reverse_and_respects_later_changes() {
        let dir = std::env::temp_dir().join(format!("calibox-restore-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [ours, theirs] = ["ours", "theirs"].map(|name| dir.join(name));
        fs::write(&ours, "0\n").unwrap();
        fs::write(&theirs, "0\n").unwrap();

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut restore = Restore::default();
        for n in 0..3 {
            let order = order.clone();
            restore.on_drop("order", move || {
                order.lock().unwrap().push(n);
                // One failure does not stop the others.
                Err(io::ErrorKind::Other.into())
            });
        }
        restore.sysctl(&ours, "1").unwrap();
        restore.sysctl(&theirs, "1").unwrap();
        assert!(restore.sysctl(dir.join("missing"), "1").is_err());
        assert_eq!(read(&ours).unwrap(), "1");
        fs::write(&theirs, "2").unwrap();
        drop(restore);

        assert_eq!(read(&ours).unwrap(), "0");
        assert_eq!(read(&theirs).unwrap(), "2");
        assert_eq!(*order.lock().unwrap(), [2, 1, 0]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
