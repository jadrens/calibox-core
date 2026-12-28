//! The identity of this device, kept in a file so that it stays logged in.
use crate::key::Private;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

const FILE: &str = "tailscale.json";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct File {
    /// The keys are only known to this server.
    control_url: String,
    machine_key: String,
    node_key: String,
}

#[derive(Clone)]
pub(crate) struct Identity {
    pub(crate) machine: Private,
    pub(crate) node: Private,
    path: PathBuf,
    control_url: String,
}

impl Identity {
    pub(crate) fn load(dir: &Path, control_url: &str) -> Result<Self> {
        let path = dir.join(FILE);
        let saved = match fs::read(&path) {
            Ok(data) => {
                // The parser's message could quote a key.
                let file: File = serde_json::from_slice(&data)
                    .map_err(|_| anyhow::anyhow!("{} is damaged", path.display()))?;
                Some(file).filter(|file| file.control_url == control_url)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display()))?,
        };
        let (machine, node) = match &saved {
            Some(file) => (
                Private::from_hex(&file.machine_key)?,
                Private::from_hex(&file.node_key)?,
            ),
            None => (Private::random(), Private::random()),
        };
        let identity = Self {
            machine,
            node,
            path,
            control_url: control_url.to_owned(),
        };
        if saved.is_none() {
            identity.save()?;
        } else {
            calibox_transport::protect_file(&identity.path);
        }
        Ok(identity)
    }

    pub(crate) fn save(&self) -> Result<()> {
        let file = File {
            control_url: self.control_url.clone(),
            machine_key: self.machine.to_hex(),
            node_key: self.node.to_hex(),
        };
        let write = || -> io::Result<()> {
            let dir = self.path.parent().unwrap_or(Path::new("."));
            let mut options = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let _ = calibox_transport::create_private_dir_if_new(dir)?;
            let new = self.path.with_extension("tmp");
            // Left over from a crash, perhaps with other permissions.
            let _ = fs::remove_file(&new);
            let mut out = options.write(true).create_new(true).open(&new)?;
            calibox_transport::protect_file(&new);
            io::Write::write_all(&mut out, &serde_json::to_vec_pretty(&file)?)?;
            out.sync_all()?;
            drop(out);
            fs::rename(&new, &self.path)?;
            calibox_transport::protect_file(&self.path);
            Ok(())
        };
        write().with_context(|| format!("cannot write {}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_identity() {
        let id: u64 = rand::random();
        let dir = std::env::temp_dir().join(format!("calibox-tailscale-{id:x}/a"));
        let first = Identity::load(&dir, "https://a").unwrap();
        let again = Identity::load(&dir, "https://a").unwrap();
        assert_eq!(first.node.public(), again.node.public());
        assert_eq!(first.machine.public(), again.machine.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let other = Identity::load(&dir, "https://b").unwrap();
        assert_ne!(first.node.public(), other.node.public());

        fs::write(dir.join(FILE), "{").unwrap();
        assert!(Identity::load(&dir, "https://b").is_err());
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }
}
