//! The panel's own configuration file.

use std::{
    io::Write as _,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::{Rng, rngs::OsRng};
use serde::{Deserialize, Serialize};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:19191";
const MIN_PASSWORD: usize = 10;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Every address that is not of this machine itself uses TLS.
    pub listen: SocketAddr,
    /// Argon2 hash.
    pub password: String,
    /// PEM files. Without them the panel makes a certificate for itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    #[serde(default = "core")]
    pub core: PathBuf,
    #[serde(default = "config")]
    pub config: PathBuf,
    /// The systemd service of the core.
    #[serde(default = "service")]
    pub service: String,
}

fn core() -> PathBuf {
    "/usr/bin/calibox-core".into()
}

fn config() -> PathBuf {
    "/etc/calibox/config.yaml".into()
}

fn service() -> String {
    "calibox-core.service".into()
}

impl Settings {
    pub fn new(listen: SocketAddr, password: &str) -> Result<Self> {
        Ok(Self {
            listen,
            password: hash(password)?,
            cert: None,
            key: None,
            core: core(),
            config: config(),
            service: service(),
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let settings: Self = serde_yaml_ng::from_str(&text)
            .with_context(|| format!("invalid settings in {}", path.display()))?;
        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.listen.port() != 0, "listen needs a port");
        ensure!(
            self.cert.is_some() == self.key.is_some(),
            "cert and key belong together"
        );
        ensure!(
            PasswordHash::new(&self.password).is_ok(),
            "password must be a hash; run calibox-panel password"
        );
        ensure!(
            !self.service.is_empty() && !self.service.starts_with('-'),
            "invalid service name"
        );
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, serde_yaml_ng::to_string(self)?.as_bytes())
    }

    pub fn tls(&self) -> bool {
        self.cert.is_some() || !self.listen.ip().to_canonical().is_loopback()
    }
}

/// Replaces a file that only its owner may read.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("a file needs a directory")?;
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("cannot write to {}", dir.display()))?;
    file.write_all(data)?;
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.as_file().sync_all()?;
    file.persist(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

pub fn hash(password: &str) -> Result<String> {
    ensure!(
        password.chars().count() >= MIN_PASSWORD,
        "the password needs at least {MIN_PASSWORD} characters"
    );
    Argon2::default()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("cannot hash the password: {error}"))
}

pub fn verify(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

/// Letters and digits that are not mistaken for each other, about 115 bits.
pub fn random_password() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyzACDEFGHJKLMNPQRSTUVWXYZ2345679";
    (0..20)
        .map(|_| char::from(LETTERS[OsRng.gen_range(0..LETTERS.len())]))
        .collect()
}
