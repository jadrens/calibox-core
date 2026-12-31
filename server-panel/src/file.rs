//! Reads and replaces the configuration of the core.

use std::{
    fs, io,
    io::Write as _,
    os::unix::fs::{MetadataExt, PermissionsExt, fchown},
    path::{Path, PathBuf},
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::error::Error;

#[derive(Serialize)]
pub struct Snapshot {
    pub content: String,
    /// SHA-256 of the file, or empty if there is no file yet.
    pub revision: String,
}

pub fn revision(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn failed(what: &str, path: &Path, error: &io::Error) -> Error {
    Error::Internal(format!("cannot {what} {}: {error}", path.display()))
}

/// The file behind a symbolic link.
fn target(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

fn read_bytes(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed("read", path, &error)),
    }
}

pub fn read(path: &Path) -> Result<Snapshot, Error> {
    let Some(bytes) = read_bytes(path)? else {
        return Ok(Snapshot {
            content: String::new(),
            revision: String::new(),
        });
    };
    let revision = revision(&bytes);
    let content = String::from_utf8(bytes)
        .map_err(|_| Error::Internal(format!("{} is not UTF-8 text", path.display())))?;
    Ok(Snapshot { content, revision })
}

/// What a write replaced, to undo it.
pub struct Written {
    path: PathBuf,
    old: Option<Vec<u8>>,
    pub revision: String,
}

impl Written {
    pub fn undo(&self) -> Result<(), Error> {
        match &self.old {
            Some(old) => replace(&self.path, &self.path, old),
            None => fs::remove_file(&self.path).map_err(|e| failed("remove", &self.path, &e)),
        }
    }
}

/// Replaces the file if it still has the expected revision, and keeps the old one as `.bak`.
pub fn write(path: &Path, expected: &str, content: &str) -> Result<Written, Error> {
    let path = target(path);
    let old = read_bytes(&path)?;
    if old.as_deref().map(revision).unwrap_or_default() != expected {
        return Err(Error::Conflict(
            "the configuration changed on disk; reload it before saving".into(),
        ));
    }
    if let Some(old) = &old {
        let mut backup = path.clone().into_os_string();
        backup.push(".bak");
        replace(Path::new(&backup), &path, old)?;
    }
    replace(&path, &path, content.as_bytes())?;
    Ok(Written {
        path,
        old,
        revision: revision(content.as_bytes()),
    })
}

/// Writes a file at once, with the owner and mode of `like`. It is never readable by more users.
fn replace(path: &Path, like: &Path, data: &[u8]) -> Result<(), Error> {
    let attempt = || -> io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("/"));
        let mut file = NamedTempFile::new_in(dir)?;
        file.write_all(data)?;
        let mode = match fs::metadata(like) {
            Ok(meta) => {
                fchown(file.as_file(), Some(meta.uid()), Some(meta.gid()))?;
                meta.mode() & 0o777
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0o600,
            Err(error) => return Err(error),
        };
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    };
    attempt().map_err(|error| failed("write", path, &error))
}
