use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use calibox_webapi::{ConfigFileError, ConfigFileSnapshot};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn backup_path(target: &Path) -> PathBuf {
    let mut raw = target.as_os_str().to_os_string();
    raw.push(".bak");
    PathBuf::from(raw)
}

pub(crate) fn is_file_writable(target: &Path) -> bool {
    OpenOptions::new().write(true).open(target).is_ok()
}

fn resolve_target(startup_path: &Path) -> Result<PathBuf, ConfigFileError> {
    fs::canonicalize(startup_path).map_err(|err| {
        ConfigFileError::Internal(format!(
            "cannot resolve startup configuration file: {}",
            err.kind()
        ))
    })
}

pub(crate) fn read_startup_file(
    startup_path: &Path,
) -> Result<ConfigFileSnapshot, ConfigFileError> {
    let target = resolve_target(startup_path)?;
    let bytes = fs::read(&target).map_err(|err| {
        ConfigFileError::Internal(format!(
            "cannot read startup configuration file: {}",
            err.kind()
        ))
    })?;
    let revision = sha256_hex(&bytes);
    let content = String::from_utf8(bytes).map_err(|_| {
        ConfigFileError::Internal("startup configuration file is not valid UTF-8".into())
    })?;
    let writable = is_file_writable(&target);
    Ok(ConfigFileSnapshot {
        content,
        revision,
        writable,
    })
}

#[derive(Clone)]
struct FileAttrs {
    permissions: fs::Permissions,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
}

impl FileAttrs {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = meta.permissions().mode() & 0o7777;
            Self {
                permissions: fs::Permissions::from_mode(mode),
                mode,
                uid: meta.uid(),
                gid: meta.gid(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                permissions: meta.permissions(),
            }
        }
    }
}

pub(crate) struct WrittenConfigFile {
    target: PathBuf,
    bak_path: PathBuf,
    old_bytes: Vec<u8>,
    prev_bak: Option<Vec<u8>>,
    attrs: FileAttrs,
    pub(crate) new_revision: String,
}

impl WrittenConfigFile {
    pub(crate) fn rollback(&self) -> io::Result<()> {
        write_target_with_fallback(&self.target, &self.old_bytes, &self.attrs)?;
        match &self.prev_bak {
            Some(prev) => {
                let _ = write_backup(&self.bak_path, prev, &self.attrs);
            }
            None => {
                let _ = fs::remove_file(&self.bak_path);
            }
        }
        Ok(())
    }
}

fn should_fallback_to_in_place(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::ReadOnlyFilesystem
            | io::ErrorKind::CrossesDevices
            | io::ErrorKind::ResourceBusy
    ) || err.raw_os_error().is_some_and(|code| {
        #[cfg(unix)]
        {
            matches!(
                code,
                libc::EACCES | libc::EPERM | libc::EROFS | libc::EBUSY | libc::EXDEV
            )
        }
        #[cfg(not(unix))]
        {
            let _ = code;
            false
        }
    })
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Writes `<target>.bak` without ever creating an inode readable by others when the original was
/// private (`NamedTempFile` is created with mode `0600` on Unix). If the directory is not writable,
/// updates an existing `.bak` in place when present, or returns `Ok(false)` so the caller can fall
/// back to updating the target file in place.
fn write_backup(bak_path: &Path, data: &[u8], attrs: &FileAttrs) -> io::Result<bool> {
    let parent = parent_dir(bak_path);
    match NamedTempFile::new_in(parent) {
        Ok(mut staged) => {
            staged.write_all(data)?;
            staged.as_file().sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{PermissionsExt, fchown};
                let chown_ok = fchown(staged.as_file(), Some(attrs.uid), Some(attrs.gid)).is_ok();
                let mode = if chown_ok {
                    attrs.mode
                } else {
                    // If we cannot transfer owner/group, strip group/other bits so a private file
                    // never becomes readable by unintended users.
                    attrs.mode & 0o700
                };
                staged
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(mode))?;
            }
            #[cfg(not(unix))]
            {
                staged
                    .as_file()
                    .set_permissions(attrs.permissions.clone())?;
            }
            match staged.persist(bak_path) {
                Ok(_) => return Ok(true),
                Err(err) if should_fallback_to_in_place(&err.error) => {}
                Err(err) => return Err(err.error),
            }
        }
        Err(err) if should_fallback_to_in_place(&err) => {}
        Err(err) => return Err(err),
    }

    if bak_path.is_file() {
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(bak_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        let _ = file.set_permissions(attrs.permissions.clone());
        return Ok(true);
    }
    Ok(false)
}

/// Atomically replaces `target` via a `0600` temp file in the same directory while preserving
/// exact mode and owner; falls back to truncating and writing `target` in place when the directory
/// is not writable, `target` is a single-file mount, or unprivileged `fchown` cannot preserve a
/// different file owner.
fn write_target_with_fallback(target: &Path, data: &[u8], attrs: &FileAttrs) -> io::Result<()> {
    let parent = parent_dir(target);
    let atomic_attempt = (|| -> io::Result<()> {
        let mut staged = NamedTempFile::new_in(parent)?;
        staged.write_all(data)?;
        staged.as_file().sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::fchown;
            fchown(staged.as_file(), Some(attrs.uid), Some(attrs.gid))?;
        }
        staged
            .as_file()
            .set_permissions(attrs.permissions.clone())?;
        staged.persist(target).map_err(|e| e.error)?;
        Ok(())
    })();

    match atomic_attempt {
        Ok(()) => Ok(()),
        Err(err) if should_fallback_to_in_place(&err) => {
            let mut file = OpenOptions::new().write(true).truncate(true).open(target)?;
            file.write_all(data)?;
            file.sync_all()?;
            let _ = file.set_permissions(attrs.permissions.clone());
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn write_with_backup(
    startup_path: &Path,
    expected_revision: &str,
    new_content: &str,
    validate: impl FnOnce() -> Result<(), ConfigFileError>,
) -> Result<WrittenConfigFile, ConfigFileError> {
    let target = resolve_target(startup_path)?;
    let meta = fs::metadata(&target).map_err(|err| {
        ConfigFileError::Internal(format!(
            "cannot stat startup configuration file: {}",
            err.kind()
        ))
    })?;
    let old_bytes = fs::read(&target).map_err(|err| {
        ConfigFileError::Internal(format!(
            "cannot read startup configuration file: {}",
            err.kind()
        ))
    })?;
    let current_revision = sha256_hex(&old_bytes);
    if current_revision != expected_revision {
        return Err(ConfigFileError::Conflict(
            "configuration file changed on disk; reload before saving".into(),
        ));
    }

    validate()?;

    if !is_file_writable(&target) {
        return Err(ConfigFileError::Internal(
            "startup configuration file is not writable".into(),
        ));
    }

    let attrs = FileAttrs::from_metadata(&meta);
    let bak_path = backup_path(&target);
    let prev_bak = fs::read(&bak_path).ok();

    write_backup(&bak_path, &old_bytes, &attrs).map_err(|err| {
        ConfigFileError::Internal(format!(
            "failed to write configuration backup file: {}",
            err.kind()
        ))
    })?;

    if let Err(err) = write_target_with_fallback(&target, new_content.as_bytes(), &attrs) {
        match &prev_bak {
            Some(prev) => {
                let _ = write_backup(&bak_path, prev, &attrs);
            }
            None => {
                let _ = fs::remove_file(&bak_path);
            }
        }
        return Err(ConfigFileError::Internal(format!(
            "failed to write startup configuration file: {}",
            err.kind()
        )));
    }

    let new_revision = sha256_hex(new_content.as_bytes());
    Ok(WrittenConfigFile {
        target,
        bak_path,
        old_bytes,
        prev_bak,
        attrs,
        new_revision,
    })
}
