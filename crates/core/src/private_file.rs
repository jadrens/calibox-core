use std::path::Path;

/// Makes a SQLite file and its sidecars readable by their owner only. Call it before the file is
/// opened: a new one is created here, and SQLite gives its sidecars the same permissions.
///
/// Problems are only logged, since the database can still work without it.
pub fn protect_database(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        if created.is_ok() {
            return;
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            let Ok(metadata) = std::fs::metadata(&file) else {
                continue;
            };
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_file()
                && mode & 0o077 != 0
                && let Err(error) =
                    std::fs::set_permissions(&file, PermissionsExt::from_mode(mode & 0o700))
            {
                tracing::warn!(
                    path = %Path::new(&file).display(),
                    %error,
                    "other users can read this database"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn new_and_old_databases_are_private() {
        let dir = std::env::temp_dir().join(format!("calibox-private-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mode = |name: &str| fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;

        protect_database(&dir.join("new.db"));
        assert_eq!(mode("new.db"), 0o600);

        for name in ["old.db", "old.db-wal", "other.db"] {
            fs::write(dir.join(name), name).unwrap();
            fs::set_permissions(dir.join(name), PermissionsExt::from_mode(0o644)).unwrap();
        }
        protect_database(&dir.join("old.db"));
        assert_eq!(
            (mode("old.db"), mode("old.db-wal"), mode("other.db")),
            (0o600, 0o600, 0o644)
        );
        assert_eq!(fs::read(dir.join("old.db")).unwrap(), b"old.db");
        assert!(!dir.join("old.db-shm").exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
