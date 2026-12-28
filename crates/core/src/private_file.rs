use std::path::Path;

/// Creates a dedicated private directory (such as Tailscale state) only when it does not already
/// exist. Existing directories and parent directories are left untouched.
pub fn create_private_dir_if_new(path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    }
    #[cfg(windows)]
    {
        match std::fs::create_dir(path) {
            Ok(()) => {
                win::protect_new_directory(path);
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        match std::fs::create_dir(path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Restricts an existing regular file so other local non-admin users cannot read it.
pub fn protect_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(metadata) = std::fs::symlink_metadata(path) else {
            return;
        };
        let mode = metadata.permissions().mode() & 0o777;
        if metadata.is_file()
            && mode & 0o077 != 0
            && let Err(error) =
                std::fs::set_permissions(path, PermissionsExt::from_mode(mode & 0o700))
        {
            tracing::warn!(
                path = %path.display(),
                %error,
                "other users can read this private file"
            );
        }
    }
    #[cfg(windows)]
    win::protect_existing_file(path);
}

/// Opens or exclusively creates a private append/truncate log file (`0600`, no symlink traversal).
pub fn open_private_log(path: &Path, truncate: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut create_opts = std::fs::OpenOptions::new();
        create_opts
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        if !truncate {
            create_opts.append(true);
        }
        match create_opts.open(path) {
            Ok(file) => {
                file.set_permissions(PermissionsExt::from_mode(0o600))?;
                return Ok(file);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }

        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log path must be a regular file",
            ));
        }

        let mut open_opts = std::fs::OpenOptions::new();
        if truncate {
            open_opts.write(true).truncate(true);
        } else {
            open_opts.append(true);
        }
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = open_opts.open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log path must be a regular file",
            ));
        }
        file.set_permissions(PermissionsExt::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let mut create_opts = std::fs::OpenOptions::new();
        create_opts.write(true).create_new(true);
        if !truncate {
            create_opts.append(true);
        }
        match create_opts.open(path) {
            Ok(file) => {
                protect_file(path);
                return Ok(file);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log path must be a regular file",
            ));
        }
        let mut open_opts = std::fs::OpenOptions::new();
        if truncate {
            open_opts.write(true).truncate(true);
        } else {
            open_opts.append(true);
        }
        let file = open_opts.open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log path must be a regular file",
            ));
        }
        protect_file(path);
        Ok(file)
    }
}

/// Rotates `path` to `backup` without following symlinks and opens a fresh private `path`.
pub fn rotate_private_log(path: &Path, backup: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log path must be a regular file",
            ));
        }
        if let Ok(bmeta) = std::fs::symlink_metadata(backup)
            && !bmeta.file_type().is_file()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "private log backup path must be a regular file",
            ));
        }
        let _ = std::fs::rename(path, backup);
        protect_file(backup);
    }
    open_private_log(path, true)
}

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
            let Ok(metadata) = std::fs::symlink_metadata(&file) else {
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
    #[cfg(windows)]
    win::protect_database(path);
}

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn current_user_sid_string() -> Option<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a valid pseudo-handle; token is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return None;
        }
        let mut needed: u32 = 0;
        // SAFETY: First call queries required buffer size for TokenUser.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            // SAFETY: token was opened by OpenProcessToken.
            unsafe {
                CloseHandle(token);
            }
            return None;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and holds at least `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        // SAFETY: token was opened by OpenProcessToken.
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return None;
        }
        // SAFETY: GetTokenInformation succeeded and populated TOKEN_USER at `buf`.
        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        if user.User.Sid.is_null() {
            return None;
        }
        let mut sid_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `user.User.Sid` is valid for the lifetime of `buf`; `sid_ptr` is freed via LocalFree.
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) } == 0 || sid_ptr.is_null()
        {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
        unsafe {
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
        }
        // SAFETY: `sid_ptr` points to `len` valid UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        let out = String::from_utf16_lossy(slice);
        // SAFETY: `sid_ptr` was allocated by ConvertSidToStringSidW.
        unsafe {
            LocalFree(sid_ptr.cast());
        }
        Some(out)
    }

    fn is_privileged_owner(sid: &str) -> bool {
        sid.eq_ignore_ascii_case("S-1-5-18")
            || sid.eq_ignore_ascii_case("S-1-5-32-544")
            || sid.eq_ignore_ascii_case(
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
            )
    }

    fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut sid_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID; `sid_ptr` is freed via LocalFree.
        if unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
        unsafe {
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
        }
        // SAFETY: `sid_ptr` points to `len` valid UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        let out = String::from_utf16_lossy(slice);
        // SAFETY: `sid_ptr` was allocated by ConvertSidToStringSidW.
        unsafe {
            LocalFree(sid_ptr.cast());
        }
        Some(out)
    }

    fn directory_owner_sid(path: &Path) -> Option<String> {
        let wide = to_wide(path.as_os_str());
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sd` is freed via LocalFree.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let out = sid_to_string(owner_sid);
        if !sd.is_null() {
            // SAFETY: `sd` was allocated by GetNamedSecurityInfoW.
            unsafe {
                LocalFree(sd.cast());
            }
        }
        out
    }

    pub(super) fn build_file_sddl(dir_owner_sid: Option<&str>) -> String {
        let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        let current_sid = current_user_sid_string();
        if let Some(ref sid) = current_sid
            && !sid.eq_ignore_ascii_case("S-1-5-18")
            && !sid.eq_ignore_ascii_case("S-1-5-32-544")
        {
            sddl.push_str(&format!("(A;;GA;;;{sid})"));
        }
        if let Some(owner) = dir_owner_sid
            && !is_privileged_owner(owner)
            && !current_sid
                .as_deref()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(owner))
        {
            sddl.push_str(&format!("(A;;GA;;;{owner})"));
        }
        sddl
    }

    pub(super) fn build_new_dir_sddl() -> String {
        let mut sddl = String::from("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
        if let Some(sid) = current_user_sid_string()
            && !sid.eq_ignore_ascii_case("S-1-5-18")
            && !sid.eq_ignore_ascii_case("S-1-5-32-544")
        {
            sddl.push_str(&format!("(A;OICI;GA;;;{sid})"));
        }
        sddl
    }

    struct SecurityDescGuard(PSECURITY_DESCRIPTOR);

    impl Drop for SecurityDescGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    LocalFree(self.0.cast());
                }
            }
        }
    }

    fn parse_sddl(sddl: &str) -> Option<(SecurityDescGuard, *const ACL)> {
        let wide = to_wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sd` receives a LocalAlloc'd descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return None;
        }
        let guard = SecurityDescGuard(sd);
        let mut present: i32 = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted: i32 = 0;
        // SAFETY: `sd` is a valid security descriptor owned by `guard`.
        let dacl_ok =
            unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        if dacl_ok == 0 || present == 0 || dacl.is_null() {
            return None;
        }
        Some((guard, dacl.cast_const()))
    }

    fn apply_dacl(path: &Path, dacl: *const ACL) {
        let wide = to_wide(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and `dacl` points into live security descriptor memory.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            tracing::warn!(
                path = %path.display(),
                win32_error = status,
                "failed to tighten Windows DACL"
            );
        }
    }

    pub(super) fn protect_new_directory(path: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_dir() {
            return;
        }
        let sddl = build_new_dir_sddl();
        let Some((_guard, dacl)) = parse_sddl(&sddl) else {
            return;
        };
        apply_dacl(path, dacl);
    }

    pub(super) fn protect_existing_file(path: &Path) {
        if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            return;
        }
        let dir_owner = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(directory_owner_sid);
        let sddl = build_file_sddl(dir_owner.as_deref());
        let Some((_guard, dacl)) = parse_sddl(&sddl) else {
            return;
        };
        apply_dacl(path, dacl);
    }

    pub(super) fn protect_database(path: &Path) {
        let dir_owner = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(directory_owner_sid);
        let sddl = build_file_sddl(dir_owner.as_deref());
        let Some((guard, dacl)) = parse_sddl(&sddl) else {
            return;
        };
        if !path.exists() {
            let wide = to_wide(path.as_os_str());
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: guard.0,
                bInheritHandle: 0,
            };
            // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` references `guard.0` which outlives CreateFileW.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    &sa,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                // SAFETY: `handle` is a valid open file handle from CreateFileW.
                unsafe {
                    CloseHandle(handle);
                }
                return;
            }
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            let candidate = Path::new(&file);
            if std::fs::symlink_metadata(candidate).is_ok_and(|m| m.is_file()) {
                apply_dacl(candidate, dacl);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn new_and_old_databases_and_directories_are_private() {
        let dir = std::env::temp_dir().join(format!("calibox-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, PermissionsExt::from_mode(0o755)).unwrap();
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
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn read_dacl_sddl(path: &Path) -> String {
        let w = wide(path.as_os_str());
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, ERROR_SUCCESS, "GetNamedSecurityInfoW failed: {rc}");
        let mut str_ptr: *mut u16 = std::ptr::null_mut();
        let mut str_len: u32 = 0;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut str_ptr,
                &mut str_len,
            )
        };
        assert_ne!(
            ok, 0,
            "ConvertSecurityDescriptorToStringSecurityDescriptorW failed"
        );
        let mut len = 0usize;
        unsafe {
            while *str_ptr.add(len) != 0 {
                len += 1;
            }
        }
        let sddl = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(str_ptr, len) });
        unsafe {
            LocalFree(str_ptr.cast());
            LocalFree(sd.cast());
        }
        sddl
    }

    fn grant_inherited_users_read(dir: &Path) {
        let sddl = format!(
            "{}(A;OICI;GR;;;BU)(A;OICI;GR;;;WD)",
            win::build_new_dir_sddl()
        );
        let w_sddl = wide(OsStr::new(&sddl));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        assert_ne!(
            unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) },
            0
        );
        let w_dir = wide(dir.as_os_str());
        let rc = unsafe {
            SetNamedSecurityInfoW(
                w_dir.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl.cast_const(),
                std::ptr::null(),
            )
        };
        unsafe {
            LocalFree(sd.cast());
        }
        assert_eq!(rc, ERROR_SUCCESS);
    }

    #[test]
    fn windows_databases_and_directories_strip_inherited_users_access() {
        let outer = std::env::temp_dir().join(format!("calibox-win-acl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outer);
        fs::create_dir_all(&outer).unwrap();
        grant_inherited_users_read(&outer);

        let state_dir = outer.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let before_dir_sddl = read_dacl_sddl(&state_dir);
        let after_dir_sddl = read_dacl_sddl(&state_dir);
        assert_eq!(before_dir_sddl, after_dir_sddl);

        let new_db = outer.join("cert.db");
        protect_database(&new_db);
        assert!(new_db.is_file());
        let new_sddl = read_dacl_sddl(&new_db);
        assert!(
            new_sddl.starts_with("D:P"),
            "expected protected DACL on new db, got {new_sddl}"
        );
        assert!(
            !new_sddl.contains(";;;BU)"),
            "unexpected Users ACE on new db: {new_sddl}"
        );
        assert!(
            !new_sddl.contains(";;;WD)"),
            "unexpected Everyone ACE on new db: {new_sddl}"
        );

        for name in ["capture.db", "capture.db-wal", "unprotected.db"] {
            fs::write(outer.join(name), name).unwrap();
        }
        assert!(
            read_dacl_sddl(&outer.join("unprotected.db")).contains(";;;WD)"),
            "outer file should initially inherit WD read ACE"
        );
        protect_database(&outer.join("capture.db"));
        for locked in ["capture.db", "capture.db-wal"] {
            let sddl = read_dacl_sddl(&outer.join(locked));
            assert!(sddl.starts_with("D:P"), "{locked}: {sddl}");
            assert!(!sddl.contains(";;;BU)"), "{locked}: {sddl}");
            assert!(!sddl.contains(";;;WD)"), "{locked}: {sddl}");
        }
        assert_eq!(fs::read(outer.join("capture.db")).unwrap(), b"capture.db");

        let _ = fs::remove_dir_all(&outer);
    }

    fn set_null_dacl(dir: &Path) {
        let w_dir = wide(dir.as_os_str());
        let rc = unsafe {
            SetNamedSecurityInfoW(
                w_dir.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(rc, ERROR_SUCCESS);
    }

    #[test]
    fn windows_null_dacl_directory_still_protects_new_dir_and_files() {
        let outer =
            std::env::temp_dir().join(format!("calibox-win-null-dacl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outer);
        fs::create_dir_all(&outer).unwrap();
        set_null_dacl(&outer);

        let outer_sddl = read_dacl_sddl(&outer);
        assert!(
            outer_sddl.contains("NO_ACCESS_CONTROL"),
            "expected NULL DACL on outer dir, got {outer_sddl}"
        );
        assert!(!create_private_dir_if_new(&outer).unwrap());
        assert_eq!(read_dacl_sddl(&outer), outer_sddl);

        let private_dir = outer.join("private");
        assert!(create_private_dir_if_new(&private_dir).unwrap());
        assert!(!create_private_dir_if_new(&private_dir).unwrap());
        let dir_sddl = read_dacl_sddl(&private_dir);
        assert!(
            dir_sddl.starts_with("D:P("),
            "expected protected non-empty DACL on new private dir, got {dir_sddl}"
        );
        assert!(!dir_sddl.contains("NO_ACCESS_CONTROL"), "{dir_sddl}");
        assert!(!dir_sddl.contains(";;;BU)"), "{dir_sddl}");
        assert!(!dir_sddl.contains(";;;WD)"), "{dir_sddl}");

        let new_db = outer.join("state.db");
        protect_database(&new_db);
        assert!(new_db.is_file());
        let db_sddl = read_dacl_sddl(&new_db);
        assert!(
            db_sddl.starts_with("D:P("),
            "expected protected non-empty DACL on db in null-DACL dir, got {db_sddl}"
        );
        assert!(!db_sddl.contains("NO_ACCESS_CONTROL"), "{db_sddl}");
        assert!(!db_sddl.contains(";;;BU)"), "{db_sddl}");
        assert!(!db_sddl.contains(";;;WD)"), "{db_sddl}");

        let secret = outer.join("secret.key");
        fs::write(&secret, b"secret").unwrap();
        protect_file(&secret);
        let file_sddl = read_dacl_sddl(&secret);
        assert!(
            file_sddl.starts_with("D:P("),
            "expected protected non-empty DACL on file in null-DACL dir, got {file_sddl}"
        );
        assert!(!file_sddl.contains("NO_ACCESS_CONTROL"), "{file_sddl}");
        assert!(!file_sddl.contains(";;;BU)"), "{file_sddl}");
        assert!(!file_sddl.contains(";;;WD)"), "{file_sddl}");
        assert_eq!(fs::read(&secret).unwrap(), b"secret");

        let _ = fs::remove_dir_all(&outer);
    }
}
