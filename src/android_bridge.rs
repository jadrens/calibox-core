use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use calibox_config::Config;
use serde_json::{Map, Value, json};

const MAX_PROFILE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_VPN_IPV4: &str = "172.19.0.1/30";
const DEFAULT_VPN_IPV6: &str = "fdfe:dcba:9876::1/126";
const DEFAULT_MTU: u16 = 1500;
const DEFAULT_ROUTING_MARK: u32 = 2026;
const DEFAULT_CONTROLLER: &str = "127.0.0.1:9090";
const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:1053";

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_either(primary: &str, fallback: &str) -> Option<String> {
    env_non_empty(primary).or_else(|| env_non_empty(fallback))
}

/// Handles Android bridge environment-driven subcommands before normal CLI startup.
/// Returns `Ok(true)` if an env command was handled and the process should exit 0.
pub fn maybe_handle_env_commands() -> Result<bool> {
    let sync = env_either("CALIBOX_SYNC_SELECTIONS", "MIHOMOD_SYNC_SELECTIONS");
    let caps = env_either("CALIBOX_CAPABILITIES", "MIHOMOD_CAPABILITIES");
    let prepare = env_either("CALIBOX_PREPARE_INPUT", "MIHOMOD_PREPARE_INPUT");
    if let Some(config_path) = sync.as_deref() {
        sync_selections_from_env(Path::new(config_path))?;
        println!("mihomod-selections-ok");
        return Ok(true);
    }
    if let Some(output) = handle_probe_or_sync(None, caps.as_deref()) {
        println!("{output}");
        return Ok(true);
    }
    if prepare.is_some() {
        prepare_from_env()?;
        return Ok(true);
    }
    Ok(false)
}

fn is_sqlite_file(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 16];
    std::io::Read::read_exact(&mut file, &mut header).is_ok() && &header == b"SQLite format 3\0"
}

fn checkpoint_sqlite_if_needed(path: &Path) -> Result<()> {
    if !is_sqlite_file(path) {
        return Ok(());
    }
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    let (busy, log, checkpointed): (i64, i64, i64) =
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    ensure!(
        busy == 0,
        "SQLite WAL checkpoint busy for {} (log={log}, checkpointed={checkpointed})",
        path.display()
    );
    Ok(())
}

fn remove_wal_sidecars(db: &Path) {
    let raw = db.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = std::path::PathBuf::from(format!("{raw}{suffix}"));
        if sidecar.exists() {
            let _ = fs::remove_file(sidecar);
        }
    }
}

fn resolve_root_workdir(root_config_json: &Path) -> PathBuf {
    let root_dir = root_config_json
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if root_config_json.is_file()
        && let Ok(text) = fs::read_to_string(root_config_json)
        && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text)
        && let Some(wd) = obj
            .get("workdir")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let wd_path = Path::new(wd);
        return if wd_path.is_absolute() {
            wd_path.to_path_buf()
        } else {
            root_dir.join(wd_path)
        };
    }
    root_dir.join("work-dir")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn get_xattr_bytes(path: &Path, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: c_path and name are NUL-terminated; null buffer queries attribute length.
    let len = unsafe { libc::getxattr(c_path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if len <= 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: buf is writable for `len` bytes.
    let read = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len(),
        )
    };
    if read <= 0 {
        return None;
    }
    buf.truncate(read as usize);
    Some(buf)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_fd_xattr_bytes(file: &fs::File, name: &std::ffi::CStr, value: &[u8]) {
    use std::os::fd::AsRawFd;
    // SAFETY: file holds a valid open fd and value points to value.len() initialized bytes.
    unsafe {
        let _ = libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            value.as_ptr().cast::<libc::c_void>(),
            value.len(),
            0,
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn selinux_label_has_mcs(label: &[u8]) -> bool {
    let trimmed = label.strip_suffix(b"\0").unwrap_or(label);
    std::str::from_utf8(trimmed).is_ok_and(|s| s.contains(":s0:c"))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn resolve_selinux_label_for_dst(dst: &Path) -> Option<Vec<u8>> {
    let dst_label = get_xattr_bytes(dst, c"security.selinux");
    if dst_label.as_deref().is_some_and(selinux_label_has_mcs) {
        return dst_label;
    }
    let parent_label = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| get_xattr_bytes(p, c"security.selinux"));
    parent_label.or(dst_label)
}

fn apply_staged_permissions(staged: &fs::File, dst: &Path, to_vpn: bool) -> Result<()> {
    if to_vpn {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(dst).or_else(|_| {
            let parent = dst
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::metadata(parent)
        });
        if let Ok(meta) = meta {
            let mode = if dst.is_file() && (meta.mode() & 0o777) != 0 {
                meta.mode() & 0o777
            } else {
                0o600
            };
            staged.set_permissions(fs::Permissions::from_mode(mode))?;
            let _ = std::os::unix::fs::fchown(staged, Some(meta.uid()), Some(meta.gid()));
        } else {
            staged.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(label) = resolve_selinux_label_for_dst(dst) {
            set_fd_xattr_bytes(staged, c"security.selinux", &label);
        }
    } else {
        staged.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

type SelectionRows = (Vec<(String, String, i64)>, Vec<(String, String, i64)>);

fn read_selection_rows(db: &Path) -> Result<SelectionRows> {
    checkpoint_sqlite_if_needed(db).with_context(|| {
        format!(
            "failed to checkpoint SQLite WAL before sync: {}",
            db.display()
        )
    })?;
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    let mut groups = Vec::new();
    let has_groups: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'group_selections'",
        [],
        |row| row.get(0),
    )?;
    if has_groups > 0 {
        let mut stmt =
            conn.prepare("SELECT group_name, member_name, updated_at FROM group_selections")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            groups.push(row?);
        }
    }
    let mut dialers = Vec::new();
    let has_dialers: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'dialer_overrides'",
        [],
        |row| row.get(0),
    )?;
    if has_dialers > 0 {
        let mut stmt =
            conn.prepare("SELECT outbound_name, choice, updated_at FROM dialer_overrides")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            dialers.push(row?);
        }
    }
    Ok((groups, dialers))
}

fn merge_sqlite_selections(
    sources: &[&Path],
    dst: &Path,
    to_vpn: bool,
) -> Result<()> {
    let mut groups = Vec::new();
    let mut dialers = Vec::new();
    for src in sources {
        if src.is_file() && is_sqlite_file(src) {
            let (mut g, mut d) = read_selection_rows(src)?;
            groups.append(&mut g);
            dialers.append(&mut d);
        }
    }

    let dst_is_sqlite = dst.is_file() && is_sqlite_file(dst);
    if dst_is_sqlite {
        checkpoint_sqlite_if_needed(dst).with_context(|| {
            format!(
                "failed to checkpoint destination SQLite WAL before sync: {}",
                dst.display()
            )
        })?;
    }

    // Never wipe an existing destination database when source has 0 selection rows
    // (e.g. switching back from an unstarted or newly initialized Root work-dir).
    if groups.is_empty() && dialers.is_empty() {
        if dst_is_sqlite {
            if to_vpn && let Ok(dst_file) = fs::OpenOptions::new().write(true).open(dst) {
                let _ = apply_staged_permissions(&dst_file, dst, true);
            }
            return Ok(());
        }
        // Clean up any 0-byte placeholder created before sync so SelectStore initializes natively.
        if dst.is_file() && fs::metadata(dst).is_ok_and(|m| m.len() == 0) {
            let _ = fs::remove_file(dst);
        }
        return Ok(());
    }

    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".calibox-select-")
        .tempfile_in(parent)?;
    if dst_is_sqlite {
        let existing = fs::read(dst)?;
        staged.write_all(&existing)?;
        staged.flush()?;
    }

    {
        let mut conn = rusqlite::Connection::open(staged.path())?;
        conn.execute_batch(
            "PRAGMA journal_mode = DELETE;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS group_selections (
                 group_name TEXT PRIMARY KEY,
                 member_name TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS dialer_overrides (
                 outbound_name TEXT PRIMARY KEY,
                 choice TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )?;
        let tx = conn.transaction()?;
        for (group, member, updated_at) in groups {
            tx.execute(
                "INSERT INTO group_selections (group_name, member_name, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(group_name) DO UPDATE SET
                     member_name = excluded.member_name,
                     updated_at = excluded.updated_at
                 WHERE excluded.updated_at >= group_selections.updated_at",
                rusqlite::params![group, member, updated_at],
            )?;
        }
        for (outbound, choice, updated_at) in dialers {
            tx.execute(
                "INSERT INTO dialer_overrides (outbound_name, choice, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(outbound_name) DO UPDATE SET
                     choice = excluded.choice,
                     updated_at = excluded.updated_at
                 WHERE excluded.updated_at >= dialer_overrides.updated_at",
                rusqlite::params![outbound, choice, updated_at],
            )?;
        }
        tx.commit()?;
    }

    apply_staged_permissions(staged.as_file(), dst, to_vpn)?;
    staged.as_file().sync_all()?;
    staged.persist(dst)?;
    remove_wal_sidecars(dst);
    Ok(())
}

#[derive(Default, Clone, Copy, Debug)]
struct StatTriple {
    up: u64,
    down: u64,
    conn: u64,
}

#[derive(Default, Clone, Debug)]
struct StatBucketEntry {
    triple: StatTriple,
    uid: Option<i64>,
    process: Option<String>,
}

#[derive(Default, Clone, Copy, Debug)]
struct StatBaselineRow {
    sync_seq: i64,
    reset_at: i64,
    merged: StatTriple,
    root: StatTriple,
    vpn: StatTriple,
}

#[derive(Default)]
struct RawStatDb {
    present: bool,
    updated_at: i64,
    reset_at: i64,
    meta_counters: std::collections::BTreeMap<String, u64>,
    buckets: std::collections::BTreeMap<(String, String), StatBucketEntry>,
    accounts: std::collections::BTreeMap<String, (u64, u64)>,
    baselines: std::collections::BTreeMap<(String, String), StatBaselineRow>,
    max_sync_seq: i64,
}

fn clamp_u64_to_sql(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

fn table_exists(conn: &rusqlite::Connection, name: &str) -> Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn read_raw_stat_db(db: &Path) -> Result<RawStatDb> {
    if !db.is_file() || !is_sqlite_file(db) {
        return Ok(RawStatDb::default());
    }
    checkpoint_sqlite_if_needed(db).with_context(|| {
        format!(
            "failed to checkpoint stat.db WAL before sync: {}",
            db.display()
        )
    })?;
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    let mut out = RawStatDb {
        present: true,
        ..Default::default()
    };
    if table_exists(&conn, "stat_meta")? {
        let mut stmt = conn.prepare("SELECT key, value FROM stat_meta")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            match k.as_str() {
                "updated_at" => out.updated_at = v,
                "reset_at" => out.reset_at = v,
                "closed_total" | "global_up" | "global_down" => {
                    out.meta_counters.insert(k, v.max(0) as u64);
                }
                _ => {}
            }
        }
    }
    if table_exists(&conn, "stat_buckets")? {
        let mut stmt = conn.prepare(
            "SELECT dimension, key, upload, download, connections, uid, process FROM stat_buckets",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as u64,
                r.get::<_, i64>(3)?.max(0) as u64,
                r.get::<_, i64>(4)?.max(0) as u64,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<String>>(6)?,
            ))
        })?;
        for row in rows {
            let (dim, key, up, down, conn_cnt, uid, process) = row?;
            out.buckets.insert(
                (dim, key),
                StatBucketEntry {
                    triple: StatTriple {
                        up,
                        down,
                        conn: conn_cnt,
                    },
                    uid,
                    process,
                },
            );
        }
    }
    if table_exists(&conn, "stat_accounts")? {
        let mut stmt = conn.prepare("SELECT name, upload, download FROM stat_accounts")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })?;
        for row in rows {
            let (name, up, down) = row?;
            out.accounts.insert(name, (up, down));
        }
    }
    if table_exists(&conn, "stat_sync_baseline")? {
        let mut stmt = conn.prepare(
            "SELECT scope, key, sync_seq, reset_at,
                    merged_up, merged_down, merged_conn,
                    root_up, root_down, root_conn,
                    vpn_up, vpn_down, vpn_conn
             FROM stat_sync_baseline",
        )?;
        let rows = stmt.query_map([], |r| {
            let seq: i64 = r.get(2)?;
            Ok((
                (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                StatBaselineRow {
                    sync_seq: seq,
                    reset_at: r.get(3)?,
                    merged: StatTriple {
                        up: r.get::<_, i64>(4)?.max(0) as u64,
                        down: r.get::<_, i64>(5)?.max(0) as u64,
                        conn: r.get::<_, i64>(6)?.max(0) as u64,
                    },
                    root: StatTriple {
                        up: r.get::<_, i64>(7)?.max(0) as u64,
                        down: r.get::<_, i64>(8)?.max(0) as u64,
                        conn: r.get::<_, i64>(9)?.max(0) as u64,
                    },
                    vpn: StatTriple {
                        up: r.get::<_, i64>(10)?.max(0) as u64,
                        down: r.get::<_, i64>(11)?.max(0) as u64,
                        conn: r.get::<_, i64>(12)?.max(0) as u64,
                    },
                },
            ))
        })?;
        for row in rows {
            let (k, b) = row?;
            out.max_sync_seq = out.max_sync_seq.max(b.sync_seq);
            out.baselines.insert(k, b);
        }
    }
    Ok(out)
}

fn merge_triple_with_baseline(
    root_val: StatTriple,
    vpn_val: StatTriple,
    base: Option<StatBaselineRow>,
    effective_reset: i64,
    to_vpn: bool,
    next_seq: i64,
) -> (StatTriple, StatBaselineRow) {
    let active_base = base.filter(|b| b.reset_at >= effective_reset);
    let (prev_merged, last_r, last_v) = match active_base {
        Some(b) => (b.merged, b.root, b.vpn),
        None => (StatTriple::default(), StatTriple::default(), StatTriple::default()),
    };
    let d_r = StatTriple {
        up: root_val.up.saturating_sub(last_r.up),
        down: root_val.down.saturating_sub(last_r.down),
        conn: root_val.conn.saturating_sub(last_r.conn),
    };
    let d_v = StatTriple {
        up: vpn_val.up.saturating_sub(last_v.up),
        down: vpn_val.down.saturating_sub(last_v.down),
        conn: vpn_val.conn.saturating_sub(last_v.conn),
    };
    let merged = StatTriple {
        up: prev_merged.up.saturating_add(d_r.up).saturating_add(d_v.up),
        down: prev_merged
            .down
            .saturating_add(d_r.down)
            .saturating_add(d_v.down),
        conn: prev_merged
            .conn
            .saturating_add(d_r.conn)
            .saturating_add(d_v.conn),
    };
    let (new_root, new_vpn) = if to_vpn {
        (root_val, merged)
    } else {
        (merged, vpn_val)
    };
    (
        merged,
        StatBaselineRow {
            sync_seq: next_seq,
            reset_at: effective_reset,
            merged,
            root: new_root,
            vpn: new_vpn,
        },
    )
}

fn pick_latest_baseline(
    root_db: &RawStatDb,
    vpn_db: &RawStatDb,
    scope: &str,
    key: &str,
) -> Option<StatBaselineRow> {
    let k = (scope.to_owned(), key.to_owned());
    match (root_db.baselines.get(&k), vpn_db.baselines.get(&k)) {
        (Some(r), Some(v)) => {
            if r.sync_seq >= v.sync_seq {
                Some(*r)
            } else {
                Some(*v)
            }
        }
        (Some(r), None) => Some(*r),
        (None, Some(v)) => Some(*v),
        (None, None) => None,
    }
}

fn sync_stat_db(root_stat: &Path, vpn_stat: &Path, to_vpn: bool) -> Result<()> {
    let dst = if to_vpn { vpn_stat } else { root_stat };
    let root_raw = read_raw_stat_db(root_stat)?;
    let vpn_raw = read_raw_stat_db(vpn_stat)?;

    let src_present = if to_vpn {
        root_raw.present
    } else {
        vpn_raw.present
    };
    if !src_present {
        if dst.is_file() && is_sqlite_file(dst) {
            if to_vpn && let Ok(dst_file) = fs::OpenOptions::new().write(true).open(dst) {
                let _ = apply_staged_permissions(&dst_file, dst, true);
            }
            return Ok(());
        }
        if dst.is_file() && fs::metadata(dst).is_ok_and(|m| m.len() == 0) {
            let _ = fs::remove_file(dst);
        }
        return Ok(());
    }

    let effective_reset = root_raw.reset_at.max(vpn_raw.reset_at);
    let root_valid = root_raw.present && root_raw.reset_at >= effective_reset;
    let vpn_valid = vpn_raw.present && vpn_raw.reset_at >= effective_reset;
    let next_seq = root_raw.max_sync_seq.max(vpn_raw.max_sync_seq).saturating_add(1);
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let merged_updated_at = root_raw.updated_at.max(vpn_raw.updated_at).max(now_ts);

    let mut new_baselines: Vec<(String, String, StatBaselineRow)> = Vec::new();

    // 1. Merge stat_buckets per (dimension, key)
    let mut bucket_keys: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    if root_valid {
        bucket_keys.extend(root_raw.buckets.keys().cloned());
    }
    if vpn_valid {
        bucket_keys.extend(vpn_raw.buckets.keys().cloned());
    }
    let mut merged_buckets: Vec<(String, String, StatBucketEntry)> =
        Vec::with_capacity(bucket_keys.len());
    for (dim, key) in bucket_keys {
        let r_entry = root_valid
            .then(|| root_raw.buckets.get(&(dim.clone(), key.clone())))
            .flatten();
        let v_entry = vpn_valid
            .then(|| vpn_raw.buckets.get(&(dim.clone(), key.clone())))
            .flatten();
        let r_t = r_entry.map(|e| e.triple).unwrap_or_default();
        let v_t = v_entry.map(|e| e.triple).unwrap_or_default();
        let scope = format!("bucket:{dim}");
        let base = pick_latest_baseline(&root_raw, &vpn_raw, &scope, &key);
        let (merged_t, next_base) =
            merge_triple_with_baseline(r_t, v_t, base, effective_reset, to_vpn, next_seq);
        let (uid, process) = if to_vpn {
            (
                r_entry.and_then(|e| e.uid).or_else(|| v_entry.and_then(|e| e.uid)),
                r_entry
                    .and_then(|e| e.process.clone())
                    .or_else(|| v_entry.and_then(|e| e.process.clone())),
            )
        } else {
            (
                v_entry.and_then(|e| e.uid).or_else(|| r_entry.and_then(|e| e.uid)),
                v_entry
                    .and_then(|e| e.process.clone())
                    .or_else(|| r_entry.and_then(|e| e.process.clone())),
            )
        };
        if merged_t.up > 0 || merged_t.down > 0 || merged_t.conn > 0 {
            merged_buckets.push((
                dim,
                key.clone(),
                StatBucketEntry {
                    triple: merged_t,
                    uid,
                    process,
                },
            ));
        }
        new_baselines.push((scope, key, next_base));
    }

    // 2. Merge stat_accounts per name
    let mut account_keys: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if root_valid {
        account_keys.extend(root_raw.accounts.keys().cloned());
    }
    if vpn_valid {
        account_keys.extend(vpn_raw.accounts.keys().cloned());
    }
    let mut merged_accounts: Vec<(String, u64, u64)> = Vec::with_capacity(account_keys.len());
    for name in account_keys {
        let r_a = root_valid
            .then(|| root_raw.accounts.get(&name).copied())
            .flatten()
            .unwrap_or((0, 0));
        let v_a = vpn_valid
            .then(|| vpn_raw.accounts.get(&name).copied())
            .flatten()
            .unwrap_or((0, 0));
        let base = pick_latest_baseline(&root_raw, &vpn_raw, "account", &name);
        let (merged_t, next_base) = merge_triple_with_baseline(
            StatTriple {
                up: r_a.0,
                down: r_a.1,
                conn: 0,
            },
            StatTriple {
                up: v_a.0,
                down: v_a.1,
                conn: 0,
            },
            base,
            effective_reset,
            to_vpn,
            next_seq,
        );
        if merged_t.up > 0 || merged_t.down > 0 {
            merged_accounts.push((name.clone(), merged_t.up, merged_t.down));
        }
        new_baselines.push(("account".into(), name, next_base));
    }

    // 3. Merge stat_meta counters (closed_total, global_up, global_down)
    let mut merged_meta: Vec<(&'static str, i64)> = Vec::with_capacity(5);
    for meta_key in ["closed_total", "global_up", "global_down"] {
        let r_v = root_valid
            .then(|| root_raw.meta_counters.get(meta_key).copied())
            .flatten()
            .unwrap_or(0);
        let v_v = vpn_valid
            .then(|| vpn_raw.meta_counters.get(meta_key).copied())
            .flatten()
            .unwrap_or(0);
        let base = pick_latest_baseline(&root_raw, &vpn_raw, "meta", meta_key);
        let (merged_t, next_base) = merge_triple_with_baseline(
            StatTriple {
                up: r_v,
                down: 0,
                conn: 0,
            },
            StatTriple {
                up: v_v,
                down: 0,
                conn: 0,
            },
            base,
            effective_reset,
            to_vpn,
            next_seq,
        );
        merged_meta.push((meta_key, clamp_u64_to_sql(merged_t.up)));
        new_baselines.push(("meta".into(), meta_key.into(), next_base));
    }
    merged_meta.push(("updated_at", merged_updated_at));
    if effective_reset > 0 {
        merged_meta.push(("reset_at", effective_reset));
    }

    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let staged = tempfile::Builder::new()
        .prefix(".calibox-stat-")
        .tempfile_in(parent)?;
    {
        let mut conn = rusqlite::Connection::open(staged.path())?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;",
        )?;
        conn.execute_batch(crate::state::STAT_DB_SCHEMA)?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO stat_buckets (dimension, key, upload, download, connections, uid, process)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (dim, key, entry) in &merged_buckets {
                stmt.execute(rusqlite::params![
                    dim,
                    key,
                    clamp_u64_to_sql(entry.triple.up),
                    clamp_u64_to_sql(entry.triple.down),
                    clamp_u64_to_sql(entry.triple.conn),
                    entry.uid,
                    entry.process,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO stat_accounts (name, upload, download) VALUES (?1, ?2, ?3)",
            )?;
            for (name, up, down) in &merged_accounts {
                stmt.execute(rusqlite::params![
                    name,
                    clamp_u64_to_sql(*up),
                    clamp_u64_to_sql(*down),
                ])?;
            }
        }
        {
            let mut stmt =
                tx.prepare("INSERT OR REPLACE INTO stat_meta (key, value) VALUES (?1, ?2)")?;
            for (k, v) in &merged_meta {
                stmt.execute(rusqlite::params![k, v])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO stat_sync_baseline (
                     scope, key, sync_seq, reset_at,
                     merged_up, merged_down, merged_conn,
                     root_up, root_down, root_conn,
                     vpn_up, vpn_down, vpn_conn
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?;
            for (scope, key, b) in &new_baselines {
                stmt.execute(rusqlite::params![
                    scope,
                    key,
                    b.sync_seq,
                    b.reset_at,
                    clamp_u64_to_sql(b.merged.up),
                    clamp_u64_to_sql(b.merged.down),
                    clamp_u64_to_sql(b.merged.conn),
                    clamp_u64_to_sql(b.root.up),
                    clamp_u64_to_sql(b.root.down),
                    clamp_u64_to_sql(b.root.conn),
                    clamp_u64_to_sql(b.vpn.up),
                    clamp_u64_to_sql(b.vpn.down),
                    clamp_u64_to_sql(b.vpn.conn),
                ])?;
            }
        }
        tx.commit()?;
    }
    apply_staged_permissions(staged.as_file(), dst, to_vpn)?;
    staged.as_file().sync_all()?;
    staged.persist(dst)?;
    remove_wal_sidecars(dst);
    Ok(())
}

fn sync_select_db(
    root_workdir: &Path,
    root_dir: &Path,
    vpn_db: &Path,
    to_vpn: bool,
) -> Result<()> {
    let root_db = root_workdir.join("select.db");
    // Pre-fix versions wrote to `<root_dir>/select.db` when `work-dir` did not exist yet.
    let legacy_root_db = (root_workdir != root_dir).then(|| root_dir.join("select.db"));
    let (src, dst): (&Path, &Path) = if to_vpn {
        (root_db.as_path(), vpn_db)
    } else {
        (vpn_db, root_db.as_path())
    };

    let any_sqlite = is_sqlite_file(src)
        || is_sqlite_file(dst)
        || legacy_root_db.as_deref().is_some_and(is_sqlite_file);
    if any_sqlite {
        let mut sources: Vec<&Path> = Vec::new();
        if let Some(legacy) = legacy_root_db.as_deref()
            && legacy.is_file()
            && is_sqlite_file(legacy)
        {
            sources.push(legacy);
        }
        if src.is_file() && is_sqlite_file(src) {
            sources.push(src);
        }
        merge_sqlite_selections(&sources, dst, to_vpn)?;
        if !to_vpn
            && let Some(legacy) = legacy_root_db.as_deref()
            && legacy.is_file()
            && is_sqlite_file(legacy)
        {
            let _ = fs::remove_file(legacy);
            remove_wal_sidecars(legacy);
        }
        return Ok(());
    }

    let actual_src = if src.is_file() {
        Some(src)
    } else if to_vpn {
        legacy_root_db.as_deref().filter(|p| p.is_file())
    } else {
        None
    };
    let Some(actual_src) = actual_src else {
        if to_vpn && dst.is_file() && fs::metadata(dst).is_ok_and(|m| m.len() == 0) {
            let _ = fs::remove_file(dst);
        }
        return Ok(());
    };
    let data = fs::read(actual_src)?;
    if data.is_empty() {
        return Ok(());
    }
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".calibox-select-")
        .tempfile_in(parent)?;
    apply_staged_permissions(staged.as_file(), dst, to_vpn)?;
    staged.write_all(&data)?;
    staged.as_file().sync_all()?;
    staged.persist(dst)?;
    remove_wal_sidecars(dst);
    Ok(())
}

fn sync_runtime_config_db(root_cfg: &Path, vpn_cfg: &Path, to_vpn: bool) -> Result<()> {
    let (src, dst) = if to_vpn {
        (root_cfg, vpn_cfg)
    } else {
        (vpn_cfg, root_cfg)
    };
    if !src.is_file() || !is_sqlite_file(src) {
        if dst.is_file() && is_sqlite_file(dst) && to_vpn {
            if let Ok(dst_file) = fs::OpenOptions::new().write(true).open(dst) {
                let _ = apply_staged_permissions(&dst_file, dst, true);
            }
        }
        return Ok(());
    }
    checkpoint_sqlite_if_needed(src).with_context(|| {
        format!(
            "failed to checkpoint source config.db WAL before sync: {}",
            src.display()
        )
    })?;
    if dst.is_file() && is_sqlite_file(dst) {
        let _ = checkpoint_sqlite_if_needed(dst);
    }
    let data = fs::read(src)?;
    if data.is_empty() {
        return Ok(());
    }
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".calibox-config-")
        .tempfile_in(parent)?;
    apply_staged_permissions(staged.as_file(), dst, to_vpn)?;
    staged.write_all(&data)?;
    staged.as_file().sync_all()?;
    staged.persist(dst)?;
    remove_wal_sidecars(dst);
    Ok(())
}

fn sync_selections_from_env(root_config_json: &Path) -> Result<()> {
    let Some(vpn_raw) = env_either("CALIBOX_VPN_CACHE", "MIHOMOD_VPN_CACHE") else {
        return Ok(());
    };
    let root_dir = root_config_json
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root_workdir = resolve_root_workdir(root_config_json);
    let vpn_path = Path::new(&vpn_raw);
    let vpn_db = if vpn_path.file_name().is_some_and(|n| n == "cache.db") {
        vpn_path.with_file_name("select.db")
    } else {
        vpn_path.to_path_buf()
    };
    let to_vpn = env_either("CALIBOX_SYNC_TO_VPN", "MIHOMOD_SYNC_TO_VPN")
        .is_some_and(|v| v == "1");

    sync_select_db(&root_workdir, root_dir, &vpn_db, to_vpn)?;
    let vpn_stat = vpn_db.with_file_name("stat.db");
    let root_stat = root_workdir.join("stat.db");
    sync_stat_db(&root_stat, &vpn_stat, to_vpn)?;
    let vpn_cfg = vpn_db.with_file_name("config.db");
    let root_cfg = root_workdir.join("config.db");
    sync_runtime_config_db(&root_cfg, &vpn_cfg, to_vpn)?;
    Ok(())
}

fn handle_probe_or_sync(sync: Option<&str>, caps: Option<&str>) -> Option<&'static str> {
    if sync.is_some_and(|v| !v.is_empty()) {
        return Some("mihomod-selections-ok");
    }
    if caps.is_some_and(|v| v == "1") {
        return Some("calibox-bridge-v1 mihomod-bridge-v1: protect,profile-defaults,geox");
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod unix_abstract {
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        time::{Duration, Instant},
    };

    const INITIAL_DELAY: Duration = Duration::from_millis(2);
    const MAX_DELAY: Duration = Duration::from_millis(100);

    pub(super) fn sockaddr(name: &str) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
        let bytes = name.as_bytes();
        // SAFETY: zero-initialized sockaddr_un is valid for AF_UNIX setup.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let max_name = addr.sun_path.len().saturating_sub(1);
        if bytes.is_empty() || bytes.len() > max_name {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid abstract unix socket name",
            ));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        addr.sun_path[0] = 0;
        // SAFETY: destination has at least 1 + bytes.len() bytes starting at sun_path[1].
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().add(1).cast::<u8>(),
                bytes.len(),
            );
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len();
        Ok((addr, len as libc::socklen_t))
    }

    pub(super) fn set_timeouts(fd: RawFd, timeout_secs: libc::time_t) -> io::Result<()> {
        let tv = libc::timeval {
            tv_sec: timeout_secs,
            tv_usec: 0,
        };
        let len = size_of::<libc::timeval>() as libc::socklen_t;
        for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: fd is live and tv lives for the duration of setsockopt.
            let rc =
                unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&raw const tv).cast(), len) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub(super) fn dial(
        name: &str,
        timeout_secs: libc::time_t,
        retry_budget: Duration,
    ) -> io::Result<OwnedFd> {
        let (addr, addr_len) = sockaddr(name)?;
        let deadline = Instant::now() + retry_budget;
        let mut delay = INITIAL_DELAY;
        loop {
            // SAFETY: creating a new AF_UNIX stream socket with CLOEXEC.
            let raw =
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: raw is a newly created file descriptor owned by this function.
            let sock = unsafe { OwnedFd::from_raw_fd(raw) };
            set_timeouts(sock.as_raw_fd(), timeout_secs)?;

            // SAFETY: addr is initialized for addr_len bytes and sock is valid.
            let rc = unsafe {
                libc::connect(
                    sock.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    addr_len,
                )
            };
            if rc == 0 {
                return Ok(sock);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) && Instant::now() < deadline {
                continue;
            }
            if matches!(
                err.raw_os_error(),
                Some(libc::EAGAIN | libc::ECONNREFUSED)
            ) && Instant::now() + delay <= deadline
            {
                std::thread::sleep(delay);
                delay = (delay * 2).min(MAX_DELAY);
                continue;
            }
            return Err(err);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod protect {
    use super::{env_either, unix_abstract};
    use anyhow::Result;
    use std::{
        io,
        os::fd::{AsRawFd, RawFd},
        sync::Arc,
        time::Duration,
    };

    const RETRY_BUDGET: Duration = Duration::from_secs(2);
    const IO_TIMEOUT_SECS: libc::time_t = 3;

    pub(crate) fn install_from_env() -> Result<Option<Box<dyn Send + Sync>>> {
        let Some(name) = env_either("CALIBOX_PROTECT_SOCKET", "MIHOMOD_PROTECT_SOCKET") else {
            return Ok(None);
        };
        let guard =
            calibox_transport::net::install_protection(Arc::new(move |fd| protect_fd(&name, fd)))?;
        Ok(Some(Box::new(guard)))
    }

    pub(super) fn protect_fd(name: &str, fd: RawFd) -> io::Result<()> {
        let sock = unix_abstract::dial(name, IO_TIMEOUT_SECS, RETRY_BUDGET).map_err(|e| {
            io::Error::new(e.kind(), format!("VPN socket protector unavailable: {e}"))
        })?;

        #[repr(C)]
        struct CmsgBuf {
            _align: [libc::cmsghdr; 0],
            buf: [u8; 64],
        }

        // SAFETY: CMSG_SPACE for one RawFd is constant and fits inside 64 bytes.
        let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
        assert!(cmsg_space <= 64);

        let mut data = [1u8; 1];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        let mut cmsg_buf = CmsgBuf {
            _align: [],
            buf: [0u8; 64],
        };
        // SAFETY: zeroed msghdr with explicit valid pointers and lengths.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        // SAFETY: msg_control points to an aligned buffer of cmsg_space bytes.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        if cmsg.is_null() {
            return Err(io::Error::other("missing cmsg header"));
        }
        // SAFETY: cmsg points inside cmsg_buf with capacity >= CMSG_LEN(RawFd).
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                (&raw const fd).cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                size_of::<RawFd>(),
            );
        }

        loop {
            // SAFETY: sock and msg pointers remain live through sendmsg.
            let sent = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, 0) };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if sent != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short protect request write",
                ));
            }
            break;
        }

        let mut ack = [0u8; 1];
        loop {
            // SAFETY: ack buffer is 1 writable byte and sock is live.
            let n = unsafe { libc::recv(sock.as_raw_fd(), ack.as_mut_ptr().cast(), 1, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VPN socket protector closed connection",
                ));
            }
            break;
        }

        if ack[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android rejected VPN socket protection",
            ));
        }
        Ok(())
    }

    pub(super) fn request_tun_control(
        name: &str,
        enable: bool,
    ) -> std::result::Result<(), calibox_webapi::ControlError> {
        use calibox_webapi::ControlError;
        let sock = unix_abstract::dial(name, IO_TIMEOUT_SECS, RETRY_BUDGET)
            .map_err(|_| ControlError::Internal)?;
        let req = [if enable { 3u8 } else { 2u8 }; 1];
        loop {
            // SAFETY: req is 1 initialized byte and sock is live.
            let sent = unsafe { libc::send(sock.as_raw_fd(), req.as_ptr().cast(), 1, 0) };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(ControlError::Internal);
            }
            if sent != 1 {
                return Err(ControlError::Internal);
            }
            break;
        }
        let mut ack = [0u8; 1];
        loop {
            // SAFETY: ack is 1 writable byte and sock is live.
            let n = unsafe { libc::recv(sock.as_raw_fd(), ack.as_mut_ptr().cast(), 1, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(ControlError::Internal);
            }
            if n == 0 {
                return Err(ControlError::Internal);
            }
            break;
        }
        match ack[0] {
            1 => Ok(()),
            2 => Err(ControlError::Invalid),
            _ => Err(ControlError::Internal),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn install_protect_from_env() -> Result<Option<Box<dyn Send + Sync>>> {
    protect::install_from_env()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn install_protect_from_env() -> Result<Option<Box<dyn Send + Sync>>> {
    if env_either("CALIBOX_PROTECT_SOCKET", "MIHOMOD_PROTECT_SOCKET").is_some() {
        bail!("socket protection is only supported on Linux and Android");
    }
    Ok(None)
}

pub(crate) fn has_host_vpn_control() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        env_either("CALIBOX_PROTECT_SOCKET", "MIHOMOD_PROTECT_SOCKET").is_some()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        false
    }
}

pub(crate) fn request_host_vpn_tun(
    enable: bool,
) -> std::result::Result<(), calibox_webapi::ControlError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let name = env_either("CALIBOX_PROTECT_SOCKET", "MIHOMOD_PROTECT_SOCKET")
            .ok_or(calibox_webapi::ControlError::Unsupported)?;
        protect::request_tun_control(&name, enable)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = enable;
        Err(calibox_webapi::ControlError::Unsupported)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod owner {
    use super::unix_abstract;
    use crate::platform::{Native, Platform};
    use anyhow::Result;
    use calibox_linux::SocketOwner;
    use std::{
        io,
        net::{IpAddr, SocketAddr},
        os::fd::{AsRawFd, OwnedFd, RawFd},
        sync::Mutex,
        time::Duration,
    };

    const IO_TIMEOUT_SECS: libc::time_t = 1;
    const RETRY_BUDGET: Duration = Duration::from_millis(200);
    const MAX_POOL_SIZE: usize = 4;
    const MAX_PACKAGE_LEN: usize = 512;

    const OP_RESOLVE_CONNECTION: u8 = 1;
    const OP_RESOLVE_PACKAGE_BY_UID: u8 = 2;

    pub(super) struct OwnerClient {
        name: String,
        pool: Mutex<Vec<OwnedFd>>,
    }

    impl OwnerClient {
        pub(super) fn new(name: String) -> Self {
            Self {
                name,
                pool: Mutex::new(Vec::new()),
            }
        }

        pub(super) fn resolve_connection(
            &self,
            network: &str,
            source: SocketAddr,
            target: Option<SocketAddr>,
            inspect_process: bool,
        ) -> Option<SocketOwner> {
            let proto = match network {
                "tcp" => 6u8,
                "udp" => 17u8,
                _ => return None,
            };
            let target = target?;
            let mut frame = Vec::with_capacity(41);
            frame.push(OP_RESOLVE_CONNECTION);
            frame.push(u8::from(inspect_process));
            frame.push(proto);
            encode_ip_port(&mut frame, source);
            encode_ip_port(&mut frame, target);
            let (uid, name) = self.request(&frame).ok()??;
            Some(SocketOwner {
                uid,
                path: None,
                name,
                gid: None,                mark: None,            })
        }

        pub(super) fn resolve_package(&self, uid: u32) -> Option<String> {
            let mut frame = [0u8; 5];
            frame[0] = OP_RESOLVE_PACKAGE_BY_UID;
            frame[1..5].copy_from_slice(&uid.to_be_bytes());
            self.request(&frame).ok()??.1
        }

        fn request(&self, frame: &[u8]) -> io::Result<Option<(u32, Option<String>)>> {
            let pooled = {
                let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
                guard.pop()
            };
            if let Some(fd) = pooled
                && let Ok(res) = round_trip(fd.as_raw_fd(), frame)
            {
                self.recycle(fd);
                return Ok(res);
            }
            let fd = unix_abstract::dial(&self.name, IO_TIMEOUT_SECS, RETRY_BUDGET)?;
            let res = round_trip(fd.as_raw_fd(), frame)?;
            self.recycle(fd);
            Ok(res)
        }

        fn recycle(&self, fd: OwnedFd) {
            let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() < MAX_POOL_SIZE {
                guard.push(fd);
            }
        }
    }

    pub(super) struct AndroidBridgePlatform {
        owner: OwnerClient,
    }

    impl AndroidBridgePlatform {
        pub(super) fn new(name: String) -> Self {
            Self {
                owner: OwnerClient::new(name),
            }
        }
    }

    impl Platform for AndroidBridgePlatform {
        fn system_hosts(&self) -> Result<String> {
            Native.system_hosts()
        }

        fn system_proxy(&self, kind: &str, address: SocketAddr) -> Result<Box<dyn Send>> {
            Native.system_proxy(kind, address)
        }

        fn owner(
            &self,
            source: SocketAddr,
            target: Option<SocketAddr>,
            network: &str,
            inspect_process: bool,
        ) -> Option<SocketOwner> {
            if let Some(mut info) =
                self.owner
                    .resolve_connection(network, source, target, inspect_process)
            {
                if inspect_process && info.name.is_none() {
                    info.name = calibox_linux::android_package_for_uid(info.uid);
                }
                return Some(info);
            }
            let mut info = calibox_linux::socket_owner(source, network, inspect_process)?;
            if inspect_process && info.name.is_none() {
                info.name = self
                    .owner
                    .resolve_package(info.uid)
                    .or_else(|| calibox_linux::android_package_for_uid(info.uid));
            }
            Some(info)
        }
    }

    fn encode_ip_port(out: &mut Vec<u8>, addr: SocketAddr) {
        match addr.ip().to_canonical() {
            IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&addr.port().to_be_bytes());
    }

    fn round_trip(fd: RawFd, frame: &[u8]) -> io::Result<Option<(u32, Option<String>)>> {
        send_all(fd, frame)?;
        let mut status = [0u8; 1];
        recv_exact(fd, &mut status)?;
        if status[0] != 1 {
            return Ok(None);
        }
        let mut hdr = [0u8; 6];
        recv_exact(fd, &mut hdr)?;
        let uid = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let name_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
        if name_len > MAX_PACKAGE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "owner package name too long",
            ));
        }
        if name_len == 0 {
            return Ok(Some((uid, None)));
        }
        let mut name_buf = vec![0u8; name_len];
        recv_exact(fd, &mut name_buf)?;
        let name = std::str::from_utf8(&name_buf)
            .ok()
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .map(str::to_owned);
        Ok(Some((uid, name)))
    }

    fn send_all(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            // SAFETY: buf points to live bytes and MSG_NOSIGNAL prevents SIGPIPE.
            let sent = unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), libc::MSG_NOSIGNAL) };
            if sent < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if sent == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short owner write"));
            }
            buf = &buf[sent as usize..];
        }
        Ok(())
    }

    fn recv_exact(fd: RawFd, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            // SAFETY: buf points to writable memory of length buf.len().
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "owner socket closed",
                ));
            }
            buf = &mut buf[n as usize..];
        }
        Ok(())
    }
}

pub(crate) fn platform_from_env() -> std::sync::Arc<dyn crate::platform::Platform> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = env_either("CALIBOX_OWNER_SOCKET", "MIHOMOD_OWNER_SOCKET") {
        return std::sync::Arc::new(owner::AndroidBridgePlatform::new(name));
    }
    std::sync::Arc::new(crate::platform::Native)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PrepareStatsOverrides {
    persist: Option<bool>,
    users: Option<bool>,
    connections: Option<bool>,
    apps: Option<bool>,
}

impl PrepareStatsOverrides {
    fn is_empty(&self) -> bool {
        self.persist.is_none()
            && self.users.is_none()
            && self.connections.is_none()
            && self.apps.is_none()
    }
}

#[derive(Clone, Debug)]
struct PrepareOptions {
    vpn: bool,
    defaults: bool,
    stack: String,
    stack_explicit: bool,
    dns_hijack: bool,
    ipv6: bool,
    tun: bool,
    persist_runtime_config: Option<bool>,
    override_yaml: Option<String>,
    work_dir: Option<PathBuf>,
    geox: BTreeMap<String, String>,
    stats: PrepareStatsOverrides,
}

impl Default for PrepareOptions {
    fn default() -> Self {
        Self {
            vpn: true,
            defaults: true,
            stack: "smoltcp".to_owned(),
            stack_explicit: false,
            dns_hijack: true,
            ipv6: true,
            tun: true,
            persist_runtime_config: None,
            override_yaml: None,
            work_dir: None,
            geox: BTreeMap::new(),
            stats: PrepareStatsOverrides::default(),
        }
    }
}

fn parse_prepare_stats(text: &str) -> Result<PrepareStatsOverrides> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(PrepareStatsOverrides::default());
    }
    let raw: Map<String, Value> =
        serde_json::from_str(trimmed).context("CALIBOX_PREPARE_STATS must be a JSON object")?;
    let mut out = PrepareStatsOverrides::default();
    for (key, value) in raw {
        if value.is_null() {
            continue;
        }
        let flag = value
            .as_bool()
            .with_context(|| format!("CALIBOX_PREPARE_STATS: {key} must be a boolean"))?;
        match key.as_str() {
            "persist" => out.persist = Some(flag),
            "users" => out.users = Some(flag),
            "connections" => out.connections = Some(flag),
            "apps" => out.apps = Some(flag),
            _ => bail!("CALIBOX_PREPARE_STATS: unknown key {key:?}"),
        }
    }
    Ok(out)
}

fn prepare_from_env() -> Result<()> {
    let input = env_either("CALIBOX_PREPARE_INPUT", "MIHOMOD_PREPARE_INPUT")
        .context("missing PREPARE_INPUT")?;
    let output = env_either("CALIBOX_PREPARE_OUTPUT", "MIHOMOD_PREPARE_OUTPUT")
        .context("missing PREPARE_OUTPUT")?;
    let mode = env_either("CALIBOX_PREPARE_MODE", "MIHOMOD_PREPARE_MODE").unwrap_or_default();
    let vpn = match mode.as_str() {
        "" | "vpn" => true,
        "root" => false,
        other => bail!("unsupported prepare mode {other:?}"),
    };
    let defaults = env_either("CALIBOX_PREPARE_DEFAULTS", "MIHOMOD_PREPARE_DEFAULTS")
        .is_some_and(|v| v == "1");
    let raw_stack =
        env_either("CALIBOX_PREPARE_STACK", "MIHOMOD_PREPARE_STACK").unwrap_or_default();
    let stack_explicit = !raw_stack.trim().is_empty();
    let stack = normalize_stack(&raw_stack, vpn)?;
    let dns_hijack = env_either("CALIBOX_PREPARE_DNS_HIJACK", "MIHOMOD_PREPARE_DNS_HIJACK")
        .is_none_or(|v| v != "0");
    let ipv6 =
        env_either("CALIBOX_PREPARE_IPV6", "MIHOMOD_PREPARE_IPV6").is_none_or(|v| v != "0");
    let tun = env_either("CALIBOX_PREPARE_TUN", "MIHOMOD_PREPARE_TUN").is_none_or(|v| v != "0");
    let override_yaml = match env_either("CALIBOX_PREPARE_OVERRIDE", "MIHOMOD_PREPARE_OVERRIDE") {
        Some(path) => Some(read_limited(Path::new(&path), MAX_PROFILE_BYTES)?),
        None => None,
    };
    let geox_raw =
        env_either("CALIBOX_PREPARE_GEOX", "MIHOMOD_PREPARE_GEOX").unwrap_or_default();
    let geox = parse_geox(&geox_raw)?;
    let stats_raw =
        env_either("CALIBOX_PREPARE_STATS", "MIHOMOD_PREPARE_STATS").unwrap_or_default();
    let stats = parse_prepare_stats(&stats_raw)?;
    let persist_runtime_config = match env_either(
        "CALIBOX_PREPARE_PERSIST_CONFIG",
        "MIHOMOD_PREPARE_PERSIST_CONFIG",
    )
    .as_deref()
    .map(str::trim)
    {
        None | Some("") => None,
        Some("1" | "true") => Some(true),
        Some("0" | "false") => Some(false),
        Some(other) => bail!("unsupported CALIBOX_PREPARE_PERSIST_CONFIG value {other:?}"),
    };

    let work_dir = resolve_prepare_workdir(
        env_either("CALIBOX_PREPARE_WORKDIR", "MIHOMOD_PREPARE_WORKDIR").as_deref(),
        Path::new(&output),
    );
    let opts = PrepareOptions {
        vpn,
        defaults,
        stack,
        stack_explicit,
        dns_hijack,
        ipv6,
        tun,
        persist_runtime_config,
        override_yaml,
        work_dir,
        geox,
        stats,
    };
    prepare_file(Path::new(&input), Path::new(&output), &opts)
}

fn resolve_prepare_workdir(explicit: Option<&str>, output: &Path) -> Option<PathBuf> {
    if let Some(dir) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty())?;
    let direct_work_dir = parent.join("work-dir");
    if direct_work_dir.is_dir() {
        return Some(direct_work_dir);
    }
    let vpn_work_dir = parent.join("vpn").join("work-dir");
    if vpn_work_dir.is_dir() {
        return Some(vpn_work_dir);
    }
    Some(parent.to_path_buf())
}

fn normalize_stack(raw: &str, vpn: bool) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "" => Ok(if vpn { "smoltcp" } else { "mixed" }.to_owned()),
        "gvisor" | "smoltcp" => Ok("smoltcp".to_owned()),
        "system" => Ok("system".to_owned()),
        "mixed" => Ok("mixed".to_owned()),
        _ => bail!("unsupported VPN stack {raw:?}"),
    }
}

fn parse_geox(text: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(out);
    }
    let raw: Map<String, Value> =
        serde_json::from_str(trimmed).context("GEO sources must be a JSON object")?;
    for (key, value) in raw {
        ensure!(
            matches!(key.as_str(), "geoip" | "geosite" | "mmdb" | "asn"),
            "GEO sources: unknown key {key:?}"
        );
        let addr = value
            .as_str()
            .with_context(|| format!("GEO sources: {key} must be a string"))?
            .trim();
        if addr.is_empty() {
            continue;
        }
        let parsed = reqwest::Url::parse(addr)
            .with_context(|| format!("GEO sources: {key} must be an http(s) URL"))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https") && parsed.has_host(),
            "GEO sources: {key} must be an http(s) URL"
        );
        out.insert(key, addr.to_owned());
    }
    Ok(out)
}

fn read_limited(path: &Path, limit: usize) -> Result<String> {
    let meta = fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;
    ensure!(
        meta.len() as usize <= limit,
        "file exceeds maximum allowed size ({limit} bytes)"
    );
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "file exceeds maximum allowed size ({limit} bytes)"
    );
    String::from_utf8(bytes).context("profile must be valid UTF-8")
}

fn prepare_file(input: &Path, output: &Path, opts: &PrepareOptions) -> Result<()> {
    ensure!(!output.as_os_str().is_empty(), "missing output path");
    let src_abs = std::path::absolute(input)?;
    let dst_abs = std::path::absolute(output)?;
    ensure!(
        src_abs != dst_abs,
        "runtime output must differ from the source profile"
    );
    let raw = read_limited(input, MAX_PROFILE_BYTES)?;
    let validation_path = validation_yaml_path(output);
    let rendered = prepare_profile(&raw, &validation_path, opts)?;

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut staged = tempfile::Builder::new()
        .prefix(".calibox-profile-")
        .tempfile_in(parent)?;
    staged
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    staged.write_all(rendered.as_bytes())?;
    staged.as_file().sync_all()?;
    staged.persist(output)?;
    Ok(())
}

fn validation_yaml_path(output: &Path) -> PathBuf {
    match output.extension().and_then(|s| s.to_str()) {
        Some("yaml" | "yml") => output.to_path_buf(),
        _ => output.with_extension("yaml"),
    }
}

fn prepare_profile(raw: &str, validation_path: &Path, opts: &PrepareOptions) -> Result<String> {
    ensure!(!raw.trim().is_empty(), "empty profile");
    ensure!(raw.len() <= MAX_PROFILE_BYTES, "oversized profile");
    let mut doc = parse_yaml_document(raw)?;
    let root = doc
        .as_object_mut()
        .context("profile must be a nonempty YAML mapping")?;
    ensure!(!root.is_empty(), "profile must be a nonempty YAML mapping");

    if let Some(override_text) = &opts.override_yaml
        && !override_text.trim().is_empty()
    {
        apply_override(root, override_text)?;
    }

    let is_native = (root.contains_key("inbounds") || root.contains_key("route"))
        && !root.contains_key("proxies")
        && !root.contains_key("proxy-groups")
        && !root.contains_key("rules");

    let mut out = if is_native {
        adapt_native(root, opts)?
    } else {
        convert_clash(root, opts)?
    };

    apply_geox_updates(&mut out, &opts.geox)?;
    apply_tun_and_mode_settings(&mut out, opts)?;
    apply_stats_overrides(&mut out, &opts.stats)?;
    if let Some(persist) = opts.persist_runtime_config {
        let cfg_obj = ensure_object(&mut out, "config")?;
        cfg_obj.insert("enable-persist-runtime-config".to_owned(), json!(persist));
    }

    let rendered = to_yaml_string(&Value::Object(out));
    let mut cfg = Config::parse(validation_path, &rendered).context("adapted profile failed validation")?;
    let data_dir = opts
        .work_dir
        .clone()
        .or_else(|| {
            validation_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| PathBuf::from("."));
    cfg.config.data_dir = Some(data_dir);
    crate::engine::Engine::build(&cfg, Arc::new(crate::platform::Native), true, None)
        .context("adapted profile failed engine validation")?;
    Ok(rendered)
}

fn apply_override(target: &mut Map<String, Value>, override_text: &str) -> Result<()> {
    let mut layer = parse_yaml_document(override_text)?
        .as_object()
        .cloned()
        .context("override must be a YAML mapping")?;

    let take_rule_list = |map: &mut Map<String, Value>, key: &str| -> Result<Vec<Value>> {
        let Some(value) = map.remove(key) else {
            return Ok(Vec::new());
        };
        if value.is_null() {
            return Ok(Vec::new());
        }
        value
            .as_array()
            .cloned()
            .with_context(|| format!("{key} must be a list"))
    };

    let prepend = take_rule_list(&mut layer, "prepend-rules")?;
    let append = take_rule_list(&mut layer, "append-rules")?;
    merge_maps(target, layer);

    if !prepend.is_empty() || !append.is_empty() {
        let rule_key = if target.contains_key("route") && !target.contains_key("rules") {
            "route"
        } else {
            "rules"
        };
        let existing = match target.get(rule_key) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => bail!("{rule_key} must be a list"),
        };
        let mut combined = Vec::with_capacity(prepend.len() + existing.len() + append.len());
        combined.extend(prepend);
        combined.extend(existing);
        combined.extend(append);
        target.insert(rule_key.to_owned(), Value::Array(combined));
    }
    Ok(())
}

fn merge_maps(target: &mut Map<String, Value>, layer: Map<String, Value>) {
    for (key, value) in layer {
        match (target.get_mut(&key), value) {
            (Some(Value::Object(existing)), Value::Object(child)) => merge_maps(existing, child),
            (_, value) => {
                target.insert(key, value);
            }
        }
    }
}

fn adapt_native(root: &Map<String, Value>, opts: &PrepareOptions) -> Result<Map<String, Value>> {
    let mut out = root.clone();

    let config = ensure_object(&mut out, "config")?;
    if opts.defaults {
        insert_missing(config, "data-dir", json!("."));
        insert_missing(config, "mode", json!("rule"));
        if opts.vpn {
            insert_missing(config, "on-unprivileged", json!("degrade"));
        }
    }

    if opts.defaults {
        let api = ensure_object(&mut out, "api")?;
        if api.get("enable").and_then(Value::as_bool).is_none() {
            api.insert("enable".to_owned(), json!(true));
        }
        insert_missing(api, "listen", json!(DEFAULT_CONTROLLER));
    }

    if opts.vpn {
        if let Some(Value::Object(api)) = out.get_mut("api")
            && let Some(listen) = api.get("listen").and_then(Value::as_str)
            && let Ok(mut addr) = listen.parse::<SocketAddr>()
            && addr.port() > 0
            && addr.port() < 1024
        {
            addr.set_port(9090);
            api.insert("listen".to_owned(), json!(addr.to_string()));
        }
        if let Some(Value::Array(inbounds)) = out.get_mut("inbounds") {
            inbounds.retain(|entry| {
                let kind = entry.get("type").and_then(Value::as_str);
                let port = entry
                    .get("listen")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .map(|a| a.port());
                kind != Some("tproxy") && port.is_none_or(|p| p >= 1024)
            });
        }
    }

    let dns = ensure_object(&mut out, "dns")?;
    dns.insert("enable-dns-hijack".to_owned(), json!(opts.dns_hijack));
    if opts.defaults {
        dns.insert("enable".to_owned(), json!(true));
        insert_missing(dns, "mode", json!("fake-ip"));
        if opts.ipv6 {
            insert_missing(dns, "enable-ipv6", json!(true));
        } else {
            dns.insert("enable-ipv6".to_owned(), json!(false));
        }
        if is_empty_array(dns.get("ns")) {
            dns.insert(
                "ns".to_owned(),
                json!([
                    "https://1.1.1.1/dns-query",
                    "https://dns.google/dns-query"
                ]),
            );
        }
        // `base-ns` defaults to `ns`, which needs a server that is not a hostname.
        if is_empty_array(dns.get("base-ns"))
            && convert_nameservers(dns.get("ns"), true).is_empty()
        {
            dns.insert("base-ns".to_owned(), json!(["1.1.1.1", "8.8.8.8"]));
        }
    } else if !opts.ipv6 {
        dns.insert("enable-ipv6".to_owned(), json!(false));
    }

    if opts.vpn {
        if let Some(listen) = dns.get("listen").and_then(Value::as_str)
            && let Ok(mut addr) = listen.parse::<SocketAddr>()
            && addr.port() > 0
            && addr.port() < 1024
        {
            addr.set_port(1053);
            dns.insert("listen".to_owned(), json!(addr.to_string()));
        }
        let enabled = dns.get("enable").and_then(Value::as_bool).unwrap_or(false);
        ensure!(
            enabled && !is_empty_array(dns.get("ns")),
            "VPN needs enabled DNS and ns; enable compatibility defaults or supply DNS"
        );
    }

    if opts.defaults {
        if is_empty_array(out.get("inbounds")) {
            let port = pick_free_port(&out, 7890);
            out.insert(
                "inbounds".to_owned(),
                json!([{
                    "name": "mixed-in",
                    "type": "mixed",
                    "listen": format!("127.0.0.1:{port}"),
                }]),
            );
        }
        if is_empty_array(out.get("route")) {
            let target = default_route_target(&out);
            out.insert("route".to_owned(), json!([format!("MATCH,{target}")]));
        }
    }

    Ok(out)
}

fn convert_clash(clash: &Map<String, Value>, opts: &PrepareOptions) -> Result<Map<String, Value>> {
    let mut out = Map::new();

    // 1. config block
    let mut core_cfg = Map::new();
    core_cfg.insert("data-dir".to_owned(), json!("."));
    let mode = clash
        .get("mode")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|m| matches!(m.as_str(), "rule" | "global" | "direct"))
        .unwrap_or_else(|| "rule".to_owned());
    core_cfg.insert("mode".to_owned(), json!(mode));
    let fpm = match clash.get("find-process-mode") {
        Some(Value::Bool(false)) => Some("off"),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some("off"),
            "strict" => Some("strict"),
            "always" => Some("always"),
            _ => None,
        },
        _ => None,
    };
    if let Some(fpm) = fpm {
        core_cfg.insert("find-process-mode".to_owned(), json!(fpm));
    }
    if let Some(level) = clash.get("log-level").and_then(Value::as_str) {
        let mapped = match level.trim().to_ascii_lowercase().as_str() {
            "debug" => Some("debug"),
            "info" => Some("info"),
            "warning" | "warn" => Some("warning"),
            "error" => Some("error"),
            "silent" => Some("silent"),
            _ => None,
        };
        if let Some(lvl) = mapped {
            core_cfg.insert("log-level".to_owned(), json!(lvl));
        }
    }
    if let Some(unified) = yaml_bool(clash.get("unified-delay")) {
        core_cfg.insert("enable-unified-delay".to_owned(), json!(unified));
    }
    let mut clash_updates = Map::new();
    if let Some(auto_geo) = yaml_bool(clash.get("geo-auto-update")) {
        clash_updates.insert("enable-auto".to_owned(), json!(auto_geo));
    }
    let clash_geo_hours = match clash.get("geo-update-interval") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    };
    if let Some(hours) = clash_geo_hours.filter(|&h| (1..=365 * 24).contains(&h)) {
        clash_updates.insert("interval".to_owned(), json!(format!("{hours}h")));
    }
    if let Some(Value::Object(geox)) = clash.get("geox-url") {
        let ip = geox
            .get("geoip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| is_valid_clash_update_url(u));
        let site = geox
            .get("geosite")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|u| is_valid_clash_update_url(u));
        if let (Some(ip_url), Some(site_url)) = (ip, site) {
            clash_updates.insert("geoip".to_owned(), json!({ "url": ip_url }));
            clash_updates.insert("geosite".to_owned(), json!({ "url": site_url }));
        }
    }
    if !clash_updates.is_empty() {
        core_cfg.insert("updates".to_owned(), Value::Object(clash_updates));
    }
    out.insert("config".to_owned(), Value::Object(core_cfg));

    // 2. api block
    if let Some(api) = convert_api(clash, opts) {
        out.insert("api".to_owned(), Value::Object(api));
    }

    // 3. outbounds (converted from proxies; unsupported types skipped with warning)
    let mut outbounds = convert_proxies(clash.get("proxies"));
    let mut valid_outbounds: HashSet<String> = outbounds
        .iter()
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    valid_outbounds.insert("DIRECT".to_owned());
    valid_outbounds.insert("REJECT".to_owned());
    let mut concrete_dialer_nodes: HashSet<String> = outbounds
        .iter()
        .filter(|v| v.get("type").and_then(Value::as_str) != Some("reject"))
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    concrete_dialer_nodes.insert("DIRECT".to_owned());

    // 4. groups (converted & pruned)
    let mut groups = convert_groups(
        clash.get("proxy-groups"),
        &valid_outbounds,
        &concrete_dialer_nodes,
    );

    // Prune dangling dialer references on outbounds (matching Dialers::new constraints).
    let dialer_groups: HashSet<String> = groups
        .iter()
        .filter(|g| g.get("type").and_then(Value::as_str) == Some("dialer"))
        .filter_map(|g| g.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for node in &mut outbounds {
        let Some(obj) = node.as_object_mut() else {
            continue;
        };
        let node_name = obj.get("name").and_then(Value::as_str).unwrap_or("");
        let hy2_with_ports = obj.get("type").and_then(Value::as_str) == Some("hy2")
            && obj.get("ports").is_some();
        if let Some(dialer) = obj.get("dialer-proxy").and_then(Value::as_str)
            && (hy2_with_ports
                || dialer == node_name
                || (!concrete_dialer_nodes.contains(dialer) && !dialer_groups.contains(dialer)))
        {
            obj.remove("dialer-proxy");
        }
        if let Some(Value::Array(allowed)) = obj.get_mut("allowed-dialer-group") {
            allowed.retain(|v| v.as_str().is_some_and(|s| dialer_groups.contains(s)));
            if allowed.is_empty() {
                obj.remove("allowed-dialer-group");
            }
        }
    }

    // Ensure at least one selector group if defaults enabled and proxies exist without groups.
    if groups.is_empty() && opts.defaults {
        let member_names: Vec<String> = outbounds
            .iter()
            .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        if !member_names.is_empty() {
            let mut group_name = "Proxy".to_owned();
            while valid_outbounds.contains(&group_name) {
                group_name.push('_');
            }
            groups.push(json!({
                "name": group_name,
                "type": "select",
                "proxies": member_names,
            }));
        } else if is_empty_array(clash.get("rules")) && mode != "direct" {
            bail!("profile contains no supported proxies");
        }
    }

    // 5. dns (must come before inbounds port-collision checks if dns.listen is set)
    let dns = convert_dns(clash, opts)?;
    let dns_listen = dns
        .get("listen")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let api_listen = out
        .get("api")
        .filter(|a| a.get("enable").and_then(Value::as_bool) == Some(true))
        .and_then(|a| a.get("listen").and_then(Value::as_str))
        .and_then(|s| s.parse::<SocketAddr>().ok());

    // 6. inbounds
    let inbounds = convert_inbounds(clash, opts, api_listen, dns_listen);
    ensure!(!inbounds.is_empty(), "inbounds required");

    // 7. route
    let valid_targets: HashSet<String> = valid_outbounds
        .into_iter()
        .chain(
            groups
                .iter()
                .filter_map(|g| g.get("name").and_then(Value::as_str).map(str::to_owned)),
        )
        .collect();
    let default_target = groups
        .first()
        .and_then(|g| g.get("name").and_then(Value::as_str))
        .unwrap_or("DIRECT")
        .to_owned();
    let mut route = convert_rules(
        clash.get("rules"),
        &valid_targets,
        opts.work_dir.as_deref(),
    );
    if route.is_empty() && (opts.defaults || mode == "direct" || !outbounds.is_empty()) {
        route.push(Value::String(format!("MATCH,{default_target}")));
    }
    ensure!(!route.is_empty(), "route rules required");
    // The engine fails every connection that matches no rule, while Clash sends it out
    // directly. Surviving rules without any MATCH (never written, or pruned because its
    // target was dropped during conversion) must not turn into "imported but nothing works".
    let has_match = route
        .iter()
        .filter_map(Value::as_str)
        .any(|rule| rule.starts_with("MATCH,"));
    if !has_match {
        let pruned_match = clash
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|rule| {
                rule.split(',')
                    .next()
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("MATCH"))
            });
        let fallback = if pruned_match {
            default_target.as_str()
        } else {
            "DIRECT"
        };
        tracing::warn!(
            target = fallback,
            pruned_match,
            "converted rules have no MATCH; appending a fallback"
        );
        route.push(Value::String(format!("MATCH,{fallback}")));
    }

    // 8. optional sniffer & stats
    if let Some(sniffer) = convert_sniffer(clash.get("sniffer")) {
        out.insert("sniffer".to_owned(), Value::Object(sniffer));
    }
    if let Some(stats_obj) = clash.get("stats").and_then(Value::as_object) {
        let mut clean_stats = Map::new();
        for key in ["persist", "users", "connections", "apps"] {
            if let Some(flag) = yaml_bool(stats_obj.get(key)) {
                clean_stats.insert(key.to_owned(), json!(flag));
            }
        }
        if !clean_stats.is_empty() {
            out.insert("stats".to_owned(), Value::Object(clean_stats));
        }
    }

    out.insert("inbounds".to_owned(), Value::Array(inbounds));
    if !outbounds.is_empty() {
        out.insert("outbounds".to_owned(), Value::Array(outbounds));
    }
    if !groups.is_empty() {
        out.insert("groups".to_owned(), Value::Array(groups));
    }
    out.insert("dns".to_owned(), Value::Object(dns));
    out.insert("route".to_owned(), Value::Array(route));
    Ok(out)
}

fn convert_api(clash: &Map<String, Value>, opts: &PrepareOptions) -> Option<Map<String, Value>> {
    let secret = clash
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let controller = clash
        .get("external-controller")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let parsed_controller = controller.and_then(|raw| {
        let mut addr = if let Some(port_str) = raw.strip_prefix(':') {
            let port: u16 = port_str.parse().ok()?;
            let host = if secret.is_some() {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            };
            format!("{host}:{port}").parse::<SocketAddr>().ok()?
        } else {
            raw.parse::<SocketAddr>().ok()?
        };
        if addr.port() == 0 {
            return None;
        }
        if opts.vpn && addr.port() < 1024 {
            addr.set_port(9090);
        }
        if !addr.ip().is_loopback() && secret.is_none() {
            addr = SocketAddr::from(([127, 0, 0, 1], addr.port()));
        }
        Some(addr)
    });

    let listen = if let Some(addr) = parsed_controller {
        addr
    } else if opts.defaults {
        DEFAULT_CONTROLLER.parse().unwrap()
    } else {
        return None;
    };

    let mut api = Map::new();
    api.insert("enable".to_owned(), json!(true));
    api.insert("listen".to_owned(), json!(listen.to_string()));
    if let Some(secret) = secret {
        api.insert("secret".to_owned(), json!(secret));
    }
    Some(api)
}

fn convert_inbounds(
    clash: &Map<String, Value>,
    opts: &PrepareOptions,
    api_listen: Option<SocketAddr>,
    dns_listen: Option<SocketAddr>,
) -> Vec<Value> {
    let bind_ip = clash
        .get("bind-address")
        .and_then(Value::as_str)
        .and_then(|s| match s.trim() {
            "*" => Some(IpAddr::from([0, 0, 0, 0])),
            other => other.parse::<IpAddr>().ok(),
        })
        .unwrap_or_else(|| {
            if !opts.vpn && yaml_bool(clash.get("allow-lan")).unwrap_or(false) {
                IpAddr::from([0, 0, 0, 0])
            } else {
                IpAddr::from([127, 0, 0, 1])
            }
        });

    let users = parse_clash_auth(clash.get("authentication"));
    let mut used_ports: HashSet<u16> = HashSet::new();
    if let Some(addr) = api_listen {
        used_ports.insert(addr.port());
    }
    if let Some(addr) = dns_listen {
        used_ports.insert(addr.port());
    }

    let mut inbounds = Vec::new();
    let mut push_inbound = |name: &str, kind: &str, port_key: &str| {
        let Some(port) = yaml_u16(clash.get(port_key)) else {
            return;
        };
        if port == 0 || (opts.vpn && port < 1024) || !used_ports.insert(port) {
            return;
        }
        let mut entry = Map::new();
        entry.insert("name".to_owned(), json!(name));
        entry.insert("type".to_owned(), json!(kind));
        entry.insert(
            "listen".to_owned(),
            json!(SocketAddr::new(bind_ip, port).to_string()),
        );
        if kind != "tproxy" && !users.is_empty() {
            entry.insert("users".to_owned(), Value::Array(users.clone()));
        }
        inbounds.push(Value::Object(entry));
    };

    push_inbound("mixed-in", "mixed", "mixed-port");
    push_inbound("http-in", "http", "port");
    push_inbound("socks-in", "socks5", "socks-port");
    if !opts.vpn {
        push_inbound("tproxy-in", "tproxy", "tproxy-port");
    }

    if inbounds.is_empty() && (opts.defaults || opts.tun) {
        let mut port = 7890u16;
        while used_ports.contains(&port) && port < u16::MAX {
            port += 1;
        }
        let mut entry = Map::new();
        entry.insert("name".to_owned(), json!("mixed-in"));
        entry.insert("type".to_owned(), json!("mixed"));
        entry.insert("listen".to_owned(), json!(format!("127.0.0.1:{port}")));
        inbounds.push(Value::Object(entry));
    }

    inbounds
}

fn parse_clash_auth(value: Option<&Value>) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut users = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let Some((user, pass)) = raw.split_once(':') else {
            continue;
        };
        if user.is_empty() || pass.is_empty() || user.contains(':') || !seen.insert(user.to_owned())
        {
            continue;
        }
        users.push(json!({ "username": user, "password": pass }));
    }
    users
}

fn convert_proxies(value: Option<&Value>) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(proxy) = item.as_object() else {
            continue;
        };
        let Some(name) = proxy
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if matches!(name, "DIRECT" | "REJECT") || seen.contains(name) {
            continue;
        }
        let Some(kind) = proxy.get("type").and_then(Value::as_str) else {
            continue;
        };
        if let Some(converted) = convert_one_proxy(name, kind, proxy) {
            seen.insert(name.to_owned());
            out.push(Value::Object(converted));
        }
    }
    out
}

fn copy_common_dialer(src: &Map<String, Value>, dst: &mut Map<String, Value>) {
    if let Some(dialer) = src
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        dst.insert("dialer-proxy".to_owned(), json!(dialer));
    }
    if let Some(allowed) = src.get("allowed-dialer-group").and_then(Value::as_array) {
        let list: Vec<Value> = allowed
            .iter()
            .filter_map(|v| v.as_str().filter(|s| !s.trim().is_empty()))
            .map(|s| json!(s))
            .collect();
        if !list.is_empty() {
            dst.insert("allowed-dialer-group".to_owned(), Value::Array(list));
        }
    }
    if let Some(iface) = src
        .get("interface-name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0') && !s.contains('/') && s.len() < 16)
    {
        dst.insert("interface-name".to_owned(), json!(iface));
    }
    if let Some(raw_bind) = src.get("bind-address")
        && serde_json::from_value::<calibox_config::BindAddresses>(raw_bind.clone()).is_ok()
    {
        dst.insert("bind-address".to_owned(), raw_bind.clone());
    }
}

fn convert_one_proxy(
    name: &str,
    raw_kind: &str,
    src: &Map<String, Value>,
) -> Option<Map<String, Value>> {
    let kind = raw_kind.to_ascii_lowercase();
    match kind.as_str() {
        "direct" | "reject" => {
            let mut dst = Map::new();
            dst.insert("name".to_owned(), json!(name));
            dst.insert("type".to_owned(), json!(kind));
            Some(dst)
        }
        "vless" => convert_vless_proxy(name, src),
        "hysteria2" | "hy2" => convert_hy2_proxy(name, src),
        "ss" | "ss2022" => convert_ss_proxy(name, src),
        "socks5" | "http" | "https" => convert_basic_proxy(name, &kind, src),
        _ => {
            tracing::warn!(name, kind = raw_kind, "skipping unsupported proxy type");
            None
        }
    }
}

fn convert_vless_proxy(name: &str, src: &Map<String, Value>) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let uuid = src
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("vless"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("uuid".to_owned(), json!(uuid));
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("enable-udp".to_owned(), json!(udp));
    }
    if let Some(tfo) = yaml_bool(src.get("tfo")) {
        dst.insert("enable-tfo".to_owned(), json!(tfo));
    }
    if let Some(enc) = src
        .get("encryption")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        dst.insert("encryption".to_owned(), json!(enc));
    }

    if let Some(reality) = src.get("reality-opts").and_then(Value::as_object) {
        let network = src
            .get("network")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if network != "tcp" {
            tracing::warn!(
                name,
                network,
                "skipping vless reality proxy with unsupported network"
            );
            return None;
        }
        let Some(public_key) = reality
            .get("public-key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            tracing::warn!(name, "skipping vless reality proxy missing public-key");
            return None;
        };
        let Some(server_name) = src
            .get("servername")
            .or_else(|| src.get("sni"))
            .or_else(|| reality.get("server-name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            tracing::warn!(name, "skipping vless reality proxy missing servername");
            return None;
        };
        let mut sec_cfg = Map::new();
        sec_cfg.insert("public-key".to_owned(), json!(public_key));
        sec_cfg.insert("server-name".to_owned(), json!(server_name));
        let splice_enabled = yaml_bool(reality.get("enable-ech-splice")).unwrap_or(true);
        if splice_enabled
            && let Some(splice_secret) = reality
                .get("ech-splice-secret")
                .or_else(|| src.get("ech-splice-secret"))
                .or_else(|| reality.get("splice-secret"))
                .or_else(|| src.get("splice-secret"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            sec_cfg.insert("splice-secret".to_owned(), json!(splice_secret));
        }

        if let Some(sid) = reality.get("short-id").and_then(scalar_as_string)
            && !sid.is_empty()
        {
            sec_cfg.insert("short-id".to_owned(), json!(sid));
        }
        if let Some(hybrid) = yaml_bool(reality.get("support-x25519mlkem768")) {
            sec_cfg.insert("enable-x25519mlkem768".to_owned(), json!(hybrid));
        }
        if let Some(verify) = reality
            .get("mldsa65-verify")
            .or_else(|| src.get("mldsa65-verify"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            sec_cfg.insert("mldsa65-verify".to_owned(), json!(verify));
        }
        if let Some(fp) = src.get("client-fingerprint").and_then(Value::as_str)
            && fp == "chrome"
        {
            sec_cfg.insert("client-fingerprint".to_owned(), json!(fp));
        }
        if let Some(flow) = src.get("flow").and_then(Value::as_str)
            && matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        {
            sec_cfg.insert("flow".to_owned(), json!(flow));
        }
        dst.insert(
            "transport".to_owned(),
            json!({
                "type": "dirtls-reality-vision",
                "config": sec_cfg,
            }),
        );
    } else {
        let network = src
            .get("network")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if !matches!(network.as_str(), "tcp" | "ws") {
            tracing::warn!(name, network, "skipping vless proxy with unsupported network");
            return None;
        }
        let tls_on = yaml_bool(src.get("tls")).unwrap_or(false);
        let mut tls = Map::new();
        if tls_on {
            if let Some(sni) = src
                .get("servername")
                .or_else(|| src.get("sni"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                tls.insert("server-name".to_owned(), json!(sni));
            }
            if let Some(skip) = yaml_bool(src.get("skip-cert-verify")) {
                tls.insert("disable-cert-verify".to_owned(), json!(skip));
            }
            if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
                let items: Vec<Value> = alpn
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| json!(s)))
                    .collect();
                if !items.is_empty() {
                    tls.insert("alpn".to_owned(), Value::Array(items));
                }
            }
            if let Some(ca) = src
                .get("ca-file")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                tls.insert("ca-file".to_owned(), json!(ca));
            }
            if let Some(ech) = src
                .get("ech-config")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                tls.insert("ech-config".to_owned(), json!(ech));
            }
        }

        if network == "ws" {
            let mut ws_cfg = Map::new();
            if let Some(ws_opts) = src.get("ws-opts").and_then(Value::as_object) {
                if let Some(path) = ws_opts
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    ws_cfg.insert("path".to_owned(), json!(path));
                }
                if let Some(headers) = ws_opts.get("headers").and_then(Value::as_object) {
                    let mut clean_headers = Map::new();
                    for (k, v) in headers {
                        if let Some(vs) = scalar_as_string(v) {
                            clean_headers.insert(k.clone(), json!(vs));
                        }
                    }
                    if !clean_headers.is_empty() {
                        ws_cfg.insert("headers".to_owned(), Value::Object(clean_headers));
                    }
                }
                if let Some(max_ed) = ws_opts.get("max-early-data").and_then(Value::as_u64)
                    && max_ed > 0
                {
                    ws_cfg.insert("max-early-data".to_owned(), json!(max_ed));
                }
                if let Some(ed_hdr) = ws_opts
                    .get("early-data-header-name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    ws_cfg.insert("early-data-header-name".to_owned(), json!(ed_hdr));
                }
            }
            if tls_on {
                if !tls.is_empty() {
                    ws_cfg.insert("tls".to_owned(), Value::Object(tls));
                }
                dst.insert(
                    "transport".to_owned(),
                    json!({ "type": "wss", "config": ws_cfg }),
                );
            } else {
                dst.insert(
                    "transport".to_owned(),
                    json!({ "type": "ws", "config": ws_cfg }),
                );
            }
        } else if tls_on {
            dst.insert(
                "transport".to_owned(),
                json!({ "type": "tls", "config": tls }),
            );
        } else {
            dst.insert("transport".to_owned(), json!({ "type": "tcp" }));
        }

        if let Some(flow) = src
            .get("flow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && flow != "none"
        {
            tracing::warn!(
                name,
                flow,
                "skipping standard vless proxy with unsupported flow (Vision requires dirtls-reality-vision)"
            );
            return None;
        }
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn normalize_hy2_bandwidth(val: &Value) -> Option<String> {
    let (value_str, unit) = match val {
        Value::Number(n) => {
            let v = n.as_f64()?;
            if v <= 0.0 || !v.is_finite() {
                return None;
            }
            let num = if v.fract() == 0.0 {
                (v as u64).to_string()
            } else {
                v.to_string()
            };
            (num, "mbps")
        }
        Value::String(s) => {
            let text = s.trim();
            if text.is_empty() || text == "0" {
                return None;
            }
            let end = text
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(text.len());
            let num_part = text[..end].trim();
            if num_part.is_empty() {
                return None;
            }
            let unit = text[end..].trim().to_ascii_lowercase();
            let normalized_unit = match unit.as_str() {
                "" | "m" | "mb" | "mbps" => "mbps",
                "k" | "kb" | "kbps" => "kbps",
                "g" | "gb" | "gbps" => "gbps",
                "t" | "tb" | "tbps" => "tbps",
                "b" | "bps" => "bps",
                _ => return None,
            };
            (num_part.to_owned(), normalized_unit)
        }
        _ => return None,
    };
    let num: f64 = value_str.parse().ok()?;
    let power = match unit {
        "bps" => 0,
        "kbps" => 1,
        "mbps" => 2,
        "gbps" => 3,
        "tbps" => 4,
        _ => return None,
    };
    let bits = num * 1024_f64.powi(power);
    (bits >= 524_288.0 && bits < u64::MAX as f64).then(|| format!("{value_str} {unit}"))
}

fn normalize_hy2_pin(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect();
    (clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())).then_some(clean)
}

fn convert_hy2_proxy(name: &str, src: &Map<String, Value>) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let password = src
        .get("password")
        .or_else(|| src.get("auth"))
        .and_then(scalar_as_string)
        .filter(|s| !s.is_empty())?;

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("hy2"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("password".to_owned(), json!(password));

    let skip_cert = yaml_bool(src.get("skip-cert-verify"));
    for key in ["sni", "ca", "ports", "ech-config"] {
        if key == "ca" && skip_cert == Some(true) {
            continue;
        }
        if let Some(val) = src
            .get(key)
            .and_then(scalar_as_string)
            .filter(|s| !s.trim().is_empty())
        {
            dst.insert(key.to_owned(), json!(val.trim()));
        }
    }
    if let Some(raw_pin) = src
        .get("pin-sha256")
        .or_else(|| src.get("fingerprint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Some(pin) = normalize_hy2_pin(raw_pin) {
            dst.insert("pin-sha256".to_owned(), json!(pin));
        } else {
            tracing::warn!(name, "ignoring non-SHA256 hy2 fingerprint/pin-sha256");
        }
    }
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("enable-udp".to_owned(), json!(udp));
    }
    if let Some(skip) = skip_cert {
        dst.insert("disable-cert-verify".to_owned(), json!(skip));
    }
    if dst.contains_key("ports")
        && let Some(hop) = src.get("hop-interval").and_then(Value::as_u64)
        && hop >= 5
    {
        dst.insert("hop-interval".to_owned(), json!(hop));
    }
    if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
        let items: Vec<Value> = alpn
            .iter()
            .filter_map(|v| v.as_str().map(|s| json!(s)))
            .collect();
        if !items.is_empty() {
            dst.insert("alpn".to_owned(), Value::Array(items));
        }
    }
    if let Some(Value::Object(sec)) = src.get("security") {
        dst.insert("security".to_owned(), Value::Object(sec.clone()));
    } else {
        match src.get("obfs") {
            Some(Value::String(kind)) if kind.eq_ignore_ascii_case("salamander") => {
                let Some(obfs_pw) = src
                    .get("obfs-password")
                    .and_then(scalar_as_string)
                    .filter(|s| !s.is_empty())
                else {
                    tracing::warn!(name, "skipping hy2 proxy missing obfs-password");
                    return None;
                };
                dst.insert(
                    "security".to_owned(),
                    json!({
                        "type": "obfs",
                        "config": { "type": "salamander", "password": obfs_pw }
                    }),
                );
            }
            Some(Value::String(other)) if !other.is_empty() => {
                tracing::warn!(name, obfs = %other, "skipping hy2 proxy with unsupported obfs");
                return None;
            }
            Some(Value::Object(obj)) => {
                dst.insert(
                    "security".to_owned(),
                    json!({ "type": "obfs", "config": obj }),
                );
            }
            _ => {}
        }
    }

    if let Some(Value::Object(quic)) = src.get("quic") {
        dst.insert("quic".to_owned(), Value::Object(quic.clone()));
    } else {
        let up = src.get("up").and_then(normalize_hy2_bandwidth);
        let down = src.get("down").and_then(normalize_hy2_bandwidth);
        if up.is_some() || down.is_some() {
            let mut quic = Map::new();
            let mut brutal = Map::new();
            quic.insert("congestion".to_owned(), json!("brutal"));
            if let Some(u) = up {
                brutal.insert("up".to_owned(), json!(u));
            }
            if let Some(d) = down {
                brutal.insert("down".to_owned(), json!(d));
            }
            quic.insert("brutal".to_owned(), Value::Object(brutal));
            dst.insert("quic".to_owned(), Value::Object(quic));
        }
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_ss_proxy(name: &str, src: &Map<String, Value>) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let cipher = src
        .get("cipher")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let is_plain_ss = matches!(cipher, "none" | "plain");
    let password = match src.get("password").and_then(scalar_as_string) {
        Some(s) if !s.is_empty() => s,
        _ if is_plain_ss => String::new(),
        _ => return None,
    };

    let kind = match cipher {
        "none"
        | "plain"
        | "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "chacha8-lite"
        | "chacha8-ietf-poly1305"
        | "chacha12-ietf-poly1305" => "ss",
        "2022-blake3-none"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305"
        | "2022-blake3-chacha8-lite"
        | "2022-blake3-chacha8-poly1305"
        | "2022-blake3-chacha12-poly1305" => "ss2022",
        other => {
            tracing::warn!(name, cipher = other, "skipping unsupported shadowsocks cipher");
            return None;
        }
    };

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!(kind));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("cipher".to_owned(), json!(cipher));
    dst.insert("password".to_owned(), json!(password));
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("enable-udp".to_owned(), json!(udp));
    }
    if let Some(tfo) = yaml_bool(src.get("tfo")) {
        dst.insert("enable-tfo".to_owned(), json!(tfo));
    }
    if let Some(plugin) = src
        .get("plugin")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let transport_val = match plugin {
            "obfs" | "simple-obfs" | "obfs-local" => match src.get("plugin-opts") {
                Some(opts) => json!({ "type": "tcp-plug-obfs", "config": opts }),
                None => json!({ "type": "tcp-plug-obfs" }),
            },
            "v2ray-plugin" => match src.get("plugin-opts") {
                Some(opts) => json!({ "type": "ws-plug-v2ray", "config": opts }),
                None => json!({ "type": "ws-plug-v2ray" }),
            },
            other => {
                let mut cfg = Map::new();
                cfg.insert("plugin".to_owned(), json!(other));
                if let Some(opts) = src.get("plugin-opts") {
                    cfg.insert("opts".to_owned(), opts.clone());
                }
                json!({ "type": "tcp-plug-sip003", "config": cfg })
            }
        };
        dst.insert("transport".to_owned(), transport_val);
    }
    if let Some(uot) = src.get("udp-over-tcp") {
        dst.insert("udp-over-tcp".to_owned(), uot.clone());
    }
    if let Some(ver) = src.get("udp-over-tcp-version").and_then(Value::as_u64) {
        dst.insert("udp-over-tcp-version".to_owned(), json!(ver));
    }
    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_basic_proxy(
    name: &str,
    raw_kind: &str,
    src: &Map<String, Value>,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let kind = if raw_kind == "http" && yaml_bool(src.get("tls")).unwrap_or(false) {
        "https"
    } else {
        raw_kind
    };

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!(kind));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));

    if let Some(Value::Object(auth)) = src.get("auth") {
        let user = auth.get("username").and_then(Value::as_str).unwrap_or("");
        let pass = auth.get("password").and_then(Value::as_str).unwrap_or("");
        if !user.is_empty() && !pass.is_empty() {
            dst.insert(
                "auth".to_owned(),
                json!({ "username": user, "password": pass }),
            );
        }
    } else if let (Some(user), Some(pass)) = (
        src.get("username")
            .and_then(scalar_as_string)
            .filter(|s| !s.is_empty()),
        src.get("password")
            .and_then(scalar_as_string)
            .filter(|s| !s.is_empty()),
    ) {
        dst.insert(
            "auth".to_owned(),
            json!({ "username": user, "password": pass }),
        );
    }

    if kind == "https" {
        let mut tls = Map::new();
        if let Some(sni) = src
            .get("servername")
            .or_else(|| src.get("sni"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            tls.insert("server-name".to_owned(), json!(sni));
        }
        if let Some(ca) = src
            .get("ca-file")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            tls.insert("ca-file".to_owned(), json!(ca));
        }
        if !tls.is_empty() {
            dst.insert("tls".to_owned(), Value::Object(tls));
        }
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

#[derive(Clone)]
struct ConvertedGroup {
    name: String,
    kind: String,
    hidden: Option<bool>,
    switch_behavior: Option<String>,
    proxies: Vec<String>,
}

fn convert_groups(
    value: Option<&Value>,
    valid_outbounds: &HashSet<String>,
    concrete_dialer_nodes: &HashSet<String>,
) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut parsed = Vec::new();
    let mut seen_names = HashSet::new();
    for item in items {
        let Some(group) = item.as_object() else {
            continue;
        };
        let Some(name) = group
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if valid_outbounds.contains(name) || !seen_names.insert(name.to_owned()) {
            continue;
        }
        let Some(raw_kind) = group.get("type").and_then(Value::as_str) else {
            continue;
        };
        let kind = match raw_kind.to_ascii_lowercase().as_str() {
            "select" | "url-test" | "fallback" | "load-balance" => "select".to_owned(),
            "dialer" => "dialer".to_owned(),
            other => {
                tracing::warn!(name, kind = other, "skipping unsupported proxy-group type");
                continue;
            }
        };
        let hidden = if kind == "dialer" {
            yaml_bool(group.get("hidden")).or_else(|| yaml_bool(group.get("enable-hidden")))
        } else {
            None
        };
        let switch_behavior = group
            .get("switch-behavior")
            .or_else(|| group.get("switch-behaviour"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| matches!(*s, "reset-conn" | "keep-conn" | "trans-conn"))
            .map(str::to_owned);
        let mut members = Vec::new();
        let mut seen_members = HashSet::new();
        if let Some(list) = group.get("proxies").and_then(Value::as_array) {
            for member in list {
                if let Some(m) = member
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && seen_members.insert(m.to_owned())
                {
                    members.push(m.to_owned());
                }
            }
        }
        parsed.push(ConvertedGroup {
            name: name.to_owned(),
            kind,
            hidden,
            switch_behavior,
            proxies: members,
        });
    }

    // Iteratively prune dangling references and empty groups to a fixed point.
    loop {
        let active_groups: HashSet<String> = parsed.iter().map(|g| g.name.clone()).collect();
        let before = parsed.len();
        let mut changed = false;
        for group in &mut parsed {
            let prev_len = group.proxies.len();
            if group.kind == "dialer" {
                group.proxies.retain(|m| concrete_dialer_nodes.contains(m));
            } else {
                group.proxies.retain(|m| {
                    valid_outbounds.contains(m) || (active_groups.contains(m) && m != &group.name)
                });
            }
            if group.proxies.len() != prev_len {
                changed = true;
            }
        }
        parsed.retain(|g| !g.proxies.is_empty());
        if parsed.len() == before && !changed {
            break;
        }
    }

    parsed
        .into_iter()
        .map(|g| {
            let mut obj = Map::new();
            obj.insert("name".to_owned(), json!(g.name));
            obj.insert("type".to_owned(), json!(g.kind));
            obj.insert("proxies".to_owned(), json!(g.proxies));
            if let Some(hidden) = g.hidden {
                obj.insert("enable-hidden".to_owned(), json!(hidden));
            }
            if let Some(sb) = g.switch_behavior {
                obj.insert("switch-behavior".to_owned(), json!(sb));
            }
            Value::Object(obj)
        })
        .collect()
}

fn convert_rules(
    value: Option<&Value>,
    valid_targets: &HashSet<String>,
    work_dir: Option<&Path>,
) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(converted) = convert_one_rule(raw, valid_targets, work_dir) {
            out.push(Value::String(converted));
        }
    }
    out
}

fn convert_one_rule(
    raw: &str,
    valid_targets: &HashSet<String>,
    work_dir: Option<&Path>,
) -> Option<String> {
    let (kind_raw, rest) = raw.split_once(',')?;
    let kind = kind_raw.trim().to_ascii_uppercase();
    let supported = matches!(
        kind.as_str(),
        "MATCH"
            | "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "SRC-IP-CIDR6"
            | "GEOIP"
            | "SRC-GEOIP"
            | "GEOSITE"
            | "DST-PORT"
            | "SRC-PORT"
            | "NETWORK"
            | "IN-NAME"
            | "IN-USER"
            | "IN-USER-ID"
            | "UID"
            | "PROCESS-NAME"
            | "PROCESS-PATH"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
            | "AND"
            | "OR"
            | "NOT"
            | "RULE-SET"
            | "LUA"
    );
    if !supported {
        tracing::warn!(rule = raw, "skipping unsupported rule type");
        return None;
    }

    if kind == "MATCH" {
        let target = normalize_rule_target(rest.split(',').next()?.trim(), valid_targets)?;
        return Some(format!("MATCH,{target}"));
    }

    let mut tail_opts = Vec::new();
    let mut source = false;
    let mut tail = rest.trim();
    let supports_no_resolve = matches!(
        kind.as_str(),
        "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "SRC-IP-CIDR6"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "GEOIP"
            | "SRC-GEOIP"
            | "RULE-SET"
            | "AND"
            | "OR"
            | "NOT"
    );
    let supports_src = matches!(
        kind.as_str(),
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "GEOIP" | "SRC-GEOIP"
    );
    while let Some((head, last)) = tail.rsplit_once(',') {
        let last_trimmed = last.trim();
        let lower = last_trimmed.to_ascii_lowercase();
        if lower == "no-resolve" {
            if supports_no_resolve {
                tail_opts.push(last_trimmed);
            }
            tail = head;
        } else if lower == "src" {
            source |= supports_src;
            tail = head;
        } else {
            break;
        }
    }
    let (payload, target_raw) = tail.rsplit_once(',')?;
    let payload = payload.trim();
    if payload.is_empty() {
        return None;
    }
    if kind == "RULE-SET" {
        let present = work_dir.is_some_and(|dir| dir.join(payload).is_file());
        if !present {
            tracing::warn!(ruleset = payload, "skipping RULE-SET missing local provider file");
            return None;
        }
    } else if kind == "LUA" {
        let parts: Vec<&str> = payload.split(',').map(str::trim).collect();
        let lua_rel = match parts.as_slice() {
            [file] if !file.is_empty() => *file,
            [file, "uid" | "process"] if !file.is_empty() => *file,
            _ => {
                tracing::warn!(rule = raw, "skipping malformed LUA rule");
                return None;
            }
        };
        let present = work_dir.is_some_and(|dir| {
            let Ok(canonical_root) = dir.canonicalize() else {
                return false;
            };
            let Ok(canonical_file) = canonical_root.join(lua_rel).canonicalize() else {
                return false;
            };
            canonical_file.starts_with(&canonical_root) && canonical_file.is_file()
        });
        if !present {
            tracing::warn!(
                script = lua_rel,
                "skipping LUA rule missing local script inside work-dir"
            );
            return None;
        }
    }
    let target = normalize_rule_target(target_raw.trim(), valid_targets)?;
    let kind = match kind.as_str() {
        "IP-CIDR" | "IP-CIDR6" | "GEOIP" if source => format!("SRC-{kind}"),
        "IP-CIDR" | "IP-CIDR6" | "GEOIP" => format!("DST-{kind}"),
        "AND" | "OR" | "NOT" => return convert_logic(&kind, payload, target, &tail_opts),
        _ => kind,
    };
    tail_opts.reverse();
    if tail_opts.is_empty() {
        Some(format!("{kind},{payload},{target}"))
    } else {
        Some(format!("{kind},{payload},{target},{}", tail_opts.join(",")))
    }
}

/// Clash uses other names for some conditions inside a logical rule.
fn convert_logic(kind: &str, payload: &str, target: &str, options: &[&str]) -> Option<String> {
    let mut out = String::with_capacity(payload.len() + 16);
    let mut rest = payload;
    while let Some(start) = rest.find('(') {
        let (head, tail) = rest.split_at(start + 1);
        out.push_str(head);
        let name = tail.split(',').next().unwrap_or_default().trim();
        if matches!(name.to_ascii_uppercase().as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP") {
            let end = tail.find(')').unwrap_or(tail.len());
            let condition = tail[..end].trim();
            let without_src = condition.split(',').filter(|part| !part.trim().eq_ignore_ascii_case("src"));
            let without_src: Vec<_> = without_src.collect();
            let source = without_src.len() != condition.split(',').count();
            out.push_str(if source { "SRC-" } else { "DST-" });
            out.push_str(&without_src.join(","));
            rest = &tail[end..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out.insert_str(0, &format!("{kind},"));
    out.push(',');
    out.push_str(target);
    for option in options.iter().rev() {
        out.push(',');
        out.push_str(option);
    }
    Some(out)
}

fn normalize_rule_target<'a>(
    raw: &'a str,
    valid_targets: &'a HashSet<String>,
) -> Option<&'a str> {
    if valid_targets.contains(raw) {
        return Some(raw);
    }
    match raw.to_ascii_uppercase().as_str() {
        "REJECT-DROP" => Some("REJECT"),
        "COMPATIBLE" => Some("DIRECT"),
        "PASS" => {
            tracing::debug!("skipping Clash PASS rule");
            None
        }
        _ => {
            tracing::warn!(target = raw, "pruning rule referencing missing target");
            None
        }
    }
}

fn convert_dns(clash: &Map<String, Value>, opts: &PrepareOptions) -> Result<Map<String, Value>> {
    let clash_dns = clash.get("dns").and_then(Value::as_object);
    let mut dns = Map::new();

    let enable = clash_dns
        .and_then(|d| yaml_bool(d.get("enable")))
        .unwrap_or(opts.defaults);
    if opts.vpn && !opts.defaults && !enable {
        bail!(
            "VPN needs enabled DNS and nameservers; enable compatibility defaults or supply DNS"
        );
    }
    let enable = if opts.vpn && opts.defaults {
        true
    } else {
        enable
    };
    dns.insert("enable".to_owned(), json!(enable));
    dns.insert("mode".to_owned(), json!("fake-ip"));

    let ipv6 = if !opts.ipv6 {
        false
    } else {
        clash_dns
            .and_then(|d| yaml_bool(d.get("ipv6")))
            .or_else(|| yaml_bool(clash.get("ipv6")))
            .unwrap_or(true)
    };
    dns.insert("enable-ipv6".to_owned(), json!(ipv6));
    dns.insert("enable-dns-hijack".to_owned(), json!(opts.dns_hijack));

    if let Some(raw_listen) = clash_dns.and_then(|d| d.get("listen")).and_then(Value::as_str) {
        let trimmed = raw_listen.trim();
        let parsed = if let Some(port) = trimmed.strip_prefix(':') {
            format!("127.0.0.1:{port}").parse::<SocketAddr>().ok()
        } else {
            trimmed.parse::<SocketAddr>().ok()
        };
        if let Some(mut addr) = parsed {
            if opts.vpn && addr.port() > 0 && addr.port() < 1024 {
                addr.set_port(1053);
            }
            if addr.port() != 0 {
                dns.insert("listen".to_owned(), json!(addr.to_string()));
            }
        }
    }
    if !dns.contains_key("listen") {
        dns.insert("listen".to_owned(), json!(DEFAULT_DNS_LISTEN));
    }

    let mut fake_ip = Map::new();
    if let Some(range) = clash_dns
        .and_then(|d| d.get("fake-ip-range"))
        .and_then(Value::as_str)
        && let Some(cidr) = normalize_ipv4_cidr(range)
    {
        fake_ip.insert("ipv4-range".to_owned(), json!([cidr]));
    }
    if !ipv6 {
        fake_ip.insert("ipv6-range".to_owned(), json!([]));
    }
    if !fake_ip.is_empty() {
        dns.insert("fake-ip".to_owned(), Value::Object(fake_ip));
    }

    if let Some(filter) = clash_dns
        .and_then(|d| d.get("fake-ip-filter"))
        .and_then(Value::as_array)
    {
        let items: Vec<Value> = filter
            .iter()
            .filter_map(Value::as_str)
            .filter_map(convert_fake_ip_filter_entry)
            .filter(|entry| calibox_dns::is_valid_fake_ip_filter_entry(entry))
            .map(|entry| json!(entry))
            .collect();
        if !items.is_empty() {
            dns.insert("fake-ip-filter".to_owned(), Value::Array(items));
        }
    }

    let base_ns = convert_nameservers(
        clash_dns.and_then(|d| d.get("default-nameserver")),
        true,
    );

    let mut ns = convert_nameservers(
        clash_dns.and_then(|d| d.get("direct-nameserver")),
        false,
    );
    if ns.is_empty() {
        ns = convert_nameservers(clash_dns.and_then(|d| d.get("nameserver")), false);
    }
    if ns.is_empty() && opts.defaults {
        ns = vec![
            json!("https://1.1.1.1/dns-query"),
            json!("https://dns.google/dns-query"),
        ];
    }
    if opts.vpn && ns.is_empty() {
        bail!(
            "VPN needs enabled DNS and ns; enable compatibility defaults or supply DNS"
        );
    }
    if !ns.is_empty() {
        dns.insert("ns".to_owned(), Value::Array(ns));
    }
    if !base_ns.is_empty() {
        dns.insert("base-ns".to_owned(), Value::Array(base_ns));
    } else if opts.defaults && convert_nameservers(dns.get("ns"), true).is_empty() {
        // `base-ns` defaults to `ns`, which needs a server that is not a hostname.
        dns.insert("base-ns".to_owned(), json!(["1.1.1.1", "8.8.8.8"]));
    }

    let mut proxy_ns = convert_nameservers(
        clash_dns.and_then(|d| d.get("proxy-server-nameserver")),
        false,
    );
    if proxy_ns.is_empty() {
        proxy_ns = convert_nameservers(clash_dns.and_then(|d| d.get("proxy-ns")), false);
    }
    if !proxy_ns.is_empty() {
        dns.insert("proxy-ns".to_owned(), Value::Array(proxy_ns));
    }

    if let Some(clash_hosts) = clash.get("hosts").and_then(Value::as_object) {
        let mut entries = Map::new();
        for (host, val) in clash_hosts {
            let clean = host.trim().trim_end_matches('.');
            if clean.is_empty()
                || clean.contains('*')
                || clean.contains('+')
                || clean.parse::<IpAddr>().is_ok()
            {
                continue;
            }
            match val {
                Value::String(s) => {
                    if let Ok(ip) = s.trim().parse::<IpAddr>() {
                        entries.insert(clean.to_owned(), json!(ip.to_string()));
                    }
                }
                Value::Array(arr) => {
                    let ips: Vec<Value> = arr
                        .iter()
                        .filter_map(|v| v.as_str()?.trim().parse::<IpAddr>().ok())
                        .map(|ip| json!(ip.to_string()))
                        .collect();
                    if !ips.is_empty() {
                        entries.insert(clean.to_owned(), Value::Array(ips));
                    }
                }
                _ => {}
            }
        }
        if !entries.is_empty() {
            dns.insert(
                "hosts".to_owned(),
                json!({ "enable": true, "enable-config": true, "entries": entries }),
            );
        }
    }

    Ok(dns)
}

fn normalize_ipv4_cidr(raw: &str) -> Option<String> {
    let (ip_str, prefix_str) = raw.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 30 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Some(format!("{network}/{prefix}"))
}

fn convert_nameservers(value: Option<&Value>, ip_only: bool) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let stripped = raw.split('#').next().unwrap_or(raw).trim();
        if stripped.is_empty() {
            continue;
        }
        let normalized = if stripped.eq_ignore_ascii_case("dhcp://system") {
            "system"
        } else {
            stripped
        };
        if normalized.eq_ignore_ascii_case("system") || normalized.eq_ignore_ascii_case("local") {
            out.push(json!("system"));
            continue;
        }
        if !normalized.contains("://") {
            let valid = normalized.parse::<IpAddr>().is_ok()
                || normalized
                    .parse::<SocketAddr>()
                    .is_ok_and(|a| a.port() != 0);
            if valid {
                out.push(json!(normalized));
            }
            continue;
        }
        if let Ok(url) = reqwest::Url::parse(normalized)
            && matches!(
                url.scheme(),
                "udp" | "tcp" | "tls" | "quic" | "https" | "http"
            )
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && (!ip_only
                || url
                    .host_str()
                    .is_some_and(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()))
        {
            out.push(json!(normalized));
        }
    }
    out
}

fn convert_fake_ip_filter_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let pattern = if trimmed.contains(',') {
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() != 3 || !parts[2].eq_ignore_ascii_case("real-ip") {
            return None;
        }
        match parts[0].to_ascii_uppercase().as_str() {
            "DOMAIN" | "DOMAIN-WILDCARD" => parts[1].to_owned(),
            "DOMAIN-SUFFIX" => format!("+.{}", parts[1].trim_start_matches('.')),
            _ => return None,
        }
    } else if let Some(rest) = trimmed.strip_prefix('.') {
        format!("+.{rest}")
    } else {
        trimmed.to_owned()
    };
    Some(pattern)
}

fn convert_sniffer(value: Option<&Value>) -> Option<Map<String, Value>> {
    let src = value.and_then(Value::as_object)?;
    let mut dst = Map::new();
    for (src_key, dst_key) in [
        ("enable", "enable"),
        ("parse-pure-ip", "enable-parse-pure-ip"),
        ("force-dns-mapping", "enable-force-dns-mapping"),
        ("override-destination", "enable-override-destination"),
    ] {
        if let Some(b) = yaml_bool(src.get(src_key)) {
            dst.insert(dst_key.to_owned(), json!(b));
        }
    }
    if let Some(timeout) = src.get("timeout").and_then(Value::as_u64) {
        dst.insert("timeout".to_owned(), json!(timeout));
    }
    for key in [
        "force-domain",
        "skip-domain",
        "skip-src-address",
        "skip-dst-address",
    ] {
        if let Some(arr) = src.get(key).and_then(Value::as_array) {
            let items: Vec<Value> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| json!(s)))
                .collect();
            if !items.is_empty() {
                dst.insert(key.to_owned(), Value::Array(items));
            }
        }
    }
    if let Some(protocols) = src.get("sniff").and_then(Value::as_object) {
        let mut mapped = Map::new();
        for (proto, cfg) in protocols {
            let key = proto.to_ascii_lowercase();
            if !matches!(key.as_str(), "http" | "tls" | "quic") {
                continue;
            }
            let Some(cfg_obj) = cfg.as_object() else {
                continue;
            };
            let mut proto_dst = Map::new();
            if let Some(ports) = cfg_obj.get("ports").and_then(Value::as_array) {
                let clean_ports: Vec<Value> = ports
                    .iter()
                    .filter(|p| p.is_u64() || p.is_string())
                    .cloned()
                    .collect();
                if !clean_ports.is_empty() {
                    proto_dst.insert("ports".to_owned(), Value::Array(clean_ports));
                }
            }
            if let Some(ov) = yaml_bool(cfg_obj.get("override-destination")) {
                proto_dst.insert("enable-override-destination".to_owned(), json!(ov));
            }
            mapped.insert(key, Value::Object(proto_dst));
        }
        if !mapped.is_empty() {
            dst.insert("sniff".to_owned(), Value::Object(mapped));
        }
    }
    Some(dst)
}

fn is_ipv6_cidr(raw: &str) -> bool {
    let addr_part = raw.trim().split('/').next().unwrap_or("");
    addr_part.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) || addr_part.contains(':')
}

fn apply_tun_and_mode_settings(out: &mut Map<String, Value>, opts: &PrepareOptions) -> Result<()> {
    let inbound_names: Vec<String> = out
        .get("inbounds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let default_inbound = inbound_names
        .first()
        .context("inbounds required for proxy.tun")?
        .clone();

    let mut addresses = vec![json!(DEFAULT_VPN_IPV4)];
    if opts.ipv6 {
        addresses.push(json!(DEFAULT_VPN_IPV6));
    }

    if opts.vpn {
        if let Some(Value::Object(proxy)) = out.get_mut("proxy") {
            proxy.remove("system-proxy");
        }
        if !opts.tun {
            if let Some(Value::Object(proxy)) = out.get_mut("proxy") {
                proxy.remove("tun");
                if proxy.is_empty() {
                    out.remove("proxy");
                }
            }
            return Ok(());
        }
        let proxy = ensure_object(out, "proxy")?;
        let existing_tun = proxy
            .get("tun")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let inbound_name = existing_tun
            .get("inbound")
            .and_then(Value::as_str)
            .filter(|name| inbound_names.iter().any(|n| n == name))
            .unwrap_or(&default_inbound);
        let mut tun = Map::new();
        tun.insert("inbound".to_owned(), json!(inbound_name));
        let stack = if opts.stack_explicit {
            opts.stack.clone()
        } else {
            existing_tun
                .get("stack")
                .and_then(Value::as_str)
                .and_then(|s| normalize_stack(s, true).ok())
                .unwrap_or_else(|| opts.stack.clone())
        };
        tun.insert("stack".to_owned(), json!(stack));
        tun.insert("file-descriptor".to_owned(), json!(3));
        tun.insert("mtu".to_owned(), json!(DEFAULT_MTU));
        tun.insert("addresses".to_owned(), Value::Array(addresses));
        tun.insert("enable-auto-route".to_owned(), json!(false));
        tun.insert("enable-auto-redirect".to_owned(), json!(false));
        tun.insert("enable-strict-route".to_owned(), json!(false));
        tun.insert("enable-auto-route-lan".to_owned(), json!(false));
        for key in [
            "enable-endpoint-independent-nat",
            "forward-icmp",
            "max-tcp-sessions",
            "max-udp-sessions",
        ] {
            if let Some(val) = existing_tun.get(key)
                && !val.is_null()
            {
                tun.insert(key.to_owned(), val.clone());
            }
        }
        if !tun.contains_key("forward-icmp")
            && let Some(legacy_icmp) = yaml_bool(existing_tun.get("enable-icmp"))
        {
            tun.insert(
                "forward-icmp".to_owned(),
                json!(if legacy_icmp { "local" } else { "blackhole" }),
            );
        }
        proxy.insert("tun".to_owned(), Value::Object(tun));
        return Ok(());
    }

    // Root mode
    if !opts.tun {
        if let Some(Value::Object(proxy)) = out.get_mut("proxy") {
            proxy.remove("tun");
            if proxy.is_empty() {
                out.remove("proxy");
            }
        }
        return Ok(());
    }

    let proxy = ensure_object(out, "proxy")?;
    let existing_tun = proxy
        .get("tun")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut tun = existing_tun;
    tun.remove("file-descriptor");
    if let Some(legacy_val) = tun.remove("enable-icmp")
        && !tun.contains_key("forward-icmp")
        && let Some(legacy_icmp) = yaml_bool(Some(&legacy_val))
    {
        tun.insert(
            "forward-icmp".to_owned(),
            json!(if legacy_icmp { "local" } else { "blackhole" }),
        );
    }
    let valid_existing_inbound = tun
        .get("inbound")
        .and_then(Value::as_str)
        .is_some_and(|name| inbound_names.iter().any(|n| n == name));
    if !valid_existing_inbound {
        tun.insert("inbound".to_owned(), json!(default_inbound));
    }
    if opts.stack_explicit {
        tun.insert("stack".to_owned(), json!(opts.stack));
    } else {
        insert_missing(&mut tun, "stack", json!("mixed"));
    }
    insert_missing(&mut tun, "enable-auto-route", json!(true));
    insert_missing(&mut tun, "routing-mark", json!(DEFAULT_ROUTING_MARK));
    if !opts.ipv6 {
        if let Some(Value::Array(addrs)) = tun.get_mut("addresses") {
            addrs.retain(|v| v.as_str().is_some_and(|s| !is_ipv6_cidr(s)));
        }
        if let Some(Value::Array(excludes)) = tun.get_mut("route-exclude-address") {
            excludes.retain(|v| v.as_str().is_some_and(|s| !is_ipv6_cidr(s)));
        }
    }
    if is_empty_array(tun.get("addresses")) {
        tun.insert("addresses".to_owned(), Value::Array(addresses));
    }
    proxy.insert("tun".to_owned(), Value::Object(tun));
    Ok(())
}

fn apply_geox_updates(out: &mut Map<String, Value>, geox: &BTreeMap<String, String>) -> Result<()> {
    let geoip_override = geox.get("geoip").cloned();
    let geosite_override = geox.get("geosite").cloned();
    if geoip_override.is_none() && geosite_override.is_none() {
        return Ok(());
    }
    let config = ensure_object(out, "config")?;
    let updates = ensure_object(config, "updates")?;
    let geoip_url = geoip_override.or_else(|| {
        updates
            .get("geoip")
            .and_then(|v| v.get("url"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let geosite_url = geosite_override.or_else(|| {
        updates
            .get("geosite")
            .and_then(|v| v.get("url"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    ensure!(
        geoip_url.is_some() && geosite_url.is_some(),
        "GEO updates require both geoip and geosite URLs"
    );
    ensure_object(updates, "geoip")?.insert("url".to_owned(), json!(geoip_url.unwrap()));
    ensure_object(updates, "geosite")?.insert("url".to_owned(), json!(geosite_url.unwrap()));
    Ok(())
}

fn is_valid_clash_update_url(raw: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        _ => false,
    }
}

fn apply_stats_overrides(
    out: &mut Map<String, Value>,
    stats: &PrepareStatsOverrides,
) -> Result<()> {
    if stats.is_empty() {
        return Ok(());
    }
    let stats_obj = ensure_object(out, "stats")?;
    for (key, opt) in [
        ("persist", stats.persist),
        ("users", stats.users),
        ("connections", stats.connections),
        ("apps", stats.apps),
    ] {
        if let Some(flag) = opt {
            stats_obj.insert(key.to_owned(), json!(flag));
        }
    }
    Ok(())
}

fn ensure_object<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>> {
    match parent.get(key) {
        Some(Value::Object(_)) => {}
        Some(Value::Null) | None => {
            parent.insert(key.to_owned(), Value::Object(Map::new()));
        }
        Some(_) => bail!("{key} must be a mapping"),
    }
    Ok(parent
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .expect("object inserted above"))
}

fn insert_missing(map: &mut Map<String, Value>, key: &str, val: Value) {
    if map.get(key).is_none_or(Value::is_null) {
        map.insert(key.to_owned(), val);
    }
}

fn is_empty_array(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        _ => false,
    }
}

fn pick_free_port(cfg: &Map<String, Value>, start: u16) -> u16 {
    let mut used = HashSet::new();
    for section in ["api", "dns"] {
        if let Some(port) = cfg
            .get(section)
            .and_then(|s| s.get("listen"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .map(|a| a.port())
        {
            used.insert(port);
        }
    }
    let mut port = start;
    while used.contains(&port) && port < u16::MAX {
        port += 1;
    }
    port
}

fn default_route_target(cfg: &Map<String, Value>) -> String {
    cfg.get("groups")
        .and_then(Value::as_array)
        .and_then(|g| g.first())
        .and_then(|entry| entry.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("DIRECT")
        .to_owned()
}

fn yaml_bool(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "y" | "on" => Some(true),
            "false" | "no" | "n" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn yaml_u16(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn scalar_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Minimal YAML 1.2 parser & serializer to Value (no extra crate dependencies)
// ---------------------------------------------------------------------------

struct YamlLine {
    number: usize,
    indent: usize,
    text: String, // trimmed of leading indent and trailing \r
}

struct YamlParser {
    lines: Vec<YamlLine>,
    pos: usize,
    anchors: HashMap<String, Value>,
}

fn line_starts_block_scalar(text: &str) -> bool {
    let stripped = strip_yaml_comment(text).trim();
    if stripped.is_empty() {
        return false;
    }
    let candidate = if let Some(after) = stripped.strip_prefix('-')
        && after.starts_with([' ', '\t'])
    {
        after.trim_start()
    } else if let Some((_, rest)) = split_mapping_key(stripped) {
        let mut r = rest.trim_start();
        if let Some((_, after_anchor)) = split_anchor(r) {
            r = after_anchor.trim_start();
        }
        r
    } else if let Some((_, after_anchor)) = split_anchor(stripped) {
        after_anchor.trim_start()
    } else {
        stripped
    };
    let head = strip_yaml_comment(candidate).trim();
    let Some(rest) = head.strip_prefix(['|', '>']) else {
        return false;
    };
    rest.bytes()
        .all(|b| matches!(b, b'+' | b'-' | b'1'..=b'9'))
}

fn parse_yaml_document(input: &str) -> Result<Value> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut lines = Vec::new();
    let mut saw_doc_start = false;
    let mut doc_ended = false;
    let mut block_parent_indent: Option<usize> = None;

    for (idx, raw_line) in input.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(parent_indent) = block_parent_indent {
            let spaces = line.bytes().take_while(|&b| b == b' ').count();
            if spaces == line.len() {
                lines.push(YamlLine {
                    number: idx + 1,
                    indent: 0,
                    text: String::new(),
                });
                continue;
            }
            if spaces > parent_indent {
                lines.push(YamlLine {
                    number: idx + 1,
                    indent: spaces,
                    text: line[spaces..].to_owned(),
                });
                continue;
            }
            block_parent_indent = None;
        }
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            lines.push(YamlLine {
                number: idx + 1,
                indent: 0,
                text: String::new(),
            });
            continue;
        }
        if stripped == "---" || stripped.starts_with("--- ") || stripped.starts_with("---\t") {
            ensure!(
                !saw_doc_start && lines.iter().all(|l| l.text.is_empty()),
                "only one YAML document is supported"
            );
            saw_doc_start = true;
            let rest = stripped.strip_prefix("---").unwrap_or("").trim();
            if line_starts_block_scalar(rest) {
                block_parent_indent = Some(0);
            }
            lines.push(YamlLine {
                number: idx + 1,
                indent: 0,
                text: rest.to_owned(),
            });
            continue;
        }
        if stripped == "..." || stripped.starts_with("... ") || stripped.starts_with("...\t") {
            doc_ended = true;
            continue;
        }
        ensure!(!doc_ended, "only one YAML document is supported");

        let mut indent = 0usize;
        for b in line.bytes() {
            match b {
                b' ' => indent += 1,
                b'\t' => bail!("line {}: tab indentation is not supported in YAML", idx + 1),
                _ => break,
            }
        }
        let text = &line[indent..];
        if line_starts_block_scalar(text) {
            block_parent_indent = Some(indent);
        }
        lines.push(YamlLine {
            number: idx + 1,
            indent,
            text: text.to_owned(),
        });
    }

    let mut parser = YamlParser {
        lines,
        pos: 0,
        anchors: HashMap::new(),
    };
    parser.skip_blank();
    if parser.at_eof() {
        bail!("empty YAML document");
    }
    let val = parser.parse_node(0)?;
    parser.skip_blank();
    ensure!(
        parser.at_eof(),
        "line {}: unexpected trailing YAML content",
        parser.current_line_number()
    );
    Ok(val)
}

impl YamlParser {
    fn at_eof(&self) -> bool {
        self.pos >= self.lines.len()
    }

    fn current_line_number(&self) -> usize {
        self.lines.get(self.pos).map_or(self.lines.len(), |l| l.number)
    }

    fn skip_blank(&mut self) {
        while let Some(line) = self.lines.get(self.pos) {
            if line.text.is_empty() || line.text.starts_with('#') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_next_non_blank(&self) -> Option<&YamlLine> {
        let mut idx = self.pos;
        while let Some(line) = self.lines.get(idx) {
            if line.text.is_empty() || line.text.starts_with('#') {
                idx += 1;
            } else {
                return Some(line);
            }
        }
        None
    }

    fn parse_node(&mut self, min_indent: usize) -> Result<Value> {
        self.skip_blank();
        let Some(line) = self.lines.get(self.pos) else {
            return Ok(Value::Null);
        };
        if line.indent < min_indent {
            return Ok(Value::Null);
        }
        let indent = line.indent;
        let text = line.text.clone();
        let line_no = line.number;

        if let Some((anchor, rest)) = split_anchor(&text) {
            let val = if rest.is_empty() {
                self.pos += 1;
                self.skip_blank();
                match self.peek_next_non_blank() {
                    Some(next) if next.indent > indent => self.parse_node(next.indent)?,
                    Some(next) if next.indent == indent && is_seq_item(&next.text) => {
                        self.parse_sequence(indent)?
                    }
                    _ => Value::Null,
                }
            } else {
                self.lines[self.pos].text = rest.to_owned();
                self.parse_node(indent)?
            };
            self.anchors.insert(anchor.to_owned(), val.clone());
            return Ok(val);
        }

        if let Some(alias) = parse_alias_token(&text) {
            self.pos += 1;
            return self
                .anchors
                .get(alias)
                .cloned()
                .with_context(|| format!("line {line_no}: undefined YAML alias *{alias}"));
        }

        if is_seq_item(&text) {
            return self.parse_sequence(indent);
        }

        if split_mapping_key(&text).is_some() {
            return self.parse_mapping(indent);
        }

        if text.starts_with('{') || text.starts_with('[') {
            return self.parse_flow_from_current_line();
        }

        if text.starts_with('|') || text.starts_with('>') {
            return self.parse_block_scalar(indent);
        }

        self.pos += 1;
        parse_inline_scalar(&text, line_no)
    }

    fn parse_sequence(&mut self, seq_indent: usize) -> Result<Value> {
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            let Some(line) = self.lines.get(self.pos) else {
                break;
            };
            if line.indent != seq_indent || !is_seq_item(&line.text) {
                break;
            }
            let line_no = line.number;
            let raw_after_dash = line.text.strip_prefix('-').unwrap_or("");
            let ws_after = raw_after_dash.len() - raw_after_dash.trim_start_matches(' ').len();
            let item_text = raw_after_dash.trim_start_matches(' ').to_owned();
            let item_col = seq_indent + 1 + ws_after;

            if item_text.is_empty() || item_text.starts_with('#') {
                self.pos += 1;
                self.skip_blank();
                let next_val = match self.peek_next_non_blank() {
                    Some(next) if next.indent > seq_indent => self.parse_node(next.indent)?,
                    _ => Value::Null,
                };
                items.push(next_val);
                continue;
            }

            // Replace current line with the content after "- " at column `item_col` so compact
            // sequences (`- - a`) and compact mappings (`- name: x\n  port: 1`) parse naturally.
            self.lines[self.pos] = YamlLine {
                number: line_no,
                indent: item_col,
                text: item_text,
            };
            let item = if let Some((anchor, after_anchor)) = split_anchor(&self.lines[self.pos].text)
                && after_anchor.is_empty()
            {
                let anchor = anchor.to_owned();
                self.pos += 1;
                self.skip_blank();
                let val = match self.peek_next_non_blank() {
                    Some(next) if next.indent > seq_indent => self.parse_node(next.indent)?,
                    _ => Value::Null,
                };
                self.anchors.insert(anchor, val.clone());
                val
            } else {
                self.parse_node(item_col)?
            };
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn parse_mapping(&mut self, map_indent: usize) -> Result<Value> {
        let mut map = Map::new();
        let mut explicit_keys = HashSet::new();
        loop {
            self.skip_blank();
            let Some(line) = self.lines.get(self.pos) else {
                break;
            };
            if line.indent != map_indent || is_seq_item(&line.text) {
                break;
            }
            let line_no = line.number;
            let text = line.text.clone();
            let Some((key, rest)) = split_mapping_key(&text) else {
                break;
            };
            let rest = rest.trim_start_matches(' ');

            if key != "<<" && !explicit_keys.insert(key.clone()) {
                bail!("line {line_no}: duplicate YAML key {key:?}");
            }

            let val = self.parse_mapping_value(map_indent, line_no, rest)?;

            if key == "<<" {
                apply_yaml_merge(&mut map, &explicit_keys, val, line_no)?;
            } else {
                map.insert(key, val);
            }
        }
        Ok(Value::Object(map))
    }

    fn parse_mapping_value(
        &mut self,
        map_indent: usize,
        line_no: usize,
        rest: &str,
    ) -> Result<Value> {
        if let Some((anchor, after_anchor)) = split_anchor(rest) {
            let val = self.parse_mapping_value(map_indent, line_no, after_anchor)?;
            self.anchors.insert(anchor.to_owned(), val.clone());
            return Ok(val);
        }
        if let Some(alias) = parse_alias_token(rest) {
            self.pos += 1;
            return self
                .anchors
                .get(alias)
                .cloned()
                .with_context(|| format!("line {line_no}: undefined YAML alias *{alias}"));
        }
        if rest.is_empty() || rest.starts_with('#') {
            self.pos += 1;
            self.skip_blank();
            return match self.peek_next_non_blank() {
                Some(next) if next.indent > map_indent => self.parse_node(next.indent),
                Some(next) if next.indent == map_indent && is_seq_item(&next.text) => {
                    self.parse_sequence(map_indent)
                }
                _ => Ok(Value::Null),
            };
        }
        if rest.starts_with('{') || rest.starts_with('[') {
            self.lines[self.pos].text = rest.to_owned();
            return self.parse_flow_from_current_line();
        }
        if rest.starts_with('|') || rest.starts_with('>') {
            self.lines[self.pos].text = rest.to_owned();
            return self.parse_block_scalar(map_indent);
        }
        self.pos += 1;
        parse_inline_scalar(rest, line_no)
    }

    fn parse_block_scalar(&mut self, parent_indent: usize) -> Result<Value> {
        let header_line = &self.lines[self.pos];
        let header = strip_yaml_comment(&header_line.text).trim();
        let folded = header.starts_with('>');
        let chomp = if header.contains('-') {
            Chomp::Strip
        } else if header.contains('+') {
            Chomp::Keep
        } else {
            Chomp::Clip
        };
        let explicit_indent: Option<usize> = header[1..]
            .chars()
            .find(|c| c.is_ascii_digit())
            .and_then(|c| c.to_digit(10))
            .map(|d| d as usize);
        self.pos += 1;

        let mut content_indent = explicit_indent.map(|d| parent_indent + d);
        let mut raw_lines: Vec<(bool, String)> = Vec::new();
        while let Some(line) = self.lines.get(self.pos) {
            if line.text.is_empty() {
                raw_lines.push((true, String::new()));
                self.pos += 1;
                continue;
            }
            let block_indent = match content_indent {
                Some(ind) => ind,
                None => {
                    if line.indent <= parent_indent {
                        break;
                    }
                    content_indent = Some(line.indent);
                    line.indent
                }
            };
            if line.indent < block_indent {
                break;
            }
            let extra_spaces = " ".repeat(line.indent - block_indent);
            raw_lines.push((false, format!("{extra_spaces}{}", line.text)));
            self.pos += 1;
        }

        let Some(_) = content_indent else {
            return Ok(Value::String(String::new()));
        };
        while raw_lines.last().is_some_and(|(blank, _)| *blank) && chomp != Chomp::Keep {
            if chomp == Chomp::Clip && raw_lines.len() == 1 {
                break;
            }
            raw_lines.pop();
        }
        let mut text = String::new();
        if folded {
            for (i, (blank, l)) in raw_lines.iter().enumerate() {
                if *blank {
                    text.push('\n');
                } else {
                    if i > 0 && !raw_lines[i - 1].0 {
                        text.push(' ');
                    }
                    text.push_str(l);
                }
            }
            if chomp != Chomp::Strip && !text.is_empty() {
                text.push('\n');
            }
        } else {
            for (i, (_, l)) in raw_lines.iter().enumerate() {
                if i > 0 {
                    text.push('\n');
                }
                text.push_str(l);
            }
            if chomp != Chomp::Strip && !text.is_empty() {
                text.push('\n');
            }
        }
        Ok(Value::String(text))
    }

    fn parse_flow_from_current_line(&mut self) -> Result<Value> {
        let start_line = self.current_line_number();
        let remaining = self.lines.len() - self.pos;
        // A flow collection may span many lines (a whole config written as multi-line JSON).
        // Re-parsing after every appended line is quadratic, so the window doubles instead:
        // the parser reports how many lines the collection really used, and the total work
        // stays linear in its size.
        let mut take = 1usize;
        loop {
            let take_now = take.min(remaining);
            let mut buf = String::new();
            for (i, line) in self.lines[self.pos..self.pos + take_now].iter().enumerate() {
                if i > 0 {
                    buf.push('\n');
                }
                buf.push_str(&line.text);
            }
            let mut cursor = FlowCursor::new(&buf, start_line, &mut self.anchors);
            match cursor.parse_flow_leading() {
                Ok((val, used_lines)) => {
                    self.pos += used_lines;
                    return Ok(val);
                }
                Err(_) if cursor.incomplete && take_now < remaining => {
                    take = take_now.saturating_mul(2);
                }
                Err(_) if cursor.incomplete => {
                    bail!("line {start_line}: unclosed flow collection")
                }
                Err(err) => return Err(err),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

fn apply_yaml_merge(
    map: &mut Map<String, Value>,
    explicit_keys: &HashSet<String>,
    val: Value,
    line_no: usize,
) -> Result<()> {
    match val {
        Value::Object(src) => {
            for (k, v) in src {
                if !explicit_keys.contains(&k) && !map.contains_key(&k) {
                    map.insert(k, v);
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let Value::Object(src) = item else {
                    bail!("line {line_no}: YAML merge item must be a mapping");
                };
                for (k, v) in src {
                    if !explicit_keys.contains(&k) && !map.contains_key(&k) {
                        map.insert(k, v);
                    }
                }
            }
            Ok(())
        }
        _ => bail!("line {line_no}: YAML merge key requires mapping or sequence of mappings"),
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

fn split_anchor(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('&')?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | '}'))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some((&rest[..end], rest[end..].trim_start()))
}

fn parse_alias_token(text: &str) -> Option<&str> {
    let rest = strip_yaml_comment(text).trim().strip_prefix('*')?;
    if rest.is_empty() || rest.contains(char::is_whitespace) {
        return None;
    }
    Some(rest)
}

fn split_mapping_key(text: &str) -> Option<(String, &str)> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('"') {
        let (key, consumed) = parse_double_quoted_prefix(trimmed).ok()?;
        let after = trimmed[consumed..].trim_start_matches([' ', '\t']);
        let rest = after.strip_prefix(':')?;
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            return Some((key, rest));
        }
        return None;
    }
    if trimmed.starts_with('\'') {
        let (key, consumed) = parse_single_quoted_prefix(trimmed).ok()?;
        let after = trimmed[consumed..].trim_start_matches([' ', '\t']);
        let rest = after.strip_prefix(':')?;
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            return Some((key, rest));
        }
        return None;
    }
    if trimmed.starts_with(['-', '{', '[', '#', '|', '>', '&', '*']) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && matches!(bytes[i - 1], b' ' | b'\t') {
            return None;
        }
        if b == b':' {
            let next = bytes.get(i + 1).copied();
            if matches!(next, None | Some(b' ') | Some(b'\t')) {
                let key = trimmed[..i].trim_end();
                if key.is_empty() {
                    return None;
                }
                let rest = &trimmed[i + 1..];
                return Some((key.to_owned(), rest));
            }
        }
    }
    None
}

fn strip_yaml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            return &raw[..i];
        }
    }
    raw
}

fn parse_inline_scalar(raw: &str, line_no: usize) -> Result<Value> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('"') {
        let (s, consumed) = parse_double_quoted_prefix(trimmed)
            .with_context(|| format!("line {line_no}: invalid double-quoted string"))?;
        let trailing = strip_yaml_comment(&trimmed[consumed..]).trim();
        ensure!(
            trailing.is_empty(),
            "line {line_no}: unexpected trailing content after string"
        );
        return Ok(Value::String(s));
    }
    if trimmed.starts_with('\'') {
        let (s, consumed) = parse_single_quoted_prefix(trimmed)
            .with_context(|| format!("line {line_no}: invalid single-quoted string"))?;
        let trailing = strip_yaml_comment(&trimmed[consumed..]).trim();
        ensure!(
            trailing.is_empty(),
            "line {line_no}: unexpected trailing content after string"
        );
        return Ok(Value::String(s));
    }
    Ok(parse_plain_scalar(strip_yaml_comment(trimmed).trim()))
}

fn parse_plain_scalar(s: &str) -> Value {
    match s {
        "" | "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
                && !hex.is_empty()
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && let Ok(n) = u64::from_str_radix(hex, 16)
            {
                return json!(n);
            }
            if is_yaml_int(s) {
                if let Ok(n) = s.parse::<i64>() {
                    return json!(n);
                }
                if let Ok(n) = s.parse::<u64>() {
                    return json!(n);
                }
            }
            if is_yaml_float(s)
                && let Ok(f) = s.parse::<f64>()
                && f.is_finite()
            {
                return json!(f);
            }
            Value::String(s.to_owned())
        }
    }
}

fn is_yaml_int(s: &str) -> bool {
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_yaml_float(s: &str) -> bool {
    let body = s.strip_prefix(['-', '+']).unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let mut saw_dot = false;
    let mut saw_exp = false;
    let mut saw_digit = false;
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'0'..=b'9' => saw_digit = true,
            b'.' if !saw_dot && !saw_exp => saw_dot = true,
            b'e' | b'E' if !saw_exp && saw_digit => {
                saw_exp = true;
                if matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
                    i += 1;
                }
                if !matches!(bytes.get(i + 1), Some(b'0'..=b'9')) {
                    return false;
                }
            }
            _ => return false,
        }
        i += 1;
    }
    saw_digit && (saw_dot || saw_exp)
}

fn parse_single_quoted_prefix(input: &str) -> Result<(String, usize)> {
    let mut chars = input.char_indices();
    let Some((_, '\'')) = chars.next() else {
        bail!("expected single quote");
    };
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            if let Some((_, '\'')) = chars.clone().next() {
                chars.next();
                out.push('\'');
            } else {
                return Ok((out, idx + 1));
            }
        } else {
            out.push(ch);
        }
    }
    bail!("unterminated single-quoted string")
}

fn parse_double_quoted_prefix(input: &str) -> Result<(String, usize)> {
    let mut chars = input.char_indices();
    let Some((_, '"')) = chars.next() else {
        bail!("expected double quote");
    };
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, idx + 1)),
            '\\' => {
                let (_, esc) = chars.next().context("unterminated escape sequence")?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'a' => out.push('\x07'),
                    'b' => out.push('\x08'),
                    't' | '\t' => out.push('\t'),
                    'n' => out.push('\n'),
                    'v' => out.push('\x0b'),
                    'f' => out.push('\x0c'),
                    'r' => out.push('\r'),
                    'e' => out.push('\x1b'),
                    ' ' => out.push(' '),
                    '0' => out.push('\0'),
                    '\n' | '\r' => {}
                    'x' => out.push(parse_hex_escape(&mut chars, 2)?),
                    'u' => out.push(parse_unicode_u_escape(&mut chars)?),
                    'U' => out.push(parse_hex_escape(&mut chars, 8)?),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    bail!("unterminated double-quoted string")
}

fn parse_unicode_u_escape(chars: &mut std::str::CharIndices<'_>) -> Result<char> {
    let code = parse_hex_u32(chars, 4)?;
    if (0xD800..=0xDBFF).contains(&code) {
        let mut probe = chars.clone();
        if matches!(probe.next(), Some((_, '\\')))
            && matches!(probe.next(), Some((_, 'u')))
            && let Ok(low) = parse_hex_u32(&mut probe, 4)
            && (0xDC00..=0xDFFF).contains(&low)
        {
            *chars = probe;
            let scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
            return char::from_u32(scalar).context("invalid UTF-16 surrogate pair");
        }
    }
    char::from_u32(code).context("invalid unicode scalar")
}

fn parse_hex_u32(chars: &mut std::str::CharIndices<'_>, digits: usize) -> Result<u32> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        let (_, ch) = chars.next().context("truncated unicode escape")?;
        hex.push(ch);
    }
    u32::from_str_radix(&hex, 16).context("invalid hex escape")
}

fn parse_hex_escape(
    chars: &mut std::str::CharIndices<'_>,
    digits: usize,
) -> Result<char> {
    let code = parse_hex_u32(chars, digits)?;
    char::from_u32(code).context("invalid unicode scalar")
}

struct FlowCursor<'a> {
    src: &'a str,
    pos: usize,
    line_no: usize,
    anchors: &'a mut HashMap<String, Value>,
    /// Set when parsing stopped because the input ended, i.e. more lines may complete it.
    incomplete: bool,
    depth: usize,
}

/// Nesting limit for flow collections. Profiles are untrusted input and the flow parser is
/// recursive, so unbounded nesting would overflow the stack instead of returning an error.
const MAX_FLOW_DEPTH: usize = 128;

impl<'a> FlowCursor<'a> {
    fn new(src: &'a str, line_no: usize, anchors: &'a mut HashMap<String, Value>) -> Self {
        Self {
            src,
            pos: 0,
            line_no,
            anchors,
            incomplete: false,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            let trimmed = self.rest().trim_start_matches([' ', '\t', '\r', '\n']);
            self.pos = self.src.len() - trimmed.len();
            if self.rest().starts_with('#') {
                if let Some(nl) = self.rest().find('\n') {
                    self.pos += nl + 1;
                    continue;
                }
                self.pos = self.src.len();
            }
            break;
        }
    }

    /// Parse the flow value at the start of the input, which may be followed by further
    /// lines that do not belong to it. Returns the value and the number of lines it spans.
    fn parse_flow_leading(&mut self) -> Result<(Value, usize)> {
        let val = self.parse_value()?;
        let line_rest = self.rest().split('\n').next().unwrap_or("");
        let tail = line_rest.trim_start_matches([' ', '\t', '\r']);
        ensure!(
            tail.is_empty() || tail.starts_with('#'),
            "line {}: unexpected trailing characters in flow collection",
            self.line_no
        );
        let used_lines = self.src[..self.pos].matches('\n').count() + 1;
        Ok((val, used_lines))
    }

    fn parse_value(&mut self) -> Result<Value> {
        ensure!(
            self.depth < MAX_FLOW_DEPTH,
            "line {}: flow collection nested deeper than {MAX_FLOW_DEPTH} levels",
            self.line_no
        );
        self.depth += 1;
        let result = self.parse_value_inner();
        self.depth -= 1;
        result
    }

    fn parse_value_inner(&mut self) -> Result<Value> {
        self.skip_ws_and_comments();
        let rest = self.rest();
        if rest.is_empty() {
            self.incomplete = true;
            bail!("line {}: unexpected EOF in flow value", self.line_no);
        }
        if let Some((anchor, _)) = split_anchor(rest) {
            let anchor = anchor.to_owned();
            let after_anchor_pos = rest.len() - rest[1 + anchor.len()..].trim_start().len();
            self.pos += after_anchor_pos;
            let val = self.parse_value()?;
            self.anchors.insert(anchor, val.clone());
            return Ok(val);
        }
        if let Some(after) = rest.strip_prefix('*') {
            let end = after
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | '}'))
                .unwrap_or(after.len());
            let name = &after[..end];
            self.pos += 1 + end;
            return self
                .anchors
                .get(name)
                .cloned()
                .with_context(|| format!("line {}: undefined YAML alias *{name}", self.line_no));
        }
        match rest.as_bytes()[0] {
            b'{' => self.parse_flow_map(),
            b'[' => self.parse_flow_seq(),
            b'"' => match parse_double_quoted_prefix(rest) {
                Ok((s, consumed)) => {
                    self.pos += consumed;
                    Ok(Value::String(s))
                }
                Err(err) => {
                    if err.to_string().contains("unterminated") {
                        self.incomplete = true;
                    }
                    Err(err)
                }
            },
            b'\'' => match parse_single_quoted_prefix(rest) {
                Ok((s, consumed)) => {
                    self.pos += consumed;
                    Ok(Value::String(s))
                }
                Err(err) => {
                    if err.to_string().contains("unterminated") {
                        self.incomplete = true;
                    }
                    Err(err)
                }
            },
            _ => {
                let end = rest
                    .find([',', ']', '}', '\n', '\r'])
                    .unwrap_or(rest.len());
                let raw = strip_yaml_comment(&rest[..end]).trim();
                self.pos += end;
                Ok(parse_plain_scalar(raw))
            }
        }
    }

    fn parse_flow_seq(&mut self) -> Result<Value> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '['", self.line_no);
            }
            if self.rest().starts_with(']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments();
            if self.rest().starts_with(',') {
                self.pos += 1;
            } else if self.rest().starts_with(']') {
                continue;
            } else if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '['", self.line_no);
            } else {
                bail!(
                    "line {}: expected ',' or ']' in flow sequence",
                    self.line_no
                );
            }
        }
    }

    fn parse_flow_map(&mut self) -> Result<Value> {
        self.pos += 1; // '{'
        let mut map = Map::new();
        let mut explicit_keys = HashSet::new();
        loop {
            self.skip_ws_and_comments();
            if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '{{'", self.line_no);
            }
            if self.rest().starts_with('}') {
                self.pos += 1;
                return Ok(Value::Object(map));
            }
            let key = self.parse_flow_key()?;
            self.skip_ws_and_comments();
            if !self.rest().starts_with(':') {
                if self.rest().is_empty() {
                    self.incomplete = true;
                }
                bail!("line {}: expected ':' after flow key {key:?}", self.line_no);
            }
            self.pos += 1; // ':'
            self.skip_ws_and_comments();
            let val = if self.rest().starts_with([',', '}']) {
                Value::Null
            } else {
                self.parse_value()?
            };
            if key == "<<" {
                apply_yaml_merge(&mut map, &explicit_keys, val, self.line_no)?;
            } else {
                ensure!(
                    explicit_keys.insert(key.clone()),
                    "line {}: duplicate YAML key {key:?}",
                    self.line_no
                );
                map.insert(key, val);
            }
            self.skip_ws_and_comments();
            if self.rest().starts_with(',') {
                self.pos += 1;
            } else if self.rest().starts_with('}') {
                continue;
            } else if self.rest().is_empty() {
                self.incomplete = true;
                bail!("line {}: unclosed '{{'", self.line_no);
            } else {
                bail!("line {}: expected ',' or '}}' in flow mapping", self.line_no);
            }
        }
    }

    fn parse_flow_key(&mut self) -> Result<String> {
        let rest = self.rest();
        if rest.starts_with('"') {
            let (s, consumed) = parse_double_quoted_prefix(rest)?;
            self.pos += consumed;
            return Ok(s);
        }
        if rest.starts_with('\'') {
            let (s, consumed) = parse_single_quoted_prefix(rest)?;
            self.pos += consumed;
            return Ok(s);
        }
        let end = rest
            .find([':', ',', '}', '\n', '\r'])
            .ok_or_else(|| {
                self.incomplete = true;
                anyhow::anyhow!("line {}: unterminated flow mapping key", self.line_no)
            })?;
        let key = rest[..end].trim().to_owned();
        self.pos += end;
        ensure!(!key.is_empty(), "line {}: empty flow key", self.line_no);
        Ok(key)
    }
}

fn to_yaml_string(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(value, 0, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn write_yaml_value(value: &Value, indent: usize, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_yaml_scalar_str(s, out),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            let pad = " ".repeat(indent);
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        out.push_str("- ");
                        write_yaml_map_inline_first(map, indent + 2, out);
                    }
                    Value::Array(inner) if !inner.is_empty() => {
                        out.push_str("-\n");
                        write_yaml_value(item, indent + 2, out);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml_value(item, indent + 2, out);
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let pad = " ".repeat(indent);
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(&pad);
                write_yaml_kv(k, v, indent + 2, out);
            }
        }
    }
}

fn write_yaml_map_inline_first(map: &Map<String, Value>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push('\n');
            out.push_str(&pad);
        }
        write_yaml_kv(k, v, indent + 2, out);
    }
}

fn write_yaml_kv(key: &str, value: &Value, child_indent: usize, out: &mut String) {
    write_yaml_key(key, out);
    let multiline = matches!(value, Value::Object(m) if !m.is_empty())
        || matches!(value, Value::Array(a) if !a.is_empty());
    if multiline {
        out.push_str(":\n");
    } else {
        out.push_str(": ");
    }
    write_yaml_value(value, child_indent, out);
}

fn is_yaml_special_literal(s: &str) -> bool {
    matches!(
        s,
        "null"
            | "Null"
            | "NULL"
            | "~"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
            | "---"
            | "..."
    ) || is_yaml_int(s)
        || is_yaml_float(s)
        || s.starts_with("0x")
        || s.starts_with("0X")
        || s.starts_with("0o")
        || s.starts_with("0O")
}

fn write_yaml_key(key: &str, out: &mut String) {
    let safe = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !is_yaml_special_literal(key);
    if safe {
        out.push_str(key);
    } else {
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| format!("{key:?}")));
    }
}

fn write_yaml_scalar_str(s: &str, out: &mut String) {
    let needs_quote = s.is_empty()
        || is_yaml_special_literal(s)
        || s.starts_with([
            '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"',
            '%', '@', '`', ' ', '\t',
        ])
        || s.ends_with([' ', '\t', ':'])
        || s.contains(": ")
        || s.contains(":\t")
        || s.contains(" #")
        || s.chars().any(|c| c.is_control());
    if needs_quote {
        out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}")));
    } else {
        out.push_str(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn capabilities_and_sync_stub_match_contract() {
        assert_eq!(
            handle_probe_or_sync(None, Some("1")),
            Some("calibox-bridge-v1 mihomod-bridge-v1: protect,profile-defaults,geox")
        );
        assert_eq!(
            handle_probe_or_sync(Some("/data/adb/mihomo/config.json"), None),
            Some("mihomod-selections-ok")
        );
        assert_eq!(
            handle_probe_or_sync(Some("/data/adb/mihomo/config.json"), Some("1")),
            Some("mihomod-selections-ok")
        );
        assert_eq!(handle_probe_or_sync(None, Some("0")), None);
        assert_eq!(handle_probe_or_sync(None, None), None);
    }

    #[test]
    fn stack_normalization_and_geox_validation() {
        assert_eq!(normalize_stack("gvisor", true).unwrap(), "smoltcp");
        assert_eq!(normalize_stack("smoltcp", true).unwrap(), "smoltcp");
        assert_eq!(normalize_stack("system", true).unwrap(), "system");
        assert_eq!(normalize_stack("mixed", false).unwrap(), "mixed");
        assert_eq!(normalize_stack("", true).unwrap(), "smoltcp");
        assert_eq!(normalize_stack("", false).unwrap(), "mixed");
        assert!(normalize_stack("bogus", true).is_err());

        let geox = parse_geox(r#"{"geoip":"https://example.com/GeoIP.dat","asn":""}"#).unwrap();
        assert_eq!(geox.len(), 1);
        assert_eq!(geox["geoip"], "https://example.com/GeoIP.dat");
        assert!(parse_geox(r#"{"unknown":"https://example.com/x"}"#).is_err());
        assert!(parse_geox(r#"{"geoip":"ftp://example.com/x"}"#).is_err());
    }

    #[test]
    fn native_calibox_yaml_adapts_vpn_and_root_modes() {
        let native = r#"
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17891' }
outbounds:
  - { name: exit, type: socks5, server: 127.0.0.1, port: 1080 }
route:
  - 'MATCH,exit'
"#;
        let vpn_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: normalize_stack("gvisor", true).unwrap(),
                dns_hijack: true,
                ipv6: true,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let vpn_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_yaml).unwrap();
        let tun = vpn_cfg.proxy.tun.as_ref().unwrap();
        assert_eq!(tun.inbound, "local");
        assert_eq!(tun.options.stack, calibox_tun::Stack::Smoltcp);
        assert_eq!(tun.options.file_descriptor, Some(3));
        assert_eq!(tun.options.mtu, 1500);
        assert_eq!(
            tun.options.addresses,
            vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
        );
        assert!(!tun.options.auto_route);
        assert!(vpn_cfg.dns.enable);
        assert!(vpn_cfg.dns.dns_hijack);

        // VPN mode respects explicit mixed/system stack selection.
        let vpn_mixed_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: normalize_stack("mixed", true).unwrap(),
                stack_explicit: true,
                dns_hijack: true,
                ipv6: true,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let vpn_mixed_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_mixed_yaml).unwrap();
        let mixed_tun = vpn_mixed_cfg.proxy.tun.as_ref().unwrap();
        assert_eq!(mixed_tun.options.stack, calibox_tun::Stack::Mixed);
        assert_eq!(mixed_tun.options.file_descriptor, Some(3));
        assert_eq!(
            mixed_tun.options.addresses,
            vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
        );
        assert!(mixed_tun.options.addresses().is_ok());

        let vpn_sys_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: normalize_stack("system", true).unwrap(),
                stack_explicit: true,
                dns_hijack: true,
                ipv6: true,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let vpn_sys_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_sys_yaml).unwrap();
        assert_eq!(
            vpn_sys_cfg.proxy.tun.as_ref().unwrap().options.stack,
            calibox_tun::Stack::System
        );

        // VPN mode preserves native profile stack when not explicitly overridden.
        let native_mixed = r#"
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17891' }
outbounds:
  - { name: exit, type: socks5, server: 127.0.0.1, port: 1080 }
proxy:
  tun:
    inbound: local
    stack: mixed
route:
  - 'MATCH,exit'
"#;
        let vpn_preserve_yaml = prepare_profile(
            native_mixed,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: normalize_stack("", true).unwrap(),
                stack_explicit: false,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let vpn_preserve_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_preserve_yaml).unwrap();
        assert_eq!(
            vpn_preserve_cfg.proxy.tun.as_ref().unwrap().options.stack,
            calibox_tun::Stack::Mixed
        );

        let vpn_override_yaml = prepare_profile(
            native_mixed,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: normalize_stack("smoltcp", true).unwrap(),
                stack_explicit: true,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let vpn_override_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_override_yaml).unwrap();
        assert_eq!(
            vpn_override_cfg.proxy.tun.as_ref().unwrap().options.stack,
            calibox_tun::Stack::Smoltcp
        );

        // VPN without TUN removes proxy.tun.
        let no_tun_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                tun: false,
                ipv6: false,
                ..Default::default()
            },
        )
        .unwrap();
        let no_tun_cfg = Config::parse(Path::new("cfg.yaml"), &no_tun_yaml).unwrap();
        assert!(no_tun_cfg.proxy.tun.is_none());
        assert!(!no_tun_cfg.dns.ipv6);

        // Root mode uses mixed + auto-route + routing-mark 2026.
        let root_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: true,
                stack: normalize_stack("gvisor", false).unwrap(),
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let root_cfg = Config::parse(Path::new("cfg.yaml"), &root_yaml).unwrap();
        let root_tun = root_cfg.proxy.tun.as_ref().unwrap();
        assert_eq!(root_tun.options.stack, calibox_tun::Stack::Mixed);
        assert!(root_tun.options.auto_route);
        assert_eq!(root_tun.options.routing_mark, 2026);
        assert_eq!(root_tun.options.file_descriptor, None);

        // Root mode explicit stack overrides default "mixed".
        let root_sys_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: true,
                stack: normalize_stack("system", false).unwrap(),
                stack_explicit: true,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let root_sys_cfg = Config::parse(Path::new("cfg.yaml"), &root_sys_yaml).unwrap();
        assert_eq!(
            root_sys_cfg.proxy.tun.as_ref().unwrap().options.stack,
            calibox_tun::Stack::System
        );

        // Root mode without TUN removes proxy.tun.
        let root_no_tun_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: true,
                tun: false,
                ..Default::default()
            },
        )
        .unwrap();
        let root_no_tun_cfg = Config::parse(Path::new("cfg.yaml"), &root_no_tun_yaml).unwrap();
        assert!(root_no_tun_cfg.proxy.tun.is_none());

        // GEOX URLs populate config.updates.{geoip,geosite}.url and require both keys.
        let geox = BTreeMap::from([
            ("geoip".to_owned(), "https://example.com/GeoIP.dat".to_owned()),
            ("geosite".to_owned(), "https://example.com/GeoSite.dat".to_owned()),
            ("mmdb".to_owned(), "https://example.com/Country.mmdb".to_owned()),
        ]);
        let geox_yaml = prepare_profile(
            native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                geox,
                ..Default::default()
            },
        )
        .unwrap();
        let geox_cfg = Config::parse(Path::new("cfg.yaml"), &geox_yaml).unwrap();
        assert_eq!(
            geox_cfg.config.updates.geoip.as_ref().map(|a| a.url.as_str()),
            Some("https://example.com/GeoIP.dat")
        );
        assert_eq!(
            geox_cfg.config.updates.geosite.as_ref().map(|a| a.url.as_str()),
            Some("https://example.com/GeoSite.dat")
        );

        let native_with_auto = r#"
config:
  updates:
    enable-auto: true
    interval: 12h
    geoip:
      url: 'https://old.example/geoip.dat'
      interval: 6h
    geosite:
      url: 'https://old.example/geosite.dat'
      interval: 6h
inbounds:
  - { name: mixed-in, type: mixed, listen: '127.0.0.1:17892' }
route:
  - 'MATCH,DIRECT'
"#;
        let preserved_yaml = prepare_profile(
            native_with_auto,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: true,
                geox: BTreeMap::from([
                    ("geoip".to_owned(), "https://mirror.example/GeoIP.dat".to_owned()),
                    ("geosite".to_owned(), "https://mirror.example/GeoSite.dat".to_owned()),
                ]),
                ..Default::default()
            },
        )
        .unwrap();
        let preserved_cfg = Config::parse(Path::new("cfg.yaml"), &preserved_yaml).unwrap();
        assert!(preserved_cfg.config.updates.enable_auto);
        assert_eq!(preserved_cfg.config.updates.interval.as_secs(), 12 * 3600);
        assert_eq!(
            preserved_cfg.config.updates.geo_schedule(),
            Some(std::time::Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            preserved_cfg.config.updates.geoip.as_ref().map(|a| a.url.as_str()),
            Some("https://mirror.example/GeoIP.dat")
        );

        let clash_auto_geo = r#"
geo-auto-update: true
geo-update-interval: 48
geox-url:
  geoip: https://clash.example/geoip.dat
  geosite: https://clash.example/geosite.dat
proxies: []
rules:
  - MATCH,DIRECT
"#;
        let clash_geo_yaml = prepare_profile(
            clash_auto_geo,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: true,
                ..Default::default()
            },
        )
        .unwrap();
        let clash_geo_cfg = Config::parse(Path::new("cfg.yaml"), &clash_geo_yaml).unwrap();
        assert!(clash_geo_cfg.config.updates.enable_auto);
        assert_eq!(
            clash_geo_cfg.config.updates.geo_schedule(),
            Some(std::time::Duration::from_secs(48 * 3600))
        );
        assert_eq!(
            clash_geo_cfg.config.updates.geoip.as_ref().map(|a| a.url.as_str()),
            Some("https://clash.example/geoip.dat")
        );

        let partial_geox = BTreeMap::from([
            ("geoip".to_owned(), "https://example.com/GeoIP.dat".to_owned()),
        ]);
        assert!(
            prepare_profile(
                native,
                Path::new("cfg.yaml"),
                &PrepareOptions {
                    vpn: true,
                    defaults: true,
                    geox: partial_geox,
                    ..Default::default()
                },
            )
            .is_err()
        );

        // Native profile with existing TUN & DNS hijack: opts.dns_hijack overrides existing value,
        // VPN preserves existing valid TUN inbound & VPN-safe TUN options, and Root !ipv6 strips IPv6 CIDRs.
        let full_native = r#"
inbounds:
  - { name: http-in, type: http, listen: '127.0.0.1:17890' }
  - { name: mixed-in, type: mixed, listen: '127.0.0.1:17892' }
outbounds:
  - { name: exit, type: socks5, server: 127.0.0.1, port: 1080 }
dns:
  enable: true
  mode: fake-ip
  enable-ipv6: true
  enable-dns-hijack: true
  ns: ['udp://223.5.5.5']
proxy:
  tun:
    inbound: mixed-in
    stack: mixed
    enable-auto-route: true
    enable-endpoint-independent-nat: true
    forward-icmp: proxy
    max-tcp-sessions: 4096
    max-udp-sessions: 1024
    routing-mark: 6354
    addresses:
      - '172.17.20.101/24'
      - 'fd7a:3c91:8b42:1:5e83:a1ff:fe2b:90c4/64'
    route-exclude-address:
      - '172.17.0.0/24'
      - 'fd7a:3c91:8b42:1::/64'
route:
  - 'MATCH,exit'
"#;
        for defaults in [false, true] {
            let vpn_full_yaml = prepare_profile(
                full_native,
                Path::new("cfg.yaml"),
                &PrepareOptions {
                    vpn: true,
                    defaults,
                    dns_hijack: false,
                    ipv6: true,
                    tun: true,
                    ..Default::default()
                },
            )
            .unwrap();
            let vpn_full_cfg = Config::parse(Path::new("cfg.yaml"), &vpn_full_yaml).unwrap();
            assert!(!vpn_full_cfg.dns.dns_hijack);
            let vpn_tun = vpn_full_cfg.proxy.tun.as_ref().unwrap();
            assert_eq!(vpn_tun.inbound, "mixed-in");
            assert!(vpn_tun.options.endpoint_independent_nat);
            assert_eq!(vpn_tun.options.forward_icmp, calibox_tun::ForwardIcmp::Proxy);
            assert_eq!(vpn_tun.options.max_tcp_sessions, 4096);
            assert_eq!(vpn_tun.options.max_udp_sessions, 1024);
        }

        let root_v4_yaml = prepare_profile(
            full_native,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: false,
                defaults: false,
                dns_hijack: false,
                ipv6: false,
                tun: true,
                ..Default::default()
            },
        )
        .unwrap();
        let root_v4_cfg = Config::parse(Path::new("cfg.yaml"), &root_v4_yaml).unwrap();
        assert!(!root_v4_cfg.dns.ipv6);
        assert!(!root_v4_cfg.dns.dns_hijack);
        let root_v4_tun = root_v4_cfg.proxy.tun.as_ref().unwrap();
        assert_eq!(root_v4_tun.inbound, "mixed-in");
        assert_eq!(root_v4_tun.options.addresses, vec!["172.17.20.101/24"]);
        assert_eq!(
            root_v4_tun.options.route_exclude_address,
            vec!["172.17.0.0/24"]
        );
    }

    #[test]
    fn select_db_sync_round_trip() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("root");
        let root_work_dir = root_dir.join("work-dir");
        let vpn_dir = dir.path().join("vpn");
        fs::create_dir_all(&root_dir).unwrap();
        fs::create_dir_all(&vpn_dir).unwrap();
        let root_cfg = root_dir.join("config.json");
        fs::write(&root_cfg, "{}").unwrap();
        // Legacy fallback when reading from `<root_dir>/select.db` before `work-dir` exists.
        let legacy_root_db = root_dir.join("select.db");
        let root_db = root_work_dir.join("select.db");
        let vpn_db = vpn_dir.join("select.db");
        fs::write(&legacy_root_db, b"select-db-payload").unwrap();

        let (orig_cache, orig_dir) = (
            std::env::var_os("CALIBOX_VPN_CACHE"),
            std::env::var_os("CALIBOX_SYNC_TO_VPN"),
        );
        // SAFETY: serialized test env mutation cleaned up before return.
        unsafe {
            std::env::set_var("CALIBOX_VPN_CACHE", &vpn_db);
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "1");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(fs::read(&vpn_db).unwrap(), b"select-db-payload");

        fs::write(&vpn_db, b"updated-in-vpn").unwrap();
        // SAFETY: serialized test env mutation cleaned up before return.
        unsafe {
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "0");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(fs::read(&root_db).unwrap(), b"updated-in-vpn");

        // Verify SQLite WAL transactions in src are checkpointed before merge and stale WAL sidecars cleaned.
        fs::remove_file(&legacy_root_db).unwrap();
        fs::remove_file(&root_db).unwrap();
        fs::remove_file(&vpn_db).unwrap();
        let store = crate::state::SelectStore::open(&root_work_dir).unwrap();
        store.set_group_selection("proxy", "hk-node").unwrap();
        // Hold `store` open in WAL mode while syncing to VPN.
        unsafe {
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "1");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        drop(store);
        let vpn_store = crate::state::SelectStore::open(&vpn_dir).unwrap();
        assert_eq!(
            vpn_store.load_group_selections().unwrap().get("proxy").map(String::as_str),
            Some("hk-node")
        );

        // SAFETY: restore prior env values.
        unsafe {
            match orig_cache {
                Some(v) => std::env::set_var("CALIBOX_VPN_CACHE", v),
                None => std::env::remove_var("CALIBOX_VPN_CACHE"),
            }
            match orig_dir {
                Some(v) => std::env::set_var("CALIBOX_SYNC_TO_VPN", v),
                None => std::env::remove_var("CALIBOX_SYNC_TO_VPN"),
            }
        }
    }

    #[test]
    fn sync_selections_preserves_vpn_choices_across_preinstall_and_failed_root_switches() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("calibox");
        let root_work_dir = root_dir.join("work-dir");
        let root_cfg = root_dir.join("config.json");
        let vpn_dir = dir.path().join("vpn").join("work-dir");
        fs::create_dir_all(&vpn_dir).unwrap();
        let vpn_db = vpn_dir.join("select.db");

        // 1. User selects nodes in non-Root VPN mode before `/data/adb/calibox` exists at all.
        let vpn_store = crate::state::SelectStore::open(&vpn_dir).unwrap();
        vpn_store.set_group_selection("Proxy", "JP-Tokyo-01").unwrap();
        vpn_store.set_group_selection("Streaming", "SG-02").unwrap();
        vpn_store.set_dialer_override("JP-Tokyo-01", Some("Relay-A")).unwrap();
        drop(vpn_store);

        let (orig_cache, orig_dir) = (
            std::env::var_os("CALIBOX_VPN_CACHE"),
            std::env::var_os("CALIBOX_SYNC_TO_VPN"),
        );

        // 2. Switch VPN -> Root BEFORE Deployer.install() creates `/data/adb/calibox` or `config.json`.
        // SAFETY: serialized via ENV_LOCK and restored before return.
        unsafe {
            std::env::set_var("CALIBOX_VPN_CACHE", &vpn_db);
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "0");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert!(root_work_dir.join("select.db").is_file());
        assert!(!root_dir.join("select.db").exists());
        let root_store = crate::state::SelectStore::open(&root_work_dir).unwrap();
        assert_eq!(
            root_store.load_group_selections().unwrap().get("Proxy").map(String::as_str),
            Some("JP-Tokyo-01")
        );
        drop(root_store);

        // 3. Simulate a broken/empty Root work-dir (0-row `select.db` created by a failed Root boot)
        //    and switch back Root -> Non-Root VPN (`to_vpn = true`). Existing VPN selections MUST survive!
        fs::remove_file(root_work_dir.join("select.db")).unwrap();
        remove_wal_sidecars(&root_work_dir.join("select.db"));
        let empty_root_store = crate::state::SelectStore::open(&root_work_dir).unwrap();
        assert!(empty_root_store.load_group_selections().unwrap().is_empty());
        drop(empty_root_store);

        // SAFETY: serialized via ENV_LOCK.
        unsafe {
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "1");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        let survived_vpn = crate::state::SelectStore::open(&vpn_dir).unwrap();
        let groups = survived_vpn.load_group_selections().unwrap();
        assert_eq!(groups.get("Proxy").map(String::as_str), Some("JP-Tokyo-01"));
        assert_eq!(groups.get("Streaming").map(String::as_str), Some("SG-02"));
        assert_eq!(
            survived_vpn.load_dialer_overrides().unwrap().get("JP-Tokyo-01").map(String::as_str),
            Some("Relay-A")
        );
        drop(survived_vpn);

        // 4. Now update `"Proxy"` in Root mode with a newer timestamp and verify Root -> VPN merges it
        //    while keeping `"Streaming"` and recovering any legacy `<root_dir>/select.db` row!
        let legacy_conn = rusqlite::Connection::open(root_dir.join("select.db")).unwrap();
        legacy_conn
            .execute_batch(
                "CREATE TABLE group_selections (
                    group_name TEXT PRIMARY KEY,
                    member_name TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT INTO group_selections VALUES ('LegacyGroup', 'US-01', 100);",
            )
            .unwrap();
        drop(legacy_conn);

        let root_conn = rusqlite::Connection::open(root_work_dir.join("select.db")).unwrap();
        root_conn
            .execute(
                "INSERT OR REPLACE INTO group_selections (group_name, member_name, updated_at)
                 VALUES ('Proxy', 'HK-03', ?1)",
                rusqlite::params![i64::MAX / 2],
            )
            .unwrap();
        drop(root_conn);

        sync_selections_from_env(&root_cfg).unwrap();
        let merged_vpn = crate::state::SelectStore::open(&vpn_dir).unwrap();
        let merged_groups = merged_vpn.load_group_selections().unwrap();
        assert_eq!(merged_groups.get("Proxy").map(String::as_str), Some("HK-03"));
        assert_eq!(merged_groups.get("Streaming").map(String::as_str), Some("SG-02"));
        assert_eq!(merged_groups.get("LegacyGroup").map(String::as_str), Some("US-01"));
        drop(merged_vpn);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(selinux_label_has_mcs(
                b"u:object_r:app_data_file:s0:c191,c256,c512,c768\0"
            ));
            assert!(!selinux_label_has_mcs(b"u:object_r:app_data_file:s0\0"));
        }

        // SAFETY: restore prior env values.
        unsafe {
            match orig_cache {
                Some(v) => std::env::set_var("CALIBOX_VPN_CACHE", v),
                None => std::env::remove_var("CALIBOX_VPN_CACHE"),
            }
            match orig_dir {
                Some(v) => std::env::set_var("CALIBOX_SYNC_TO_VPN", v),
                None => std::env::remove_var("CALIBOX_SYNC_TO_VPN"),
            }
        }
    }

    #[test]
    fn sync_selections_resolves_workdir_from_config_json() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("mihomo");
        let work_dir = root_dir.join("work-dir");
        let vpn_dir = dir.path().join("vpn");
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&vpn_dir).unwrap();

        let root_cfg = root_dir.join("config.json");
        fs::write(
            &root_cfg,
            json!({ "workdir": work_dir.to_str().unwrap() }).to_string(),
        )
        .unwrap();
        let parent_decoy_db = root_dir.join("select.db");
        fs::write(&parent_decoy_db, b"stale-parent-db").unwrap();
        let root_work_db = work_dir.join("select.db");
        fs::write(&root_work_db, b"from-root-workdir").unwrap();
        let vpn_db = vpn_dir.join("select.db");

        let (orig_cache, orig_dir) = (
            std::env::var_os("CALIBOX_VPN_CACHE"),
            std::env::var_os("CALIBOX_SYNC_TO_VPN"),
        );

        // Direction 1: to_vpn = true reads from config.json's workdir/select.db.
        // SAFETY: serialized via ENV_LOCK and restored before return.
        unsafe {
            std::env::set_var("CALIBOX_VPN_CACHE", &vpn_db);
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "1");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(fs::read(&vpn_db).unwrap(), b"from-root-workdir");

        // Direction 2: to_vpn = false writes back into config.json's workdir/select.db.
        fs::write(&vpn_db, b"from-vpn-to-workdir").unwrap();
        // SAFETY: serialized via ENV_LOCK and restored before return.
        unsafe {
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "0");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(fs::read(&root_work_db).unwrap(), b"from-vpn-to-workdir");
        assert_eq!(fs::read(&parent_decoy_db).unwrap(), b"stale-parent-db");

        // Relative workdir in config.json resolves against root_dir in both directions.
        let rel_work_dir = root_dir.join("rel-work");
        fs::write(&root_cfg, r#"{"workdir":"rel-work"}"#).unwrap();
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(
            fs::read(rel_work_dir.join("select.db")).unwrap(),
            b"from-vpn-to-workdir"
        );
        fs::write(rel_work_dir.join("select.db"), b"from-rel-work").unwrap();
        // SAFETY: serialized via ENV_LOCK and restored before return.
        unsafe {
            std::env::set_var("CALIBOX_SYNC_TO_VPN", "1");
        }
        sync_selections_from_env(&root_cfg).unwrap();
        assert_eq!(fs::read(&vpn_db).unwrap(), b"from-rel-work");

        // SAFETY: restore prior env values.
        unsafe {
            match orig_cache {
                Some(v) => std::env::set_var("CALIBOX_VPN_CACHE", v),
                None => std::env::remove_var("CALIBOX_VPN_CACHE"),
            }
            match orig_dir {
                Some(v) => std::env::set_var("CALIBOX_SYNC_TO_VPN", v),
                None => std::env::remove_var("CALIBOX_SYNC_TO_VPN"),
            }
        }
    }

    #[test]
    fn clash_subscription_converts_proxies_groups_rules_api_dns_and_passes_config_parse() {
        let clash = r#"
mixed-port: 7890
external-controller: ':9090'
secret: test-secret
mode: rule
common-ss: &ss_base
  type: ss
  cipher: aes-256-gcm
  password: test-password
proxies:
  - { name: on, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: p }
  - { name: vl-reality, type: vless, server: example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111, flow: xtls-rprx-vision, servername: example.com, client-fingerprint: chrome, reality-opts: { public-key: EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8, short-id: '0123', ech-splice-secret: c2VjcmV0LXZhbHVlLTEyMzQ1Njc4OTAxMjM0NTY3ODk= } }
  - { name: vl-ws, type: vless, server: ws.example.com, port: 443, uuid: 22222222-2222-2222-2222-222222222222, tls: true, servername: ws.example.com, network: ws, ws-opts: { path: /ws, headers: { Host: ws.example.com } } }
  - { name: hy2-node, type: hysteria2, server: hy.example.com, port: 443, password: test-hy2-password, sni: hy.example.com, obfs: salamander, obfs-password: test-obfs-password }
  - { <<: *ss_base, name: ss-aead, server: ss.example.com, port: 8388 }
  - { name: ss-2022, type: ss, server: ss2.example.com, port: 8389, cipher: 2022-blake3-aes-128-gcm, password: YWJjZGVmZ2hpamtsbW5vcA== }
  - { name: http-tls, type: http, server: http.example.com, port: 8443, tls: true, sni: http.example.com }
  - { name: legacy-vmess, type: vmess, server: vm.example.com, port: 443, uuid: 33333333-3333-3333-3333-333333333333 }
  - { name: only-vmess-target, type: trojan, server: tr.example.com, port: 443, password: pw }
proxy-groups:
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: [vl-reality, legacy-vmess, DeadGroup]
  - name: DeadGroup
    type: fallback
    proxies: [legacy-vmess, only-vmess-target]
  - name: Proxy
    type: select
    proxies: [Auto, vl-ws, hy2-node, ss-aead, ss-2022, on, http-tls, DeadGroup]
dns:
  enable: on
  enhanced-mode: redir-host
  listen: 0.0.0.0:53
  default-nameserver: [1.1.1.1, dns.google]
  nameserver: ['https://1.1.1.1/dns-query#Proxy', 'dhcp://system']
rules:
  - 'DOMAIN-SUFFIX,google.com,Proxy'
  - 'DOMAIN,dead.example,DeadGroup'
  - 'IP-ASN,13335,DIRECT'
  - 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve'
  - 'MATCH,Proxy'
"#;
        let override_yaml = r#"
prepend-rules:
  - 'DOMAIN,override.example,DIRECT'
append-rules:
  - 'DOMAIN,after.example,REJECT'
"#;
        let prepared = prepare_profile(
            clash,
            Path::new("runtime.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: "smoltcp".to_owned(),
                dns_hijack: true,
                ipv6: true,
                tun: true,
                override_yaml: Some(override_yaml.to_owned()),
                ..Default::default()
            },
        )
        .unwrap();

        let cfg = Config::parse(Path::new("runtime.yaml"), &prepared).unwrap();
        assert!(cfg.api.enable);
        assert_eq!(cfg.api.listen, "0.0.0.0:9090".parse().unwrap());
        assert_eq!(cfg.api.secret.as_deref(), Some("test-secret"));
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.inbounds[0].node.kind, "mixed");
        assert_eq!(cfg.inbounds[0].listen, "127.0.0.1:7890".parse().unwrap());

        // Unsupported vmess & trojan were skipped; 7 valid nodes remain.
        let names: Vec<&str> = cfg.outbounds.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "on",
                "vl-reality",
                "vl-ws",
                "hy2-node",
                "ss-aead",
                "ss-2022",
                "http-tls"
            ]
        );
        let vl_reality = cfg.outbounds.iter().find(|n| n.name == "vl-reality").unwrap();
        let vl_tr = vl_reality.option("transport").unwrap();
        assert_eq!(
            vl_tr["config"]["public-key"],
            json!("EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8")
        );
        assert_eq!(vl_tr["config"]["short-id"], json!("0123"));
        assert_eq!(vl_tr["config"]["flow"], json!("xtls-rprx-vision"));
        assert!(vl_reality.option("public-key").is_none());
        assert!(vl_reality.option("flow").is_none());
        let vl_ws = cfg.outbounds.iter().find(|n| n.name == "vl-ws").unwrap();
        assert_eq!(vl_ws.option("transport").unwrap()["type"], json!("wss"));
        let hy2_node = cfg.outbounds.iter().find(|n| n.name == "hy2-node").unwrap();
        let hy2_sec = hy2_node.option("security").unwrap();
        assert_eq!(hy2_sec["type"], json!("obfs"));
        assert_eq!(hy2_sec["config"]["type"], json!("salamander"));
        assert_eq!(hy2_sec["config"]["password"], json!("test-obfs-password"));
        assert!(hy2_node.option("obfs").is_none());
        assert_eq!(
            cfg.outbounds
                .iter()
                .find(|n| n.name == "ss-2022")
                .unwrap()
                .kind,
            "ss2022"
        );
        assert_eq!(
            cfg.outbounds
                .iter()
                .find(|n| n.name == "http-tls")
                .unwrap()
                .kind,
            "https"
        );

        // DeadGroup was pruned and Auto/Proxy only contain live members.
        let group_names: Vec<&str> = cfg.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(group_names, ["Auto", "Proxy"]);
        assert_eq!(cfg.groups[0].proxies, vec!["vl-reality"]);
        assert!(!cfg.groups[1].proxies.contains(&"DeadGroup".to_owned()));

        // DNS normalized to fake-ip, non-privileged port, #fragment stripped, domain filtered from base-ns.
        assert!(cfg.dns.enable);
        assert_eq!(cfg.dns.mode, "fake-ip");
        assert_eq!(cfg.dns.listen.port(), 1053);
        assert_eq!(cfg.dns.base_ns, vec!["1.1.1.1"]);
        assert_eq!(
            cfg.dns.ns,
            vec!["https://1.1.1.1/dns-query", "system"]
        );

        // Pruned rules & unsupported rule types dropped; override prepend/append applied.
        assert_eq!(cfg.route.first().map(String::as_str), Some("DOMAIN,override.example,DIRECT"));
        assert!(cfg.route.contains(&"DST-IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_owned()));
        assert!(!cfg.route.iter().any(|r| r.contains("DeadGroup") || r.contains("IP-ASN")));
        assert_eq!(cfg.route.last().map(String::as_str), Some("DOMAIN,after.example,REJECT"));
    }

    #[test]
    fn clash_generator_edge_cases_and_yaml_surrogates_roundtrip() {
        let clash = r#"
proxies:
  - &p1
    name: "\uD83C\uDDED\uD83C\uDDF0 HK:"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: "pw:"
    up: 100
    down: "500M"
    hop-interval: 30
    fingerprint: "not-a-sha256"
    skip-cert-verify: true
    ca: "/tmp/ignored.pem"
  - { name: tls-plain, type: vless, server: tls.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, flow: none, servername: tls.example.com }
  - { name: tls-vision, type: vless, server: tls.example.com, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, flow: xtls-rprx-vision, servername: tls.example.com }
proxy-groups:
  - name: Proxy
    type: select
    proxies: ["*missing", "\uD83C\uDDED\uD83C\uDDF0 HK:", tls-plain, tls-vision]
  - { name: FlowAnchor, type: select, proxies: [&a tls-plain, *a] }
dns:
  enable: true
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - "DOMAIN-SUFFIX,lan,real-ip"
    - "DOMAIN-WILDCARD,time.*.com,real-ip"
    - "GEOSITE,gfw,fake-ip"
    - "MATCH,fake-ip"
    - "+.local"
  default-nameserver:
    - "udp://223.5.5.5"
    - "tls://dns.alidns.com"
  nameserver:
    - "https://223.5.5.5/dns-query"
script-note: |-
  # keep literal hash line
  ...
  ---
rules:
  - "DOMAIN-SUFFIX,localhost,DIRECT,no-resolve"
  - "DOMAIN,pass.example,PASS"
  - "RULE-SET,missing_set,DIRECT"
  - "MATCH,Proxy"
"#;
        let prepared = prepare_profile(
            clash,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                stack: "smoltcp".to_owned(),
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = Config::parse(Path::new("cfg.yaml"), &prepared).unwrap();
        let hk = cfg.outbounds.iter().find(|n| n.name == "🇭🇰 HK:").unwrap();
        let hk_quic = hk.option("quic").unwrap().as_object().unwrap();
        assert_eq!(hk_quic.get("congestion").and_then(Value::as_str), Some("brutal"));
        let hk_brutal = hk_quic.get("brutal").and_then(Value::as_object).unwrap();
        assert!(hk_brutal.get("up").and_then(Value::as_str).is_some());
        assert!(hk_brutal.get("down").and_then(Value::as_str).is_some());
        assert!(!hk_quic.contains_key("brutal-up") && !hk_quic.contains_key("brutal-down"));
        assert_eq!(cfg.dns.base_ns, vec!["udp://223.5.5.5"]);
        assert_eq!(
            cfg.dns.fake_ip_filter,
            vec!["+.lan", "time.*.com", "+.local"]
        );
        assert!(cfg.route.contains(&"DOMAIN-SUFFIX,localhost,DIRECT".to_owned()));
        assert!(!cfg.route.iter().any(|r| r.contains("PASS") || r.contains("RULE-SET")));
        let tls_p = cfg.outbounds.iter().find(|n| n.name == "tls-plain").unwrap();
        assert!(tls_p.option("flow").is_none());
        assert!(!cfg.outbounds.iter().any(|n| n.name == "tls-vision"));
    }

    #[test]
    fn clash_dns_direct_nameserver_respect_rules_lua_and_process_mode() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        fs::write(
            work_dir.join("valid.lua"),
            "return function(ctx) return false end\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("outside.lua"),
            "return function(ctx) return true end\n",
        )
        .unwrap();

        let clash = r#"
find-process-mode: off
log-level: warning
proxies:
  - { name: s1, type: socks5, server: 127.0.0.1, port: 1080 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [s1] }
dns:
  enable: true
  respect-rules: true
  nameserver:
    - "https://1.1.1.1/dns-query"
  direct-nameserver:
    - "https://223.5.5.5/dns-query"
rules:
  - "AND,((DOMAIN,example.com),(DST-PORT,443)),DIRECT,src,no-resolve"
  - "LUA,missing.lua,DIRECT"
  - "LUA,../outside.lua,DIRECT"
  - "LUA,valid.lua,uid,DIRECT"
  - "MATCH,Proxy"
"#;
        let prepared = prepare_profile(
            clash,
            Path::new("cfg.yaml"),
            &PrepareOptions {
                vpn: true,
                defaults: true,
                work_dir: Some(work_dir),
                ..Default::default()
            },
        )
        .unwrap();
        let parsed_doc = parse_yaml_document(&prepared).unwrap();
        assert_eq!(parsed_doc["config"]["find-process-mode"], json!("off"));
        assert_eq!(parsed_doc["config"]["log-level"], json!("warning"));

        let cfg = Config::parse(Path::new("cfg.yaml"), &prepared).unwrap();
        assert_eq!(
            cfg.config.find_process_mode,
            Some(calibox_config::ProcessMode::Off)
        );
        assert_eq!(cfg.dns.ns, vec!["https://223.5.5.5/dns-query"]);
        assert!(cfg.dns.proxy_ns.is_empty());
        assert!(
            cfg.route.contains(
                &"AND,((DOMAIN,example.com),(DST-PORT,443)),DIRECT,no-resolve".to_owned()
            )
        );
        assert!(cfg.route.contains(&"LUA,valid.lua,uid,DIRECT".to_owned()));
        assert!(
            !cfg.route
                .iter()
                .any(|r| r.contains("missing.lua") || r.contains("outside.lua"))
        );
    }

    #[test]
    fn duplicate_yaml_keys_and_multi_doc_are_rejected() {
        let opts = PrepareOptions::default();
        for bad in [
            "",
            "[]",
            "x: 1\nx: 2\n",
            "inbounds: []\n---\ninbounds: []\n",
        ] {
            assert!(prepare_profile(bad, Path::new("cfg.yaml"), &opts).is_err());
        }
    }

    #[test]
    fn converts_clash_rule_names() {
        let targets = HashSet::from(["DIRECT".to_owned()]);
        for (clash, own) in [
            ("GEOIP,CN,DIRECT", "DST-GEOIP,CN,DIRECT"),
            ("IP-CIDR6,fd00::/8,DIRECT,no-resolve", "DST-IP-CIDR6,fd00::/8,DIRECT,no-resolve"),
            ("IP-CIDR,10.0.0.0/8,DIRECT,src", "SRC-IP-CIDR,10.0.0.0/8,DIRECT"),
            ("SRC-GEOIP,CN,DIRECT", "SRC-GEOIP,CN,DIRECT"),
            (
                "AND,((IP-CIDR,10.0.0.0/8,src),(NOT,((GEOIP,CN,no-resolve))),(NETWORK,TCP)),DIRECT",
                "AND,((SRC-IP-CIDR,10.0.0.0/8),(NOT,((DST-GEOIP,CN,no-resolve))),(NETWORK,TCP)),DIRECT",
            ),
        ] {
            assert_eq!(convert_one_rule(clash, &targets, None).as_deref(), Some(own));
        }
    }

    #[test]
    fn prepare_file_writes_atomically_with_0600_and_preserves_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("profile.yaml");
        let output = dir.path().join("runtime.yaml");
        fs::write(
            &input,
            "proxies:\n  - { name: s1, type: socks5, server: 127.0.0.1, port: 1080 }\n",
        )
        .unwrap();

        let ok_opts = PrepareOptions {
            vpn: true,
            defaults: true,
            stack: "smoltcp".to_owned(),
            ..Default::default()
        };
        prepare_file(&input, &output, &ok_opts).unwrap();
        let saved = fs::read_to_string(&output).unwrap();
        let mode = fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let bad_opts = PrepareOptions {
            vpn: true,
            defaults: false,
            ..Default::default()
        };
        assert!(prepare_file(&input, &output, &bad_opts).is_err());
        assert_eq!(fs::read_to_string(&output).unwrap(), saved);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn abstract_socket_scm_rights_round_trip() {
        use std::io;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        fn bind_abstract_listener(name: &str) -> OwnedFd {
            let bytes = name.as_bytes();
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            addr.sun_path[0] = 0;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    addr.sun_path.as_mut_ptr().add(1).cast::<u8>(),
                    bytes.len(),
                );
            }
            let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + bytes.len();
            let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            assert!(raw >= 0);
            let listener = unsafe { OwnedFd::from_raw_fd(raw) };
            let rc = unsafe {
                libc::bind(
                    listener.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    len as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0, "bind failed: {}", std::io::Error::last_os_error());
            assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 4) }, 0);
            listener
        }

        fn serve_once(listener_fd: i32, reply_byte: u8) -> (u8, i32) {
            let client_raw =
                unsafe { libc::accept(listener_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            assert!(client_raw >= 0);
            let client = unsafe { OwnedFd::from_raw_fd(client_raw) };

            let mut buf = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: 1,
            };
            #[repr(C)]
            struct CmsgBuf {
                _align: [libc::cmsghdr; 0],
                buf: [u8; 64],
            }
            let mut cmsg_buf = CmsgBuf {
                _align: [],
                buf: [0u8; 64],
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_buf.buf.len() as _;
            let n = unsafe { libc::recvmsg(client.as_raw_fd(), &raw mut msg, 0) };
            assert_eq!(n, 1);

            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
            assert!(!cmsg.is_null());
            let mut received_fd: i32 = -1;
            unsafe {
                assert_eq!((*cmsg).cmsg_level, libc::SOL_SOCKET);
                assert_eq!((*cmsg).cmsg_type, libc::SCM_RIGHTS);
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut received_fd).cast::<u8>(),
                    size_of::<i32>(),
                );
            }
            assert!(received_fd >= 0);
            assert!(unsafe { libc::fcntl(received_fd, libc::F_GETFD) } >= 0);
            let _ = unsafe { OwnedFd::from_raw_fd(received_fd) };

            let sent = unsafe {
                libc::send(
                    client.as_raw_fd(),
                    (&raw const reply_byte).cast(),
                    1,
                    0,
                )
            };
            assert_eq!(sent, 1);
            (buf[0], received_fd)
        }

        let sock_name = format!("calibox-test-protect-{}", std::process::id());
        let listener = bind_abstract_listener(&sock_name);
        let listener_fd = listener.as_raw_fd();

        let dummy_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dummy_fd = dummy_sock.as_raw_fd();

        // 1. Ack == 1 succeeds.
        let handle = std::thread::spawn(move || serve_once(listener_fd, 1));
        protect::protect_fd(&sock_name, dummy_fd).unwrap();
        let (req, dup_fd) = handle.join().unwrap();
        assert_eq!(req, 1);
        assert_ne!(dup_fd, dummy_fd);

        // 2. Ack == 0 returns PermissionDenied.
        let handle = std::thread::spawn(move || {
            let _ = serve_once(listener_fd, 0);
        });
        let err = protect::protect_fd(&sock_name, dummy_fd).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        handle.join().unwrap();

        // 3. Host VPN TUN control opcodes (2 = disable VPN, 3 = enable VPN; ack 1/2/0).
        fn serve_tun_ctrl(listener_fd: i32, reply_byte: u8) -> u8 {
            let client_raw =
                unsafe { libc::accept(listener_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            assert!(client_raw >= 0);
            let client = unsafe { OwnedFd::from_raw_fd(client_raw) };
            let mut op = [0u8; 1];
            let n = unsafe { libc::recv(client.as_raw_fd(), op.as_mut_ptr().cast(), 1, 0) };
            assert_eq!(n, 1);
            let sent = unsafe {
                libc::send(client.as_raw_fd(), (&raw const reply_byte).cast(), 1, 0)
            };
            assert_eq!(sent, 1);
            op[0]
        }

        let h_off = std::thread::spawn(move || serve_tun_ctrl(listener_fd, 1));
        assert!(protect::request_tun_control(&sock_name, false).is_ok());
        assert_eq!(h_off.join().unwrap(), 2);

        let h_on = std::thread::spawn(move || serve_tun_ctrl(listener_fd, 1));
        assert!(protect::request_tun_control(&sock_name, true).is_ok());
        assert_eq!(h_on.join().unwrap(), 3);

        let h_denied = std::thread::spawn(move || serve_tun_ctrl(listener_fd, 2));
        assert!(matches!(
            protect::request_tun_control(&sock_name, true),
            Err(calibox_webapi::ControlError::Invalid)
        ));
        assert_eq!(h_denied.join().unwrap(), 3);

        let h_err = std::thread::spawn(move || serve_tun_ctrl(listener_fd, 0));
        assert!(matches!(
            protect::request_tun_control(&sock_name, false),
            Err(calibox_webapi::ControlError::Internal)
        ));
        assert_eq!(h_err.join().unwrap(), 2);
    }

    #[test]
    fn resolve_prepare_workdir_prefers_explicit_and_finds_work_dir() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        let vpn = files.join("vpn");
        let vpn_work_dir = vpn.join("work-dir");
        fs::create_dir_all(&vpn_work_dir).unwrap();

        let vpn_output = vpn.join("config.test.yaml");
        let files_output = files.join("clash_profile.yaml.runtime.yaml");
        let explicit = dir.path().join("custom-work-dir");

        assert_eq!(
            resolve_prepare_workdir(Some(explicit.to_str().unwrap()), &vpn_output),
            Some(explicit)
        );
        assert_eq!(
            resolve_prepare_workdir(None, &vpn_output),
            Some(vpn_work_dir.clone())
        );
        assert_eq!(
            resolve_prepare_workdir(None, &files_output),
            Some(vpn_work_dir)
        );

        let isolated = dir.path().join("isolated/out.yaml");
        assert_eq!(
            resolve_prepare_workdir(None, &isolated),
            Some(dir.path().join("isolated"))
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn owner_socket_resolves_ipv4_ipv6_reuses_connection_and_recovers_on_eof() {
        use std::{
            io::{Read, Write},
            net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
            os::fd::{AsRawFd, FromRawFd, OwnedFd},
            os::unix::net::UnixStream,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use crate::platform::Platform;

        fn bind_abstract(name: &str) -> OwnedFd {
            let (addr, len) = unix_abstract::sockaddr(name).unwrap();
            let raw = unsafe {
                libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0)
            };
            assert!(raw >= 0);
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&raw const addr).cast::<libc::sockaddr>(),
                    len,
                )
            };
            assert_eq!(rc, 0, "bind failed: {}", std::io::Error::last_os_error());
            assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 8) }, 0);
            fd
        }

        fn accept_stream(listener_fd: i32) -> UnixStream {
            let client = unsafe {
                libc::accept(listener_fd, std::ptr::null_mut(), std::ptr::null_mut())
            };
            assert!(client >= 0);
            unsafe { UnixStream::from_raw_fd(client) }
        }

        fn read_op_frame(stream: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
            let mut op = [0u8; 1];
            if stream.read_exact(&mut op).is_err() {
                return None;
            }
            match op[0] {
                1 => {
                    let mut head = [0u8; 2];
                    stream.read_exact(&mut head).unwrap();
                    let mut payload = head.to_vec();
                    for _ in 0..2 {
                        let mut fam = [0u8; 1];
                        stream.read_exact(&mut fam).unwrap();
                        payload.push(fam[0]);
                        let addr_len = if fam[0] == 4 { 4 } else { 16 };
                        let mut rest = vec![0u8; addr_len + 2];
                        stream.read_exact(&mut rest).unwrap();
                        payload.extend_from_slice(&rest);
                    }
                    Some((1, payload))
                }
                2 => {
                    let mut uid = [0u8; 4];
                    stream.read_exact(&mut uid).unwrap();
                    Some((2, uid.to_vec()))
                }
                other => panic!("unexpected op {other}"),
            }
        }

        fn write_owner_ok(stream: &mut UnixStream, uid: u32, name: Option<&str>) {
            let name_bytes = name.unwrap_or("").as_bytes();
            let mut reply = Vec::with_capacity(7 + name_bytes.len());
            reply.push(1);
            reply.extend_from_slice(&uid.to_be_bytes());
            reply.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
            reply.extend_from_slice(name_bytes);
            stream.write_all(&reply).unwrap();
        }

        let sock_name = format!("calibox-test-owner-{}", std::process::id());
        let listener = bind_abstract(&sock_name);
        let listener_fd = listener.as_raw_fd();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();

        // Real local TCP socket to verify fallback to calibox_linux::socket_owner when op=1 misses.
        let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local_conn = std::net::TcpStream::connect(local_listener.local_addr().unwrap()).unwrap();
        let fallback_src = local_conn.local_addr().unwrap();
        let fallback_dst = local_listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            // Connection 1: handle two sequential requests (connection reuse!) then drop to simulate EOF.
            let mut s1 = accept_stream(listener_fd);
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let (op, body) = read_op_frame(&mut s1).unwrap();
            assert_eq!(op, 1);
            // IPv4-mapped IPv6 must be canonicalized to fam=4.
            assert_eq!(body[1], 6); // tcp
            assert_eq!(body[2], 4); // src_fam == 4
            assert_eq!(&body[3..7], &[172, 19, 0, 1]);
            write_owner_ok(&mut s1, 10475, Some("tw.nekomimi.nekogram"));

            let (op, body) = read_op_frame(&mut s1).unwrap();
            assert_eq!(op, 1);
            assert_eq!(body[1], 17); // udp
            assert_eq!(body[2], 6); // src_fam == 6
            write_owner_ok(&mut s1, 1000, Some("android.uid.system"));
            drop(s1);

            // Connection 2: client hits EOF on pooled s1, redials, receives two op=2 requests then closes.
            let mut s2 = accept_stream(listener_fd);
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let (op, uid_bytes) = read_op_frame(&mut s2).unwrap();
            assert_eq!(op, 2);
            assert_eq!(u32::from_be_bytes(uid_bytes.try_into().unwrap()), 10475);
            write_owner_ok(&mut s2, 10475, Some("tw.nekomimi.nekogram"));

            let (op, _) = read_op_frame(&mut s2).unwrap();
            assert_eq!(op, 2);
            s2.write_all(&[0]).unwrap();
            assert!(read_op_frame(&mut s2).is_none());

            // Connection 3: AndroidBridgePlatform dials fresh, op=1 returns 0 (miss),
            // triggering fallback to calibox_linux::socket_owner.
            let mut s3 = accept_stream(listener_fd);
            let (op, _) = read_op_frame(&mut s3).unwrap();
            assert_eq!(op, 1);
            s3.write_all(&[0]).unwrap();
        });

        let client = owner::OwnerClient::new(sock_name.clone());
        let mapped_v4 = SocketAddr::new(Ipv4Addr::new(172, 19, 0, 1).to_ipv6_mapped().into(), 51234);
        let dst_v4 = SocketAddr::from((Ipv4Addr::new(91, 108, 56, 106), 443));
        let owner1 = client
            .resolve_connection("tcp", mapped_v4, Some(dst_v4), true)
            .unwrap();
        assert_eq!(owner1.uid, 10475);
        assert_eq!(owner1.name.as_deref(), Some("tw.nekomimi.nekogram"));

        let src_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 40001));
        let dst_v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1), 443));
        let owner2 = client
            .resolve_connection("udp", src_v6, Some(dst_v6), false)
            .unwrap();
        assert_eq!(owner2.uid, 1000);
        // Same connection was reused across the first two requests!
        assert_eq!(accepts.load(Ordering::Relaxed), 1);

        // Pooled s1 is now closed by server; op=2 triggers EOF retry and redials cleanly.
        assert_eq!(
            client.resolve_package(10475).as_deref(),
            Some("tw.nekomimi.nekogram")
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        assert_eq!(client.resolve_package(99999), None);
        drop(client);

        // Platform fallback: op=1 returns 0 (miss), falls back to local /proc socket_owner.
        let platform = owner::AndroidBridgePlatform::new(sock_name);
        let fallback_owner = platform
            .owner(fallback_src, Some(fallback_dst), "tcp", true)
            .unwrap();
        assert!(fallback_owner.path.is_some());
        assert!(fallback_owner.name.is_some());

        server.join().unwrap();
        drop(local_conn);
    }

    #[test]
    fn sync_stat_db_accumulates_deltas_and_propagates_resets() -> Result<()> {
        use crate::state::{PersistedBucketRow, PersistedStatsSnapshot, StatStore};

        let root_dir = tempfile::tempdir()?;
        let vpn_dir = tempfile::tempdir()?;
        let root_stat = root_dir.path().join("stat.db");
        let vpn_stat = vpn_dir.path().join("stat.db");

        // 1. Both sides start with independent traffic before their first sync.
        {
            let root_store = StatStore::open(root_dir.path())?;
            root_store.save(&PersistedStatsSnapshot {
                closed_total: 10,
                global_up: 1000,
                global_down: 2000,
                outbounds: vec![PersistedBucketRow {
                    key: "tw-01".into(),
                    upload: 1000,
                    download: 2000,
                    connections: 10,
                    uid: None,
                    process: None,
                }],
                accounts: vec![("alice".into(), 1000, 2000)],
                ..Default::default()
            })?;
            let vpn_store = StatStore::open(vpn_dir.path())?;
            vpn_store.save(&PersistedStatsSnapshot {
                closed_total: 4,
                global_up: 400,
                global_down: 800,
                outbounds: vec![PersistedBucketRow {
                    key: "tw-01".into(),
                    upload: 400,
                    download: 800,
                    connections: 4,
                    uid: None,
                    process: None,
                }],
                accounts: vec![("alice".into(), 400, 800)],
                ..Default::default()
            })?;
        }

        // Sync Root -> VPN: must combine 1000 + 400 = 1400, and be idempotent on repeat sync!
        sync_stat_db(&root_stat, &vpn_stat, true)?;
        sync_stat_db(&root_stat, &vpn_stat, true)?;
        {
            let vpn_loaded = StatStore::open(vpn_dir.path())?.load()?;
            assert_eq!(vpn_loaded.global_up, 1400);
            assert_eq!(vpn_loaded.global_down, 2800);
            assert_eq!(vpn_loaded.closed_total, 14);
            assert_eq!(vpn_loaded.outbounds[0].upload, 1400);
            assert_eq!(vpn_loaded.accounts, vec![("alice".into(), 1400, 2800)]);
        }

        // 2. VPN accumulates +500 up / +1000 down (1900 / 3800), then syncs back VPN -> Root.
        {
            let vpn_store = StatStore::open(vpn_dir.path())?;
            let mut snap = vpn_store.load()?;
            snap.global_up += 500;
            snap.global_down += 1000;
            snap.closed_total += 5;
            snap.outbounds[0].upload += 500;
            snap.outbounds[0].download += 1000;
            snap.outbounds[0].connections += 5;
            snap.accounts[0].1 += 500;
            snap.accounts[0].2 += 1000;
            vpn_store.save(&snap)?;
        }
        sync_stat_db(&root_stat, &vpn_stat, false)?;
        sync_stat_db(&root_stat, &vpn_stat, false)?;
        {
            let root_loaded = StatStore::open(root_dir.path())?.load()?;
            assert_eq!(root_loaded.global_up, 1900);
            assert_eq!(root_loaded.global_down, 3800);
            assert_eq!(root_loaded.closed_total, 19);
            assert_eq!(root_loaded.outbounds[0].upload, 1900);
            assert_eq!(root_loaded.accounts, vec![("alice".into(), 1900, 3800)]);
        }

        // 3. Root calls DELETE /stats (clear) and records +70 new bytes; syncing Root -> VPN must not resurrect old 1900!
        std::thread::sleep(std::time::Duration::from_millis(1100));
        {
            let root_store = StatStore::open(root_dir.path())?;
            root_store.clear()?;
            let mut snap = root_store.load()?;
            assert!(snap.reset_at > 0);
            snap.global_up = 70;
            snap.global_down = 140;
            snap.closed_total = 1;
            snap.outbounds.push(PersistedBucketRow {
                key: "tw-01".into(),
                upload: 70,
                download: 140,
                connections: 1,
                uid: None,
                process: None,
            });
            root_store.save(&snap)?;
        }
        sync_stat_db(&root_stat, &vpn_stat, true)?;
        {
            let vpn_loaded = StatStore::open(vpn_dir.path())?.load()?;
            assert_eq!(vpn_loaded.global_up, 70);
            assert_eq!(vpn_loaded.global_down, 140);
            assert_eq!(vpn_loaded.closed_total, 1);
            assert_eq!(vpn_loaded.outbounds[0].upload, 70);
            assert!(vpn_loaded.accounts.is_empty());
        }
        Ok(())
    }

    #[test]
    fn clash_rules_always_end_with_a_match_fallback() {
        let convert = |rules: &str| {
            let clash = format!(
                r#"
proxies:
  - {{ name: s5, type: socks5, server: 127.0.0.1, port: 1080 }}
  - {{ name: tj, type: trojan, server: 127.0.0.1, port: 443, password: x }}
proxy-groups:
  - {{ name: Proxy, type: select, proxies: [s5] }}
  - {{ name: Gone, type: select, proxies: [tj] }}
rules:
{rules}"#
            );
            let prepared =
                prepare_profile(&clash, Path::new("cfg.yaml"), &PrepareOptions::default()).unwrap();
            Config::parse(Path::new("cfg.yaml"), &prepared).unwrap().route
        };
        // MATCH pointing at a group pruned during conversion: fall back to the first group.
        assert_eq!(
            convert("  - DOMAIN,a.test,DIRECT\n  - MATCH,Gone\n"),
            ["DOMAIN,a.test,DIRECT", "MATCH,Proxy"]
        );
        // No MATCH at all: Clash sends unmatched traffic out directly.
        assert_eq!(
            convert("  - DOMAIN,a.test,Proxy\n"),
            ["DOMAIN,a.test,Proxy", "MATCH,DIRECT"]
        );
        // A surviving MATCH is left alone.
        assert_eq!(
            convert("  - DOMAIN,a.test,DIRECT\n  - MATCH,Proxy\n"),
            ["DOMAIN,a.test,DIRECT", "MATCH,Proxy"]
        );
    }

    #[test]
    fn yaml_flow_nesting_is_bounded_instead_of_overflowing_the_stack() {
        let ok = format!("a: {}1{}\n", "[".repeat(100), "]".repeat(100));
        assert!(parse_yaml_document(&ok).is_ok());
        for open in ["[", "{a: "] {
            let deep = format!("a: {}\n", open.repeat(200_000));
            let err = parse_yaml_document(&deep).unwrap_err().to_string();
            assert!(err.contains("nested deeper"), "{err}");
        }
    }

    #[test]
    fn yaml_multiline_flow_collections_parse_in_linear_time() {
        // Lines after a completed flow collection still belong to the block context.
        let doc = "a: [1,\n  {x: 'q]', y: \"multi\n  line\"}, # note\n  3]   # done\nb: {k: v}\nc:\n  - [1, 2]\n  - z\n";
        assert_eq!(
            parse_yaml_document(doc).unwrap(),
            json!({"a": [1, {"x": "q]", "y": "multi\nline"}, 3], "b": {"k": "v"}, "c": [[1, 2], "z"]})
        );
        assert!(parse_yaml_document("a: [1,\n  2\n").is_err());
        assert!(parse_yaml_document("a: [1, 2] trailing\n").is_err());

        // A whole profile as pretty-printed JSON is one flow map spanning every line.
        let mut json_doc = String::from("{\n  \"proxies\": [\n");
        let count = 20_000;
        for i in 0..count {
            json_doc.push_str(&format!(
                "    {{\"name\": \"n{i}\", \"type\": \"socks5\", \"port\": {i}}}{}\n",
                if i + 1 == count { "" } else { "," }
            ));
        }
        json_doc.push_str("  ]\n}\n");
        let started = std::time::Instant::now();
        let parsed = parse_yaml_document(&json_doc).unwrap();
        assert_eq!(parsed["proxies"].as_array().unwrap().len(), count);
        assert_eq!(parsed["proxies"][count - 1]["name"], json!(format!("n{}", count - 1)));
        // Quadratic re-parsing needs minutes here; linear parsing is far below a second.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
