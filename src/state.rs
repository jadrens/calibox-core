//! SQLite persistence for group/dialer selections, runtime config patches, and delay history.
use anyhow::{Context, Result};
use calibox_config::{Mode, ProcessMode};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn open_db(data_dir: &Path, file_name: &str, sync_mode: &str) -> Result<Connection> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("create state dir {}", data_dir.display()))?;
    let path = data_dir.join(file_name);
    let conn = Connection::open(&path).with_context(|| format!("open {}", path.display()))?;
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;\nPRAGMA busy_timeout = 5000;\nPRAGMA synchronous = {sync_mode};"
    ))?;
    Ok(conn)
}

/// Persistent storage for `PUT /proxies/{group}` and `PUT/DELETE /dialers/{name}` (`data-dir/select.db`).
pub(crate) struct SelectStore {
    conn: Mutex<Connection>,
}

impl SelectStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let mut conn = open_db(data_dir, "select.db", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS group_selections (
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
        migrate_legacy_selections_json(&mut conn, data_dir)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn load_group_selections(&self) -> Result<BTreeMap<String, String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT group_name, member_name FROM group_selections")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut result = BTreeMap::new();
        for row in rows {
            let (group, member) = row?;
            result.insert(group, member);
        }
        Ok(result)
    }

    pub(crate) fn set_group_selection(&self, group: &str, member: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO group_selections (group_name, member_name, updated_at)
             VALUES (?1, ?2, ?3)",
            params![group, member, now_epoch()],
        )?;
        Ok(())
    }

    pub(crate) fn load_dialer_overrides(&self) -> Result<BTreeMap<String, String>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT outbound_name, choice FROM dialer_overrides")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut result = BTreeMap::new();
        for row in rows {
            let (outbound, choice) = row?;
            result.insert(outbound, choice);
        }
        Ok(result)
    }

    pub(crate) fn set_dialer_override(&self, outbound: &str, choice: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        match choice {
            Some(value) => {
                conn.execute(
                    "INSERT OR REPLACE INTO dialer_overrides (outbound_name, choice, updated_at)
                     VALUES (?1, ?2, ?3)",
                    params![outbound, value, now_epoch()],
                )?;
            }
            None => {
                conn.execute(
                    "DELETE FROM dialer_overrides WHERE outbound_name = ?1",
                    params![outbound],
                )?;
            }
        }
        Ok(())
    }
}

fn migrate_legacy_selections_json(conn: &mut Connection, data_dir: &Path) -> Result<()> {
    let has_rows: i64 = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM group_selections)", [], |row| {
            row.get(0)
        })
        .optional()?
        .unwrap_or(0);
    if has_rows != 0 {
        return Ok(());
    }
    let legacy_path = data_dir.join("selections.json");
    if !legacy_path.is_file() {
        return Ok(());
    }
    let raw = match std::fs::read_to_string(&legacy_path) {
        Ok(content) => content,
        Err(err) => {
            tracing::warn!(%err, path = %legacy_path.display(), "failed to read legacy selections.json");
            return Ok(());
        }
    };
    let saved: BTreeMap<String, String> = match serde_json::from_str(&raw) {
        Ok(map) => map,
        Err(err) => {
            tracing::warn!(%err, path = %legacy_path.display(), "ignoring invalid legacy selections.json");
            return Ok(());
        }
    };
    if saved.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    let ts = now_epoch();
    {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO group_selections (group_name, member_name, updated_at)
             VALUES (?1, ?2, ?3)",
        )?;
        for (group, member) in saved {
            stmt.execute(params![group, member, ts])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Persisted subset of `PATCH /configs` runtime switches (`data-dir/config.db`).
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedRuntimeConfig {
    pub(crate) mode: Option<Mode>,
    pub(crate) find_process_mode: Option<ProcessMode>,
    pub(crate) sniffing: Option<bool>,
}

/// Persistent storage for `PATCH /configs` when `config.persist-runtime-config` is enabled (`data-dir/config.db`).
pub(crate) struct RuntimeConfigStore {
    conn: Mutex<Connection>,
}

impl RuntimeConfigStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(data_dir, "config.db", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS runtime_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn load(&self) -> Result<SavedRuntimeConfig> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT key, value FROM runtime_config")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = SavedRuntimeConfig::default();
        for row in rows {
            let (key, value) = row?;
            match key.as_str() {
                "mode" => match serde_json::from_value::<Mode>(Value::String(value.clone())) {
                    Ok(mode) => out.mode = Some(mode),
                    Err(err) => tracing::warn!(%err, value, "ignoring invalid persisted mode"),
                },
                "find-process-mode" => {
                    match serde_json::from_value::<ProcessMode>(Value::String(value.clone())) {
                        Ok(mode) => out.find_process_mode = Some(mode),
                        Err(err) => {
                            tracing::warn!(%err, value, "ignoring invalid persisted find-process-mode");
                        }
                    }
                }
                "sniffing" => match value.as_str() {
                    "true" => out.sniffing = Some(true),
                    "false" => out.sniffing = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted sniffing"),
                },
                _ => tracing::warn!(key, "ignoring unknown persisted runtime_config key"),
            }
        }
        Ok(out)
    }

    pub(crate) fn save(&self, updates: &SavedRuntimeConfig) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let ts = now_epoch();
        if let Some(mode) = updates.mode {
            let val = serde_json::to_value(mode)?;
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["mode", val.as_str().unwrap_or("rule"), ts],
            )?;
        }
        if let Some(process) = updates.find_process_mode {
            let val = serde_json::to_value(process)?;
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["find-process-mode", val.as_str().unwrap_or("strict"), ts],
            )?;
        }
        if let Some(sniffing) = updates.sniffing {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["sniffing", if sniffing { "true" } else { "false" }, ts],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Persistent storage for proxy/group delay test history when `config.save-test-history` is enabled (`data-dir/history.db`).
pub(crate) struct HistoryStore {
    conn: Mutex<Connection>,
}

impl HistoryStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(data_dir, "history.db", "NORMAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS delay_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_name TEXT NOT NULL,
                tested_at TEXT NOT NULL,
                delay_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_delay_history_target_id
                ON delay_history (target_name, id);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn load(
        &self,
        limit_per_target: usize,
    ) -> Result<HashMap<String, Vec<(String, u16)>>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT target_name, tested_at, delay_ms FROM delay_history ORDER BY target_name ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out: HashMap<String, Vec<(String, u16)>> = HashMap::new();
        for row in rows {
            let (target, tested_at, delay_ms) = row?;
            let delay = delay_ms.clamp(0, i64::from(u16::MAX)) as u16;
            out.entry(target).or_default().push((tested_at, delay));
        }
        if limit_per_target > 0 {
            for entries in out.values_mut() {
                if entries.len() > limit_per_target {
                    let excess = entries.len() - limit_per_target;
                    entries.drain(..excess);
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn append(
        &self,
        target: &str,
        tested_at: &str,
        delay_ms: u16,
        limit_per_target: usize,
    ) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO delay_history (target_name, tested_at, delay_ms) VALUES (?1, ?2, ?3)",
            params![target, tested_at, i64::from(delay_ms)],
        )?;
        if limit_per_target > 0 {
            tx.execute(
                "DELETE FROM delay_history
                 WHERE target_name = ?1
                   AND id NOT IN (
                       SELECT id FROM delay_history
                       WHERE target_name = ?1
                       ORDER BY id DESC
                       LIMIT ?2
                   )",
                params![target, limit_per_target as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_store_persists_selections_overrides_and_migrates_legacy_json() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("selections.json"),
            r#"{"pick":"node-b","other":"node-c"}"#,
        )?;

        {
            let store = SelectStore::open(dir.path())?;
            let groups = store.load_group_selections()?;
            assert_eq!(groups.get("pick").map(String::as_str), Some("node-b"));
            assert_eq!(groups.get("other").map(String::as_str), Some("node-c"));

            store.set_group_selection("pick", "node-a")?;
            store.set_dialer_override("edge", Some("relay-1"))?;
        }

        let reopened = SelectStore::open(dir.path())?;
        // Migration must not overwrite newer DB entries on reopen.
        assert_eq!(
            reopened
                .load_group_selections()?
                .get("pick")
                .map(String::as_str),
            Some("node-a")
        );
        assert_eq!(
            reopened
                .load_dialer_overrides()?
                .get("edge")
                .map(String::as_str),
            Some("relay-1")
        );
        reopened.set_dialer_override("edge", None)?;
        assert!(reopened.load_dialer_overrides()?.is_empty());
        Ok(())
    }

    #[test]
    fn runtime_config_store_roundtrips_and_skips_invalid_values() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = RuntimeConfigStore::open(dir.path())?;
        assert_eq!(store.load()?, SavedRuntimeConfig::default());

        store.save(&SavedRuntimeConfig {
            mode: Some(Mode::Global),
            find_process_mode: Some(ProcessMode::Always),
            sniffing: Some(false),
        })?;
        assert_eq!(
            store.load()?,
            SavedRuntimeConfig {
                mode: Some(Mode::Global),
                find_process_mode: Some(ProcessMode::Always),
                sniffing: Some(false),
            }
        );

        // Corrupt one key directly and confirm valid keys still load cleanly.
        {
            let conn = store.conn.lock();
            conn.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, 0)",
                params!["mode", "bogus"],
            )?;
        }
        assert_eq!(
            store.load()?,
            SavedRuntimeConfig {
                mode: None,
                find_process_mode: Some(ProcessMode::Always),
                sniffing: Some(false),
            }
        );
        Ok(())
    }

    #[test]
    fn history_store_prunes_to_limit_per_target() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = HistoryStore::open(dir.path())?;
        for i in 1..=13u16 {
            store.append("node-a", &format!("2026-12-16T00:00:{i:02}Z"), i * 10, 10)?;
        }
        store.append("node-b", "2026-12-16T00:00:01Z", 77, 10)?;

        let loaded = store.load(10)?;
        let a = &loaded["node-a"];
        assert_eq!(a.len(), 10);
        assert_eq!(a.first().unwrap().1, 40);
        assert_eq!(a.last().unwrap().1, 130);
        assert_eq!(loaded["node-b"], vec![("2026-12-16T00:00:01Z".into(), 77)]);
        Ok(())
    }
}
