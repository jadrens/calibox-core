use anyhow::{Context, Result, bail, ensure};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{RewriteKindConfig, RewriteRuleConfig};
use crate::rewrite::RewriteEngine;

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn kind_to_str(kind: &RewriteKindConfig) -> &'static str {
    match kind {
        RewriteKindConfig::Url => "url",
        RewriteKindConfig::RequestHeader => "request-header",
        RewriteKindConfig::ResponseHeader => "response-header",
        RewriteKindConfig::RequestBody => "request-body",
        RewriteKindConfig::ResponseBody => "response-body",
    }
}

fn str_to_kind(s: &str) -> Result<RewriteKindConfig> {
    match s.trim().to_ascii_lowercase().as_str() {
        "url" => Ok(RewriteKindConfig::Url),
        "request-header" => Ok(RewriteKindConfig::RequestHeader),
        "response-header" => Ok(RewriteKindConfig::ResponseHeader),
        "request-body" => Ok(RewriteKindConfig::RequestBody),
        "response-body" => Ok(RewriteKindConfig::ResponseBody),
        other => bail!("unsupported rewrite kind: {other}"),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicMitmHosts {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub excluded_hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct MitmHostsView {
    pub hosts: Vec<String>,
    pub excluded_hosts: Vec<String>,
    pub static_hosts: Vec<String>,
    pub static_excluded_hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicMitmRule {
    pub id: i64,
    pub name: String,
    pub rule: Option<String>,
    pub kind: Option<RewriteKindConfig>,
    pub pattern: Option<String>,
    pub action: Option<String>,
    pub target: Option<String>,
    pub value: Option<String>,
    pub enabled: bool,
    pub priority: i32,
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl DynamicMitmRule {
    pub fn apply_to(&self, engine: &mut RewriteEngine) -> Result<()> {
        if let Some(inline) = self
            .rule
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            engine.parse_inline_rule(inline, self.name.clone())?;
            return Ok(());
        }
        let kind = self.kind.clone().context(
            "MITM rule must specify either `rule` or structured `kind`/`pattern`/`action`",
        )?;
        let pattern = self
            .pattern
            .clone()
            .filter(|s| !s.is_empty())
            .context("structured MITM rule requires `pattern`")?;
        let action = self
            .action
            .clone()
            .filter(|s| !s.trim().is_empty())
            .context("structured MITM rule requires `action`")?;
        let cfg = RewriteRuleConfig {
            name: Some(self.name.clone()),
            kind,
            pattern,
            action,
            target: self.target.clone(),
            value: self.value.clone(),
        };
        engine.add_structured_rule(&cfg, self.id.max(0) as usize)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.name.trim().is_empty(), "rule name cannot be empty");
        let mut engine = RewriteEngine::default();
        self.apply_to(&mut engine)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CreateMitmRule {
    pub name: Option<String>,
    pub rule: Option<String>,
    pub kind: Option<RewriteKindConfig>,
    pub pattern: Option<String>,
    pub action: Option<String>,
    pub target: Option<String>,
    pub value: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UpdateMitmRule {
    pub name: Option<String>,
    pub rule: Option<String>,
    pub kind: Option<RewriteKindConfig>,
    pub pattern: Option<String>,
    pub action: Option<String>,
    pub target: Option<String>,
    pub value: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub note: Option<String>,
}

pub struct MitmStore {
    conn: Mutex<Connection>,
    in_memory: bool,
}

impl MitmStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create mitm.db dir {}", data_dir.display()))?;
        let path = data_dir.join("mitm.db");
        calibox_transport::protect_database(&path);
        let conn = Connection::open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let store = Self::init(conn, false)
            .with_context(|| format!("failed to initialize {}", path.display()))?;
        calibox_transport::protect_database(&path);
        Ok(store)
    }

    /// Hosts and rules that are gone when the process ends.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, true)
    }

    pub fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    fn init(conn: Connection, in_memory: bool) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS mitm_hosts (
                 host TEXT PRIMARY KEY,
                 excluded INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS mitm_rules (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL,
                 rule TEXT,
                 kind TEXT,
                 pattern TEXT,
                 action TEXT,
                 target TEXT,
                 value TEXT,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 priority INTEGER NOT NULL DEFAULT 0,
                 note TEXT,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_mitm_rules_order ON mitm_rules(priority ASC, id ASC);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            in_memory,
        })
    }

    pub fn load_hosts(&self) -> Result<DynamicMitmHosts> {
        load_hosts_in(&self.conn.lock())
    }

    pub fn replace_hosts(&self, hosts: &DynamicMitmHosts) -> Result<()> {
        self.replace_hosts_checked(hosts, |_, _| Ok(()))
    }

    pub fn list_rules(&self) -> Result<Vec<DynamicMitmRule>> {
        list_rules_in(&self.conn.lock())
    }

    pub fn get_rule(&self, id: i64) -> Result<Option<DynamicMitmRule>> {
        get_rule_in(&self.conn.lock(), id)
    }

    pub fn create_rule(&self, req: &CreateMitmRule) -> Result<DynamicMitmRule> {
        Ok(self.create_rule_checked(req, |_, _| Ok(()))?.0)
    }

    pub fn update_rule(&self, id: i64, patch: &UpdateMitmRule) -> Result<Option<DynamicMitmRule>> {
        Ok(self
            .update_rule_checked(id, patch, |_, _| Ok(()))?
            .map(|(rule, ())| rule))
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        Ok(self.delete_rule_checked(id, |_, _| Ok(()))?.is_some())
    }

    /// Applies `op` inside a transaction, hands the resulting hosts and rules
    /// to `check`, and commits only when `check` accepts them. Nothing is
    /// persisted when `op` returns `None` or either step fails.
    fn mutate<R, T>(
        &self,
        op: impl FnOnce(&Connection) -> Result<Option<R>>,
        check: impl FnOnce(&DynamicMitmHosts, &[DynamicMitmRule]) -> Result<T>,
    ) -> Result<Option<(R, T)>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let Some(result) = op(&tx)? else {
            return Ok(None);
        };
        let hosts = load_hosts_in(&tx)?;
        let rules = list_rules_in(&tx)?;
        let checked = check(&hosts, &rules)?;
        tx.commit()?;
        Ok(Some((result, checked)))
    }

    pub fn replace_hosts_checked<T>(
        &self,
        hosts: &DynamicMitmHosts,
        check: impl FnOnce(&DynamicMitmHosts, &[DynamicMitmRule]) -> Result<T>,
    ) -> Result<T> {
        let done = self.mutate(|conn| replace_hosts_in(conn, hosts).map(Some), check)?;
        Ok(done.expect("replace_hosts always yields a result").1)
    }

    pub fn create_rule_checked<T>(
        &self,
        req: &CreateMitmRule,
        check: impl FnOnce(&DynamicMitmHosts, &[DynamicMitmRule]) -> Result<T>,
    ) -> Result<(DynamicMitmRule, T)> {
        let done = self.mutate(|conn| create_rule_in(conn, req).map(Some), check)?;
        Ok(done.expect("create_rule always yields a result"))
    }

    pub fn update_rule_checked<T>(
        &self,
        id: i64,
        patch: &UpdateMitmRule,
        check: impl FnOnce(&DynamicMitmHosts, &[DynamicMitmRule]) -> Result<T>,
    ) -> Result<Option<(DynamicMitmRule, T)>> {
        self.mutate(|conn| update_rule_in(conn, id, patch), check)
    }

    pub fn delete_rule_checked<T>(
        &self,
        id: i64,
        check: impl FnOnce(&DynamicMitmHosts, &[DynamicMitmRule]) -> Result<T>,
    ) -> Result<Option<T>> {
        let done = self.mutate(
            |conn| {
                let affected = conn.execute("DELETE FROM mitm_rules WHERE id = ?1", params![id])?;
                Ok((affected > 0).then_some(()))
            },
            check,
        )?;
        Ok(done.map(|((), checked)| checked))
    }
}

fn load_hosts_in(conn: &Connection) -> Result<DynamicMitmHosts> {
    let mut stmt = conn.prepare("SELECT host, excluded FROM mitm_hosts ORDER BY rowid ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? != 0))
    })?;
    let mut out = DynamicMitmHosts::default();
    for row in rows {
        let (host, excluded) = row?;
        if excluded {
            out.excluded_hosts.push(host);
        } else {
            out.hosts.push(host);
        }
    }
    Ok(out)
}

fn replace_hosts_in(tx: &Connection, hosts: &DynamicMitmHosts) -> Result<()> {
    tx.execute("DELETE FROM mitm_hosts", [])?;
    let now = now_epoch();
    for h in &hosts.hosts {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            continue;
        }
        tx.execute(
            "INSERT OR REPLACE INTO mitm_hosts (host, excluded, created_at) VALUES (?1, 0, ?2)",
            params![trimmed, now],
        )?;
    }
    for h in &hosts.excluded_hosts {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            continue;
        }
        tx.execute(
            "INSERT OR REPLACE INTO mitm_hosts (host, excluded, created_at) VALUES (?1, 1, ?2)",
            params![trimmed, now],
        )?;
    }
    Ok(())
}

fn list_rules_in(conn: &Connection) -> Result<Vec<DynamicMitmRule>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, rule, kind, pattern, action, target, value, enabled, priority, note, created_at, updated_at
         FROM mitm_rules
         ORDER BY priority ASC, id ASC",
    )?;
    let rows = stmt.query_map([], row_to_rule)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn get_rule_in(conn: &Connection, id: i64) -> Result<Option<DynamicMitmRule>> {
    conn.query_row(
        "SELECT id, name, rule, kind, pattern, action, target, value, enabled, priority, note, created_at, updated_at
         FROM mitm_rules
         WHERE id = ?1",
        params![id],
        row_to_rule,
    )
    .optional()
    .map_err(Into::into)
}

fn create_rule_in(conn: &Connection, req: &CreateMitmRule) -> Result<DynamicMitmRule> {
    let now = now_epoch();
    let rule_str = req
        .rule
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("dynamic-rule-{now}"));
    let candidate = DynamicMitmRule {
        id: 0,
        name,
        rule: rule_str,
        kind: req.kind.clone(),
        pattern: req.pattern.clone(),
        action: req.action.clone(),
        target: req.target.clone(),
        value: req.value.clone(),
        enabled: req.enabled.unwrap_or(true),
        priority: req.priority.unwrap_or(0),
        note: req.note.clone(),
        created_at: now,
        updated_at: now,
    };
    candidate.validate()?;

    conn.execute(
        "INSERT INTO mitm_rules (
            name, rule, kind, pattern, action, target, value,
            enabled, priority, note, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            candidate.name,
            candidate.rule,
            candidate.kind.as_ref().map(kind_to_str),
            candidate.pattern,
            candidate.action,
            candidate.target,
            candidate.value,
            i64::from(candidate.enabled),
            candidate.priority,
            candidate.note,
            candidate.created_at,
            candidate.updated_at,
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok(DynamicMitmRule { id, ..candidate })
}

fn update_rule_in(
    conn: &Connection,
    id: i64,
    patch: &UpdateMitmRule,
) -> Result<Option<DynamicMitmRule>> {
    let Some(mut existing) = get_rule_in(conn, id)? else {
        return Ok(None);
    };
    if let Some(name) = &patch.name {
        existing.name = name.trim().to_owned();
    }
    if let Some(rule) = &patch.rule {
        let trimmed = rule.trim();
        existing.rule = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        };
    }
    if let Some(kind) = &patch.kind {
        existing.kind = Some(kind.clone());
    }
    if let Some(pattern) = &patch.pattern {
        existing.pattern = Some(pattern.clone());
    }
    if let Some(action) = &patch.action {
        existing.action = Some(action.clone());
    }
    if let Some(target) = &patch.target {
        existing.target = Some(target.clone());
    }
    if let Some(value) = &patch.value {
        existing.value = Some(value.clone());
    }
    if let Some(enabled) = patch.enabled {
        existing.enabled = enabled;
    }
    if let Some(priority) = patch.priority {
        existing.priority = priority;
    }
    if let Some(note) = &patch.note {
        existing.note = Some(note.clone());
    }
    existing.updated_at = now_epoch();
    existing.validate()?;

    conn.execute(
        "UPDATE mitm_rules
         SET name = ?1, rule = ?2, kind = ?3, pattern = ?4, action = ?5,
             target = ?6, value = ?7, enabled = ?8, priority = ?9, note = ?10, updated_at = ?11
         WHERE id = ?12",
        params![
            existing.name,
            existing.rule,
            existing.kind.as_ref().map(kind_to_str),
            existing.pattern,
            existing.action,
            existing.target,
            existing.value,
            i64::from(existing.enabled),
            existing.priority,
            existing.note,
            existing.updated_at,
            id,
        ],
    )?;
    Ok(Some(existing))
}

fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<DynamicMitmRule> {
    let kind_str: Option<String> = row.get(3)?;
    let kind = match kind_str {
        // An unreadable kind must not make the whole rule list unreadable:
        // keep the row listable (and deletable) and let `apply_to` reject it.
        Some(s) => match str_to_kind(&s) {
            Ok(k) => Some(k),
            Err(error) => {
                let id: i64 = row.get(0)?;
                tracing::warn!(id, %error, "MITM rule has an unknown kind; it stays disabled");
                None
            }
        },
        None => None,
    };
    Ok(DynamicMitmRule {
        id: row.get(0)?,
        name: row.get(1)?,
        rule: row.get(2)?,
        kind,
        pattern: row.get(4)?,
        action: row.get(5)?,
        target: row.get(6)?,
        value: row.get(7)?,
        enabled: row.get::<_, i64>(8)? != 0,
        priority: row.get(9)?,
        note: row.get(10)?,
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mitm_store_hosts_and_rules_crud_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let store = MitmStore::open(dir.path()).unwrap();

        let hosts = DynamicMitmHosts {
            hosts: vec!["api.example.com".into(), "*.test.local".into()],
            excluded_hosts: vec!["safe.test.local".into()],
        };
        store.replace_hosts(&hosts).unwrap();
        assert_eq!(store.load_hosts().unwrap(), hosts);

        // Create inline rule
        let r1 = store
            .create_rule(&CreateMitmRule {
                name: Some("block-ads".into()),
                rule: Some(r"^https?://ads\.example\.com/.* - reject-dict".into()),
                enabled: Some(true),
                priority: Some(10),
                note: Some("ad block".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(r1.name, "block-ads");
        assert!(r1.enabled);

        // Create structured rule
        let r2 = store
            .create_rule(&CreateMitmRule {
                name: Some("add-hdr".into()),
                kind: Some(RewriteKindConfig::RequestHeader),
                pattern: Some(r"^https?://api\.example\.com/".into()),
                action: Some("header-add".into()),
                target: Some("X-Dynamic".into()),
                value: Some("yes".into()),
                enabled: Some(true),
                priority: Some(5),
                ..Default::default()
            })
            .unwrap();

        // Priority ordering: r2 (5) before r1 (10)
        let list = store.list_rules().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, r2.id);
        assert_eq!(list[1].id, r1.id);

        // Invalid CRLF rule is rejected
        assert!(
            store
                .create_rule(&CreateMitmRule {
                    name: Some("bad".into()),
                    kind: Some(RewriteKindConfig::RequestHeader),
                    pattern: Some(".*".into()),
                    action: Some("header-add".into()),
                    target: Some("X-Bad\r\n".into()),
                    value: Some("v".into()),
                    ..Default::default()
                })
                .is_err()
        );

        // Update rule
        let updated = store
            .update_rule(
                r1.id,
                &UpdateMitmRule {
                    enabled: Some(false),
                    priority: Some(1),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert!(!updated.enabled);
        assert_eq!(updated.priority, 1);

        // Delete rule
        assert!(store.delete_rule(r2.id).unwrap());
        assert!(!store.delete_rule(r2.id).unwrap());
        assert_eq!(store.list_rules().unwrap().len(), 1);
    }
}
