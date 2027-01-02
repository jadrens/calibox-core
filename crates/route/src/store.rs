use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_SLOT: &str = "default";
pub const BOTTOM_SLOT: &str = "bottom";

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn is_valid_slot_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn parse_slot_directive(line: &str) -> Result<Option<String>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let Some((kind, rest)) = trimmed.split_once(',') else {
        return Ok(None);
    };
    if !kind.trim().eq_ignore_ascii_case("SLOT") {
        return Ok(None);
    }
    let name = rest.trim();
    ensure!(
        is_valid_slot_name(name),
        "invalid SLOT name {:?}: must match ^[A-Za-z0-9_.-]+$ (1..=64 chars)",
        name
    );
    Ok(Some(name.to_owned()))
}

fn is_match_rule(line: &str) -> bool {
    let trimmed = line.trim();
    if let Some((kind, _)) = trimmed.split_once(',') {
        return kind.trim().eq_ignore_ascii_case("MATCH");
    }
    false
}

/// Extract ordered available slot names from static YAML rules, rejecting invalid or duplicate
/// `SLOT,<name>` directives.
///
/// Order:
/// - `"default"` first (unless explicitly declared at another position via `SLOT,default`)
/// - all YAML-declared `SLOT,<name>` markers in config order
/// - `"bottom"` last (unless explicitly declared via `SLOT,bottom`)
pub fn extract_slots(static_rules: &[String]) -> Result<Vec<String>> {
    let mut declared = Vec::new();
    let mut seen = HashSet::new();
    for (idx, line) in static_rules.iter().enumerate() {
        if let Some(name) =
            parse_slot_directive(line).with_context(|| format!("rule {}", idx + 1))?
        {
            if !seen.insert(name.clone()) {
                bail!("duplicate route SLOT {:?} at rule {}", name, idx + 1);
            }
            declared.push(name);
        }
    }

    let mut ordered = Vec::with_capacity(declared.len() + 2);
    if !seen.contains(DEFAULT_SLOT) {
        ordered.push(DEFAULT_SLOT.to_owned());
    }
    ordered.extend(declared);
    if !seen.contains(BOTTOM_SLOT) {
        ordered.push(BOTTOM_SLOT.to_owned());
    }
    Ok(ordered)
}

/// Merge static YAML rules (which may contain `SLOT,<name>` markers) with dynamic `route.db` rules.
/// Enabled dynamic rules are ordered by `(priority ASC, id ASC)` within each slot.
pub fn merge_route_rules(
    static_rules: &[String],
    dynamic_rules: &[DynamicRouteRule],
) -> Result<Vec<String>> {
    // Validate static slot declarations first.
    let _ = extract_slots(static_rules)?;

    let mut has_explicit_default = false;
    let mut has_explicit_bottom = false;
    let mut last_match_idx: Option<usize> = None;

    for (idx, line) in static_rules.iter().enumerate() {
        if let Some(name) = parse_slot_directive(line)? {
            if name == DEFAULT_SLOT {
                has_explicit_default = true;
            } else if name == BOTTOM_SLOT {
                has_explicit_bottom = true;
            }
        } else if is_match_rule(line) {
            last_match_idx = Some(idx);
        }
    }

    let mut enabled: Vec<&DynamicRouteRule> = dynamic_rules.iter().filter(|r| r.enabled).collect();
    enabled.sort_by_key(|r| (r.priority, r.id));

    let mut by_slot: HashMap<&str, Vec<&str>> = HashMap::new();
    for rule in enabled {
        by_slot
            .entry(rule.slot.as_str())
            .or_default()
            .push(rule.rule.as_str());
    }

    let mut merged = Vec::with_capacity(static_rules.len() + dynamic_rules.len());

    if !has_explicit_default && let Some(rules) = by_slot.get(DEFAULT_SLOT) {
        merged.extend(rules.iter().map(|s| (*s).to_owned()));
    }

    for (idx, line) in static_rules.iter().enumerate() {
        if !has_explicit_bottom
            && Some(idx) == last_match_idx
            && let Some(rules) = by_slot.get(BOTTOM_SLOT)
        {
            merged.extend(rules.iter().map(|s| (*s).to_owned()));
        }

        if let Some(slot_name) = parse_slot_directive(line)? {
            if let Some(rules) = by_slot.get(slot_name.as_str()) {
                merged.extend(rules.iter().map(|s| (*s).to_owned()));
            }
        } else {
            merged.push(line.clone());
        }
    }

    if !has_explicit_bottom
        && last_match_idx.is_none()
        && let Some(rules) = by_slot.get(BOTTOM_SLOT)
    {
        merged.extend(rules.iter().map(|s| (*s).to_owned()));
    }

    Ok(merged)
}

/// Enabled dynamic rules whose slot is not available in the static rules. `merge_route_rules`
/// leaves them out of the merged table, so callers should surface them.
pub fn orphaned_slot_rules<'a>(
    static_rules: &[String],
    dynamic_rules: &'a [DynamicRouteRule],
) -> Result<Vec<&'a DynamicRouteRule>> {
    let slots = extract_slots(static_rules)?;
    Ok(dynamic_rules
        .iter()
        .filter(|rule| rule.enabled && !slots.contains(&rule.slot))
        .collect())
}

/// A stored, enabled rule that is currently left out of the routing table.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct InactiveRouteRule {
    pub id: i64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicRouteRule {
    pub id: i64,
    pub rule: String,
    pub enabled: bool,
    pub priority: i32,
    pub slot: String,
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CreateRouteRule {
    pub rule: String,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub slot: Option<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct UpdateRouteRule {
    pub rule: Option<String>,
    pub enabled: Option<bool>,
    pub priority: Option<i32>,
    pub slot: Option<String>,
    pub note: Option<Option<String>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RouteRulesView {
    pub slots: Vec<String>,
    pub rules: Vec<DynamicRouteRule>,
    /// Enabled rules skipped by the running router (missing target, file, or slot).
    pub inactive: Vec<InactiveRouteRule>,
}

/// The rules follow the version of the configuration.
fn upgrade(conn: &mut Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version >= 3 {
        return Ok(());
    }
    let change = conn.transaction()?;
    let rules = change
        .prepare("SELECT id, rule FROM route_rules")?
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, rule) in rules {
        if let Some(rule) = calibox_qos::split_limit(&rule) {
            change.execute(
                "UPDATE route_rules SET rule = ?1 WHERE id = ?2",
                params![rule, id],
            )?;
        }
    }
    change.pragma_update(None, "user_version", 3)?;
    Ok(change.commit()?)
}

pub struct RouteStore {
    conn: Mutex<Connection>,
    in_memory: bool,
}

impl RouteStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create data dir {}", data_dir.display()))?;
        let db_path = data_dir.join("route.db");
        calibox_transport::protect_database(&db_path);
        let conn = Connection::open(&db_path)
            .with_context(|| format!("failed to open route db {}", db_path.display()))?;
        let store = Self::init(conn, false)?;
        calibox_transport::protect_database(&db_path);
        Ok(store)
    }

    /// Rules that are gone when the process ends.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?, true)
    }

    pub fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    fn init(mut conn: Connection, in_memory: bool) -> Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS route_rules (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 rule TEXT NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 priority INTEGER NOT NULL DEFAULT 100,
                 slot TEXT NOT NULL DEFAULT 'default',
                 note TEXT,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_route_rules_slot_prio
                 ON route_rules(slot, priority ASC, id ASC);",
        )?;
        upgrade(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            in_memory,
        })
    }

    pub fn list_rules(&self) -> Result<Vec<DynamicRouteRule>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, rule, enabled, priority, slot, note, created_at, updated_at
             FROM route_rules
             ORDER BY priority ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_rule)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_rule(&self, id: i64) -> Result<Option<DynamicRouteRule>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let rule = conn
            .query_row(
                "SELECT id, rule, enabled, priority, slot, note, created_at, updated_at
                 FROM route_rules WHERE id = ?1",
                params![id],
                row_to_rule,
            )
            .optional()?;
        Ok(rule)
    }

    pub fn create_rule(&self, req: CreateRouteRule) -> Result<DynamicRouteRule> {
        let rule_str = req.rule.trim().to_owned();
        ensure!(!rule_str.is_empty(), "route rule cannot be empty");
        ensure!(
            parse_slot_directive(&rule_str)?.is_none(),
            "dynamic route rule cannot be a SLOT directive"
        );
        let slot = req
            .slot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SLOT)
            .to_owned();
        ensure!(
            is_valid_slot_name(&slot),
            "invalid slot name {:?}: must match ^[A-Za-z0-9_.-]+$",
            slot
        );
        let enabled = req.enabled.unwrap_or(true);
        let priority = req.priority.unwrap_or(100);
        let note = req.note.and_then(|s| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        });
        let now = now_epoch();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO route_rules (rule, enabled, priority, slot, note, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rule_str,
                if enabled { 1i64 } else { 0i64 },
                priority,
                slot,
                note,
                now,
                now
            ],
        )?;
        let id = conn.last_insert_rowid();
        Ok(DynamicRouteRule {
            id,
            rule: rule_str,
            enabled,
            priority,
            slot,
            note,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn update_rule(&self, id: i64, req: UpdateRouteRule) -> Result<Option<DynamicRouteRule>> {
        let Some(mut cur) = self.get_rule(id)? else {
            return Ok(None);
        };
        if let Some(rule) = req.rule {
            let trimmed = rule.trim().to_owned();
            ensure!(!trimmed.is_empty(), "route rule cannot be empty");
            ensure!(
                parse_slot_directive(&trimmed)?.is_none(),
                "dynamic route rule cannot be a SLOT directive"
            );
            cur.rule = trimmed;
        }
        if let Some(enabled) = req.enabled {
            cur.enabled = enabled;
        }
        if let Some(priority) = req.priority {
            cur.priority = priority;
        }
        if let Some(slot) = req.slot {
            let trimmed = slot.trim().to_owned();
            ensure!(
                is_valid_slot_name(&trimmed),
                "invalid slot name {:?}: must match ^[A-Za-z0-9_.-]+$",
                trimmed
            );
            cur.slot = trimmed;
        }
        if let Some(note_opt) = req.note {
            cur.note = note_opt.and_then(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            });
        }
        cur.updated_at = now_epoch();

        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE route_rules
             SET rule = ?1, enabled = ?2, priority = ?3, slot = ?4, note = ?5, updated_at = ?6
             WHERE id = ?7",
            params![
                cur.rule,
                if cur.enabled { 1i64 } else { 0i64 },
                cur.priority,
                cur.slot,
                cur.note,
                cur.updated_at,
                id
            ],
        )?;
        Ok(Some(cur))
    }

    /// Write a rule back exactly as it was (same id), undoing an update or delete.
    pub fn restore_rule(&self, rule: &DynamicRouteRule) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR REPLACE INTO route_rules
                 (id, rule, enabled, priority, slot, note, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rule.id,
                rule.rule,
                if rule.enabled { 1i64 } else { 0i64 },
                rule.priority,
                rule.slot,
                rule.note,
                rule.created_at,
                rule.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let n = conn.execute("DELETE FROM route_rules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }
}

fn row_to_rule(row: &rusqlite::Row<'_>) -> rusqlite::Result<DynamicRouteRule> {
    Ok(DynamicRouteRule {
        id: row.get(0)?,
        rule: row.get(1)?,
        enabled: row.get::<_, i64>(2)? != 0,
        priority: row.get(3)?,
        slot: row.get(4)?,
        note: row.get(5)?,
        created_at: row.get(6)?,
        updated_at: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Context as RouteContext, Router};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    fn ctx(host: &str) -> RouteContext {
        RouteContext {
            host: host.to_owned(),
            ip: None,
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            port: 443,
            inbound: "socks".to_owned(),
            user: None,
            user_id: None,
            network: "tcp".to_owned(),
            process: None,
            origin: Default::default(),
        }
    }

    #[test]
    fn extract_slots_ordering_and_duplicate_rejection() {
        let static_rules = vec![
            "DOMAIN,first.test,DIRECT".into(),
            "SLOT,mid".into(),
            "DOMAIN,second.test,PROXY".into(),
            "MATCH,DIRECT".into(),
        ];
        assert_eq!(
            extract_slots(&static_rules).unwrap(),
            vec!["default", "mid", "bottom"]
        );

        let with_explicit_default = vec![
            "DOMAIN,first.test,DIRECT".into(),
            "SLOT,default".into(),
            "SLOT,after-default".into(),
            "MATCH,DIRECT".into(),
        ];
        assert_eq!(
            extract_slots(&with_explicit_default).unwrap(),
            vec!["default", "after-default", "bottom"]
        );

        let dup = vec!["SLOT,mid".into(), "SLOT,mid".into()];
        assert!(extract_slots(&dup).is_err());

        let invalid = vec!["SLOT,bad name!".into()];
        assert!(extract_slots(&invalid).is_err());
    }

    #[test]
    fn slot_mid_intercepts_between_static_rules_and_default_bottom_work() {
        let tmp = std::env::temp_dir().join(format!(
            "calibox-route-slot-test-{}-{}",
            std::process::id(),
            now_epoch()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = RouteStore::open(&tmp).unwrap();

        let static_rules = vec![
            "DOMAIN,first.example.com,FIRST".into(),
            "SLOT,mid".into(),
            "DOMAIN-SUFFIX,example.com,SECOND".into(),
            "MATCH,FINAL".into(),
        ];

        // 1. Dynamic rule in SLOT,mid intercepts *.example.com AFTER first.example.com, BEFORE SECOND.
        store
            .create_rule(CreateRouteRule {
                rule: "DOMAIN,mid.example.com,MID_TARGET".into(),
                slot: Some("mid".into()),
                priority: Some(10),
                ..Default::default()
            })
            .unwrap();
        // 2. Dynamic rule in default slot intercepts even first.example.com if it matches.
        store
            .create_rule(CreateRouteRule {
                rule: "DOMAIN,override.example.com,DEFAULT_TARGET".into(),
                slot: None, // defaults to "default"
                priority: Some(10),
                ..Default::default()
            })
            .unwrap();
        // 3. Dynamic rule in bottom slot intercepts before MATCH.
        store
            .create_rule(CreateRouteRule {
                rule: "DOMAIN,tail.other.org,BOTTOM_TARGET".into(),
                slot: Some("bottom".into()),
                priority: Some(10),
                ..Default::default()
            })
            .unwrap();

        let rules = store.list_rules().unwrap();
        assert_eq!(rules.len(), 3);
        assert!(rules.iter().any(|r| r.slot == "default"));

        let merged = merge_route_rules(&static_rules, &rules).unwrap();
        let router = Router::new(&merged, &tmp).unwrap();

        // first.example.com hits static rule 1 (before SLOT,mid).
        assert_eq!(
            router.select(&ctx("first.example.com")).as_deref(),
            Some("FIRST")
        );
        // mid.example.com hits SLOT,mid (after static rule 1, before static rule 2).
        assert_eq!(
            router.select(&ctx("mid.example.com")).as_deref(),
            Some("MID_TARGET")
        );
        // other.example.com falls through SLOT,mid to static rule 2.
        assert_eq!(
            router.select(&ctx("other.example.com")).as_deref(),
            Some("SECOND")
        );
        // override.example.com hits default head slot.
        assert_eq!(
            router.select(&ctx("override.example.com")).as_deref(),
            Some("DEFAULT_TARGET")
        );
        // tail.other.org hits bottom slot right before MATCH.
        assert_eq!(
            router.select(&ctx("tail.other.org")).as_deref(),
            Some("BOTTOM_TARGET")
        );
        // unmatched hits MATCH.
        assert_eq!(
            router.select(&ctx("unmatched.net")).as_deref(),
            Some("FINAL")
        );

        // Explicit SLOT,default moves default-slot rules to that marker position.
        let explicit_default_static = vec![
            "DOMAIN,first.example.com,FIRST".into(),
            "SLOT,default".into(),
            "MATCH,FINAL".into(),
        ];
        let dyn_override_first = vec![DynamicRouteRule {
            id: 1,
            rule: "DOMAIN,first.example.com,SHOULD_NOT_WIN".into(),
            enabled: true,
            priority: 1,
            slot: "default".into(),
            note: None,
            created_at: 0,
            updated_at: 0,
        }];
        let merged2 = merge_route_rules(&explicit_default_static, &dyn_override_first).unwrap();
        let router2 = Router::new(&merged2, &PathBuf::from(&tmp)).unwrap();
        assert_eq!(
            router2.select(&ctx("first.example.com")).as_deref(),
            Some("FIRST")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn dynamic(id: i64, slot: &str, enabled: bool) -> DynamicRouteRule {
        DynamicRouteRule {
            id,
            rule: format!("DOMAIN,r{id}.test,DIRECT"),
            enabled,
            priority: 100,
            slot: slot.into(),
            note: None,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn orphaned_slot_rules_reports_enabled_rules_in_removed_slots() {
        let static_rules: Vec<String> = vec!["SLOT,mid".into(), "MATCH,DIRECT".into()];
        let rules = vec![
            dynamic(1, "mid", true),
            dynamic(2, "gone", true),
            dynamic(3, "gone", false),
            dynamic(4, "default", true),
            dynamic(5, "bottom", true),
        ];
        let orphaned = orphaned_slot_rules(&static_rules, &rules).unwrap();
        assert_eq!(orphaned.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2]);
        let merged = merge_route_rules(&static_rules, &rules).unwrap();
        assert!(!merged.iter().any(|line| line.contains("r2.test")));
    }

    #[test]
    fn restore_rule_undoes_update_and_delete_with_same_id() {
        let dir = tempfile::tempdir().unwrap();
        let store = RouteStore::open(dir.path()).unwrap();
        let created = store
            .create_rule(CreateRouteRule {
                rule: "DOMAIN,a.test,DIRECT".into(),
                ..Default::default()
            })
            .unwrap();
        store
            .update_rule(
                created.id,
                UpdateRouteRule {
                    rule: Some("DOMAIN,b.test,REJECT".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        store.restore_rule(&created).unwrap();
        assert_eq!(store.get_rule(created.id).unwrap(), Some(created.clone()));
        assert!(store.delete_rule(created.id).unwrap());
        store.restore_rule(&created).unwrap();
        assert_eq!(store.list_rules().unwrap(), vec![created]);
    }

    #[test]
    fn rules_of_an_older_version_are_upgraded_once() {
        let dir = tempfile::tempdir().unwrap();
        let rule = |store: &RouteStore| store.list_rules().unwrap()[0].rule.clone();
        let store = RouteStore::open(dir.path()).unwrap();
        store
            .create_rule(CreateRouteRule {
                rule: "DOMAIN,a.test,DIRECT,p5:l1MB2".into(),
                ..Default::default()
            })
            .unwrap();
        drop(store);
        // Not touched, because this version has written it.
        assert!(rule(&RouteStore::open(dir.path()).unwrap()).ends_with(",p5:l1MB2"));
        let conn = Connection::open(dir.path().join("route.db")).unwrap();
        conn.pragma_update(None, "user_version", 0).unwrap();
        drop(conn);
        for _ in 0..2 {
            let store = RouteStore::open(dir.path()).unwrap();
            assert_eq!(rule(&store), "DOMAIN,a.test,DIRECT,p5:u1MB2:d1MB2");
        }
    }
}
