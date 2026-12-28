//! SQLite persistence for group/dialer selections, runtime config patches, and delay history.
use anyhow::{Context, Result};
use calibox_config::{FindMode, LogLevel, Mode, ModeSwitchBehavior};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn is_sqlite_corruption(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
    )
}

fn sidecar_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn remove_corrupt_db_files(path: &Path) {
    let backup = sidecar_path(path, ".corrupt");
    if std::fs::rename(path, &backup).is_err() {
        let _ = std::fs::remove_file(path);
    }
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(path, suffix);
        if sidecar.exists() {
            let _ = std::fs::remove_file(sidecar);
        }
    }
}

static SQLITE_CACHE_KB: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(256);

pub(crate) fn set_sqlite_cache_kb(kb: usize) {
    SQLITE_CACHE_KB.store(kb.clamp(64, 16384), std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn sqlite_cache_kb() -> usize {
    SQLITE_CACHE_KB.load(std::sync::atomic::Ordering::Relaxed)
}

fn try_open_and_init_db(
    path: &Path,
    sync_mode: &str,
    schema_sql: &str,
) -> rusqlite::Result<Connection> {
    calibox_transport::protect_database(path);
    let conn = Connection::open(path)?;
    let cache_kb = SQLITE_CACHE_KB
        .load(std::sync::atomic::Ordering::Relaxed)
        .clamp(64, 16384);
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;\nPRAGMA busy_timeout = 5000;\nPRAGMA synchronous = {sync_mode};\nPRAGMA cache_size = -{cache_kb};\nPRAGMA journal_size_limit = 1048576;"
    ))?;
    let check: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some(check),
        ));
    }
    conn.execute_batch(schema_sql)?;
    calibox_transport::protect_database(path);
    Ok(conn)
}

fn open_db(
    data_dir: &Path,
    file_name: &str,
    sync_mode: &str,
    schema_sql: &str,
) -> Result<Connection> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("create state dir {}", data_dir.display()))?;
    let path = data_dir.join(file_name);
    match try_open_and_init_db(&path, sync_mode, schema_sql) {
        Ok(conn) => Ok(conn),
        Err(err) if is_sqlite_corruption(&err) => {
            tracing::warn!(%err, path = %path.display(), "corrupted SQLite database detected; recreating");
            remove_corrupt_db_files(&path);
            try_open_and_init_db(&path, sync_mode, schema_sql)
                .with_context(|| format!("recreate corrupted {}", path.display()))
        }
        Err(err) => Err(err).with_context(|| format!("open {}", path.display())),
    }
}

/// Persistent storage for `PUT /proxies/{group}` and `PUT/DELETE /dialers/{name}` (`data-dir/select.db`).
pub(crate) struct SelectStore {
    conn: Mutex<Connection>,
}

impl SelectStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(
            data_dir,
            "select.db",
            "FULL",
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

/// Persisted subset of `PATCH /configs` runtime switches (`data-dir/config.db`).
#[derive(Default, Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(crate) struct DnsRuntimePatch {
    pub(crate) enable: Option<bool>,
    pub(crate) ipv6: Option<bool>,
    pub(crate) mode: Option<String>,
    pub(crate) prefer: Option<calibox_dns::Preference>,
    pub(crate) dns_hijack: Option<bool>,
    pub(crate) ns: Option<Vec<String>>,
    pub(crate) base_ns: Option<Vec<String>>,
    pub(crate) proxy_ns: Option<Vec<String>>,
    pub(crate) update_ns: Option<Vec<String>>,
    pub(crate) cache_algorithm: Option<calibox_dns::Algorithm>,
    pub(crate) fake_ip_v4: Option<Vec<String>>,
    pub(crate) fake_ip_v6: Option<Vec<String>>,
    pub(crate) fake_ip_mode: Option<calibox_dns::AllocationMode>,
}

impl DnsRuntimePatch {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn merge_from(&mut self, newer: &Self) {
        if let Some(v) = newer.enable {
            self.enable = Some(v);
        }
        if let Some(v) = newer.ipv6 {
            self.ipv6 = Some(v);
        }
        if let Some(v) = &newer.mode {
            self.mode = Some(v.clone());
        }
        if let Some(v) = newer.prefer {
            self.prefer = Some(v);
        }
        if let Some(v) = newer.dns_hijack {
            self.dns_hijack = Some(v);
        }
        if let Some(v) = &newer.ns {
            self.ns = Some(v.clone());
        }
        if let Some(v) = &newer.base_ns {
            self.base_ns = Some(v.clone());
        }
        if let Some(v) = &newer.proxy_ns {
            self.proxy_ns = Some(v.clone());
        }
        if let Some(v) = &newer.update_ns {
            self.update_ns = Some(v.clone());
        }
        if let Some(v) = newer.cache_algorithm {
            self.cache_algorithm = Some(v);
        }
        if let Some(v) = &newer.fake_ip_v4 {
            self.fake_ip_v4 = Some(v.clone());
        }
        if let Some(v) = &newer.fake_ip_v6 {
            self.fake_ip_v6 = Some(v.clone());
        }
        if let Some(v) = newer.fake_ip_mode {
            self.fake_ip_mode = Some(v);
        }
    }

    pub(crate) fn apply_to(&self, dns: &mut calibox_dns::Config, base: &Path) -> Result<()> {
        if let Some(v) = self.enable {
            dns.enable = v;
        }
        if let Some(v) = self.ipv6 {
            dns.ipv6 = v;
            if v && dns.fake_ip.ipv6_range.is_empty() && self.fake_ip_v6.is_none() {
                dns.fake_ip.ipv6_range = calibox_dns::FakeIp::default().ipv6_range;
            }
        }
        if let Some(v) = &self.mode {
            dns.mode = v.clone();
        }
        if let Some(v) = self.prefer {
            dns.prefer = v;
        }
        if let Some(v) = self.dns_hijack {
            dns.dns_hijack = v;
        }
        if let Some(v) = &self.ns {
            dns.ns = v.clone();
        }
        if let Some(v) = &self.base_ns {
            dns.base_ns = v.clone();
        }
        if let Some(v) = &self.proxy_ns {
            dns.proxy_ns = v.clone();
        }
        if let Some(v) = &self.update_ns {
            dns.update_ns = v.clone();
        }
        if let Some(v) = self.cache_algorithm {
            dns.cache.algorithm = v;
        }
        if let Some(v4s) = &self.fake_ip_v4 {
            let parsed: calibox_dns::FakeIp =
                serde_json::from_value(serde_json::json!({ "ipv4-range": v4s }))?;
            dns.fake_ip.ipv4_range = parsed.ipv4_range;
        }
        if let Some(v6s) = &self.fake_ip_v6 {
            let parsed: calibox_dns::FakeIp =
                serde_json::from_value(serde_json::json!({ "ipv6-range": v6s }))?;
            dns.fake_ip.ipv6_range = parsed.ipv6_range;
        }
        if let Some(v) = self.fake_ip_mode {
            dns.fake_ip.mode = v;
        }
        dns.normalize();
        dns.resolve_nameserver_paths(base);
        Ok(())
    }

    pub(crate) fn remove_subkey(&mut self, subkey: &str) -> Option<bool> {
        let removed = match subkey {
            "enable" => self.enable.take().is_some(),
            "ipv6" | "ipv6" => self.ipv6.take().is_some(),
            "mode" => self.mode.take().is_some(),
            "prefer" => self.prefer.take().is_some(),
            "dns-hijack" | "hijack-dns" => self.dns_hijack.take().is_some(),
            "ns" => self.ns.take().is_some(),
            "base-ns" => self.base_ns.take().is_some(),
            "proxy-ns" => self.proxy_ns.take().is_some(),
            "update-ns" => self.update_ns.take().is_some(),
            "cache.algorithm" => self.cache_algorithm.take().is_some(),
            "fake-ip.ipv4-range" => self.fake_ip_v4.take().is_some(),
            "fake-ip.ipv6-range" => self.fake_ip_v6.take().is_some(),
            "fake-ip.mode" => self.fake_ip_mode.take().is_some(),
            _ => return None,
        };
        Some(removed)
    }

    pub(crate) fn append_entries(&self, updated_at: i64, out: &mut Vec<RuntimeOverrideEntry>) {
        if let Some(v) = self.enable {
            out.push(RuntimeOverrideEntry::new(
                "dns.enable",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.dns_hijack {
            out.push(RuntimeOverrideEntry::new(
                "dns.dns-hijack",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.ipv6 {
            out.push(RuntimeOverrideEntry::new(
                "dns.ipv6",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.mode {
            out.push(RuntimeOverrideEntry::new(
                "dns.mode",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.prefer {
            out.push(RuntimeOverrideEntry::new(
                "dns.prefer",
                "dns",
                serde_json::to_value(v).unwrap_or(Value::Null),
                updated_at,
            ));
        }
        if let Some(v) = self.cache_algorithm {
            out.push(RuntimeOverrideEntry::new(
                "dns.cache.algorithm",
                "dns",
                serde_json::to_value(v).unwrap_or(Value::Null),
                updated_at,
            ));
        }
        if let Some(v) = &self.ns {
            out.push(RuntimeOverrideEntry::new(
                "dns.ns",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.base_ns {
            out.push(RuntimeOverrideEntry::new(
                "dns.base-ns",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.proxy_ns {
            out.push(RuntimeOverrideEntry::new(
                "dns.proxy-ns",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.update_ns {
            out.push(RuntimeOverrideEntry::new(
                "dns.update-ns",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.fake_ip_v4 {
            out.push(RuntimeOverrideEntry::new(
                "dns.fake-ip.ipv4-range",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.fake_ip_v6 {
            out.push(RuntimeOverrideEntry::new(
                "dns.fake-ip.ipv6-range",
                "dns",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.fake_ip_mode {
            out.push(RuntimeOverrideEntry::new(
                "dns.fake-ip.mode",
                "dns",
                serde_json::to_value(v).unwrap_or(Value::Null),
                updated_at,
            ));
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(crate) struct TunRuntimePatch {
    pub(crate) stack: Option<calibox_tun::Stack>,
    pub(crate) mtu: Option<u16>,
    pub(crate) auto_route: Option<bool>,
    pub(crate) auto_redirect: Option<bool>,
    pub(crate) strict_route: Option<bool>,
    pub(crate) endpoint_independent_nat: Option<bool>,
    pub(crate) forward_icmp: Option<calibox_tun::ForwardIcmp>,
}

impl TunRuntimePatch {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn merge_from(&mut self, newer: &Self) {
        if let Some(v) = newer.stack {
            self.stack = Some(v);
        }
        if let Some(v) = newer.mtu {
            self.mtu = Some(v);
        }
        if let Some(v) = newer.auto_route {
            self.auto_route = Some(v);
        }
        if let Some(v) = newer.auto_redirect {
            self.auto_redirect = Some(v);
        }
        if let Some(v) = newer.strict_route {
            self.strict_route = Some(v);
        }
        if let Some(v) = newer.endpoint_independent_nat {
            self.endpoint_independent_nat = Some(v);
        }
        if let Some(v) = &newer.forward_icmp {
            self.forward_icmp = Some(*v);
        }
    }

    pub(crate) fn apply_to(&self, tun: &mut calibox_tun::Config) {
        if let Some(v) = self.stack {
            tun.stack = v;
        }
        if let Some(v) = self.mtu {
            tun.mtu = v;
        }
        if let Some(v) = self.auto_route {
            tun.auto_route = v;
        }
        if let Some(v) = self.auto_redirect {
            tun.auto_redirect = v;
        }
        if let Some(v) = self.strict_route {
            tun.strict_route = v;
        }
        if let Some(v) = self.endpoint_independent_nat {
            tun.endpoint_independent_nat = v;
        }
        if let Some(v) = &self.forward_icmp {
            tun.forward_icmp = *v;
        }
    }

    pub(crate) fn remove_subkey(&mut self, subkey: &str) -> Option<bool> {
        let removed = match subkey {
            "stack" => self.stack.take().is_some(),
            "mtu" => self.mtu.take().is_some(),
            "auto-route" | "auto-route" => self.auto_route.take().is_some(),
            "auto-redirect" | "auto-redirect" => self.auto_redirect.take().is_some(),
            "strict-route" | "strict-route" => self.strict_route.take().is_some(),
            "endpoint-independent-nat" | "fullcone" => {
                self.endpoint_independent_nat.take().is_some()
            }
            "forward-icmp" => self.forward_icmp.take().is_some(),
            _ => return None,
        };
        Some(removed)
    }

    pub(crate) fn append_entries(&self, updated_at: i64, out: &mut Vec<RuntimeOverrideEntry>) {
        if let Some(v) = self.stack {
            out.push(RuntimeOverrideEntry::new(
                "tun.stack",
                "tun",
                serde_json::to_value(v).unwrap_or(Value::Null),
                updated_at,
            ));
        }
        if let Some(v) = self.mtu {
            out.push(RuntimeOverrideEntry::new(
                "tun.mtu",
                "tun",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = &self.forward_icmp {
            out.push(RuntimeOverrideEntry::new(
                "tun.forward-icmp",
                "tun",
                serde_json::to_value(v).unwrap_or(Value::Null),
                updated_at,
            ));
        }
        if let Some(v) = self.auto_route {
            out.push(RuntimeOverrideEntry::new(
                "tun.auto-route",
                "tun",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.auto_redirect {
            out.push(RuntimeOverrideEntry::new(
                "tun.auto-redirect",
                "tun",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.strict_route {
            out.push(RuntimeOverrideEntry::new(
                "tun.strict-route",
                "tun",
                serde_json::json!(v),
                updated_at,
            ));
        }
        if let Some(v) = self.endpoint_independent_nat {
            out.push(RuntimeOverrideEntry::new(
                "tun.endpoint-independent-nat",
                "tun",
                serde_json::json!(v),
                updated_at,
            ));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct RuntimeOverrideEntry {
    pub(crate) key: String,
    pub(crate) category: &'static str,
    pub(crate) value: Value,
    pub(crate) updated_at: i64,
}

impl RuntimeOverrideEntry {
    pub(crate) fn new(
        key: impl Into<String>,
        category: &'static str,
        value: Value,
        updated_at: i64,
    ) -> Self {
        Self {
            key: key.into(),
            category,
            value,
            updated_at,
        }
    }
}

pub(crate) fn is_valid_override_key(key: &str) -> bool {
    let mut probe = SavedRuntimeConfig::default();
    probe.remove_key(key).is_some()
}

pub(crate) fn override_key_needs_generation_reload(key: &str) -> bool {
    matches!(
        key,
        "allow-lan" | "tun-enable" | "tun.enable" | "tun" | "tun-patch" | "dns" | "dns-patch"
    ) || key.starts_with("tun.")
        || key.starts_with("dns.")
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedRuntimeConfig {
    pub(crate) persist_enabled: Option<bool>,
    pub(crate) mode: Option<Mode>,
    pub(crate) mode_switch_behavior: Option<ModeSwitchBehavior>,
    pub(crate) log_level: Option<LogLevel>,
    pub(crate) find_process: Option<FindMode>,
    pub(crate) sniffing: Option<bool>,
    pub(crate) unified_delay: Option<bool>,
    pub(crate) allow_lan: Option<bool>,
    pub(crate) tun_enable: Option<bool>,
    pub(crate) stats_persist: Option<bool>,
    pub(crate) stats_users: Option<bool>,
    pub(crate) stats_connections: Option<bool>,
    pub(crate) stats_apps: Option<bool>,
    pub(crate) stats_history: Option<bool>,
    pub(crate) dns_patch: Option<DnsRuntimePatch>,
    pub(crate) tun_patch: Option<TunRuntimePatch>,
}

impl SavedRuntimeConfig {
    pub(crate) fn has_overrides(&self) -> bool {
        self.mode.is_some()
            || self.mode_switch_behavior.is_some()
            || self.log_level.is_some()
            || self.find_process.is_some()
            || self.sniffing.is_some()
            || self.unified_delay.is_some()
            || self.allow_lan.is_some()
            || self.tun_enable.is_some()
            || self.stats_persist.is_some()
            || self.stats_users.is_some()
            || self.stats_connections.is_some()
            || self.stats_apps.is_some()
            || self.stats_history.is_some()
            || self.dns_patch.as_ref().is_some_and(|p| !p.is_empty())
            || self.tun_patch.as_ref().is_some_and(|p| !p.is_empty())
    }

    pub(crate) fn merge_from(&mut self, newer: &Self) {
        if let Some(v) = newer.persist_enabled {
            self.persist_enabled = Some(v);
        }
        if let Some(v) = newer.mode {
            self.mode = Some(v);
        }
        if let Some(v) = newer.mode_switch_behavior {
            self.mode_switch_behavior = Some(v);
        }
        if let Some(v) = newer.log_level {
            self.log_level = Some(v);
        }
        if let Some(v) = newer.find_process {
            self.find_process = Some(v);
        }
        if let Some(v) = newer.sniffing {
            self.sniffing = Some(v);
        }
        if let Some(v) = newer.unified_delay {
            self.unified_delay = Some(v);
        }
        if let Some(v) = newer.allow_lan {
            self.allow_lan = Some(v);
        }
        if let Some(v) = newer.tun_enable {
            self.tun_enable = Some(v);
        }
        if let Some(v) = newer.stats_persist {
            self.stats_persist = Some(v);
        }
        if let Some(v) = newer.stats_users {
            self.stats_users = Some(v);
        }
        if let Some(v) = newer.stats_connections {
            self.stats_connections = Some(v);
        }
        if let Some(v) = newer.stats_apps {
            self.stats_apps = Some(v);
        }
        if let Some(v) = newer.stats_history {
            self.stats_history = Some(v);
        }
        if let Some(dp) = &newer.dns_patch
            && !dp.is_empty()
        {
            match &mut self.dns_patch {
                Some(existing) => existing.merge_from(dp),
                None => self.dns_patch = Some(dp.clone()),
            }
        }
        if let Some(tp) = &newer.tun_patch
            && !tp.is_empty()
        {
            match &mut self.tun_patch {
                Some(existing) => existing.merge_from(tp),
                None => self.tun_patch = Some(tp.clone()),
            }
        }
    }

    pub(crate) fn clear_overrides(&mut self) {
        let persist = self.persist_enabled;
        *self = Self {
            persist_enabled: persist,
            ..Default::default()
        };
    }

    pub(crate) fn remove_key(&mut self, key: &str) -> Option<bool> {
        let removed = match key {
            "mode" => self.mode.take().is_some(),
            "mode-switch-behavior" => self.mode_switch_behavior.take().is_some(),
            "log-level" => self.log_level.take().is_some(),
            "find-process" => self.find_process.take().is_some(),
            "sniffing" => self.sniffing.take().is_some(),
            "unified-delay" => self.unified_delay.take().is_some(),
            "allow-lan" => self.allow_lan.take().is_some(),
            "tun-enable" | "tun.enable" => self.tun_enable.take().is_some(),
            "stats-persist" | "stats.persist" => self.stats_persist.take().is_some(),
            "stats-users" | "stats.users" => self.stats_users.take().is_some(),
            "stats-connections" | "stats.connections" => self.stats_connections.take().is_some(),
            "stats-apps" | "stats.apps" => self.stats_apps.take().is_some(),
            "stats-history" | "stats.history" => self.stats_history.take().is_some(),
            "dns" | "dns-patch" => self.dns_patch.take().is_some_and(|p| !p.is_empty()),
            "tun-patch" => self.tun_patch.take().is_some_and(|p| !p.is_empty()),
            "tun" => {
                let en = self.tun_enable.take().is_some();
                let tp = self.tun_patch.take().is_some_and(|p| !p.is_empty());
                en || tp
            }
            _ => {
                if let Some(sub) = key.strip_prefix("dns.") {
                    if let Some(patch) = &mut self.dns_patch {
                        let r = patch.remove_subkey(sub)?;
                        if patch.is_empty() {
                            self.dns_patch = None;
                        }
                        r
                    } else {
                        let mut dummy = DnsRuntimePatch::default();
                        let _ = dummy.remove_subkey(sub)?;
                        false
                    }
                } else if let Some(sub) = key.strip_prefix("tun.") {
                    if let Some(patch) = &mut self.tun_patch {
                        let r = patch.remove_subkey(sub)?;
                        if patch.is_empty() {
                            self.tun_patch = None;
                        }
                        r
                    } else {
                        let mut dummy = TunRuntimePatch::default();
                        let _ = dummy.remove_subkey(sub)?;
                        false
                    }
                } else {
                    return None;
                }
            }
        };
        Some(removed)
    }
}

/// Persistent storage for `PATCH /configs` when `config.persist.runtime-config` is enabled (`data-dir/config.db`).
pub(crate) struct RuntimeConfigStore {
    conn: Mutex<Connection>,
}

impl RuntimeConfigStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(
            data_dir,
            "config.db",
            "FULL",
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

    /// Opens `data-dir/config.db` only when the file already exists on disk,
    /// avoiding creating `config.db` when runtime persistence is turned off.
    pub(crate) fn open_if_exists(data_dir: &Path) -> Result<Option<Self>> {
        if !data_dir.join("config.db").is_file() {
            return Ok(None);
        }
        Self::open(data_dir).map(Some)
    }

    /// Opens `config.db` for startup. When no file exists yet and one cannot be created
    /// (read-only or full data-dir) there are no saved overrides to lose, so this warns and
    /// returns `None`; an existing file that cannot be read stays an error.
    pub(crate) fn open_for_startup(data_dir: &Path) -> Result<Option<Self>> {
        match Self::open(data_dir) {
            Ok(store) => Ok(Some(store)),
            Err(error) if data_dir.join("config.db").exists() => Err(error),
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "config.db cannot be created; runtime config changes will not be persisted"
                );
                Ok(None)
            }
        }
    }

    /// Resolves whether runtime persistence is active, honoring any persisted
    /// `persist-runtime-config` toggle stored in `config.db` over `yaml_default`.
    pub(crate) fn effective_persist_enabled(
        data_dir: Option<&Path>,
        yaml_default: bool,
    ) -> Result<bool> {
        let Some(dir) = data_dir else {
            return Ok(yaml_default);
        };
        let Some(store) = Self::open_if_exists(dir)? else {
            return Ok(yaml_default);
        };
        Ok(store.load()?.persist_enabled.unwrap_or(yaml_default))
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
                "persist-runtime-config" => match value.as_str() {
                    "true" => out.persist_enabled = Some(true),
                    "false" => out.persist_enabled = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted persist-runtime-config"),
                },
                "mode" => match serde_json::from_value::<Mode>(Value::String(value.clone())) {
                    Ok(mode) => out.mode = Some(mode),
                    Err(err) => tracing::warn!(%err, value, "ignoring invalid persisted mode"),
                },
                "mode-switch-behavior" => {
                    match serde_json::from_value::<ModeSwitchBehavior>(Value::String(value.clone()))
                    {
                        Ok(behavior) => out.mode_switch_behavior = Some(behavior),
                        Err(err) => tracing::warn!(
                            %err,
                            value,
                            "ignoring invalid persisted mode-switch-behavior"
                        ),
                    }
                }
                "log-level" => {
                    match serde_json::from_value::<LogLevel>(Value::String(value.clone())) {
                        Ok(level) => out.log_level = Some(level),
                        Err(err) => {
                            tracing::warn!(%err, value, "ignoring invalid persisted log-level");
                        }
                    }
                }
                "find-process" => {
                    match serde_json::from_value::<FindMode>(Value::String(value.clone())) {
                        Ok(mode) => out.find_process = Some(mode),
                        Err(err) => {
                            tracing::warn!(%err, value, "ignoring invalid persisted find-process");
                        }
                    }
                }
                "sniffing" => match value.as_str() {
                    "true" => out.sniffing = Some(true),
                    "false" => out.sniffing = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted sniffing"),
                },
                "unified-delay" => match value.as_str() {
                    "true" => out.unified_delay = Some(true),
                    "false" => out.unified_delay = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted unified-delay"),
                },
                "allow-lan" => match value.as_str() {
                    "true" => out.allow_lan = Some(true),
                    "false" => out.allow_lan = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted allow-lan"),
                },
                "tun-enable" => match value.as_str() {
                    "true" => out.tun_enable = Some(true),
                    "false" => out.tun_enable = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted tun-enable"),
                },
                "stats-persist" => match value.as_str() {
                    "true" => out.stats_persist = Some(true),
                    "false" => out.stats_persist = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted stats-persist"),
                },
                "stats-users" => match value.as_str() {
                    "true" => out.stats_users = Some(true),
                    "false" => out.stats_users = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted stats-users"),
                },
                "stats-connections" => match value.as_str() {
                    "true" => out.stats_connections = Some(true),
                    "false" => out.stats_connections = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted stats-connections"),
                },
                "stats-apps" => match value.as_str() {
                    "true" => out.stats_apps = Some(true),
                    "false" => out.stats_apps = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted stats-apps"),
                },
                "stats-history" => match value.as_str() {
                    "true" => out.stats_history = Some(true),
                    "false" => out.stats_history = Some(false),
                    _ => tracing::warn!(value, "ignoring invalid persisted stats-history"),
                },
                "dns-patch" => match serde_json::from_str::<DnsRuntimePatch>(&value) {
                    Ok(patch) if !patch.is_empty() => out.dns_patch = Some(patch),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "ignoring invalid persisted dns-patch"),
                },
                "tun-patch" => match serde_json::from_str::<TunRuntimePatch>(&value) {
                    Ok(patch) if !patch.is_empty() => out.tun_patch = Some(patch),
                    Ok(_) => {}
                    Err(err) => tracing::warn!(%err, "ignoring invalid persisted tun-patch"),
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
        if let Some(persist) = updates.persist_enabled {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params![
                    "persist-runtime-config",
                    if persist { "true" } else { "false" },
                    ts
                ],
            )?;
        }
        if let Some(mode) = updates.mode {
            let val = serde_json::to_value(mode)?;
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["mode", val.as_str().unwrap_or("rule"), ts],
            )?;
        }
        if let Some(behavior) = updates.mode_switch_behavior {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["mode-switch-behavior", behavior.as_str(), ts],
            )?;
        }
        if let Some(level) = updates.log_level {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["log-level", level.as_str(), ts],
            )?;
        }
        if let Some(process) = updates.find_process {
            let val = serde_json::to_value(process)?;
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["find-process", val.as_str().unwrap_or("on-demand"), ts],
            )?;
        }
        if let Some(sniffing) = updates.sniffing {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["sniffing", if sniffing { "true" } else { "false" }, ts],
            )?;
        }
        if let Some(unified) = updates.unified_delay {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["unified-delay", if unified { "true" } else { "false" }, ts],
            )?;
        }
        if let Some(allow_lan) = updates.allow_lan {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["allow-lan", if allow_lan { "true" } else { "false" }, ts],
            )?;
        }
        if let Some(tun_enable) = updates.tun_enable {
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["tun-enable", if tun_enable { "true" } else { "false" }, ts],
            )?;
        }
        for (k, opt) in [
            ("stats-persist", updates.stats_persist),
            ("stats-users", updates.stats_users),
            ("stats-connections", updates.stats_connections),
            ("stats-apps", updates.stats_apps),
            ("stats-history", updates.stats_history),
        ] {
            if let Some(flag) = opt {
                tx.execute(
                    "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                    params![k, if flag { "true" } else { "false" }, ts],
                )?;
            }
        }
        if let Some(patch) = &updates.dns_patch {
            let mut merged = tx
                .query_row(
                    "SELECT value FROM runtime_config WHERE key = 'dns-patch'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str::<DnsRuntimePatch>(&raw).ok())
                .unwrap_or_default();
            merged.merge_from(patch);
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["dns-patch", serde_json::to_string(&merged)?, ts],
            )?;
        }
        if let Some(patch) = &updates.tun_patch {
            let mut merged = tx
                .query_row(
                    "SELECT value FROM runtime_config WHERE key = 'tun-patch'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .and_then(|raw| serde_json::from_str::<TunRuntimePatch>(&raw).ok())
                .unwrap_or_default();
            merged.merge_from(patch);
            tx.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
                params!["tun-patch", serde_json::to_string(&merged)?, ts],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn list_entries(&self) -> Result<Vec<RuntimeOverrideEntry>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT key, value, updated_at FROM runtime_config ORDER BY key ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (key, value, updated_at) = row?;
            match key.as_str() {
                "persist-runtime-config" => {}
                "mode" => {
                    if let Ok(mode) = serde_json::from_value::<Mode>(Value::String(value)) {
                        out.push(RuntimeOverrideEntry::new(
                            "mode",
                            "general",
                            serde_json::to_value(mode).unwrap_or(Value::Null),
                            updated_at,
                        ));
                    }
                }
                "mode-switch-behavior" => {
                    if let Ok(behavior) =
                        serde_json::from_value::<ModeSwitchBehavior>(Value::String(value))
                    {
                        out.push(RuntimeOverrideEntry::new(
                            "mode-switch-behavior",
                            "general",
                            serde_json::json!(behavior.as_str()),
                            updated_at,
                        ));
                    }
                }
                "log-level" => {
                    if let Ok(level) = serde_json::from_value::<LogLevel>(Value::String(value)) {
                        out.push(RuntimeOverrideEntry::new(
                            "log-level",
                            "general",
                            serde_json::json!(level.as_str()),
                            updated_at,
                        ));
                    }
                }
                "find-process" => {
                    if let Ok(pm) = serde_json::from_value::<FindMode>(Value::String(value)) {
                        out.push(RuntimeOverrideEntry::new(
                            "find-process",
                            "general",
                            serde_json::to_value(pm).unwrap_or(Value::Null),
                            updated_at,
                        ));
                    }
                }
                "sniffing" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "sniffing",
                            "general",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "unified-delay" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "unified-delay",
                            "general",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "allow-lan" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "allow-lan",
                            "general",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "tun-enable" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "tun.enable",
                            "tun",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "stats-persist" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "stats.persist",
                            "stats",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "stats-users" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "stats.users",
                            "stats",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "stats-connections" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "stats.connections",
                            "stats",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "stats-apps" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "stats.apps",
                            "stats",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "stats-history" => {
                    if matches!(value.as_str(), "true" | "false") {
                        out.push(RuntimeOverrideEntry::new(
                            "stats.history",
                            "stats",
                            serde_json::json!(value == "true"),
                            updated_at,
                        ));
                    }
                }
                "dns-patch" => {
                    if let Ok(patch) = serde_json::from_str::<DnsRuntimePatch>(&value) {
                        patch.append_entries(updated_at, &mut out);
                    }
                }
                "tun-patch" => {
                    if let Ok(patch) = serde_json::from_str::<TunRuntimePatch>(&value) {
                        patch.append_entries(updated_at, &mut out);
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    pub(crate) fn count_entries(&self) -> Result<usize> {
        Ok(self.list_entries()?.len())
    }

    /// Removes a single override key (supporting canonical dotted keys like `dns.ipv6`, `tun.mtu`,
    /// `stats.persist`, `tun.enable` as well as raw row keys). Returns `Ok(None)` if `key` is not a
    /// valid override key, or `Ok(Some(removed))` indicating whether an entry was actually deleted.
    pub(crate) fn remove_key(&self, key: &str) -> Result<Option<bool>> {
        if !is_valid_override_key(key) {
            return Ok(None);
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let direct_row_key = match key {
            "mode" => Some("mode"),
            "mode-switch-behavior" => Some("mode-switch-behavior"),
            "log-level" => Some("log-level"),
            "find-process" => Some("find-process"),
            "sniffing" => Some("sniffing"),
            "unified-delay" => Some("unified-delay"),
            "allow-lan" => Some("allow-lan"),
            "tun-enable" | "tun.enable" => Some("tun-enable"),
            "stats-persist" | "stats.persist" => Some("stats-persist"),
            "stats-users" | "stats.users" => Some("stats-users"),
            "stats-connections" | "stats.connections" => Some("stats-connections"),
            "stats-apps" | "stats.apps" => Some("stats-apps"),
            "stats-history" | "stats.history" => Some("stats-history"),
            "dns" | "dns-patch" => Some("dns-patch"),
            "tun-patch" => Some("tun-patch"),
            _ => None,
        };
        let removed = if let Some(col) = direct_row_key {
            tx.execute("DELETE FROM runtime_config WHERE key = ?1", [col])? > 0
        } else if key == "tun" {
            let n1 = tx.execute("DELETE FROM runtime_config WHERE key = 'tun-enable'", [])?;
            let n2 = tx.execute("DELETE FROM runtime_config WHERE key = 'tun-patch'", [])?;
            (n1 + n2) > 0
        } else if let Some(sub) = key.strip_prefix("dns.") {
            let existing = tx
                .query_row(
                    "SELECT value, updated_at FROM runtime_config WHERE key = 'dns-patch'",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            if let Some((raw, prev_ts)) = existing
                && let Ok(mut patch) = serde_json::from_str::<DnsRuntimePatch>(&raw)
            {
                let Some(was_set) = patch.remove_subkey(sub) else {
                    return Ok(None);
                };
                if was_set {
                    if patch.is_empty() {
                        tx.execute("DELETE FROM runtime_config WHERE key = 'dns-patch'", [])?;
                    } else {
                        tx.execute(
                            "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES ('dns-patch', ?1, ?2)",
                            params![serde_json::to_string(&patch)?, prev_ts],
                        )?;
                    }
                }
                was_set
            } else {
                false
            }
        } else if let Some(sub) = key.strip_prefix("tun.") {
            let existing = tx
                .query_row(
                    "SELECT value, updated_at FROM runtime_config WHERE key = 'tun-patch'",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?;
            if let Some((raw, prev_ts)) = existing
                && let Ok(mut patch) = serde_json::from_str::<TunRuntimePatch>(&raw)
            {
                let Some(was_set) = patch.remove_subkey(sub) else {
                    return Ok(None);
                };
                if was_set {
                    if patch.is_empty() {
                        tx.execute("DELETE FROM runtime_config WHERE key = 'tun-patch'", [])?;
                    } else {
                        tx.execute(
                            "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES ('tun-patch', ?1, ?2)",
                            params![serde_json::to_string(&patch)?, prev_ts],
                        )?;
                    }
                }
                was_set
            } else {
                false
            }
        } else {
            return Ok(None);
        };
        tx.commit()?;
        Ok(Some(removed))
    }

    /// Clears all persisted runtime config overrides while keeping any `persist-runtime-config`
    /// preference row intact.
    pub(crate) fn clear_overrides(&self) -> Result<usize> {
        let conn = self.conn.lock();
        let count = conn.execute(
            "DELETE FROM runtime_config WHERE key != 'persist-runtime-config'",
            [],
        )?;
        Ok(count)
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedBucketRow {
    pub key: String,
    pub upload: u64,
    pub download: u64,
    pub connections: u64,
    pub uid: Option<u32>,
    pub process: Option<String>,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedStatsSnapshot {
    pub closed_total: u64,
    pub global_up: u64,
    pub global_down: u64,
    pub reset_at: i64,
    pub updated_at: i64,
    pub inbounds: Vec<PersistedBucketRow>,
    pub outbounds: Vec<PersistedBucketRow>,
    pub apps: Vec<PersistedBucketRow>,
    pub domains: Vec<PersistedBucketRow>,
    pub users: Vec<PersistedBucketRow>,
    pub accounts: Vec<(String, u64, u64)>,
}

pub(crate) const STAT_DB_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS stat_buckets (
    dimension TEXT NOT NULL,
    key TEXT NOT NULL,
    upload INTEGER NOT NULL DEFAULT 0,
    download INTEGER NOT NULL DEFAULT 0,
    connections INTEGER NOT NULL DEFAULT 0,
    uid INTEGER,
    process TEXT,
    PRIMARY KEY (dimension, key)
);
CREATE TABLE IF NOT EXISTS stat_accounts (
    name TEXT PRIMARY KEY,
    upload INTEGER NOT NULL DEFAULT 0,
    download INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS stat_meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS stat_sync_baseline (
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    sync_seq INTEGER NOT NULL DEFAULT 0,
    reset_at INTEGER NOT NULL DEFAULT 0,
    merged_up INTEGER NOT NULL DEFAULT 0,
    merged_down INTEGER NOT NULL DEFAULT 0,
    merged_conn INTEGER NOT NULL DEFAULT 0,
    root_up INTEGER NOT NULL DEFAULT 0,
    root_down INTEGER NOT NULL DEFAULT 0,
    root_conn INTEGER NOT NULL DEFAULT 0,
    vpn_up INTEGER NOT NULL DEFAULT 0,
    vpn_down INTEGER NOT NULL DEFAULT 0,
    vpn_conn INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scope, key)
);
CREATE TABLE IF NOT EXISTS stat_history_keys (
    id INTEGER PRIMARY KEY,
    dimension INTEGER NOT NULL,
    key TEXT NOT NULL,
    UNIQUE (dimension, key)
);
CREATE TABLE IF NOT EXISTS stat_history (
    step INTEGER NOT NULL,
    dimension INTEGER NOT NULL,
    start INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    upload INTEGER NOT NULL,
    download INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    PRIMARY KEY (step, dimension, start, key_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stat_history_start (
    step INTEGER NOT NULL,
    dimension INTEGER NOT NULL,
    start INTEGER NOT NULL,
    key_id INTEGER NOT NULL,
    upload INTEGER NOT NULL,
    download INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    PRIMARY KEY (step, dimension, start, key_id)
) WITHOUT ROWID;";

/// Persistent storage for multi-dimensional traffic statistics (`data-dir/stat.db`).
pub(crate) struct StatStore {
    pub(crate) conn: Mutex<Connection>,
}

impl StatStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(data_dir, "stat.db", "NORMAL", STAT_DB_SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn load(&self) -> Result<PersistedStatsSnapshot> {
        let conn = self.conn.lock();
        let mut snap = PersistedStatsSnapshot::default();
        {
            let mut meta_stmt = conn.prepare("SELECT key, value FROM stat_meta")?;
            let rows = meta_stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (k, v) = row?;
                let u = v.max(0) as u64;
                match k.as_str() {
                    "closed_total" => snap.closed_total = u,
                    "global_up" => snap.global_up = u,
                    "global_down" => snap.global_down = u,
                    "reset_at" => snap.reset_at = v,
                    "updated_at" => snap.updated_at = v,
                    _ => {}
                }
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT dimension, key, upload, download, connections, uid, process FROM stat_buckets",
            )?;
            let rows = stmt.query_map([], |row| {
                let dim: String = row.get(0)?;
                let key: String = row.get(1)?;
                let upload = row.get::<_, i64>(2)?.max(0) as u64;
                let download = row.get::<_, i64>(3)?.max(0) as u64;
                let connections = row.get::<_, i64>(4)?.max(0) as u64;
                let uid = row
                    .get::<_, Option<i64>>(5)?
                    .and_then(|u| u32::try_from(u).ok());
                let process: Option<String> = row.get(6)?;
                Ok((
                    dim,
                    PersistedBucketRow {
                        key,
                        upload,
                        download,
                        connections,
                        uid,
                        process,
                    },
                ))
            })?;
            for row in rows {
                let (dim, bucket) = row?;
                match dim.as_str() {
                    "inbounds" => snap.inbounds.push(bucket),
                    "outbounds" => snap.outbounds.push(bucket),
                    "apps" => snap.apps.push(bucket),
                    "domains" => snap.domains.push(bucket),
                    "users" => snap.users.push(bucket),
                    _ => {}
                }
            }
        }
        {
            let mut acc_stmt = conn.prepare("SELECT name, upload, download FROM stat_accounts")?;
            let rows = acc_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?.max(0) as u64,
                    row.get::<_, i64>(2)?.max(0) as u64,
                ))
            })?;
            for row in rows {
                snap.accounts.push(row?);
            }
        }
        Ok(snap)
    }

    /// Writes only the rows that changed.
    pub(crate) fn save(&self, snap: &PersistedStatsSnapshot) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let ts = now_epoch();
        let clamp = |v: u64| v.min(i64::MAX as u64) as i64;
        type Row = (i64, i64, i64, Option<i64>, Option<String>);
        {
            let mut old: HashMap<(String, String), Row> = tx
                .prepare_cached(
                    "SELECT dimension, key, upload, download, connections, uid, process
                     FROM stat_buckets",
                )?
                .query_map([], |r| {
                    Ok((
                        (r.get(0)?, r.get(1)?),
                        (r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?),
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO stat_buckets
                     (dimension, key, upload, download, connections, uid, process)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (dim, list) in [
                ("inbounds", &snap.inbounds),
                ("outbounds", &snap.outbounds),
                ("apps", &snap.apps),
                ("domains", &snap.domains),
                ("users", &snap.users),
            ] {
                for b in list {
                    let row = (
                        clamp(b.upload),
                        clamp(b.download),
                        clamp(b.connections),
                        b.uid.map(i64::from),
                        b.process.clone(),
                    );
                    if old.remove(&(dim.to_owned(), b.key.clone())).as_ref() == Some(&row) {
                        continue;
                    }
                    stmt.execute(params![dim, b.key, row.0, row.1, row.2, row.3, row.4])?;
                }
            }
            let mut gone =
                tx.prepare_cached("DELETE FROM stat_buckets WHERE dimension = ?1 AND key = ?2")?;
            for (dim, key) in old.keys() {
                gone.execute(params![dim, key])?;
            }
        }
        tx.execute("DELETE FROM stat_accounts", [])?;
        {
            let mut acc_stmt = tx.prepare_cached(
                "INSERT INTO stat_accounts (name, upload, download) VALUES (?1, ?2, ?3)",
            )?;
            for (name, up, down) in &snap.accounts {
                acc_stmt.execute(params![name, clamp(*up), clamp(*down)])?;
            }
        }
        {
            let mut meta_stmt =
                tx.prepare_cached("INSERT OR REPLACE INTO stat_meta (key, value) VALUES (?1, ?2)")?;
            meta_stmt.execute(params!["closed_total", clamp(snap.closed_total)])?;
            meta_stmt.execute(params!["global_up", clamp(snap.global_up)])?;
            meta_stmt.execute(params!["global_down", clamp(snap.global_down)])?;
            meta_stmt.execute(params!["updated_at", ts])?;
            if snap.reset_at > 0 {
                meta_stmt.execute(params!["reset_at", snap.reset_at])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn clear(&self) -> Result<()> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let ts = now_epoch();
        tx.execute("DELETE FROM stat_buckets", [])?;
        tx.execute("DELETE FROM stat_accounts", [])?;
        tx.execute("DELETE FROM stat_sync_baseline", [])?;
        for (k, v) in [
            ("closed_total", 0i64),
            ("global_up", 0i64),
            ("global_down", 0i64),
            ("updated_at", ts),
            ("reset_at", ts),
        ] {
            tx.execute(
                "INSERT OR REPLACE INTO stat_meta (key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Persistent storage for proxy/group delay test history when `config.persist.test-history` is enabled (`data-dir/history.db`).
pub(crate) struct HistoryStore {
    conn: Mutex<Connection>,
}

impl HistoryStore {
    pub(crate) fn open(data_dir: &Path) -> Result<Self> {
        let conn = open_db(
            data_dir,
            "history.db",
            "NORMAL",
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
    fn select_store_persists_selections_and_overrides() -> Result<()> {
        let dir = tempfile::tempdir()?;
        {
            let store = SelectStore::open(dir.path())?;
            store.set_group_selection("pick", "node-a")?;
            store.set_dialer_override("edge", Some("relay-1"))?;
        }

        let reopened = SelectStore::open(dir.path())?;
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

        let expected_dns = DnsRuntimePatch {
            prefer: Some(calibox_dns::Preference::Ipv4),
            ipv6: Some(false),
            ..Default::default()
        };
        let expected_tun = TunRuntimePatch {
            mtu: Some(1400),
            ..Default::default()
        };
        store.save(&SavedRuntimeConfig {
            persist_enabled: None,
            mode: Some(Mode::Global),
            mode_switch_behavior: Some(ModeSwitchBehavior::KeepConn),
            log_level: Some(LogLevel::Debug),
            find_process: Some(FindMode::Always),
            sniffing: Some(false),
            unified_delay: Some(true),
            allow_lan: Some(true),
            tun_enable: Some(false),
            stats_persist: Some(true),
            stats_users: Some(false),
            stats_connections: Some(true),
            stats_apps: Some(false),
            stats_history: Some(true),
            dns_patch: Some(expected_dns.clone()),
            tun_patch: Some(expected_tun.clone()),
        })?;
        assert_eq!(
            store.load()?,
            SavedRuntimeConfig {
                persist_enabled: None,
                mode: Some(Mode::Global),
                mode_switch_behavior: Some(ModeSwitchBehavior::KeepConn),
                log_level: Some(LogLevel::Debug),
                find_process: Some(FindMode::Always),
                sniffing: Some(false),
                unified_delay: Some(true),
                allow_lan: Some(true),
                tun_enable: Some(false),
                stats_persist: Some(true),
                stats_users: Some(false),
                stats_connections: Some(true),
                stats_apps: Some(false),
                stats_history: Some(true),
                dns_patch: Some(expected_dns.clone()),
                tun_patch: Some(expected_tun.clone()),
            }
        );

        // Corrupt one key directly and confirm valid keys still load cleanly.
        {
            let conn = store.conn.lock();
            conn.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, 0)",
                params!["mode", "bogus"],
            )?;
            conn.execute(
                "INSERT OR REPLACE INTO runtime_config (key, value, updated_at) VALUES (?1, ?2, 0)",
                params!["mode-switch-behavior", "trans-conn"],
            )?;
        }
        assert_eq!(
            store.load()?,
            SavedRuntimeConfig {
                persist_enabled: None,
                mode: None,
                mode_switch_behavior: None,
                log_level: Some(LogLevel::Debug),
                find_process: Some(FindMode::Always),
                sniffing: Some(false),
                unified_delay: Some(true),
                allow_lan: Some(true),
                tun_enable: Some(false),
                stats_persist: Some(true),
                stats_users: Some(false),
                stats_connections: Some(true),
                stats_apps: Some(false),
                stats_history: Some(true),
                dns_patch: Some(expected_dns),
                tun_patch: Some(expected_tun),
            }
        );

        // Restore valid mode-switch-behavior to verify list_entries and remove_key.
        store.save(&SavedRuntimeConfig {
            persist_enabled: Some(true),
            mode_switch_behavior: Some(ModeSwitchBehavior::KeepConn),
            ..Default::default()
        })?;
        assert!(RuntimeConfigStore::effective_persist_enabled(
            Some(dir.path()),
            false
        )?);
        let entries = store.list_entries()?;
        assert!(entries.iter().any(|e| {
            e.key == "mode-switch-behavior" && e.value == serde_json::json!("keep-conn")
        }));
        assert!(
            entries
                .iter()
                .any(|e| e.key == "dns.ipv6" && e.value == serde_json::json!(false))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.key == "tun.mtu" && e.value == serde_json::json!(1400))
        );
        assert!(
            entries
                .iter()
                .any(|e| e.key == "stats.persist" && e.value == serde_json::json!(true))
        );

        assert_eq!(store.remove_key("mode-switch-behavior")?, Some(true));
        assert_eq!(store.remove_key("mode-switch-behavior")?, Some(false));
        assert_eq!(store.load()?.mode_switch_behavior, None);

        assert_eq!(store.remove_key("unknown-field")?, None);
        assert_eq!(store.remove_key("dns.ipv6")?, Some(true));
        assert_eq!(store.remove_key("dns.ipv6")?, Some(false));
        assert_eq!(
            store.load()?.dns_patch,
            Some(DnsRuntimePatch {
                prefer: Some(calibox_dns::Preference::Ipv4),
                ipv6: None,
                ..Default::default()
            })
        );
        assert_eq!(store.remove_key("dns.prefer")?, Some(true));
        assert_eq!(store.load()?.dns_patch, None);

        store.clear_overrides()?;
        assert!(store.list_entries()?.is_empty());
        assert_eq!(store.load()?.persist_enabled, Some(true));

        let empty_dir = tempfile::tempdir()?;
        assert!(RuntimeConfigStore::open_if_exists(empty_dir.path())?.is_none());
        assert!(!empty_dir.path().join("config.db").exists());
        Ok(())
    }

    #[test]
    fn stat_store_persists_snapshots_and_clears_stat_db() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = StatStore::open(dir.path())?;
        assert!(dir.path().join("stat.db").is_file());
        assert_eq!(store.load()?, PersistedStatsSnapshot::default());

        let snap = PersistedStatsSnapshot {
            closed_total: 42,
            global_up: 1200,
            global_down: 8400,
            reset_at: 0,
            updated_at: 0,
            inbounds: vec![PersistedBucketRow {
                key: "tun".into(),
                upload: 1200,
                download: 8400,
                connections: 42,
                uid: None,
                process: None,
            }],
            outbounds: vec![PersistedBucketRow {
                key: "hk-01".into(),
                upload: 1200,
                download: 8400,
                connections: 42,
                uid: None,
                process: None,
            }],
            apps: vec![PersistedBucketRow {
                key: "com.android.chrome".into(),
                upload: 1000,
                download: 8000,
                connections: 30,
                uid: Some(10145),
                process: Some("com.android.chrome".into()),
            }],
            domains: vec![PersistedBucketRow {
                key: "api.github.com".into(),
                upload: 1000,
                download: 8000,
                connections: 30,
                uid: None,
                process: None,
            }],
            users: vec![PersistedBucketRow {
                key: "alice".into(),
                upload: 500,
                download: 1500,
                connections: 5,
                uid: None,
                process: None,
            }],
            accounts: vec![("alice".into(), 500, 1500)],
        };
        store.save(&snap)?;

        let reopened = StatStore::open(dir.path())?;
        let loaded = reopened.load()?;
        assert_eq!(loaded.closed_total, 42);
        assert_eq!(loaded.global_up, 1200);
        assert_eq!(loaded.global_down, 8400);
        assert_eq!(loaded.apps, snap.apps);
        assert_eq!(loaded.users, snap.users);
        assert_eq!(loaded.accounts, snap.accounts);
        assert!(loaded.updated_at > 0);

        reopened.clear()?;
        let cleared = reopened.load()?;
        assert_eq!(cleared.closed_total, 0);
        assert_eq!(cleared.global_up, 0);
        assert!(cleared.apps.is_empty());
        assert!(cleared.accounts.is_empty());
        assert!(cleared.reset_at > 0);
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
