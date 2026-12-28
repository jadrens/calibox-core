//! Both address families share a domain lease and expiry time.
mod allocation;
mod cache;
mod debug;
mod dial;
mod filter;
mod hosts;
mod lab;
mod mapping;
mod quic;
use allocation::AddressSpace;
pub use allocation::{AllocationMode, FakeIp};
pub use cache::{Algorithm, Cache};
pub use hosts::{Addresses, Hosts};
pub use lab::{DnsLabConfig, DnsLabQ2Type, DnsLabStrategy, build_lab_dns_query};
pub use quic::PreferQuic;
mod server;
mod tunnel;
mod upstream;
use anyhow::{Context, Result, ensure};
use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicI64, AtomicU64, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn validate_dns_wire_counts(raw: &[u8]) -> Result<()> {
    ensure!(raw.len() >= 12, "truncated DNS header");
    let qd = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
    let an = usize::from(u16::from_be_bytes([raw[6], raw[7]]));
    let ns = usize::from(u16::from_be_bytes([raw[8], raw[9]]));
    let ar = usize::from(u16::from_be_bytes([raw[10], raw[11]]));
    let rr_total = an.saturating_add(ns).saturating_add(ar);
    let min_bytes = 12usize
        .saturating_add(qd.saturating_mul(5))
        .saturating_add(rr_total.saturating_mul(11));
    ensure!(
        min_bytes <= raw.len(),
        "DNS header record counts exceed packet length"
    );
    Ok(())
}

pub(crate) fn decode_dns_message(raw: &[u8]) -> Result<hickory_proto::op::Message> {
    validate_dns_wire_counts(raw)?;
    hickory_proto::op::Message::from_vec(raw).context("decode DNS message")
}

/// How the servers of one list (`ns`, `base-ns`, `proxy-ns` or `update-ns`) are queried.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConcurrencyPolicy {
    /// All at once; the first valid answer wins.
    #[default]
    Race,
    /// In order; the next server is asked when one fails or takes too long.
    Fallback,
}

/// Local destination address order. A and AAAA queries keep their requested family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Preference {
    #[default]
    Default,
    Ipv4,
    Ipv6,
}

impl Preference {
    pub fn order(self, addresses: &mut [SocketAddr]) {
        match self {
            Self::Default => {}
            Self::Ipv4 => addresses.sort_by_key(SocketAddr::is_ipv6),
            Self::Ipv6 => addresses.sort_by_key(SocketAddr::is_ipv4),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub listen: SocketAddr,
    pub enable: bool,
    #[serde(rename = "ipv6")]
    pub ipv6: bool,
    pub mode: String,
    pub prefer: Preference,
    #[serde(rename = "hijack-dns")]
    pub dns_hijack: bool,
    pub fake_ip: FakeIp,
    /// Name patterns, and route rules without a target that only have domain conditions.
    pub fake_ip_filter: Vec<String>,
    pub ns: Vec<String>,
    pub base_ns: Vec<String>,
    pub proxy_ns: Vec<String>,
    pub update_ns: Vec<String>,
    pub ns_concurrency_policy: ConcurrencyPolicy,
    /// Milliseconds before `fallback` asks the next server.
    pub ns_fallback_timeout: u64,
    /// Route rules without a target. An answer with an address they match is invalid. A rule can
    /// end with the response code for clients if no server gives a valid answer.
    pub dns_filter: Vec<String>,
    /// Route rules that only have domain conditions, for the queries to `ns`. Domains without a
    /// match use the outbound that `route` selects. In YAML, the empty list is `follow-route`.
    #[serde(deserialize_with = "dns_route")]
    pub dns_route: Vec<String>,
    /// Whether a proxy gets the domain, and looks it up again, for a connection to an address that
    /// a client got from `ns`. Otherwise it gets the address.
    pub proxy_relookup: bool,
    pub interface_name: Option<String>,
    pub cache: Cache,
    pub hosts: Hosts,
    pub lab: DnsLabConfig,
    #[serde(skip)]
    pub restart_snapshot: Option<std::path::PathBuf>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1053".parse().unwrap(),
            enable: true,
            ipv6: true,
            mode: "fake-ip".into(),
            prefer: Preference::Default,
            dns_hijack: true,
            fake_ip: FakeIp::default(),
            fake_ip_filter: Vec::new(),
            ns: Vec::new(),
            base_ns: Vec::new(),
            proxy_ns: Vec::new(),
            update_ns: Vec::new(),
            ns_concurrency_policy: ConcurrencyPolicy::Race,
            ns_fallback_timeout: 2000,
            dns_filter: Vec::new(),
            dns_route: Vec::new(),
            proxy_relookup: false,
            interface_name: None,
            cache: Cache::default(),
            hosts: Hosts::default(),
            lab: DnsLabConfig::default(),
            restart_snapshot: None,
        }
    }
}

fn dns_route<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Rules(Vec<String>),
        Name(String),
    }
    match Value::deserialize(de)? {
        Value::Rules(rules) => Ok(rules),
        Value::Name(name) if name == "follow-route" => Ok(Vec::new()),
        Value::Name(_) => Err(serde::de::Error::custom(
            "dns-route must be follow-route or a list of rules",
        )),
    }
}

impl Config {
    /// Whether clients get real addresses.
    pub fn redir_host(&self) -> bool {
        self.mode == "redir-host"
    }

    pub fn validate_mode(&self) -> Result<()> {
        ensure!(
            self.redir_host() || self.mode == "fake-ip",
            "dns.mode must be fake-ip or redir-host"
        );
        self.lab.validate()?;
        Ok(())
    }

    pub fn normalize(&mut self) {
        if !self.ipv6 {
            self.prefer = Preference::Default;
            self.fake_ip.ipv6_range.clear();
        }
    }

    pub fn resolve_paths(&mut self, base: &std::path::Path) {
        self.cache.database = self.cache.database.take().map(|db| base.join(db));
        self.resolve_nameserver_paths(base);
    }

    pub fn resolve_nameserver_paths(&mut self, base: &std::path::Path) {
        for entry in &mut self.ns {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
        for entry in &mut self.base_ns {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
        for entry in &mut self.proxy_ns {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
        for entry in &mut self.update_ns {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
    }
}

pub use debug::DnsPerf;
pub use dial::{FindOutbound, QueryNode, QueryOrigin, QueryRoute, Retired, RouteQuery};
pub use filter::{CompileRules, RuleMatcher, RuleScope};
pub use server::{Resolver, prepare, serve};
pub use tunnel::TunnelResolver;
pub use upstream::{outbound_server, resolve_ca_in_spec};

/// Whether `pattern` is a valid name pattern. Rules are not checked here.
pub fn is_valid_fake_ip_filter_entry(pattern: &str) -> bool {
    filter::FakeIpFilter::new(&[pattern.to_owned()]).is_ok()
}

struct CachedLease {
    slot: i64,
    domain: Arc<str>,
    expires: AtomicI64,
}

type SlotEntry = (Option<IpAddr>, Option<IpAddr>, Arc<CachedLease>);

#[derive(Default)]
struct PoolCache {
    by_ip: HashMap<IpAddr, Arc<CachedLease>>,
    by_slot: HashMap<i64, SlotEntry>,
    by_domain: HashMap<Arc<str>, i64>,
}

#[derive(Default)]
struct DirtyTouch {
    expires: i64,
    hits: u64,
    last_used: u64,
}

struct LeaseCacheUpdate {
    removed_slots: Vec<i64>,
    slot: i64,
    domain: String,
    new_expires: i64,
    ip4: Option<IpAddr>,
    ip6: Option<IpAddr>,
}

struct LeaseRequest {
    domain: String,
    time: i64,
    ipv6: bool,
    reply: tokio::sync::oneshot::Sender<Result<IpAddr>>,
}

struct LeaseBatcher {
    tx: Option<tokio::sync::mpsc::Sender<LeaseRequest>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl LeaseBatcher {
    fn start(inner: Arc<PoolInner>) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<LeaseRequest>(2048);
        let handle = std::thread::Builder::new()
            .name("calibox-dns-lease".into())
            .spawn(move || {
                const MAX_BATCH: usize = 128;
                let mut batch = Vec::with_capacity(MAX_BATCH);
                while let Some(first) = rx.blocking_recv() {
                    batch.push(first);
                    while batch.len() < MAX_BATCH {
                        match rx.try_recv() {
                            Ok(req) => batch.push(req),
                            Err(_) => break,
                        }
                    }
                    inner.lease_db_batch(&mut batch);
                    batch.clear();
                }
            })
            .expect("failed to spawn DNS lease worker thread");
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }
}

impl Drop for LeaseBatcher {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct PoolInner {
    cfg: Config,
    db: Mutex<Connection>,
    v4: AddressSpace,
    v6: AddressSpace,
    cache: RwLock<PoolCache>,
    dirty: Mutex<HashMap<i64, DirtyTouch>>,
    access_seq: AtomicU64,
}

pub struct Pool {
    // Dropped before `inner` so the worker thread exits before `PoolInner::drop` flushes dirty touches.
    batcher: OnceLock<LeaseBatcher>,
    inner: Arc<PoolInner>,
}
fn now() -> Result<i64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}

fn remove_snapshot_files(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = std::fs::remove_file(std::path::PathBuf::from(os));
    }
}

struct TempPathCleanup(Option<std::path::PathBuf>);

impl Drop for TempPathCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            remove_snapshot_files(&p);
        }
    }
}

impl Pool {
    pub fn open(cfg: Config) -> Result<Self> {
        Self::open_at(cfg, now()?)
    }

    fn open_at(mut cfg: Config, now_ts: i64) -> Result<Self> {
        cfg.normalize();
        ensure!(!cfg.redir_host(), "redir-host has no Fake-IP pool");
        cfg.cache.validate()?;
        let (v4, v6) = cfg.fake_ip.spaces()?;
        let mut db = match &cfg.cache.database {
            Some(path) => {
                calibox_transport::protect_database(path);
                let conn = Connection::open(path)?;
                conn.execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
                )?;
                calibox_transport::protect_database(path);
                conn
            }
            None => Connection::open_in_memory()?,
        };
        let tx = db.transaction()?;
        // Counters are transactional. A new lease should not scan every active domain.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS pool(
                id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, cursor TEXT NOT NULL, cursor6 TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS leases(
                slot INTEGER PRIMARY KEY, domain TEXT UNIQUE, expires INTEGER NOT NULL,
                ipv4 TEXT, ipv6 TEXT,
                last_used INTEGER NOT NULL DEFAULT 0, hits INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS expiry ON leases(expires);
             CREATE INDEX IF NOT EXISTS recent ON leases(last_used);
             CREATE INDEX IF NOT EXISTS frequent ON leases(hits,last_used) WHERE domain IS NOT NULL;
             CREATE TABLE IF NOT EXISTS usage(id INTEGER PRIMARY KEY, active INTEGER, occupied INTEGER);
             INSERT OR REPLACE INTO usage SELECT 1,count(domain),count(*) FROM leases;
             CREATE TRIGGER IF NOT EXISTS allocated AFTER INSERT ON leases BEGIN
                UPDATE usage SET active=active+1, occupied=occupied+1;
             END;
             CREATE TRIGGER IF NOT EXISTS invalidated AFTER UPDATE OF domain ON leases
             WHEN old.domain IS NOT NULL AND new.domain IS NULL BEGIN
                UPDATE usage SET active=active-1;
             END;
             CREATE TRIGGER IF NOT EXISTS expired AFTER DELETE ON leases BEGIN
                UPDATE usage SET active=active-(old.domain IS NOT NULL), occupied=occupied-1;
             END;",
        )?;
        // Preserve the exact subnet order. Changing only the allocator is safe.
        let prefix = serde_json::to_string(&cfg.fake_ip.ranges().collect::<Vec<_>>())?;
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS lease_v4 ON leases(ipv4);
             CREATE UNIQUE INDEX IF NOT EXISTS lease_v6 ON leases(ipv6);",
        )?;
        tx.execute("INSERT OR IGNORE INTO pool VALUES(1,?1,'0','0')", [&prefix])?;
        if cfg.cache.database.is_none()
            && let Some(snap_path) = cfg.restart_snapshot.as_deref()
            && snap_path.is_file()
        {
            if let Err(err) =
                Self::try_restore_restart_snapshot(&tx, snap_path, &cfg, &prefix, now_ts)
            {
                tracing::warn!(
                    %err,
                    path = %snap_path.display(),
                    "ignoring invalid Fake-IP restart snapshot"
                );
            }
            remove_snapshot_files(snap_path);
        }
        let old: String = tx.query_row("SELECT prefix FROM pool WHERE id=1", [], |r| r.get(0))?;
        if old != prefix {
            let stored = FakeIp::from_ranges(serde_json::from_str(&old)?);
            // Disabling IPv6 hides its addresses without freeing them. A previously
            // IPv4-only database can acquire its first IPv6 ranges on activation.
            ensure!(
                stored.ipv4_range == cfg.fake_ip.ipv4_range
                    && (stored.ipv6_range.is_empty()
                        || cfg.fake_ip.ipv6_range.is_empty()
                        || stored.ipv6_range == cfg.fake_ip.ipv6_range),
                "fake-ip database belongs to different address ranges"
            );
            if stored.ipv6_range.is_empty() && !cfg.fake_ip.ipv6_range.is_empty() {
                tx.execute(
                    "UPDATE pool SET prefix=?1, cursor6='0' WHERE id=1",
                    [&prefix],
                )?;
            }
        }
        let mut pool_cache = PoolCache::default();
        let initial_seq: u64 =
            tx.query_row("SELECT coalesce(max(last_used),0) FROM leases", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        {
            let mut stmt = tx.prepare(
                "SELECT slot,domain,expires,ipv4,ipv6 FROM leases WHERE domain IS NOT NULL",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
            for row in rows {
                let (slot, domain, expires, v4_str, v6_str) = row?;
                let ip4 = v4_str
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical());
                let ip6 = v6_str
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical());
                let domain_arc: Arc<str> = Arc::from(domain);
                let entry = Arc::new(CachedLease {
                    slot,
                    domain: domain_arc.clone(),
                    expires: AtomicI64::new(expires),
                });
                if let Some(ip) = ip4
                    && cfg.fake_ip.contains(ip)
                {
                    pool_cache.by_ip.insert(ip, entry.clone());
                }
                if let Some(ip) = ip6
                    && cfg.fake_ip.contains(ip)
                {
                    pool_cache.by_ip.insert(ip, entry.clone());
                }
                pool_cache.by_domain.insert(domain_arc, slot);
                pool_cache.by_slot.insert(slot, (ip4, ip6, entry));
            }
        }
        tx.commit()?;
        Ok(Self {
            batcher: OnceLock::new(),
            inner: Arc::new(PoolInner {
                cfg,
                db: Mutex::new(db),
                v4,
                v6,
                cache: RwLock::new(pool_cache),
                dirty: Mutex::new(HashMap::new()),
                access_seq: AtomicU64::new(initial_seq),
            }),
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.inner.contains(ip)
    }

    /// Returns true if an active in-memory Fake-IP pool can be preserved across a hot reload
    /// without invalidating already-issued domain leases.
    pub fn reusable_for(&self, next: &Config) -> bool {
        next.mode == "fake-ip"
            && self.inner.cfg.cache.database.is_none()
            && next.cache.database.is_none()
            && self.inner.cfg.fake_ip == next.fake_ip
            && self.inner.cfg.cache == next.cache
    }

    fn ttl(&self) -> u32 {
        self.inner.cfg.cache.ttl
    }

    fn has_space(&self, ipv6: bool) -> bool {
        if ipv6 {
            self.inner.v6.size > 0
        } else {
            self.inner.v4.size > 0
        }
    }

    pub fn restore(&self, host: &str) -> Result<String> {
        self.inner.restore(host)
    }

    /// Invalidate immediately, but don't issue the old address to a different name.
    pub fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    pub fn save_restart_snapshot(&self) -> Result<()> {
        self.save_restart_snapshot_at(now()?)
    }

    fn save_restart_snapshot_at(&self, now_ts: i64) -> Result<()> {
        if self.inner.cfg.cache.database.is_some() {
            return Ok(());
        }
        let Some(snap_path) = self.inner.cfg.restart_snapshot.as_deref() else {
            return Ok(());
        };
        if self.inner.cfg.cache.restart_ttl == 0 {
            remove_snapshot_files(snap_path);
            return Ok(());
        }
        let (pool_row, active_leases) = {
            let mut db = self.inner.db.lock();
            {
                let tx = db.transaction()?;
                let dirty_guard = self.inner.flush_dirty_with_db(&tx)?;
                tx.commit()?;
                dirty_guard.commit();
            }
            let pool_row: (String, String, String) = db.query_row(
                "SELECT prefix, cursor, cursor6 FROM pool WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let mut stmt = db.prepare(
                "SELECT slot, domain, expires, ipv4, ipv6, last_used, hits
                 FROM leases WHERE domain IS NOT NULL AND expires > ?1",
            )?;
            let rows = stmt
                .query_map([now_ts], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            (pool_row, rows)
        };
        if let Some(parent) = snap_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let parent = snap_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let staged_path = parent.join(format!(".fakeip-snap-{}-{nanos}.db", std::process::id()));
        calibox_transport::protect_database(&staged_path);
        let mut cleanup = TempPathCleanup(Some(staged_path.clone()));
        {
            let mut out = Connection::open(&staged_path)?;
            out.execute_batch(
                "PRAGMA journal_mode = DELETE;
                 PRAGMA synchronous = NORMAL;
                 CREATE TABLE restart_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
                 CREATE TABLE pool (
                     id INTEGER PRIMARY KEY,
                     prefix TEXT NOT NULL,
                     cursor TEXT NOT NULL,
                     cursor6 TEXT NOT NULL
                 );
                 CREATE TABLE leases (
                     slot INTEGER PRIMARY KEY,
                     domain TEXT UNIQUE,
                     expires INTEGER NOT NULL,
                     ipv4 TEXT,
                     ipv6 TEXT,
                     last_used INTEGER NOT NULL DEFAULT 0,
                     hits INTEGER NOT NULL DEFAULT 0
                 );",
            )?;
            let tx = out.transaction()?;
            tx.execute(
                "INSERT INTO restart_meta (key, value) VALUES ('saved_at', ?1)",
                [now_ts],
            )?;
            tx.execute(
                "INSERT INTO pool (id, prefix, cursor, cursor6) VALUES (1, ?1, ?2, ?3)",
                params![pool_row.0, pool_row.1, pool_row.2],
            )?;
            {
                let mut ins = tx.prepare(
                    "INSERT INTO leases (slot, domain, expires, ipv4, ipv6, last_used, hits)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )?;
                for (slot, domain, expires, ipv4, ipv6, last_used, hits) in active_leases {
                    ins.execute(params![slot, domain, expires, ipv4, ipv6, last_used, hits])?;
                }
            }
            tx.commit()?;
        }
        std::fs::rename(&staged_path, snap_path)?;
        cleanup.0 = None;
        for suffix in ["-wal", "-shm"] {
            let mut os = snap_path.as_os_str().to_os_string();
            os.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(os));
        }
        Ok(())
    }

    fn try_restore_restart_snapshot(
        tx: &rusqlite::Transaction<'_>,
        snap_path: &std::path::Path,
        cfg: &Config,
        prefix: &str,
        now_ts: i64,
    ) -> Result<()> {
        if cfg.cache.restart_ttl == 0 {
            return Ok(());
        }
        let snap =
            Connection::open_with_flags(snap_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        snap.execute_batch("PRAGMA busy_timeout = 2000;")?;
        let saved_at: i64 = snap.query_row(
            "SELECT value FROM restart_meta WHERE key = 'saved_at'",
            [],
            |r| r.get(0),
        )?;
        let age = now_ts.saturating_sub(saved_at);
        if saved_at > now_ts.saturating_add(5) || age > i64::from(cfg.cache.restart_ttl) {
            tracing::debug!(
                age_secs = age,
                restart_ttl = cfg.cache.restart_ttl,
                "Fake-IP restart snapshot expired; starting with clean in-memory pool"
            );
            return Ok(());
        }
        let (stored_prefix, cursor, cursor6): (String, String, String) = snap.query_row(
            "SELECT prefix, cursor, cursor6 FROM pool WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let next_cursor6 = if stored_prefix == prefix {
            cursor6
        } else {
            let stored = FakeIp::from_ranges(serde_json::from_str(&stored_prefix)?);
            let compatible = stored.ipv4_range == cfg.fake_ip.ipv4_range
                && (stored.ipv6_range.is_empty()
                    || cfg.fake_ip.ipv6_range.is_empty()
                    || stored.ipv6_range == cfg.fake_ip.ipv6_range);
            if !compatible {
                return Ok(());
            }
            if stored.ipv6_range.is_empty() && !cfg.fake_ip.ipv6_range.is_empty() {
                "0".to_owned()
            } else {
                cursor6
            }
        };
        tx.execute(
            "UPDATE pool SET prefix = ?1, cursor = ?2, cursor6 = ?3 WHERE id = 1",
            params![prefix, cursor, next_cursor6],
        )?;
        let mut stmt = snap.prepare(
            "SELECT slot, domain, expires, ipv4, ipv6, last_used, hits
             FROM leases
             WHERE domain IS NOT NULL AND expires > ?1
             ORDER BY last_used DESC, slot DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now_ts, i64::from(cfg.cache.capacity)], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        {
            let mut ins = tx.prepare(
                "INSERT OR IGNORE INTO leases (slot, domain, expires, ipv4, ipv6, last_used, hits)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for row in rows {
                let (slot, domain, expires, ipv4, ipv6, last_used, hits) = row?;
                ins.execute(params![slot, domain, expires, ipv4, ipv6, last_used, hits])?;
            }
        }
        tx.execute_batch(
            "INSERT OR REPLACE INTO usage SELECT 1, count(domain), count(*) FROM leases;",
        )?;
        Ok(())
    }

    #[cfg(test)]
    fn lease(&self, domain: &str, time: i64, ipv6: bool) -> Result<IpAddr> {
        let domain = self.inner.normalize_lease_request(domain, ipv6)?;
        if let Some(ip) = self.inner.try_lease_cached_normalized(&domain, time, ipv6) {
            return Ok(ip);
        }
        self.inner.lease_db_single(domain, time, ipv6)
    }

    async fn lease_async(&self, domain: &str, time: i64, ipv6: bool) -> Result<IpAddr> {
        let domain = self.inner.normalize_lease_request(domain, ipv6)?;
        if let Some(ip) = self.inner.try_lease_cached_normalized(&domain, time, ipv6) {
            return Ok(ip);
        }
        let batcher = self
            .batcher
            .get_or_init(|| LeaseBatcher::start(Arc::clone(&self.inner)));
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let req = LeaseRequest {
            domain,
            time,
            ipv6,
            reply: reply_tx,
        };
        batcher
            .tx
            .as_ref()
            .context("DNS lease worker stopped")?
            .send(req)
            .await
            .map_err(|_| anyhow::anyhow!("DNS lease worker stopped"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("DNS lease worker dropped reply"))?
    }
}

impl PoolInner {
    fn contains(&self, ip: IpAddr) -> bool {
        self.cfg.fake_ip.contains(ip)
    }

    fn normalize_lease_request(&self, domain: &str, ipv6: bool) -> Result<String> {
        ensure!(!ipv6 || self.v6.size > 0, "IPv6 pool disabled");
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        ensure!(
            !domain.is_empty() && domain.parse::<IpAddr>().is_err(),
            "invalid fake DNS name"
        );
        Ok(domain)
    }

    fn try_lease_cached_normalized(&self, domain: &str, time: i64, ipv6: bool) -> Option<IpAddr> {
        let next_exp = time + i64::from(self.cfg.cache.retention);
        let (slot, ip, prev_exp) = {
            let cache = self.cache.read();
            let &slot = cache.by_domain.get(domain)?;
            let (ip4, ip6, entry) = cache.by_slot.get(&slot)?;
            if entry.expires.load(Relaxed) <= time {
                return None;
            }
            let ip = if ipv6 { (*ip6)? } else { (*ip4)? };
            let prev_exp = entry.expires.fetch_max(next_exp, Relaxed);
            (slot, ip, prev_exp)
        };
        let needs_lfu_lru = matches!(self.cfg.cache.algorithm, Algorithm::Lru | Algorithm::Lfu);
        if needs_lfu_lru || prev_exp < next_exp {
            let seq = if needs_lfu_lru {
                self.access_seq.fetch_add(1, Relaxed) + 1
            } else {
                0
            };
            let mut dirty = self.dirty.lock();
            let entry = dirty.entry(slot).or_default();
            if next_exp > entry.expires {
                entry.expires = next_exp;
            }
            if needs_lfu_lru {
                entry.hits = entry.hits.saturating_add(1);
                if seq > entry.last_used {
                    entry.last_used = seq;
                }
            }
        }
        Some(ip)
    }

    fn merge_dirty(&self, pending: HashMap<i64, DirtyTouch>) {
        if pending.is_empty() {
            return;
        }
        let mut dirty = self.dirty.lock();
        for (slot, touch) in pending {
            let entry = dirty.entry(slot).or_default();
            if touch.expires > entry.expires {
                entry.expires = touch.expires;
            }
            entry.hits = entry.hits.saturating_add(touch.hits);
            if touch.last_used > entry.last_used {
                entry.last_used = touch.last_used;
            }
        }
    }

    fn flush_dirty_with_db(&self, db: &Connection) -> Result<DirtyGuard<'_>> {
        let pending = std::mem::take(&mut *self.dirty.lock());
        let guard = DirtyGuard {
            pool: self,
            pending,
        };
        if guard.pending.is_empty() {
            return Ok(guard);
        }
        if matches!(self.cfg.cache.algorithm, Algorithm::Lru | Algorithm::Lfu) {
            let mut stmt = db.prepare_cached(
                "UPDATE leases SET expires=max(expires,?2), hits=hits+?3,
                 last_used=max(last_used,?4) WHERE slot=?1",
            )?;
            for (&slot, touch) in &guard.pending {
                stmt.execute(params![
                    slot,
                    touch.expires,
                    touch.hits as i64,
                    touch.last_used as i64
                ])?;
            }
        } else {
            let mut stmt =
                db.prepare_cached("UPDATE leases SET expires=max(expires,?2) WHERE slot=?1")?;
            for (&slot, touch) in &guard.pending {
                if touch.expires != 0 {
                    stmt.execute(params![slot, touch.expires])?;
                }
            }
        }
        Ok(guard)
    }

    fn restore(&self, host: &str) -> Result<String> {
        let Ok(ip) = host.trim_end_matches('.').parse::<IpAddr>() else {
            return Ok(host.to_owned());
        };
        let ip = ip.to_canonical();
        if !self.contains(ip) {
            return Ok(host.to_owned());
        }
        let time = now()?;
        let (slot, domain) = {
            let cache = self.cache.read();
            let entry = cache.by_ip.get(&ip).context("unmapped fake IP")?;
            anyhow::ensure!(entry.expires.load(Relaxed) > time, "unmapped fake IP");
            if self.cfg.cache.sliding {
                let next_exp = time + i64::from(self.cfg.cache.retention);
                entry.expires.fetch_max(next_exp, Relaxed);
            }
            (entry.slot, entry.domain.to_string())
        };
        let needs_lfu_lru = matches!(self.cfg.cache.algorithm, Algorithm::Lru | Algorithm::Lfu);
        if self.cfg.cache.sliding || needs_lfu_lru {
            let expires = if self.cfg.cache.sliding {
                time + i64::from(self.cfg.cache.retention)
            } else {
                0
            };
            let seq = if needs_lfu_lru {
                self.access_seq.fetch_add(1, Relaxed) + 1
            } else {
                0
            };
            let mut dirty = self.dirty.lock();
            let entry = dirty.entry(slot).or_default();
            if expires > entry.expires {
                entry.expires = expires;
            }
            entry.hits = entry.hits.saturating_add(1);
            if seq > entry.last_used {
                entry.last_used = seq;
            }
        }
        Ok(domain)
    }

    fn flush(&self) -> Result<()> {
        let db = self.db.lock();
        db.execute("UPDATE leases SET domain=NULL WHERE domain IS NOT NULL", [])?;
        let mut cache = self.cache.write();
        cache.by_ip.clear();
        cache.by_slot.clear();
        cache.by_domain.clear();
        self.dirty.lock().clear();
        Ok(())
    }

    fn lease_in_conn(
        &self,
        conn: &Connection,
        domain: &str,
        time: i64,
        ipv6: bool,
    ) -> Result<(IpAddr, LeaseCacheUpdate, u64)> {
        let mut removed_slots = {
            let mut del =
                conn.prepare_cached("DELETE FROM leases WHERE expires<=?1 RETURNING slot")?;
            del.query_map([time], |r| r.get::<_, i64>(0))?
                .collect::<std::result::Result<Vec<i64>, _>>()?
        };
        let current: Option<(i64, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT slot,ipv4,ipv6 FROM leases WHERE domain=?1",
                [domain],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let (slot, mut v4_str, mut v6_str) = if let Some(lease) = current {
            lease
        } else {
            let count = conn.query_row("SELECT active FROM usage WHERE id=1", [], |r| r.get(0))?;
            removed_slots.extend(self.cfg.cache.make_room(conn, count)?);
            conn.execute(
                "INSERT INTO leases(domain,expires) VALUES(?1,?2)",
                params![domain, time],
            )?;
            (conn.last_insert_rowid(), None, None)
        };
        self.cfg.cache.touch(conn, slot, time, true)?;
        let new_expires = time + i64::from(self.cfg.cache.retention);
        let seq = if matches!(self.cfg.cache.algorithm, Algorithm::Lru | Algorithm::Lfu) {
            conn.query_row("SELECT last_used FROM leases WHERE slot=?1", [slot], |r| {
                r.get::<_, i64>(0)
            })? as u64
        } else {
            0
        };
        let existing_addr = if ipv6 { &v6_str } else { &v4_str };
        let ip = if let Some(addr) = existing_addr {
            addr.parse()?
        } else {
            let (space, sql) = if ipv6 {
                (&self.v6, "UPDATE leases SET ipv6=?1 WHERE domain=?2")
            } else {
                (&self.v4, "UPDATE leases SET ipv4=?1 WHERE domain=?2")
            };
            let occupied =
                conn.query_row("SELECT occupied FROM usage WHERE id=1", [], |r| r.get(0))?;
            let addr = match space.allocate(conn, self.cfg.fake_ip.mode, occupied) {
                Ok(addr) => addr,
                Err(first_err) => {
                    let evicted = self.cfg.cache.evict_for_family(conn, ipv6, slot)?;
                    if evicted.is_empty() {
                        return Err(first_err);
                    }
                    removed_slots.extend(evicted);
                    let occupied =
                        conn.query_row("SELECT occupied FROM usage WHERE id=1", [], |r| r.get(0))?;
                    space.allocate(conn, self.cfg.fake_ip.mode, occupied)?
                }
            };
            let addr_str = addr.to_string();
            conn.execute(sql, params![addr_str, domain])?;
            if ipv6 {
                v6_str = Some(addr_str);
            } else {
                v4_str = Some(addr_str);
            }
            addr
        };
        let ip4 = v4_str
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
        let ip6 = v6_str
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical());
        let update = LeaseCacheUpdate {
            removed_slots,
            slot,
            domain: domain.to_owned(),
            new_expires,
            ip4,
            ip6,
        };
        Ok((ip, update, seq))
    }

    fn apply_cache_updates(&self, updates: Vec<LeaseCacheUpdate>) {
        if updates.is_empty() {
            return;
        }
        let mut cache = self.cache.write();
        for u in updates {
            for s in u.removed_slots {
                if let Some((old4, old6, old_entry)) = cache.by_slot.remove(&s) {
                    if let Some(a) = old4 {
                        cache.by_ip.remove(&a);
                    }
                    if let Some(a) = old6 {
                        cache.by_ip.remove(&a);
                    }
                    if cache.by_domain.get(old_entry.domain.as_ref()) == Some(&s) {
                        cache.by_domain.remove(old_entry.domain.as_ref());
                    }
                }
            }
            let entry = match cache.by_slot.get(&u.slot) {
                Some((_, _, existing)) => {
                    existing.expires.fetch_max(u.new_expires, Relaxed);
                    existing.clone()
                }
                None => Arc::new(CachedLease {
                    slot: u.slot,
                    domain: Arc::from(u.domain),
                    expires: AtomicI64::new(u.new_expires),
                }),
            };
            if let Some(a) = u.ip4
                && self.contains(a)
            {
                cache.by_ip.insert(a, entry.clone());
            }
            if let Some(a) = u.ip6
                && self.contains(a)
            {
                cache.by_ip.insert(a, entry.clone());
            }
            cache.by_domain.insert(entry.domain.clone(), u.slot);
            cache.by_slot.insert(u.slot, (u.ip4, u.ip6, entry));
        }
    }

    #[cfg(test)]
    fn lease_db_single(&self, domain: String, time: i64, ipv6: bool) -> Result<IpAddr> {
        let mut db = self.db.lock();
        let tx = db.transaction()?;
        let dirty_guard = self.flush_dirty_with_db(&tx)?;
        let (ip, update, seq) = self.lease_in_conn(&tx, &domain, time, ipv6)?;
        tx.commit()?;
        dirty_guard.commit();
        if seq > 0 {
            self.access_seq.fetch_max(seq, Relaxed);
        }
        self.apply_cache_updates(vec![update]);
        Ok(ip)
    }

    fn lease_in_savepoint(
        &self,
        tx: &mut rusqlite::Transaction<'_>,
        domain: &str,
        time: i64,
        ipv6: bool,
    ) -> Result<(IpAddr, LeaseCacheUpdate, u64)> {
        let sp = tx.savepoint()?;
        let res = self.lease_in_conn(&sp, domain, time, ipv6)?;
        sp.commit()?;
        Ok(res)
    }

    fn lease_db_batch(&self, batch: &mut Vec<LeaseRequest>) {
        let mut misses = Vec::with_capacity(batch.len());
        for req in batch.drain(..) {
            if let Some(ip) = self.try_lease_cached_normalized(&req.domain, req.time, req.ipv6) {
                let _ = req.reply.send(Ok(ip));
            } else {
                misses.push(req);
            }
        }
        if misses.is_empty() {
            return;
        }

        let mut db = self.db.lock();
        let tx_res: Result<(Vec<Result<IpAddr>>, Vec<LeaseCacheUpdate>, u64)> = (|| {
            let mut tx = db.transaction()?;
            let dirty_guard = self.flush_dirty_with_db(&tx)?;
            let mut results = Vec::with_capacity(misses.len());
            let mut cache_updates = Vec::with_capacity(misses.len());
            let mut max_seq = 0u64;
            for req in &misses {
                match self.lease_in_savepoint(&mut tx, &req.domain, req.time, req.ipv6) {
                    Ok((ip, update, seq)) => {
                        if seq > max_seq {
                            max_seq = seq;
                        }
                        cache_updates.push(update);
                        results.push(Ok(ip));
                    }
                    Err(err) => {
                        results.push(Err(err));
                    }
                }
            }
            tx.commit()?;
            dirty_guard.commit();
            Ok((results, cache_updates, max_seq))
        })();
        match tx_res {
            Ok((results, cache_updates, max_seq)) => {
                if max_seq > 0 {
                    self.access_seq.fetch_max(max_seq, Relaxed);
                }
                self.apply_cache_updates(cache_updates);
                drop(db);
                for (req, res) in misses.into_iter().zip(results) {
                    let _ = req.reply.send(res);
                }
            }
            Err(err) => {
                drop(db);
                let msg = err.to_string();
                for req in misses {
                    let _ = req.reply.send(Err(anyhow::anyhow!("{msg}")));
                }
            }
        }
    }
}

struct DirtyGuard<'a> {
    pool: &'a PoolInner,
    pending: HashMap<i64, DirtyTouch>,
}

impl DirtyGuard<'_> {
    fn commit(mut self) {
        self.pending.clear();
    }
}

impl Drop for DirtyGuard<'_> {
    fn drop(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        self.pool.merge_dirty(pending);
    }
}

impl Drop for PoolInner {
    fn drop(&mut self) {
        if let Some(mut db) = self.db.try_lock()
            && !self.dirty.lock().is_empty()
            && let Ok(tx) = db.transaction()
            && let Ok(dirty_guard) = self.flush_dirty_with_db(&tx)
            && tx.commit().is_ok()
        {
            dirty_guard.commit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_preserves_order_within_each_family() -> Result<()> {
        let v4a: SocketAddr = "192.0.2.2:80".parse()?;
        let v4b = "192.0.2.1:80".parse()?;
        let v6a = "[2001:db8::2]:80".parse()?;
        let v6b = "[2001:db8::1]:80".parse()?;
        let original = [v6a, v4a, v6b, v4b];
        let mut addresses = original;
        Config::default().prefer.order(&mut addresses);
        assert_eq!(addresses, original);
        Preference::Ipv4.order(&mut addresses);
        assert_eq!(addresses, [v4a, v4b, v6a, v6b]);
        Preference::Ipv6.order(&mut addresses);
        assert_eq!(addresses, [v6a, v6b, v4a, v4b]);
        Ok(())
    }

    fn config(ranges: &[&str], mode: AllocationMode) -> Config {
        Config {
            fake_ip: FakeIp {
                mode,
                ..FakeIp::from_ranges(ranges.iter().map(|s| s.parse().unwrap()).collect())
            },
            ..Config::default()
        }
    }

    #[test]
    fn reservations_and_expiry() -> Result<()> {
        let pool = Pool::open(config(
            &["198.18.0.0/30", "2001:2::/64"],
            AllocationMode::Random,
        ))?;
        let t = now()?;
        let v4 = pool.lease("Example.TEST.", t, false)?;
        let v6 = pool.lease("example.test", t, true)?;
        assert_eq!(v4, pool.lease("example.test", t, false)?);
        assert_eq!(v6, pool.lease("EXAMPLE.test.", t, true)?);
        for ip in [v4.to_string(), v6.to_string(), "::ffff:198.18.0.2".into()] {
            assert_eq!(pool.restore(&ip)?, "example.test");
        }
        assert!(pool.restore("198.18.0.1").is_err());
        assert!(pool.restore("2001:2::1").is_err());
        pool.flush()?;
        assert!(pool.restore(&v4.to_string()).is_err());
        assert!(pool.restore(&v6.to_string()).is_err());
        assert!(pool.lease("other.test", t, false).is_err());
        assert_eq!(pool.lease("other.test", t + 90000, false)?, v4);
        Ok(())
    }

    #[test]
    fn ordered_ranges_wrap_and_share_domain_capacity() -> Result<()> {
        let mut cfg = config(
            &[
                "198.19.0.0/30",
                "2001:2::/126",
                "198.18.0.0/29",
                "2001:2:1::/126",
            ],
            AllocationMode::Sequential,
        );
        cfg.cache.capacity = 6;
        let pool = Pool::open(cfg)?;
        let t = now()?;
        for (index, expected) in [
            "198.19.0.2",
            "198.18.0.2",
            "198.18.0.3",
            "198.18.0.4",
            "198.18.0.5",
            "198.18.0.6",
        ]
        .iter()
        .enumerate()
        {
            let domain = format!("{index}.test");
            assert_eq!(pool.lease(&domain, t, false)?.to_string(), *expected);
            assert_eq!(pool.restore(expected)?, domain);
        }
        assert_eq!(pool.lease("1.test", t, true)?.to_string(), "2001:2::2");
        assert_eq!(pool.lease("0.test", t, true)?.to_string(), "2001:2:1::2");
        assert!(pool.lease("2.test", t, true).is_err());
        assert_eq!(pool.restore("198.18.0.3")?, "2.test");
        assert!(pool.restore("198.19.0.3").is_err());
        assert_eq!(
            pool.lease("next.test", t + 90000, false)?.to_string(),
            "198.19.0.2"
        );
        Ok(())
    }

    #[test]
    fn random_pool_exhaustion_and_range_validation() -> Result<()> {
        use std::collections::HashSet;
        assert_eq!(FakeIp::default().mode, AllocationMode::Random);
        for invalid in [
            &[][..],
            &["198.18.0.0/31"],
            &["2001:2::/127"],
            &["198.18.0.0/29", "198.18.0.4/30"],
            &["::ffff:0:0/96"],
        ] {
            assert!(Pool::open(config(invalid, AllocationMode::Random)).is_err());
        }
        let pool = Pool::open(config(
            &["2001:2::/125", "2001:2:1::/126"],
            AllocationMode::Random,
        ))?;
        let mut seen = HashSet::new();
        let t = now()?;
        for i in 0..6 {
            let name = format!("d{i}.test");
            let addr = pool.lease(&name, t, true)?;
            assert!(seen.insert(addr));
            assert_eq!(pool.restore(&addr.to_string())?, name);
        }
        assert!(seen.contains(&"2001:2:1::2".parse::<IpAddr>()?));
        assert!(pool.lease("full.test", t, true).is_err());
        Ok(())
    }

    #[test]
    fn reopen_and_switch_modes() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("calibox-reopen-{}.sqlite", std::process::id()));
        let mut cfg = config(
            &["198.18.0.0/29", "2001:2::/64"],
            AllocationMode::Sequential,
        );
        cfg.cache.database = Some(path.clone());
        let pool = Pool::open(cfg.clone())?;
        let old = pool.lease("old.test", now()?, true)?;
        drop(pool);
        let mut wrong = cfg.clone();
        wrong.fake_ip.ipv4_range[0] = "198.19.0.0/29".parse()?;
        assert!(Pool::open(wrong).is_err());
        let pool = Pool::open(cfg.clone())?;
        assert_eq!(pool.restore(&old.to_string())?, "old.test");
        let new = pool.lease("new.test", now()?, false)?;
        drop(pool);
        cfg.fake_ip.mode = AllocationMode::Random;
        let pool = Pool::open(cfg)?;
        assert_eq!(pool.restore(&new.to_string())?, "new.test");
        assert_eq!(pool.lease("old.test", now()?, true)?, old);
        drop(pool);
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn concurrent_single_lease_and_capacity() -> Result<()> {
        let pool = Pool::open(Config {
            cache: Cache {
                capacity: 1,
                sliding: false,
                ..Cache::default()
            },
            ..Config::default()
        })?;
        let t = now()?;
        let first = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| pool.lease("a.test", t, false).unwrap()))
                .collect();
            let leases: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            assert!(leases.iter().all(|v| *v == leases[0]));
            leases[0]
        });
        assert!(pool.lease("b.test", t, false).is_err());
        assert_eq!(pool.lease("a.test", t + 100, false)?, first);
        assert!(pool.lease("b.test", t + 86400, false).is_err());
        pool.lease("b.test", t + 86500, false)?;
        pool.flush()?;
        pool.lease("c.test", t + 86500, false)?;
        Ok(())
    }
    #[test]
    fn eviction_order_and_quarantine() -> Result<()> {
        // Oldest insertion A, least recently used B, least frequent C.
        for (algorithm, victim) in [
            (Algorithm::Fifo, 0),
            (Algorithm::Lru, 1),
            (Algorithm::Lfu, 2),
        ] {
            let mut cfg = config(&["198.18.0.0/29"], AllocationMode::Sequential);
            cfg.cache.algorithm = algorithm;
            cfg.cache.capacity = 3;
            cfg.cache.sliding = false;
            let pool = Pool::open(cfg)?;
            let t = now()?;
            let names = ["a.test", "b.test", "c.test"];
            let a = pool.lease(names[0], t, false)?;
            let b = pool.lease(names[1], t, false)?;
            pool.lease(names[1], t, false)?;
            let c = pool.lease(names[2], t, false)?;
            pool.restore(&a.to_string())?;
            let d = pool.lease("d.test", t, false)?;
            assert_eq!(d.to_string(), "198.18.0.5");
            for (i, ip) in [a, b, c].iter().enumerate() {
                let restored = pool.restore(&ip.to_string());
                if i == victim {
                    assert!(restored.is_err());
                } else {
                    assert_eq!(restored?, names[i]);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn allocation_failure_rolls_back_eviction() -> Result<()> {
        let mut cfg = config(
            &["198.18.0.0/30", "2001:2::/125"],
            AllocationMode::Sequential,
        );
        cfg.cache.algorithm = Algorithm::Lru;
        cfg.cache.capacity = 1;
        let pool = Pool::open(cfg)?;
        let t = now()?;
        let _flushed = pool.lease("flushed.test", t, false)?;
        pool.flush()?;
        let v6 = pool.lease("a.test", t, true)?;
        assert!(pool.lease("b.test", t, false).is_err());
        assert_eq!(pool.restore(&v6.to_string())?, "a.test");
        Ok(())
    }

    #[test]
    fn eviction_releases_ip_for_immediate_reuse() -> Result<()> {
        let mut cfg = config(&["198.18.0.0/30"], AllocationMode::Sequential);
        cfg.cache.algorithm = Algorithm::Lru;
        cfg.cache.capacity = 1;
        let pool = Pool::open(cfg)?;
        let t = now()?;
        let ip_a = pool.lease("a.test", t, false)?;
        let ip_b = pool.lease("b.test", t, false)?;
        assert_eq!(ip_a, ip_b);
        assert_eq!(pool.restore(&ip_b.to_string())?, "b.test");
        Ok(())
    }

    #[test]
    fn small_cidr_evicts_when_full_below_capacity() -> Result<()> {
        let mut cfg = config(&["198.18.0.0/30"], AllocationMode::Sequential);
        cfg.cache.algorithm = Algorithm::Lru;
        cfg.cache.capacity = 65536;
        let pool = Pool::open(cfg)?;
        let t = now()?;
        let ip_a = pool.lease("a.test", t, false)?;
        let ip_b = pool.lease("b.test", t, false)?;
        assert_eq!(ip_a, ip_b);
        assert_eq!(pool.restore(&ip_b.to_string())?, "b.test");
        Ok(())
    }

    #[test]
    fn reopen() -> Result<()> {
        let path = std::env::temp_dir().join(format!("calibox-dns-{}.sqlite", std::process::id()));
        let cfg = Config {
            cache: Cache {
                database: Some(path.clone()),
                ..Cache::default()
            },
            ..Config::default()
        };
        let ip = Pool::open(cfg.clone())?.lease("persist.test", now()?, false)?;
        let v6 = Pool::open(cfg.clone())?.lease("persist.test", now()?, true)?;
        let mut disabled = cfg.clone();
        disabled.ipv6 = false;
        let pool = Pool::open(disabled)?;
        assert!(!pool.contains(v6));
        assert!(pool.lease("persist.test", now()?, true).is_err());
        assert_eq!(pool.restore(&ip.to_string())?, "persist.test");
        drop(pool);
        assert_eq!(Pool::open(cfg)?.restore(&v6.to_string())?, "persist.test");
        std::fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn restart_snapshot_restores_within_ttl_and_discards_after_expiry() -> Result<()> {
        let snap_path =
            std::env::temp_dir().join(format!("calibox-fakeip-restart-{}.db", std::process::id()));
        remove_snapshot_files(&snap_path);

        let mut cfg = Config {
            restart_snapshot: Some(snap_path.clone()),
            cache: Cache {
                algorithm: Algorithm::Lru,
                restart_ttl: 60,
                ..Cache::default()
            },
            ..Config::default()
        };
        let t0 = now()?;
        let pool1 = Pool::open_at(cfg.clone(), t0)?;
        let ip_a = pool1.lease("alpha.example.test", t0, false)?;
        let ip6_a = pool1.lease("alpha.example.test", t0, true)?;
        assert!(
            !snap_path.exists(),
            "must remain purely in-memory during runtime"
        );

        pool1.save_restart_snapshot_at(t0)?;
        assert!(snap_path.is_file(), "restart snapshot written on shutdown");
        drop(pool1);

        // Reopen within 60s window (t0 + 45s): leases restored and snapshot file unlinked one-shot.
        let pool2 = Pool::open_at(cfg.clone(), t0 + 45)?;
        assert!(
            !snap_path.exists(),
            "one-shot restart snapshot must be deleted right after startup restore"
        );
        assert_eq!(pool2.restore(&ip_a.to_string())?, "alpha.example.test");
        assert_eq!(pool2.restore(&ip6_a.to_string())?, "alpha.example.test");

        // Save snapshot again, then reopen AFTER 60s window (t0 + 120s): ignored and deleted.
        pool2.save_restart_snapshot_at(t0 + 45)?;
        assert!(snap_path.is_file());
        drop(pool2);

        let pool3 = Pool::open_at(cfg.clone(), t0 + 45 + 61)?;
        assert!(
            !snap_path.exists(),
            "expired restart snapshot must be cleaned up on startup"
        );
        assert!(pool3.restore(&ip_a.to_string()).is_err());

        // Setting restart_ttl = 0 disables writing any snapshot file.
        cfg.cache.restart_ttl = 0;
        let pool4 = Pool::open_at(cfg, t0 + 200)?;
        let _ = pool4.lease("beta.example.test", t0 + 200, false)?;
        pool4.save_restart_snapshot_at(t0 + 200)?;
        assert!(!snap_path.exists());
        Ok(())
    }
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;
    use std::time::Duration;

    pub fn fuzz_wire(data: &[u8]) {
        let _ = server::failure_response(data);
        if let Ok(msg) = decode_dns_message(data) {
            for strategy in [
                DnsLabStrategy::DeepPointerChain,
                DnsLabStrategy::ForwardPointer,
                DnsLabStrategy::PaddingForwardPointer,
                DnsLabStrategy::DomainInEdns0,
                DnsLabStrategy::SplitLabelsPointer,
                DnsLabStrategy::Q2PointsToQ1,
                DnsLabStrategy::FalsifyQdcount,
                DnsLabStrategy::MultiQuestionQtype,
                DnsLabStrategy::MultiQuestionDecoy,
                DnsLabStrategy::FlagsTcZ,
                DnsLabStrategy::FakeCounts,
                DnsLabStrategy::NonStandardOpcode,
            ] {
                let cfg = DnsLabConfig {
                    strategy,
                    ..DnsLabConfig::default()
                };
                if let Ok(wire) = build_lab_dns_query(&msg, &cfg) {
                    let _ = decode_dns_message(&wire);
                }
            }
        }
        if let Ok(text) = std::str::from_utf8(data) {
            let _ =
                upstream::UpstreamPool::for_tunnel(&[text.to_owned()], Duration::from_millis(500));
            let lines: Vec<String> = text.lines().take(32).map(str::to_owned).collect();
            if let Ok(nf) = filter::NameFilter::new(lines) {
                for line in text.lines().take(8) {
                    let _ = nf.matches(line);
                }
            }
            let hosts_cfg = Hosts {
                enable: true,
                use_system: true,
                use_config: false,
                entries: Default::default(),
            };
            let _ = hosts::HostTable::new(&hosts_cfg, text);
        }
    }
}
