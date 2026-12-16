//! Both address families share a domain lease and expiry time.
mod allocation;
mod cache;
mod debug;
mod filter;
mod hosts;
use allocation::AddressSpace;
pub use allocation::{AllocationMode, FakeIp};
pub use cache::{Algorithm, Cache};
pub use hosts::{Addresses, Hosts};
mod server;
mod upstream;
use anyhow::{Context, Result, ensure};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
pub use server::{Resolver, prepare, serve};
use std::{
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

/// Local destination address order. A and AAAA queries keep their requested family.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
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
    pub ipv6: bool,
    pub mode: String,
    pub prefer: Preference,
    pub dns_hijack: bool,
    pub fake_ip: FakeIp,
    pub fake_ip_filter: Vec<String>,
    pub nameserver: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub proxy_server_nameserver: Vec<String>,
    pub cache: Cache,
    pub hosts: Hosts,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:1053".parse().unwrap(),
            enable: true,
            ipv6: true,
            mode: "fake-ip".into(),
            prefer: Preference::Default,
            dns_hijack: false,
            fake_ip: FakeIp::default(),
            fake_ip_filter: Vec::new(),
            nameserver: Vec::new(),
            default_nameserver: Vec::new(),
            proxy_server_nameserver: Vec::new(),
            cache: Cache::default(),
            hosts: Hosts::default(),
        }
    }
}

impl Config {
    pub fn normalize(&mut self) {
        if !self.ipv6 {
            self.prefer = Preference::Default;
            self.fake_ip.ipv6_range.clear();
        }
    }

    pub fn resolve_paths(&mut self, base: &std::path::Path) {
        self.cache.database = self.cache.database.take().map(|db| base.join(db));
        for entry in &mut self.nameserver {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
        for entry in &mut self.default_nameserver {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
        for entry in &mut self.proxy_server_nameserver {
            *entry = upstream::resolve_ca_in_spec(entry, base);
        }
    }
}

pub struct Pool {
    cfg: Config,
    db: Mutex<Connection>,
    v4: AddressSpace,
    v6: AddressSpace,
}
fn now() -> Result<i64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}
impl Pool {
    pub fn open(mut cfg: Config) -> Result<Self> {
        cfg.normalize();
        ensure!(cfg.mode == "fake-ip", "only fake-ip DNS is supported");
        cfg.cache.validate()?;
        let (v4, v6) = cfg.fake_ip.spaces()?;
        let mut db = match &cfg.cache.database {
            Some(path) => Connection::open(path)?,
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
                ipv4 TEXT, ipv6 TEXT
             );
             CREATE INDEX IF NOT EXISTS expiry ON leases(expires);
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
        let legacy: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM pragma_table_info('pool') WHERE name='cursor6')",
            [],
            |r| r.get(0),
        )?;
        if legacy {
            Self::migrate(&tx)?;
        }
        Cache::initialize(&tx)?;
        tx.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS lease_v4 ON leases(ipv4);
             CREATE UNIQUE INDEX IF NOT EXISTS lease_v6 ON leases(ipv6);",
        )?;
        tx.execute("INSERT OR IGNORE INTO pool VALUES(1,?1,'0','0')", [&prefix])?;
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
        tx.commit()?;
        Ok(Self {
            cfg,
            db: Mutex::new(db),
            v4,
            v6,
        })
    }

    // The previous schema used one integer slot for both families. Convert all
    // rows, including quarantined addresses, in the same transaction as the DDL.
    fn migrate(tx: &rusqlite::Transaction<'_>) -> Result<()> {
        let old: String = tx.query_row("SELECT prefix FROM pool WHERE id=1", [], |r| r.get(0))?;
        let (ipv4, ipv6) = old.split_once(':').context("invalid legacy pool")?;
        let mut ranges = vec![ipnet::IpNet::V4(ipv4.parse()?)];
        if ipv6 != "None" {
            let net = ipv6
                .strip_prefix("Some(")
                .and_then(|s| s.strip_suffix(')'))
                .context("invalid legacy IPv6 pool")?;
            ranges.push(ipnet::IpNet::V6(net.parse()?));
        }
        let prefix = serde_json::to_string(&ranges)?;
        let (v4, v6) = FakeIp::from_ranges(ranges).spaces()?;
        tx.execute_batch(
            "ALTER TABLE pool ADD COLUMN cursor6 TEXT NOT NULL DEFAULT '0';
            ALTER TABLE leases ADD COLUMN ipv4 TEXT;
            ALTER TABLE leases ADD COLUMN ipv6 TEXT;",
        )?;
        let mut slots = tx.prepare("SELECT slot FROM leases ORDER BY slot")?;
        let mut update = tx.prepare("UPDATE leases SET ipv4=?1, ipv6=?2 WHERE slot=?3")?;
        for slot in slots.query_map([], |r| r.get::<_, i64>(0))? {
            let slot = slot?;
            let index = u128::try_from(slot)?;
            ensure!(
                index < v4.size && (v6.size == 0 || index < v6.size),
                "invalid legacy slot"
            );
            let ipv6 = (v6.size > 0).then(|| v6.at(index).to_string());
            update.execute(params![v4.at(index).to_string(), ipv6, slot])?;
        }
        tx.execute(
            "UPDATE pool SET prefix=?1, cursor6=CAST(cursor AS TEXT) WHERE id=1",
            [prefix],
        )?;
        Ok(())
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.cfg.fake_ip.contains(ip)
    }
    pub fn restore(&self, host: &str) -> Result<String> {
        let Ok(ip) = host.trim_end_matches('.').parse::<IpAddr>() else {
            return Ok(host.to_owned());
        };
        let ip = ip.to_canonical();
        if !self.contains(ip) {
            return Ok(host.to_owned());
        }
        let db = self.db.lock();
        let time = now()?;
        let (slot, domain): (i64, String) = db
            .query_row(
                "SELECT slot,domain FROM leases WHERE (ipv4=?1 OR ipv6=?1) AND expires>?2 AND domain IS NOT NULL",
                params![ip.to_string(), time],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .context("unmapped fake IP")?;
        self.cfg.cache.touch(&db, slot, time, false)?;
        Ok(domain)
    }
    /// Invalidate immediately, but don't issue the old address to a different name.
    pub fn flush(&self) -> Result<()> {
        self.db
            .lock()
            .execute("UPDATE leases SET domain=NULL WHERE domain IS NOT NULL", [])?;
        Ok(())
    }
    fn lease(&self, domain: &str, time: i64, ipv6: bool) -> Result<IpAddr> {
        ensure!(!ipv6 || self.v6.size > 0, "IPv6 pool disabled");
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        ensure!(
            !domain.is_empty() && domain.parse::<IpAddr>().is_err(),
            "invalid fake DNS name"
        );
        let mut db = self.db.lock();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM leases WHERE expires<=?1", [time])?;
        let current: Option<(i64, Option<String>)> = tx
            .query_row(
                "SELECT slot,ipv4,ipv6 FROM leases WHERE domain=?1",
                [&domain],
                |row| Ok((row.get(0)?, row.get(if ipv6 { 2 } else { 1 })?)),
            )
            .optional()?;
        let (slot, old) = if let Some(lease) = current {
            lease
        } else {
            let count = tx.query_row("SELECT active FROM usage WHERE id=1", [], |r| r.get(0))?;
            self.cfg.cache.make_room(&tx, count)?;
            tx.execute(
                "INSERT INTO leases(domain,expires) VALUES(?1,?2)",
                params![domain, time],
            )?;
            (tx.last_insert_rowid(), None)
        };
        self.cfg.cache.touch(&tx, slot, time, true)?;
        let ip = if let Some(addr) = old {
            addr.parse()?
        } else {
            let (space, sql) = if ipv6 {
                (&self.v6, "UPDATE leases SET ipv6=?1 WHERE domain=?2")
            } else {
                (&self.v4, "UPDATE leases SET ipv4=?1 WHERE domain=?2")
            };
            let occupied =
                tx.query_row("SELECT occupied FROM usage WHERE id=1", [], |r| r.get(0))?;
            let addr = space.allocate(&tx, self.cfg.fake_ip.mode, occupied)?;
            tx.execute(sql, params![addr.to_string(), domain])?;
            addr
        };
        tx.commit()?;
        Ok(ip)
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
    fn migrate_and_switch_modes() -> Result<()> {
        let path = std::env::temp_dir().join(format!("calibox-old-{}.sqlite", std::process::id()));
        let db = Connection::open(&path)?;
        db.execute_batch("CREATE TABLE pool(id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, cursor INTEGER NOT NULL);
            CREATE TABLE leases(slot INTEGER PRIMARY KEY, domain TEXT UNIQUE, expires INTEGER NOT NULL);
            INSERT INTO pool VALUES(1,'198.18.0.0/29:Some(2001:2::/64)',2);
            INSERT INTO leases VALUES(0,'old.test',4102444800),(1,NULL,4102444800);")?;
        drop(db);
        let mut cfg = config(
            &["198.18.0.0/29", "2001:2::/64"],
            AllocationMode::Sequential,
        );
        cfg.cache.database = Some(path.clone());
        let mut wrong = cfg.clone();
        wrong.fake_ip.ipv4_range[0] = "198.19.0.0/29".parse()?;
        assert!(Pool::open(wrong).is_err());
        let pool = Pool::open(cfg.clone())?;
        assert_eq!(pool.restore("198.18.0.2")?, "old.test");
        assert_eq!(pool.restore("2001:2::2")?, "old.test");
        assert!(pool.restore("198.18.0.3").is_err());
        assert_eq!(
            pool.lease("new.test", now()?, false)?.to_string(),
            "198.18.0.4"
        );
        drop(pool);
        cfg.fake_ip.mode = AllocationMode::Random;
        let pool = Pool::open(cfg)?;
        assert_eq!(pool.restore("198.18.0.4")?, "new.test");
        assert_eq!(
            pool.lease("old.test", now()?, true)?.to_string(),
            "2001:2::2"
        );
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
        let mut cfg = config(&["198.18.0.0/30"], AllocationMode::Sequential);
        cfg.cache.algorithm = Algorithm::Lru;
        cfg.cache.capacity = 1;
        let pool = Pool::open(cfg)?;
        let t = now()?;
        let ip = pool.lease("a.test", t, false)?;
        assert!(pool.lease("b.test", t, false).is_err());
        assert_eq!(pool.restore(&ip.to_string())?, "a.test");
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
}
