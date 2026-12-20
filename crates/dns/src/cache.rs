use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    #[default]
    Reject,
    Fifo,
    Lru,
    Lfu,
}

fn default_restart_ttl() -> u32 {
    60
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Cache {
    pub algorithm: Algorithm,
    pub ttl: u32,
    pub retention: u32,
    pub capacity: u32,
    #[serde(rename(deserialize = "enable-sliding"))]
    pub sliding: bool,
    #[serde(rename = "restart-ttl", default = "default_restart_ttl")]
    pub restart_ttl: u32,
    #[serde(skip_serializing)]
    pub database: Option<PathBuf>,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Reject,
            ttl: 60,
            retention: 86400,
            capacity: 65536,
            sliding: true,
            restart_ttl: default_restart_ttl(),
            database: None,
        }
    }
}

impl Cache {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.ttl > 0 && self.retention >= self.ttl && self.capacity > 0,
            "invalid DNS cache ttl/retention/capacity"
        );
        Ok(())
    }

    pub(super) fn initialize(tx: &Transaction<'_>) -> Result<()> {
        let missing: bool = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM pragma_table_info('leases') WHERE name='last_used')",
            [],
            |row| row.get(0),
        )?;
        if missing {
            tx.execute_batch(
                "ALTER TABLE leases ADD COLUMN last_used INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE leases ADD COLUMN hits INTEGER NOT NULL DEFAULT 0;",
            )?;
        }
        tx.execute_batch("CREATE INDEX IF NOT EXISTS recent ON leases(last_used);
            CREATE INDEX IF NOT EXISTS frequent ON leases(hits,last_used) WHERE domain IS NOT NULL;")?;
        Ok(())
    }

    pub(super) fn make_room(&self, tx: &Connection, active: i64) -> Result<Vec<i64>> {
        let remove = active + 1 - i64::from(self.capacity);
        if remove <= 0 {
            return Ok(Vec::new());
        }
        let order = match self.algorithm {
            Algorithm::Reject => bail!("fake-ip capacity reached"),
            Algorithm::Fifo => "slot",
            Algorithm::Lru => "last_used, slot",
            Algorithm::Lfu => "hits, last_used, slot",
        };
        // Delete evicted leases so their fake IPs can be immediately reused by
        // AddressSpace::allocate instead of remaining blocked until retention expiry.
        // Failure to allocate the replacement rolls back the eviction too.
        let mut stmt = tx.prepare(&format!(
            "DELETE FROM leases WHERE slot IN (
            SELECT slot FROM leases WHERE domain IS NOT NULL ORDER BY {order} LIMIT ?1) RETURNING slot"
        ))?;
        let evicted = stmt
            .query_map([remove], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        Ok(evicted)
    }

    pub(super) fn evict_for_family(
        &self,
        tx: &Connection,
        ipv6: bool,
        exclude_slot: i64,
    ) -> Result<Vec<i64>> {
        let order = match self.algorithm {
            Algorithm::Reject => return Ok(Vec::new()),
            Algorithm::Fifo => "slot",
            Algorithm::Lru => "last_used, slot",
            Algorithm::Lfu => "hits, last_used, slot",
        };
        let col = if ipv6 { "ipv6" } else { "ipv4" };
        let mut stmt = tx.prepare(&format!(
            "DELETE FROM leases WHERE slot IN (
            SELECT slot FROM leases WHERE domain IS NOT NULL AND {col} IS NOT NULL AND slot != ?1 ORDER BY {order} LIMIT 1) RETURNING slot"
        ))?;
        let evicted = stmt
            .query_map([exclude_slot], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        Ok(evicted)
    }

    pub(super) fn touch(
        &self,
        db: &Connection,
        slot: i64,
        time: i64,
        dns_query: bool,
    ) -> Result<()> {
        let expires = if dns_query || self.sliding {
            time + i64::from(self.retention)
        } else {
            0
        };
        if matches!(self.algorithm, Algorithm::Lru | Algorithm::Lfu) {
            // A logical counter distinguishes multiple hits in the same second.
            db.execute(
                "UPDATE leases SET expires=max(expires,?2), hits=hits+1,
                last_used=(SELECT coalesce(max(last_used),0)+1 FROM leases) WHERE slot=?1",
                params![slot, expires],
            )?;
        } else if expires != 0 {
            db.execute(
                "UPDATE leases SET expires=max(expires,?2) WHERE slot=?1",
                params![slot, expires],
            )?;
        }
        Ok(())
    }
}
