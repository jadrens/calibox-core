pub(crate) mod response;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::hash::Hash;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};

pub(crate) use response::{
    AnswerCache, DEFAULT_CACHE_CAPACITY, DEFAULT_CACHE_TTL, DEFAULT_MAX_CONCURRENT,
    DEFAULT_MSG_CACHE_CAPACITY, MessageCache,
};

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

pub(super) fn initial_cache_cap(
    min_entries: usize,
    max_entries: usize,
    dynamic_scaling: bool,
) -> usize {
    if max_entries == 0 {
        0
    } else if dynamic_scaling {
        min_entries.min(max_entries).max(1)
    } else {
        max_entries
    }
}

pub(super) fn is_miss_flood(hits: u64, misses: u64) -> bool {
    misses >= 64 && hits.saturating_mul(10) < misses
}

pub(super) fn should_grow(hits: u64, misses: u64) -> bool {
    if is_miss_flood(hits, misses) {
        return false;
    }
    misses < 32 || (hits > 0 && hits.saturating_mul(5) >= misses)
}

pub(super) fn decay_counters(hits: &mut u64, misses: &mut u64) {
    *hits >>= 1;
    *misses >>= 1;
}

/// Evict entries until `entries.len() <= target_len` in O(N) time, removing entries
/// with the smallest `(last_hit, expires_at, seq)` key first.
pub(super) fn evict_excess_entries<K, V, F>(
    entries: &mut HashMap<K, V>,
    target_len: usize,
    order_key: F,
) -> usize
where
    K: Eq + Hash + Clone,
    F: Fn(&V) -> (u64, Instant, u64),
{
    let len = entries.len();
    if len <= target_len {
        return 0;
    }
    let to_remove = len - target_len;
    if target_len == 0 {
        entries.clear();
        return to_remove;
    }
    if to_remove == 1 {
        if let Some(victim) = entries
            .iter()
            .min_by_key(|(_, entry)| order_key(entry))
            .map(|(k, _)| k.clone())
        {
            entries.remove(&victim);
            return 1;
        }
        return 0;
    }

    let mut order_keys: Vec<(u64, Instant, u64)> = entries.values().map(&order_key).collect();
    let pivot_idx = to_remove - 1;
    let (_, pivot_ref, _) = order_keys.select_nth_unstable_by_key(pivot_idx, |&k| k);
    let pivot = *pivot_ref;
    let less_count = order_keys[..pivot_idx]
        .iter()
        .filter(|&&k| k < pivot)
        .count();
    let mut eq_left = to_remove - less_count;

    let before = entries.len();
    entries.retain(|_, entry| {
        let key = order_key(entry);
        if key < pivot {
            false
        } else if key == pivot && eq_left > 0 {
            eq_left -= 1;
            false
        } else {
            true
        }
    });
    before - entries.len()
}

/// Shrink `entries` backing allocation when capacity is significantly larger than length.
/// Returns `true` only if `shrink_to_fit()` actually reduced backing capacity.
pub(super) fn shrink_map_if_excess<K, V>(entries: &mut HashMap<K, V>) -> bool
where
    K: Eq + Hash,
{
    let threshold = entries.len().saturating_mul(2).saturating_add(8);
    if entries.capacity() > threshold {
        let cap_before = entries.capacity();
        entries.shrink_to_fit();
        return entries.capacity() < cap_before;
    }
    false
}
