use super::{
    Connection, Stats,
    totals::{BucketStat, Totals},
};
use calibox_config::ResolvedStatsConfig;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
};

/// How much of a connection is already in the history.
#[derive(Default)]
pub(super) struct Recorded {
    upload: AtomicU64,
    download: AtomicU64,
    counted: AtomicBool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Amount {
    pub upload: u64,
    pub download: u64,
    pub connections: u64,
}

/// Traffic since the last record.
#[derive(Default)]
pub(crate) struct HistoryBatch {
    total: Amount,
    totals: Totals,
}

impl HistoryBatch {
    #[cfg(test)]
    pub(crate) fn of_domains(rows: &[(&str, u64, u64)]) -> Self {
        let mut batch = Self::default();
        for (key, upload, download) in rows {
            batch.add_total(*upload, *download, 1);
            Totals::record_bucket(
                &mut batch.totals.domains,
                key,
                None,
                *upload,
                *download,
                false,
                None,
                None,
            );
        }
        batch
    }

    pub(super) fn record(&mut self, c: &Connection, flags: ResolvedStatsConfig, cap: usize) {
        // `fetch_max` keeps both callers right if a connection closes while it is read.
        let delta = |now: &AtomicU64, recorded: &AtomicU64| {
            let now = now.load(Relaxed);
            now.saturating_sub(recorded.fetch_max(now, Relaxed))
        };
        let upload = delta(&c.upload, &c.recorded.upload);
        let download = delta(&c.download, &c.recorded.download);
        let counted = c.recorded.counted.swap(true, Relaxed);
        if counted && upload == 0 && download == 0 {
            return;
        }
        self.add_total(upload, download, u64::from(!counted));
        self.totals
            .record_runtime(c, upload, download, counted, flags, cap);
    }

    pub(super) fn record_user(&mut self, user: &str, upload: u64, download: u64, cap: usize) {
        self.add_total(upload, download, 1);
        Totals::record_bucket(
            &mut self.totals.users,
            user,
            Some(cap),
            upload,
            download,
            false,
            None,
            None,
        );
    }

    fn add_total(&mut self, upload: u64, download: u64, connections: u64) {
        self.total.upload = self.total.upload.saturating_add(upload);
        self.total.download = self.total.download.saturating_add(download);
        self.total.connections = self.total.connections.saturating_add(connections);
    }

    fn maps(&self) -> [&BTreeMap<Arc<str>, BucketStat>; 5] {
        let t = &self.totals;
        [&t.inbounds, &t.outbounds, &t.apps, &t.domains, &t.users]
    }

    pub(crate) fn total(&self) -> Amount {
        self.total
    }

    /// Every entry with its position in `inbounds, outbounds, apps, domains, users`.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (usize, &str, Amount)> {
        self.maps().into_iter().enumerate().flat_map(|(i, map)| {
            map.iter().map(move |(key, b)| {
                (
                    i,
                    key.as_ref(),
                    Amount {
                        upload: b.upload,
                        download: b.download,
                        connections: b.closed_connections,
                    },
                )
            })
        })
    }

    fn merge(&mut self, other: Self, cap: usize) {
        self.add_total(
            other.total.upload,
            other.total.download,
            other.total.connections,
        );
        let t = &mut self.totals;
        let o = other.totals;
        for (map, from) in [
            (&mut t.inbounds, o.inbounds),
            (&mut t.outbounds, o.outbounds),
            (&mut t.apps, o.apps),
            (&mut t.domains, o.domains),
            (&mut t.users, o.users),
        ] {
            for (key, b) in from {
                let key = if map.len() >= cap && !map.contains_key(&key) {
                    Arc::from("(other)")
                } else {
                    key
                };
                let entry = map.entry(key).or_default();
                entry.upload = entry.upload.saturating_add(b.upload);
                entry.download = entry.download.saturating_add(b.download);
                entry.closed_connections = entry
                    .closed_connections
                    .saturating_add(b.closed_connections);
            }
        }
    }
}

impl Stats {
    #[inline]
    pub(super) fn records_history(&self) -> bool {
        self.history.load(Relaxed)
    }

    fn collect_history(&self) -> HistoryBatch {
        let (active, mut batch) = {
            let mut registry = self.registry.lock();
            (
                registry.active.clone(),
                std::mem::take(&mut registry.history),
            )
        };
        let flags = self.flags();
        for connection in active.values() {
            batch.record(connection, flags, self.tuning.max_buckets);
        }
        batch
    }

    pub(crate) fn take_history(&self) -> Option<HistoryBatch> {
        if !self.records_history() {
            return None;
        }
        Some(self.collect_history()).filter(|b| b.total != Amount::default())
    }

    pub(crate) fn restore_history(&self, batch: HistoryBatch) {
        let cap = self.tuning.max_buckets;
        self.registry.lock().history.merge(batch, cap);
    }

    pub(crate) fn discard_history(&self) {
        drop(self.collect_history());
    }
}
