use super::Connection;
use crate::state::{PersistedBucketRow, PersistedStatsSnapshot};
use calibox_config::ResolvedStatsConfig;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub(super) const MAX_TRACKED_BUCKETS: usize = 2048;

#[derive(Default, Clone)]
pub(super) struct BucketStat {
    pub(super) upload: u64,
    pub(super) download: u64,
    pub(super) closed_connections: u64,
    pub(super) active_connections: u64,
    pub(super) uid: Option<u32>,
    pub(super) process: Option<String>,
}

// Fold finished sessions once on drop. Only snapshots need to group live counters.
#[derive(Default, Clone)]
pub(super) struct Totals {
    pub(super) inbounds: BTreeMap<Arc<str>, BucketStat>,
    pub(super) outbounds: BTreeMap<Arc<str>, BucketStat>,
    pub(super) apps: BTreeMap<Arc<str>, BucketStat>,
    pub(super) domains: BTreeMap<Arc<str>, BucketStat>,
    pub(super) users: BTreeMap<Arc<str>, BucketStat>,
    pub(super) closed_total: u64,
}

impl Totals {
    pub(super) fn subtract(&mut self, stored: &PersistedStatsSnapshot) {
        self.closed_total = self.closed_total.saturating_sub(stored.closed_total);
        for (map, rows) in [
            (&mut self.inbounds, &stored.inbounds),
            (&mut self.outbounds, &stored.outbounds),
            (&mut self.apps, &stored.apps),
            (&mut self.domains, &stored.domains),
            (&mut self.users, &stored.users),
        ] {
            for row in rows {
                let Some(b) = map.get_mut(row.key.as_str()) else {
                    continue;
                };
                b.upload = b.upload.saturating_sub(row.upload);
                b.download = b.download.saturating_sub(row.download);
                b.closed_connections = b.closed_connections.saturating_sub(row.connections);
                if b.upload == 0
                    && b.download == 0
                    && b.closed_connections == 0
                    && b.active_connections == 0
                {
                    map.remove(row.key.as_str());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_bucket(
        map: &mut BTreeMap<Arc<str>, BucketStat>,
        raw_key: &str,
        cap: Option<usize>,
        upload: u64,
        download: u64,
        active: bool,
        uid: Option<u32>,
        process: Option<&str>,
    ) {
        let key = if let Some(limit) = cap
            && map.len() >= limit
            && !map.contains_key(raw_key)
        {
            "(other)"
        } else {
            raw_key
        };
        if let Some(entry) = map.get_mut(key) {
            entry.upload = entry.upload.saturating_add(upload);
            entry.download = entry.download.saturating_add(download);
            if active {
                entry.active_connections += 1;
            } else {
                entry.closed_connections += 1;
            }
            if entry.uid.is_none() && uid.is_some() && key != "(other)" {
                entry.uid = uid;
            }
            if entry.process.is_none()
                && let Some(p) = process.filter(|s| !s.is_empty())
                && key != "(other)"
            {
                entry.process = Some(p.to_owned());
            }
        } else {
            map.insert(
                Arc::from(key),
                BucketStat {
                    upload,
                    download,
                    closed_connections: u64::from(!active),
                    active_connections: u64::from(active),
                    uid: (key != "(other)").then_some(uid).flatten(),
                    process: (key != "(other)")
                        .then(|| process.filter(|s| !s.is_empty()).map(str::to_owned))
                        .flatten(),
                },
            );
        }
    }

    pub(super) fn record_selective<const CONN: bool, const APPS: bool, const USERS: bool>(
        &mut self,
        c: &Connection,
        upload: u64,
        download: u64,
        active: bool,
        max_buckets: usize,
    ) {
        if CONN {
            if !active {
                self.closed_total = self.closed_total.saturating_add(1);
            }
            Self::record_bucket(
                &mut self.inbounds,
                c.flow.origin.client.inbound.as_str(),
                None,
                upload,
                download,
                active,
                None,
                None,
            );
            let chains = c.chains.read();
            let outbound = chains.first().map_or("DIRECT", String::as_str);
            Self::record_bucket(
                &mut self.outbounds,
                outbound,
                None,
                upload,
                download,
                active,
                None,
                None,
            );
            drop(chains);

            let host = c.flow.target.host.text();
            let raw_domain = c
                .route
                .sniff_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!host.is_empty()).then_some(&*host))
                .unwrap_or("unknown");
            let domain_lower = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let domain_key = if domain_lower.is_empty() {
                "unknown"
            } else {
                domain_lower.as_str()
            };
            Self::record_bucket(
                &mut self.domains,
                domain_key,
                Some(max_buckets),
                upload,
                download,
                active,
                None,
                None,
            );
        }

        if APPS {
            let proc_name = c.route.process.as_deref().filter(|s| !s.is_empty());
            let app_key_owned;
            let app_key = if let Some(p) = proc_name {
                p
            } else if let Some(uid) = c.route.uid {
                app_key_owned = format!("uid:{uid}");
                app_key_owned.as_str()
            } else {
                "unknown"
            };
            Self::record_bucket(
                &mut self.apps,
                app_key,
                Some(max_buckets),
                upload,
                download,
                active,
                c.route.uid,
                proc_name,
            );
        }

        if USERS && let Some(user) = c.user_name.as_deref().filter(|s| !s.is_empty()) {
            Self::record_bucket(
                &mut self.users,
                user,
                Some(max_buckets),
                upload,
                download,
                active,
                None,
                None,
            );
        }
    }

    pub(super) fn record_runtime(
        &mut self,
        c: &Connection,
        upload: u64,
        download: u64,
        active: bool,
        flags: ResolvedStatsConfig,
        max_buckets: usize,
    ) {
        match (flags.connections, flags.apps, flags.users) {
            (true, true, true) => {
                self.record_selective::<true, true, true>(c, upload, download, active, max_buckets)
            }
            (true, true, false) => {
                self.record_selective::<true, true, false>(c, upload, download, active, max_buckets)
            }
            (true, false, true) => {
                self.record_selective::<true, false, true>(c, upload, download, active, max_buckets)
            }
            (true, false, false) => self.record_selective::<true, false, false>(
                c,
                upload,
                download,
                active,
                max_buckets,
            ),
            (false, true, true) => {
                self.record_selective::<false, true, true>(c, upload, download, active, max_buckets)
            }
            (false, true, false) => self.record_selective::<false, true, false>(
                c,
                upload,
                download,
                active,
                max_buckets,
            ),
            (false, false, true) => self.record_selective::<false, false, true>(
                c,
                upload,
                download,
                active,
                max_buckets,
            ),
            (false, false, false) => {}
        }
    }
}

pub(super) fn bucket_map_to_rows(map: &BTreeMap<Arc<str>, BucketStat>) -> Vec<PersistedBucketRow> {
    map.iter()
        .map(|(k, b)| PersistedBucketRow {
            key: k.as_ref().to_owned(),
            upload: b.upload,
            download: b.download,
            connections: b.closed_connections.saturating_add(b.active_connections),
            uid: b.uid,
            process: b.process.clone(),
        })
        .collect()
}

pub(super) fn merge_rows_into_bucket_map(
    map: &mut BTreeMap<Arc<str>, BucketStat>,
    rows: &[PersistedBucketRow],
    cap: Option<usize>,
) {
    for r in rows {
        let key = if let Some(limit) = cap
            && map.len() >= limit
            && !map.contains_key(r.key.as_str())
        {
            "(other)"
        } else {
            r.key.as_str()
        };
        if let Some(entry) = map.get_mut(key) {
            entry.upload = entry.upload.saturating_add(r.upload);
            entry.download = entry.download.saturating_add(r.download);
            entry.closed_connections = entry.closed_connections.saturating_add(r.connections);
            if entry.uid.is_none() && r.uid.is_some() && key != "(other)" {
                entry.uid = r.uid;
            }
            if entry.process.is_none() && r.process.is_some() && key != "(other)" {
                entry.process = r.process.clone();
            }
        } else {
            map.insert(
                Arc::from(key),
                BucketStat {
                    upload: r.upload,
                    download: r.download,
                    closed_connections: r.connections,
                    active_connections: 0,
                    uid: (key != "(other)").then_some(r.uid).flatten(),
                    process: (key != "(other)").then(|| r.process.clone()).flatten(),
                },
            );
        }
    }
}

pub(super) fn grouped(map: BTreeMap<Arc<str>, BucketStat>) -> Value {
    Value::Object(
        map.into_iter()
            .map(|(name, b)| {
                (
                    name.as_ref().to_owned(),
                    json!({"upload": b.upload, "download": b.download}),
                )
            })
            .collect(),
    )
}

pub(super) fn sorted_bucket_list(
    map: BTreeMap<Arc<str>, BucketStat>,
    include_app_meta: bool,
) -> Vec<Value> {
    let mut entries: Vec<(Arc<str>, BucketStat)> = map.into_iter().collect();
    entries.sort_by(|(ka, a), (kb, b)| {
        let ta = a.upload.saturating_add(a.download);
        let tb = b.upload.saturating_add(b.download);
        tb.cmp(&ta)
            .then_with(|| {
                let ca = a.active_connections.saturating_add(a.closed_connections);
                let cb = b.active_connections.saturating_add(b.closed_connections);
                cb.cmp(&ca)
            })
            .then_with(|| ka.cmp(kb))
    });
    entries
        .into_iter()
        .map(|(key, b)| {
            let connections = b.active_connections.saturating_add(b.closed_connections);
            if include_app_meta {
                json!({
                    "key": key.as_ref(),
                    "upload": b.upload,
                    "download": b.download,
                    "connections": connections,
                    "active": b.active_connections,
                    "uid": b.uid,
                    "process": b.process.unwrap_or_default(),
                })
            } else {
                json!({
                    "key": key.as_ref(),
                    "upload": b.upload,
                    "download": b.download,
                    "connections": connections,
                    "active": b.active_connections,
                })
            }
        })
        .collect()
}
