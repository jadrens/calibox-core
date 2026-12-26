mod history;
mod ops;
#[cfg(test)]
mod tests;
mod totals;
mod wrappers;

pub(crate) use history::{Amount, HistoryBatch};
pub use ops::{MeterOps, StatsOps};
pub use wrappers::attach_tcp_guard;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use wrappers::direct_tcp_if;

use crate::accounting::{Account, UnlimitedGuard};
use crate::state::PersistedStatsSnapshot;
use calibox_config::ResolvedStatsConfig;
use calibox_transport::udp::Association;
use calibox_transport::{CancellationToken, Flow, Stream};
use ops::ops_ptr_for;
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering, Ordering::Relaxed},
    },
    time::Duration,
};
use totals::{
    BucketStat, MAX_TRACKED_BUCKETS, Totals, bucket_map_to_rows, grouped,
    merge_rows_into_bucket_map, sorted_bucket_list,
};
use wrappers::MeteredUdp;

#[repr(align(64))]
#[derive(Default)]
struct PaddedAtomicU64(AtomicU64);

#[repr(align(64))]
#[derive(Default)]
struct TrafficShard {
    up: AtomicU64,
    down: AtomicU64,
}

const NUM_SHARDS: usize = 16;
const SHARD_MASK: usize = NUM_SHARDS - 1;
const TCP_FLUSH_BYTES: u64 = 64 * 1024;
const TCP_FLUSH_OPS: u16 = 32;
const TCP_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const UDP_FLUSH_BYTES: u64 = 32 * 1024;
const UDP_FLUSH_OPS: u16 = 16;
const UDP_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatsTuning {
    pub tcp_flush_bytes: u64,
    pub tcp_flush_ops: u16,
    pub udp_flush_bytes: u64,
    pub udp_flush_ops: u16,
    pub max_buckets: usize,
}

impl Default for StatsTuning {
    fn default() -> Self {
        Self {
            tcp_flush_bytes: TCP_FLUSH_BYTES,
            tcp_flush_ops: TCP_FLUSH_OPS,
            udp_flush_bytes: UDP_FLUSH_BYTES,
            udp_flush_ops: UDP_FLUSH_OPS,
            max_buckets: MAX_TRACKED_BUCKETS,
        }
    }
}

pub struct Stats {
    pub retired: CancellationToken,
    ops: AtomicPtr<StatsOps>,
    tuning: StatsTuning,
    dirty_seq: PaddedAtomicU64,
    dirty: AtomicBool,
    shard_cursor: AtomicU64,
    up_base: AtomicU64,
    down_base: AtomicU64,
    reset_epoch: AtomicU64,
    history: AtomicBool,
    stored: Mutex<Option<Arc<PersistedStatsSnapshot>>>,
    registry: Mutex<Registry>,
    shards: [TrafficShard; NUM_SHARDS],
    rate: Mutex<(u64, u64)>,
}

impl Default for Stats {
    fn default() -> Self {
        Self::with_config(ResolvedStatsConfig::default())
    }
}

#[derive(Default)]
struct Registry {
    active: BTreeMap<u64, Arc<Connection>>,
    closed: Totals,
    reset_at: i64,
    history: HistoryBatch,
}

pub struct Decision {
    pub chains: Vec<String>,
    pub rule: Option<Arc<calibox_route::RuleInfo>>,
    pub process: Option<String>,
    pub path: Option<std::path::PathBuf>,
    pub uid: Option<u32>,
    pub sniff_host: Option<String>,
    pub user_name: Option<Arc<str>>,
    pub relookup: Option<Relookup>,
}

/// With `proxy-relookup`, the destination depends on the outbound.
#[derive(Clone, Debug)]
pub struct Relookup {
    /// `DIRECT` connects to the address that the client chose.
    pub ip: String,
    /// Proxies get the domain.
    pub domain: String,
}

impl Relookup {
    pub fn host(&self, direct: bool) -> &str {
        if direct { &self.ip } else { &self.domain }
    }
}

#[derive(Clone, Default)]
pub struct ConnChainsHandle {
    chains: Option<Arc<RwLock<Vec<String>>>>,
    user_outbound: Option<Arc<RwLock<String>>>,
}

impl ConnChainsHandle {
    pub fn set(&self, next: Vec<String>) {
        if let Some(user_out) = &self.user_outbound
            && let Some(first) = next.first()
        {
            *user_out.write() = first.clone();
        }
        if let Some(chains) = &self.chains {
            *chains.write() = next;
        }
    }
}

struct Connection {
    close: CancellationToken,
    network: &'static str,
    start: String,
    flow: Flow,
    chains: Arc<RwLock<Vec<String>>>,
    route: Decision,
    user_name: Option<Arc<str>>,
    upload: AtomicU64,
    download: AtomicU64,
    recorded: history::Recorded,
}

impl Connection {
    fn snapshot(
        &self,
        id: u64,
        totals: &mut Totals,
        flags: ResolvedStatsConfig,
        max_buckets: usize,
    ) -> Value {
        let upload = self.upload.load(Relaxed);
        let download = self.download.load(Relaxed);
        totals.record_runtime(self, upload, download, true, flags, max_buckets);
        let chains = self.chains.read().clone();
        let destination_ip = self
            .flow
            .target
            .host
            .ip()
            .map_or_else(String::new, |ip| ip.to_string());
        json!({
            "id": id.to_string(),
            "start": self.start,
            "metadata": {
                "network": self.network,
                "type": self.flow.origin.client.inbound,
                "process": self.route.process.as_deref().unwrap_or_default(),
                "processPath": self.route.path.as_ref().and_then(|p| p.to_str()).unwrap_or_default(),
                "uid": self.route.uid,
                "inboundName": self.flow.origin.client.inbound,
                "host": self.flow.target.host.text(),
                "destinationIP": destination_ip,
                "sniffHost": self.route.sniff_host.as_deref().unwrap_or_default(),
                "sourceIP": self.flow.origin.client.source.ip(),
                "sourcePort": self.flow.origin.client.source.port().to_string(),
                "destinationPort": self.flow.target.port.to_string()
            },
            "chains": chains,
            "rule": self.route.rule.as_ref().map_or("", |rule| rule.kind.as_str()),
            "rulePayload": self.route.rule.as_ref().map_or("", |rule| rule.payload.as_str()),
            "upload": upload,
            "download": download
        })
    }
}

pub struct ConnSession {
    id: u64,
    shard_idx: usize,
    connection: Arc<Connection>,
    stats: Arc<Stats>,
    account: Option<UnlimitedGuard>,
    up_epoch: AtomicU64,
    down_epoch: AtomicU64,
}

pub struct UserOnlySession {
    shard_idx: usize,
    stats: Arc<Stats>,
    account: Option<UnlimitedGuard>,
    user_name: Option<Arc<str>>,
    outbound: Arc<RwLock<String>>,
    close: CancellationToken,
    up_epoch: AtomicU64,
    down_epoch: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
}

pub enum MeterInner {
    None,
    UserOnly(Box<UserOnlySession>),
    Conn(ConnSession),
}

impl Stats {
    pub fn with_config(flags: ResolvedStatsConfig) -> Self {
        Self::with_config_and_tuning(flags, StatsTuning::default())
    }

    pub fn with_config_and_tuning(flags: ResolvedStatsConfig, tuning: StatsTuning) -> Self {
        Self {
            retired: CancellationToken::new(),
            ops: AtomicPtr::new(ops_ptr_for(flags)),
            tuning,
            dirty_seq: PaddedAtomicU64::default(),
            dirty: AtomicBool::new(false),
            shard_cursor: AtomicU64::new(0),
            up_base: AtomicU64::new(0),
            down_base: AtomicU64::new(0),
            reset_epoch: AtomicU64::new(0),
            history: AtomicBool::new(flags.history),
            stored: Mutex::new(None),
            registry: Mutex::new(Registry::default()),
            shards: Default::default(),
            rate: Mutex::new((0, 0)),
        }
    }

    #[inline]
    pub fn tuning(&self) -> StatsTuning {
        self.tuning
    }

    #[inline]
    fn mark_dirty(&self) {
        // Ensure prior counter increments are globally visible before checking `dirty`
        // (pairs with `SeqCst` store+fence in `clear_dirty_flag` to prevent StoreLoad lost wakeups).
        std::sync::atomic::fence(Ordering::SeqCst);
        if !self.dirty.load(Relaxed) && !self.dirty.swap(true, Ordering::AcqRel) {
            self.dirty_seq.0.fetch_add(1, Ordering::Release);
        }
    }

    pub fn clear_dirty_flag(&self) {
        self.dirty.store(false, Ordering::SeqCst);
        std::sync::atomic::fence(Ordering::SeqCst);
    }

    #[inline]
    fn raw_total_up(&self) -> u64 {
        self.shards
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.up.load(Relaxed)))
    }

    #[inline]
    fn raw_total_down(&self) -> u64 {
        self.shards
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.down.load(Relaxed)))
    }

    #[inline]
    fn total_up(&self) -> u64 {
        let base = self.up_base.load(Ordering::Acquire);
        self.raw_total_up().saturating_sub(base)
    }

    #[inline]
    fn total_down(&self) -> u64 {
        let base = self.down_base.load(Ordering::Acquire);
        self.raw_total_down().saturating_sub(base)
    }

    #[inline(always)]
    pub fn ops(&self) -> &'static StatsOps {
        // SAFETY: `self.ops` only ever points into `'static STATS_OPS_TABLE`.
        unsafe { &*self.ops.load(Relaxed) }
    }

    #[inline]
    pub fn flags(&self) -> ResolvedStatsConfig {
        ResolvedStatsConfig {
            history: self.history.load(Relaxed),
            ..self.ops().flags
        }
    }

    pub fn set_flags(&self, flags: ResolvedStatsConfig) {
        let recorded = self.records_history();
        self.ops.store(ops_ptr_for(flags), Relaxed);
        self.history.store(flags.history, Relaxed);
        if recorded != self.records_history() {
            self.discard_history();
        }
        if flags.persist {
            self.dirty.store(true, Ordering::Release);
            self.dirty_seq.0.fetch_add(1, Ordering::Release);
        }
    }

    /// What earlier runs had already counted, to tell this run apart.
    pub(crate) fn stored(&self) -> Option<Arc<PersistedStatsSnapshot>> {
        self.stored.lock().clone()
    }

    pub(crate) fn set_stored(&self, stored: Option<Arc<PersistedStatsSnapshot>>) {
        *self.stored.lock() = stored;
    }

    pub fn dirty_seq(&self) -> u64 {
        self.dirty_seq.0.load(Ordering::Acquire)
    }

    pub(crate) fn replace_with_snapshot(&self, snap: &PersistedStatsSnapshot) {
        let mut reg = self.registry.lock();
        let raw_up = self.raw_total_up();
        let raw_down = self.raw_total_down();
        self.up_base.store(raw_up, Ordering::Release);
        self.down_base.store(raw_down, Ordering::Release);
        self.shards[0].up.fetch_add(snap.global_up, Relaxed);
        self.shards[0].down.fetch_add(snap.global_down, Relaxed);
        reg.closed = Totals::default();
        reg.closed.closed_total = snap.closed_total;
        reg.reset_at = snap.reset_at;
        merge_rows_into_bucket_map(&mut reg.closed.inbounds, &snap.inbounds, None);
        merge_rows_into_bucket_map(&mut reg.closed.outbounds, &snap.outbounds, None);
        merge_rows_into_bucket_map(
            &mut reg.closed.apps,
            &snap.apps,
            Some(self.tuning.max_buckets),
        );
        merge_rows_into_bucket_map(
            &mut reg.closed.domains,
            &snap.domains,
            Some(self.tuning.max_buckets),
        );
        merge_rows_into_bucket_map(
            &mut reg.closed.users,
            &snap.users,
            Some(self.tuning.max_buckets),
        );
    }

    pub fn merge_persisted(&self, snap: &PersistedStatsSnapshot) {
        self.shards[0].up.fetch_add(snap.global_up, Relaxed);
        self.shards[0].down.fetch_add(snap.global_down, Relaxed);
        let mut reg = self.registry.lock();
        reg.closed.closed_total = reg.closed.closed_total.saturating_add(snap.closed_total);
        if snap.reset_at > reg.reset_at {
            reg.reset_at = snap.reset_at;
        }
        merge_rows_into_bucket_map(&mut reg.closed.inbounds, &snap.inbounds, None);
        merge_rows_into_bucket_map(&mut reg.closed.outbounds, &snap.outbounds, None);
        merge_rows_into_bucket_map(
            &mut reg.closed.apps,
            &snap.apps,
            Some(self.tuning.max_buckets),
        );
        merge_rows_into_bucket_map(
            &mut reg.closed.domains,
            &snap.domains,
            Some(self.tuning.max_buckets),
        );
        merge_rows_into_bucket_map(
            &mut reg.closed.users,
            &snap.users,
            Some(self.tuning.max_buckets),
        );
    }

    pub fn persisted_snapshot(
        &self,
        accounts: &HashMap<String, Arc<Account>>,
    ) -> PersistedStatsSnapshot {
        let flags = self.flags();
        let (active, mut totals, reset_at) = {
            let registry = self.registry.lock();
            (
                registry.active.clone(),
                registry.closed.clone(),
                registry.reset_at,
            )
        };
        let active_count = active.len() as u64;
        for connection in active.values() {
            let upload = connection.upload.load(Relaxed);
            let download = connection.download.load(Relaxed);
            totals.record_runtime(
                connection,
                upload,
                download,
                true,
                flags,
                self.tuning.max_buckets,
            );
        }
        let mut account_rows = Vec::with_capacity(accounts.len());
        for (name, acc) in accounts {
            let (up, down) = acc.usage_pair();
            if up > 0 || down > 0 {
                account_rows.push((name.clone(), up, down));
                if flags.users {
                    if let Some(entry) = totals.users.get_mut(name.as_str()) {
                        if up > entry.upload {
                            entry.upload = up;
                        }
                        if down > entry.download {
                            entry.download = down;
                        }
                    } else {
                        totals.users.insert(
                            Arc::from(name.as_str()),
                            BucketStat {
                                upload: up,
                                download: down,
                                ..BucketStat::default()
                            },
                        );
                    }
                }
            }
        }
        PersistedStatsSnapshot {
            closed_total: totals.closed_total.saturating_add(active_count),
            global_up: self.total_up(),
            global_down: self.total_down(),
            reset_at,
            updated_at: 0,
            inbounds: bucket_map_to_rows(&totals.inbounds),
            outbounds: bucket_map_to_rows(&totals.outbounds),
            apps: bucket_map_to_rows(&totals.apps),
            domains: bucket_map_to_rows(&totals.domains),
            users: bucket_map_to_rows(&totals.users),
            accounts: account_rows,
        }
    }

    pub fn tick_rate_step(&self, previous: &mut (u64, u64)) {
        let current = (self.total_up(), self.total_down());
        *self.rate.lock() = (
            current.0.saturating_sub(previous.0),
            current.1.saturating_sub(previous.1),
        );
        *previous = current;
    }

    #[allow(dead_code)]
    pub async fn sample(self: Arc<Self>) {
        let mut previous = (self.total_up(), self.total_down());
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.tick_rate_step(&mut previous);
        }
    }

    pub fn traffic(&self) -> Value {
        let (up, down) = *self.rate.lock();
        json!({
            "up": up,
            "down": down,
            "upTotal": self.total_up(),
            "downTotal": self.total_down(),
        })
    }

    pub fn connections(&self) -> Value {
        let flags = self.flags();
        let (active, mut totals) = {
            let registry = self.registry.lock();
            (registry.active.clone(), registry.closed.clone())
        };
        let connections: Vec<_> = active
            .into_iter()
            .map(|(id, connection)| {
                connection.snapshot(id, &mut totals, flags, self.tuning.max_buckets)
            })
            .collect();
        let (upload_total, download_total) = if flags.connections {
            (
                totals.inbounds.values().map(|v| v.upload).sum::<u64>(),
                totals.inbounds.values().map(|v| v.download).sum::<u64>(),
            )
        } else {
            (self.total_up(), self.total_down())
        };
        json!({
            "uploadTotal": upload_total,
            "downloadTotal": download_total,
            "inbounds": grouped(totals.inbounds),
            "outbounds": grouped(totals.outbounds),
            "connections": connections
        })
    }

    #[cfg(test)]
    pub fn detailed_stats(&self) -> Value {
        self.detailed_stats_with_accounts(None)
    }

    #[cfg(test)]
    pub fn detailed_stats_with_accounts(
        &self,
        accounts: Option<&HashMap<String, Arc<Account>>>,
    ) -> Value {
        self.detailed_stats_since(accounts, None)
    }

    /// `stored` is left out of every total, so that only this run remains.
    pub fn detailed_stats_since(
        &self,
        accounts: Option<&HashMap<String, Arc<Account>>>,
        stored: Option<&PersistedStatsSnapshot>,
    ) -> Value {
        let flags = self.flags();
        let (active, mut totals) = {
            let registry = self.registry.lock();
            (registry.active.clone(), registry.closed.clone())
        };
        let active_count = active.len() as u64;
        for connection in active.values() {
            let upload = connection.upload.load(Relaxed);
            let download = connection.download.load(Relaxed);
            totals.record_runtime(
                connection,
                upload,
                download,
                true,
                flags,
                self.tuning.max_buckets,
            );
        }
        if flags.users
            && let Some(accs) = accounts
        {
            for (name, acc) in accs {
                let (up, down) = acc.usage_pair();
                let act = acc.active_sessions();
                if up == 0 && down == 0 && act == 0 {
                    continue;
                }
                if let Some(entry) = totals.users.get_mut(name.as_str()) {
                    if up > entry.upload {
                        entry.upload = up;
                    }
                    if down > entry.download {
                        entry.download = down;
                    }
                    if act > entry.active_connections {
                        entry.active_connections = act;
                    }
                } else {
                    totals.users.insert(
                        Arc::from(name.as_str()),
                        BucketStat {
                            upload: up,
                            download: down,
                            active_connections: act,
                            ..BucketStat::default()
                        },
                    );
                }
            }
        }
        let (mut global_up, mut global_down) = (self.total_up(), self.total_down());
        if let Some(stored) = stored {
            totals.subtract(stored);
            global_up = global_up.saturating_sub(stored.global_up);
            global_down = global_down.saturating_sub(stored.global_down);
        }
        let (upload_total, download_total) = if flags.connections {
            let up: u64 = totals.inbounds.values().map(|v| v.upload).sum();
            let down: u64 = totals.inbounds.values().map(|v| v.download).sum();
            if up == 0 && down == 0 {
                (global_up, global_down)
            } else {
                (up, down)
            }
        } else {
            (global_up, global_down)
        };
        let (up_rate, down_rate) = *self.rate.lock();
        json!({
            "config": flags,
            "uploadTotal": upload_total,
            "downloadTotal": download_total,
            "up": up_rate,
            "down": down_rate,
            "activeConnections": active_count,
            "closedConnections": totals.closed_total,
            "totalConnections": active_count.saturating_add(totals.closed_total),
            "outbounds": sorted_bucket_list(totals.outbounds, false),
            "inbounds": sorted_bucket_list(totals.inbounds, false),
            "apps": sorted_bucket_list(totals.apps, true),
            "users": sorted_bucket_list(totals.users, false),
            "domains": sorted_bucket_list(totals.domains, false),
        })
    }

    pub fn reset(&self) {
        let mut registry = self.registry.lock();
        let mut active_up = 0u64;
        let mut active_down = 0u64;
        for c in registry.active.values() {
            active_up = active_up.saturating_add(c.upload.load(Ordering::Acquire));
            active_down = active_down.saturating_add(c.download.load(Ordering::Acquire));
        }
        let raw_up = self.raw_total_up();
        let raw_down = self.raw_total_down();
        self.up_base
            .store(raw_up.saturating_sub(active_up), Ordering::Release);
        self.down_base
            .store(raw_down.saturating_sub(active_down), Ordering::Release);
        registry.closed = Totals::default();
        registry.reset_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.reset_epoch.fetch_add(1, Ordering::Release);
        self.set_stored(None);
        drop(registry);
        *self.rate.lock() = (0, 0);
        self.dirty.store(true, Ordering::Release);
        self.dirty_seq.0.fetch_add(1, Ordering::Release);
    }

    pub fn close(&self, id: Option<&str>) -> bool {
        let registry = self.registry.lock();
        if let Some(id) = id {
            let Ok(key) = id.parse::<u64>() else {
                return false;
            };
            let Some(connection) = registry.active.get(&key) else {
                return false;
            };
            if key.to_string() != id {
                return false;
            }
            connection.close.cancel();
        } else {
            for connection in registry.active.values() {
                connection.close.cancel();
            }
        }
        true
    }

    #[cfg(test)]
    pub fn track(
        self: &Arc<Self>,
        stream: Stream,
        flow: Flow,
        route: Decision,
    ) -> calibox_transport::TcpSession {
        let close = self.retired.child_token();
        let is_direct = route.chains.first().is_some_and(|n| n == "DIRECT");
        let stream = (self.ops().wrap_tcp)(
            self,
            stream,
            flow,
            route,
            is_direct,
            None,
            None,
            close.clone(),
        );
        (stream, close)
    }

    #[cfg(test)]
    pub fn open(self: &Arc<Self>, flow: Flow, route: Decision, network: &'static str) -> Meter {
        let close = self.retired.child_token();
        (self.ops().open)(self, flow, route, network, None, None, close)
    }

    pub fn open_for_flow(
        self: &Arc<Self>,
        flow: Flow,
        route: Decision,
        network: &'static str,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Meter {
        (self.ops().open)(self, flow, route, network, account, user_name, close)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn wrap_tcp_for_flow(
        self: &Arc<Self>,
        stream: Stream,
        flow: Flow,
        route: Decision,
        is_direct: bool,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Stream {
        (self.ops().wrap_tcp)(
            self, stream, flow, route, is_direct, account, user_name, close,
        )
    }

    #[allow(dead_code)]
    pub fn wrap_udp_for_flow(
        self: &Arc<Self>,
        session: Association,
        flow: Flow,
        route: Decision,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Association {
        (self.ops().wrap_udp)(self, session, flow, route, account, user_name, close)
    }

    pub fn wrap_with_meter(&self, stream: Stream, meter: Meter) -> Stream {
        (self.ops().wrap_meter_tcp)(stream, meter)
    }

    pub fn wrap_udp_with_meter(&self, session: Association, meter: Meter) -> Association {
        let flags = self.flags();
        if (!flags.connections && !flags.apps && !flags.users)
            || matches!(meter.inner, MeterInner::None)
        {
            drop(meter);
            return session;
        }
        Box::new(MeteredUdp::new(session, meter))
    }
}

pub struct Meter {
    ops: &'static MeterOps,
    inner: MeterInner,
}

impl Meter {
    #[inline]
    pub fn tuning(&self) -> StatsTuning {
        match &self.inner {
            MeterInner::Conn(s) => s.stats.tuning(),
            MeterInner::UserOnly(s) => s.stats.tuning(),
            MeterInner::None => StatsTuning::default(),
        }
    }

    #[inline(always)]
    pub fn upload(&self, n: usize) {
        (self.ops.upload)(&self.inner, n);
    }

    #[inline(always)]
    pub fn download(&self, n: usize) {
        (self.ops.download)(&self.inner, n);
    }

    pub async fn cancelled(&self) {
        match &self.inner {
            MeterInner::Conn(s) => s.connection.close.cancelled().await,
            MeterInner::UserOnly(s) => s.close.cancelled().await,
            MeterInner::None => std::future::pending().await,
        }
    }

    pub fn chains_handle(&self) -> ConnChainsHandle {
        match &self.inner {
            MeterInner::Conn(s) => ConnChainsHandle {
                chains: Some(s.connection.chains.clone()),
                user_outbound: None,
            },
            MeterInner::UserOnly(s) => ConnChainsHandle {
                chains: None,
                user_outbound: Some(s.outbound.clone()),
            },
            MeterInner::None => ConnChainsHandle::default(),
        }
    }

    pub fn capture_metadata(&self) -> Value {
        match &self.inner {
            MeterInner::Conn(s) => {
                let c = &s.connection;
                let chains = c.chains.read();
                let mut obj = serde_json::Map::with_capacity(8);
                obj.insert("inbound".into(), json!(c.flow.origin.client.inbound));
                if let Some(leaf) = chains.first() {
                    obj.insert("outbound".into(), json!(leaf));
                }
                if !chains.is_empty() {
                    obj.insert("chains".into(), json!(&*chains));
                }
                drop(chains);
                if let Some(proc_name) = c.route.process.as_deref().filter(|p| !p.is_empty()) {
                    obj.insert("process".into(), json!(proc_name));
                }
                if let Some(uid) = c.route.uid {
                    obj.insert("uid".into(), json!(uid));
                }
                if let Some(rule) = &c.route.rule {
                    if rule.payload.is_empty() {
                        obj.insert("rule".into(), json!(rule.kind));
                    } else {
                        obj.insert(
                            "rule".into(),
                            json!(format!("{}:{}", rule.kind, rule.payload)),
                        );
                    }
                }
                obj.insert(
                    "source".into(),
                    json!(c.flow.origin.client.source.to_string()),
                );
                Value::Object(obj)
            }
            MeterInner::UserOnly(s) => json!({
                "outbound": *s.outbound.read(),
            }),
            MeterInner::None => json!({}),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn matches_outbound<F>(&self, check: F) -> bool
    where
        F: FnOnce(&str) -> bool,
    {
        match &self.inner {
            MeterInner::Conn(s) => s.connection.chains.read().first().is_some_and(|n| check(n)),
            MeterInner::UserOnly(s) => check(&s.outbound.read()),
            MeterInner::None => false,
        }
    }
}

impl Drop for Meter {
    #[inline]
    fn drop(&mut self) {
        (self.ops.on_drop)(&mut self.inner);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl calibox_transport::splice::Meter for Meter {
    #[inline(always)]
    fn upload(&self, bytes: usize) {
        self.upload(bytes);
    }
    #[inline(always)]
    fn download(&self, bytes: usize) {
        self.download(bytes);
    }
}
