use crate::accounting::{Account, UnlimitedGuard};
use crate::state::{PersistedBucketRow, PersistedStatsSnapshot};
use calibox_config::{Mode, ProcessMode, ResolvedStatsConfig};
use calibox_route::OwnerLookup;
use calibox_transport::udp::{Association, Datagram};
use calibox_transport::{CancellationToken, Flow, Stream};
use parking_lot::{Mutex, RwLock};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

pub struct MeterOps {
    pub upload: fn(&MeterInner, usize),
    pub download: fn(&MeterInner, usize),
    pub on_drop: fn(&mut MeterInner),
}

#[allow(clippy::type_complexity)]
pub struct StatsOps {
    pub flags: ResolvedStatsConfig,
    pub resolve_owner: fn(Mode, ProcessMode, OwnerLookup) -> OwnerLookup,
    pub open: fn(
        stats: &Arc<Stats>,
        flow: Flow,
        route: Decision,
        network: &'static str,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Meter,
    pub wrap_tcp: fn(
        stats: &Arc<Stats>,
        stream: Stream,
        flow: Flow,
        route: Decision,
        is_direct: bool,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Stream,
    #[allow(dead_code)]
    pub wrap_udp: fn(
        stats: &Arc<Stats>,
        session: Association,
        flow: Flow,
        route: Decision,
        account: Option<UnlimitedGuard>,
        user_name: Option<Arc<str>>,
        close: CancellationToken,
    ) -> Association,
    pub wrap_meter_tcp: fn(stream: Stream, meter: Meter) -> Stream,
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
}

const MAX_TRACKED_BUCKETS: usize = 2048;

#[derive(Default, Clone)]
struct BucketStat {
    upload: u64,
    download: u64,
    closed_connections: u64,
    active_connections: u64,
    uid: Option<u32>,
    process: Option<String>,
}

// Fold finished sessions once on drop. Only snapshots need to group live counters.
#[derive(Default, Clone)]
struct Totals {
    inbounds: BTreeMap<Arc<str>, BucketStat>,
    outbounds: BTreeMap<Arc<str>, BucketStat>,
    apps: BTreeMap<Arc<str>, BucketStat>,
    domains: BTreeMap<Arc<str>, BucketStat>,
    users: BTreeMap<Arc<str>, BucketStat>,
    closed_total: u64,
}

impl Totals {
    #[allow(clippy::too_many_arguments)]
    fn record_bucket(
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

    fn record_selective<const CONN: bool, const APPS: bool, const USERS: bool>(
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
                c.flow.inbound.as_str(),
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

            let raw_domain = c
                .route
                .sniff_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!c.flow.host.is_empty()).then_some(c.flow.host.as_str()))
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

        if USERS
            && let Some(user) = c.user_name.as_deref().filter(|s| !s.is_empty())
        {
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

    fn record_runtime(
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

fn bucket_map_to_rows(map: &BTreeMap<Arc<str>, BucketStat>) -> Vec<PersistedBucketRow> {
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

fn merge_rows_into_bucket_map(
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

fn grouped(map: BTreeMap<Arc<str>, BucketStat>) -> Value {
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

fn sorted_bucket_list(map: BTreeMap<Arc<str>, BucketStat>, include_app_meta: bool) -> Vec<Value> {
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

pub struct Decision {
    pub chains: Vec<String>,
    pub rule: Option<Arc<calibox_route::RuleInfo>>,
    pub process: Option<String>,
    pub path: Option<std::path::PathBuf>,
    pub uid: Option<u32>,
    pub sniff_host: Option<String>,
    pub user_name: Option<Arc<str>>,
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
            .host
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| String::new(), |ip| ip.to_string());
        json!({
            "id": id.to_string(),
            "start": self.start,
            "metadata": {
                "network": self.network,
                "type": self.flow.inbound,
                "process": self.route.process.as_deref().unwrap_or_default(),
                "processPath": self.route.path.as_ref().and_then(|p| p.to_str()).unwrap_or_default(),
                "uid": self.route.uid,
                "inboundName": self.flow.inbound,
                "host": self.flow.host,
                "destinationIP": destination_ip,
                "sniffHost": self.route.sniff_host.as_deref().unwrap_or_default(),
                "sourceIP": self.flow.source.ip(),
                "sourcePort": self.flow.source.port().to_string(),
                "destinationPort": self.flow.port.to_string()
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

fn meter_noop_io(_inner: &MeterInner, _n: usize) {}
fn meter_noop_drop(_inner: &mut MeterInner) {}

static METER_NOOP_OPS: MeterOps = MeterOps {
    upload: meter_noop_io,
    download: meter_noop_io,
    on_drop: meter_noop_drop,
};

fn meter_user_upload<const PERSIST: bool>(inner: &MeterInner, n: usize) {
    if let MeterInner::UserOnly(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .up
            .fetch_add(n as u64, Relaxed);
        let cur = s.stats.reset_epoch.load(Relaxed);
        if cur != s.up_epoch.load(Relaxed) {
            s.up_epoch.store(cur, Relaxed);
            s.upload.store(n as u64, Relaxed);
        } else {
            s.upload.fetch_add(n as u64, Relaxed);
        }
        if let Some(acc) = &s.account {
            acc.upload(n);
        }
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

fn meter_user_download<const PERSIST: bool>(inner: &MeterInner, n: usize) {
    if let MeterInner::UserOnly(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .down
            .fetch_add(n as u64, Relaxed);
        let cur = s.stats.reset_epoch.load(Relaxed);
        if cur != s.down_epoch.load(Relaxed) {
            s.down_epoch.store(cur, Relaxed);
            s.download.store(n as u64, Relaxed);
        } else {
            s.download.fetch_add(n as u64, Relaxed);
        }
        if let Some(acc) = &s.account {
            acc.download(n);
        }
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

fn meter_user_drop<const PERSIST: bool>(inner: &mut MeterInner) {
    if let MeterInner::UserOnly(s) = inner {
        if let Some(user) = s.user_name.as_deref().filter(|u| !u.is_empty()) {
            let mut reg = s.stats.registry.lock();
            let cur = s.stats.reset_epoch.load(Ordering::Acquire);
            let up_cur = s.up_epoch.load(Relaxed) == cur;
            let down_cur = s.down_epoch.load(Relaxed) == cur;
            if up_cur || down_cur {
                let up = if up_cur { s.upload.load(Relaxed) } else { 0 };
                let down = if down_cur {
                    s.download.load(Relaxed)
                } else {
                    0
                };
                Totals::record_bucket(
                    &mut reg.closed.users,
                    user,
                    Some(s.stats.tuning.max_buckets),
                    up,
                    down,
                    false,
                    None,
                    None,
                );
            }
        }
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

fn meter_conn_upload<const USERS: bool, const PERSIST: bool>(inner: &MeterInner, n: usize) {
    if let MeterInner::Conn(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .up
            .fetch_add(n as u64, Relaxed);
        s.connection.upload.fetch_add(n as u64, Ordering::Release);
        if USERS
            && let Some(acc) = &s.account
        {
            acc.upload(n);
        }
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

fn meter_conn_download<const USERS: bool, const PERSIST: bool>(inner: &MeterInner, n: usize) {
    if let MeterInner::Conn(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .down
            .fetch_add(n as u64, Relaxed);
        s.connection.download.fetch_add(n as u64, Ordering::Release);
        if USERS
            && let Some(acc) = &s.account
        {
            acc.download(n);
        }
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

fn meter_conn_drop<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>(
    inner: &mut MeterInner,
) {
    if let MeterInner::Conn(s) = inner {
        let mut registry = s.stats.registry.lock();
        registry.active.remove(&s.id);
        let c = &s.connection;
        registry.closed.record_selective::<CONN, APPS, USERS>(
            c,
            c.upload.load(Relaxed),
            c.download.load(Relaxed),
            false,
            s.stats.tuning.max_buckets,
        );
        drop(registry);
        if PERSIST {
            s.stats.mark_dirty();
        }
    }
}

struct UserOpsHolder<const PERSIST: bool>;
impl<const PERSIST: bool> UserOpsHolder<PERSIST> {
    const OPS: MeterOps = MeterOps {
        upload: meter_user_upload::<PERSIST>,
        download: meter_user_download::<PERSIST>,
        on_drop: meter_user_drop::<PERSIST>,
    };
}

struct ConnOpsHolder<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>;
impl<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>
    ConnOpsHolder<CONN, APPS, USERS, PERSIST>
{
    const OPS: MeterOps = MeterOps {
        upload: meter_conn_upload::<USERS, PERSIST>,
        download: meter_conn_download::<USERS, PERSIST>,
        on_drop: meter_conn_drop::<CONN, APPS, USERS, PERSIST>,
    };
}

fn resolve_owner_with_apps(
    mode: Mode,
    process: ProcessMode,
    router_lookup: OwnerLookup,
) -> OwnerLookup {
    match (process, mode) {
        (ProcessMode::Off, _) => OwnerLookup::None,
        (ProcessMode::Always, _) => OwnerLookup::Process,
        (ProcessMode::Strict, Mode::Rule) => router_lookup,
        _ => OwnerLookup::None,
    }
}

fn resolve_owner_without_apps(
    mode: Mode,
    process: ProcessMode,
    router_lookup: OwnerLookup,
) -> OwnerLookup {
    match (process, mode) {
        (ProcessMode::Off, _) => OwnerLookup::None,
        (_, Mode::Rule) => router_lookup,
        _ => OwnerLookup::None,
    }
}

fn open_fn<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>(
    stats: &Arc<Stats>,
    flow: Flow,
    route: Decision,
    network: &'static str,
    account: Option<UnlimitedGuard>,
    user_name: Option<Arc<str>>,
    close: CancellationToken,
) -> Meter {
    if !CONN && !APPS {
        if USERS && (account.is_some() || user_name.is_some()) {
            let outbound = route
                .chains
                .first()
                .cloned()
                .unwrap_or_else(|| "DIRECT".to_owned());
            let epoch = stats.reset_epoch.load(Ordering::Acquire);
            return Meter {
                ops: &UserOpsHolder::<PERSIST>::OPS,
                inner: MeterInner::UserOnly(Box::new(UserOnlySession {
                    shard_idx: (stats.shard_cursor.fetch_add(1, Relaxed) as usize) & SHARD_MASK,
                    stats: stats.clone(),
                    account,
                    user_name,
                    outbound: Arc::new(RwLock::new(outbound)),
                    close,
                    up_epoch: AtomicU64::new(epoch),
                    down_epoch: AtomicU64::new(epoch),
                    upload: AtomicU64::new(0),
                    download: AtomicU64::new(0),
                })),
            };
        }
        return Meter {
            ops: &METER_NOOP_OPS,
            inner: MeterInner::None,
        };
    }

    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Relaxed);
    let start = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let chains = Arc::new(RwLock::new(route.chains.clone()));
    let connection = Arc::new(Connection {
        close,
        flow,
        network,
        start,
        chains,
        route,
        user_name: if USERS { user_name } else { None },
        upload: AtomicU64::new(0),
        download: AtomicU64::new(0),
    });
    if CONN {
        stats.registry.lock().active.insert(id, connection.clone());
    }
    Meter {
        ops: &ConnOpsHolder::<CONN, APPS, USERS, PERSIST>::OPS,
        inner: MeterInner::Conn(ConnSession {
            id,
            shard_idx: (id as usize) & SHARD_MASK,
            connection,
            stats: stats.clone(),
            account: if USERS { account } else { None },
        }),
    }
}

fn wrap_meter_tcp_fn<const CONN: bool, const APPS: bool, const USERS: bool>(
    stream: Stream,
    meter: Meter,
) -> Stream {
    if (!CONN && !APPS && !USERS) || matches!(meter.inner, MeterInner::None) {
        drop(meter);
        return stream;
    }
    let tuning = meter.tuning();
    Box::new(Tracked {
        meter,
        stream,
        guard: None,
        flush_bytes: tuning.tcp_flush_bytes,
        flush_ops: tuning.tcp_flush_ops,
        pending_up: 0,
        pending_down: 0,
        pending_up_ops: 0,
        pending_down_ops: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn wrap_tcp_fn<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>(
    stats: &Arc<Stats>,
    stream: Stream,
    flow: Flow,
    route: Decision,
    is_direct: bool,
    account: Option<UnlimitedGuard>,
    user_name: Option<Arc<str>>,
    close: CancellationToken,
) -> Stream {
    if !CONN && !APPS && (!USERS || (account.is_none() && user_name.is_none())) {
        if is_direct && (stream.as_ref() as &dyn std::any::Any).is::<tokio::net::TcpStream>() {
            if let Ok(raw) = (stream as Box<dyn std::any::Any + Send>).downcast::<tokio::net::TcpStream>() {
                return Box::new(DirectPassthrough(*raw, None));
            }
            return Box::new(tokio::io::empty());
        }
        return stream;
    }
    let meter = open_fn::<CONN, APPS, USERS, PERSIST>(
        stats, flow, route, "tcp", account, user_name, close,
    );
    wrap_meter_tcp_fn::<CONN, APPS, USERS>(stream, meter)
}

fn wrap_udp_fn<const CONN: bool, const APPS: bool, const USERS: bool, const PERSIST: bool>(
    stats: &Arc<Stats>,
    session: Association,
    flow: Flow,
    route: Decision,
    account: Option<UnlimitedGuard>,
    user_name: Option<Arc<str>>,
    close: CancellationToken,
) -> Association {
    if !CONN && !APPS && (!USERS || (account.is_none() && user_name.is_none())) {
        return session;
    }
    let meter = open_fn::<CONN, APPS, USERS, PERSIST>(
        stats, flow, route, "udp", account, user_name, close,
    );
    if matches!(meter.inner, MeterInner::None) {
        return session;
    }
    Box::new(MeteredUdp::new(session, meter))
}

const fn make_stats_ops<
    const CONN: bool,
    const APPS: bool,
    const USERS: bool,
    const PERSIST: bool,
>() -> StatsOps {
    StatsOps {
        flags: ResolvedStatsConfig {
            persist: PERSIST,
            users: USERS,
            connections: CONN,
            apps: APPS,
        },
        resolve_owner: if APPS {
            resolve_owner_with_apps
        } else {
            resolve_owner_without_apps
        },
        open: open_fn::<CONN, APPS, USERS, PERSIST>,
        wrap_tcp: wrap_tcp_fn::<CONN, APPS, USERS, PERSIST>,
        wrap_udp: wrap_udp_fn::<CONN, APPS, USERS, PERSIST>,
        wrap_meter_tcp: wrap_meter_tcp_fn::<CONN, APPS, USERS>,
    }
}

static STATS_OPS_TABLE: [StatsOps; 16] = [
    make_stats_ops::<false, false, false, false>(), // 0
    make_stats_ops::<true, false, false, false>(),  // 1
    make_stats_ops::<false, true, false, false>(),  // 2
    make_stats_ops::<true, true, false, false>(),   // 3
    make_stats_ops::<false, false, true, false>(),  // 4
    make_stats_ops::<true, false, true, false>(),   // 5
    make_stats_ops::<false, true, true, false>(),   // 6
    make_stats_ops::<true, true, true, false>(),    // 7
    make_stats_ops::<false, false, false, true>(),  // 8
    make_stats_ops::<true, false, false, true>(),   // 9
    make_stats_ops::<false, true, false, true>(),   // 10
    make_stats_ops::<true, true, false, true>(),    // 11
    make_stats_ops::<false, false, true, true>(),   // 12
    make_stats_ops::<true, false, true, true>(),    // 13
    make_stats_ops::<false, true, true, true>(),    // 14
    make_stats_ops::<true, true, true, true>(),     // 15
];

#[inline]
const fn ops_index(flags: ResolvedStatsConfig) -> usize {
    (flags.connections as usize)
        | ((flags.apps as usize) << 1)
        | ((flags.users as usize) << 2)
        | ((flags.persist as usize) << 3)
}

#[inline]
fn ops_ptr_for(flags: ResolvedStatsConfig) -> *mut StatsOps {
    (&STATS_OPS_TABLE[ops_index(flags)] as *const StatsOps).cast_mut()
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
        self.ops().flags
    }

    pub fn set_flags(&self, flags: ResolvedStatsConfig) {
        self.ops.store(ops_ptr_for(flags), Relaxed);
        if flags.persist {
            self.dirty.store(true, Ordering::Release);
            self.dirty_seq.0.fetch_add(1, Ordering::Release);
        }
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

    pub fn detailed_stats_with_accounts(
        &self,
        accounts: Option<&HashMap<String, Arc<Account>>>,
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
        let (upload_total, download_total) = if flags.connections {
            let up: u64 = totals.inbounds.values().map(|v| v.upload).sum();
            let down: u64 = totals.inbounds.values().map(|v| v.download).sum();
            if up == 0 && down == 0 {
                (self.total_up(), self.total_down())
            } else {
                (up, down)
            }
        } else {
            (self.total_up(), self.total_down())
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

pub fn attach_tcp_guard(
    mut stream: Stream,
    guard: Option<Box<dyn Send + Sync>>,
) -> (Stream, ConnChainsHandle) {
    use std::any::Any;
    if let Some(tracked) = (stream.as_mut() as &mut dyn Any).downcast_mut::<Tracked>() {
        let handle = tracked.meter.chains_handle();
        tracked.guard = guard;
        return (stream, handle);
    }
    if let Some(passthrough) =
        (stream.as_mut() as &mut dyn Any).downcast_mut::<DirectPassthrough>()
    {
        passthrough.1 = guard;
        return (stream, ConnChainsHandle::default());
    }
    match guard {
        Some(guard) => (
            Box::new(GuardedStream {
                _guard: guard,
                stream,
            }),
            ConnChainsHandle::default(),
        ),
        None => (stream, ConnChainsHandle::default()),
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
                obj.insert("inbound".into(), json!(c.flow.inbound));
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
                        obj.insert("rule".into(), json!(format!("{}:{}", rule.kind, rule.payload)));
                    }
                }
                obj.insert("source".into(), json!(c.flow.source.to_string()));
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

#[cfg(any(target_os = "linux", target_os = "android"))]
struct NoopSpliceMeter;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl calibox_transport::splice::Meter for NoopSpliceMeter {
    #[inline(always)]
    fn upload(&self, _bytes: usize) {}
    #[inline(always)]
    fn download(&self, _bytes: usize) {}
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static NOOP_SPLICE_METER: NoopSpliceMeter = NoopSpliceMeter;

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
fn direct_tcp(stream: &mut Stream) -> Option<calibox_transport::splice::Direct<'_>> {
    direct_tcp_if(stream, |name| name == "DIRECT")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn direct_tcp_if<F>(
    stream: &mut Stream,
    is_direct: F,
) -> Option<calibox_transport::splice::Direct<'_>>
where
    F: FnOnce(&str) -> bool,
{
    use std::any::Any;
    if (stream.as_ref() as &dyn Any).is::<DirectPassthrough>() {
        let passthrough = (stream.as_mut() as &mut dyn Any).downcast_mut::<DirectPassthrough>()?;
        return Some(calibox_transport::splice::Direct {
            socket: &mut passthrough.0,
            meter: &NOOP_SPLICE_METER,
        });
    }
    let tracked = (stream.as_mut() as &mut dyn Any).downcast_mut::<Tracked>()?;
    if !tracked.meter.matches_outbound(is_direct) {
        return None;
    }
    tracked.flush_up();
    tracked.flush_down();
    // An accounting wrapper must observe and limit every byte. Never unwrap it.
    let socket =
        (tracked.stream.as_mut() as &mut dyn Any).downcast_mut::<tokio::net::TcpStream>()?;
    Some(calibox_transport::splice::Direct {
        socket,
        meter: &tracked.meter,
    })
}

struct DirectPassthrough(tokio::net::TcpStream, Option<Box<dyn Send + Sync>>);

impl AsyncRead for DirectPassthrough {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for DirectPassthrough {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    #[inline(always)]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct GuardedStream {
    _guard: Box<dyn Send + Sync>,
    stream: Stream,
}

impl AsyncRead for GuardedStream {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    #[inline(always)]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Tracked {
    meter: Meter,
    stream: Stream,
    guard: Option<Box<dyn Send + Sync>>,
    flush_bytes: u64,
    flush_ops: u16,
    pending_up: u64,
    pending_down: u64,
    pending_up_ops: u16,
    pending_down_ops: u16,
}

impl Tracked {
    #[inline]
    fn flush_up(&mut self) {
        if self.pending_up > 0 {
            let mut rem = self.pending_up;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.upload(chunk);
                rem -= chunk as u64;
            }
            self.pending_up = 0;
        }
        self.pending_up_ops = 0;
    }

    #[inline]
    fn flush_down(&mut self) {
        if self.pending_down > 0 {
            let mut rem = self.pending_down;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.download(chunk);
                rem -= chunk as u64;
            }
            self.pending_down = 0;
        }
        self.pending_down_ops = 0;
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.flush_up();
        self.flush_down();
    }
}

impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let old = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                let added = buf.filled().len() - old;
                if added > 0 {
                    self.pending_down = self.pending_down.saturating_add(added as u64);
                    self.pending_down_ops = self.pending_down_ops.saturating_add(1);
                    if self.pending_down >= self.flush_bytes
                        || self.pending_down_ops >= self.flush_ops
                    {
                        self.flush_down();
                    }
                } else {
                    self.flush_down();
                }
            }
            Poll::Pending | Poll::Ready(Err(_)) => {
                self.flush_down();
            }
        }
        result
    }
}

impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        match &result {
            Poll::Ready(Ok(n)) => {
                if *n > 0 {
                    self.pending_up = self.pending_up.saturating_add(*n as u64);
                    self.pending_up_ops = self.pending_up_ops.saturating_add(1);
                    if self.pending_up >= self.flush_bytes || self.pending_up_ops >= self.flush_ops {
                        self.flush_up();
                    }
                }
            }
            Poll::Pending => {
                self.flush_up();
            }
            Poll::Ready(Err(_)) => {
                self.flush_up();
                self.flush_down();
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_up();
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flush_up();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct MeteredUdp {
    session: Association,
    meter: Meter,
    flush_bytes: u64,
    flush_ops: u16,
    pending_up: u64,
    pending_down: u64,
    pending_ops: u16,
    last_flush: Instant,
}

impl MeteredUdp {
    fn new(session: Association, meter: Meter) -> Self {
        let tuning = meter.tuning();
        Self {
            session,
            meter,
            flush_bytes: tuning.udp_flush_bytes,
            flush_ops: tuning.udp_flush_ops,
            pending_up: 0,
            pending_down: 0,
            pending_ops: 0,
            last_flush: Instant::now(),
        }
    }

    #[inline]
    fn flush_pending(&mut self) {
        if self.pending_up == 0 && self.pending_down == 0 && self.pending_ops == 0 {
            return;
        }
        if self.pending_up > 0 {
            let mut rem = self.pending_up;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.upload(chunk);
                rem -= chunk as u64;
            }
            self.pending_up = 0;
        }
        if self.pending_down > 0 {
            let mut rem = self.pending_down;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                self.meter.download(chunk);
                rem -= chunk as u64;
            }
            self.pending_down = 0;
        }
        self.pending_ops = 0;
        self.last_flush = Instant::now();
    }

    #[inline]
    fn maybe_flush(&mut self) {
        if self.pending_up >= self.flush_bytes
            || self.pending_down >= self.flush_bytes
            || self.pending_ops >= self.flush_ops
            || (self.pending_ops > 0 && self.last_flush.elapsed() >= UDP_FLUSH_INTERVAL)
        {
            self.flush_pending();
        }
    }
}

impl Drop for MeteredUdp {
    fn drop(&mut self) {
        self.flush_pending();
    }
}

#[async_trait::async_trait]
impl Datagram for MeteredUdp {
    fn reply_peer(&self) -> Option<std::net::SocketAddr> {
        self.session.reply_peer()
    }
    async fn send(&mut self, packet: Vec<u8>) -> Result<(), anyhow::Error> {
        let len = packet.len();
        let result = tokio::select! {
            biased;
            _ = self.meter.cancelled() => Err(anyhow::anyhow!("UDP session closed")),
            result = self.session.send(packet) => result,
        };
        if let Err(err) = result {
            self.flush_pending();
            return Err(err);
        }
        self.pending_up = self.pending_up.saturating_add(len as u64);
        self.pending_ops = self.pending_ops.saturating_add(1);
        self.maybe_flush();
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>, anyhow::Error> {
        let result = tokio::select! {
            biased;
            _ = self.meter.cancelled() => Err(anyhow::anyhow!("UDP session closed")),
            result = self.session.recv() => result,
        };
        let packet = match result {
            Ok(packet) => packet,
            Err(err) => {
                self.flush_pending();
                return Err(err);
            }
        };
        self.pending_down = self.pending_down.saturating_add(packet.len() as u64);
        self.pending_ops = self.pending_ops.saturating_add(1);
        self.maybe_flush();
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn decision(name: &str) -> Decision {
        Decision {
            chains: vec![name.into()],
            rule: None,
            process: None,
            path: None,
            uid: None,
            sniff_host: None,
            user_name: None,
        }
    }
    fn flow() -> Flow {
        Flow {
            user: None,
            inbound: "local".into(),
            host: "echo.test".into(),
            source: "127.0.0.1:2345".parse().unwrap(),
            port: 443,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn splice_counts_both_directions_and_cancels_after_half_close() -> std::io::Result<()> {
        use calibox_transport::splice::Pipe;
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> std::io::Result<(TcpStream, TcpStream)> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (client, (server, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            Ok((client, server))
        }

        let stats = Arc::new(Stats::default());
        let (mut client, incoming) = pair().await?;
        let (outgoing, mut origin) = pair().await?;
        let (mut stream, close) = stats.track(Box::new(outgoing), flow(), decision("DIRECT"));
        let path = direct_tcp(&mut stream).unwrap();
        let relay = close.run_until_cancelled(async {
            tokio::try_join!(
                Pipe::new()?.copy(&incoming, path.socket, |n| path.meter.upload(n)),
                Pipe::new()?.copy(path.socket, &incoming, |n| path.meter.download(n))
            )
        });
        let exchange = async {
            let payload = vec![0x5a; 256 * 1024 + 1];
            let mut received = Vec::new();
            tokio::try_join!(
                async {
                    client.write_all(&payload).await?;
                    client.shutdown().await
                },
                origin.read_to_end(&mut received)
            )?;
            assert_eq!(received, payload);
            origin.write_all(b"tail").await?;
            let mut tail = [0; 4];
            client.read_exact(&mut tail).await?;
            assert_eq!(&tail, b"tail");
            let snapshot = stats.connections();
            let active = &snapshot["connections"][0];
            assert_eq!(active["upload"], payload.len());
            assert_eq!(active["download"], 4);
            assert!(stats.close(Some(active["id"].as_str().unwrap())));
            Ok::<_, std::io::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (result, activity) = tokio::join!(relay, exchange);
            activity?;
            assert!(result.is_none());
            Ok::<_, std::io::Error>(())
        })
        .await??;
        drop(stream);
        assert_eq!(stats.connections()["connections"], json!([]));
        let (wrapped, _) = tokio::io::duplex(4);
        let (mut stream, _) = stats.track(Box::new(wrapped), flow(), decision("DIRECT"));
        assert!(direct_tcp(&mut stream).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn partial_writes_failed_writes_and_closed_totals() {
        let stats = Arc::new(Stats::default());
        let (stream, mut peer) = tokio::io::duplex(4);
        let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));
        assert_eq!(tracked.write(&[1; 16]).await.unwrap(), 4);
        peer.write_all(&[2; 3]).await.unwrap();
        tracked.read_exact(&mut [0; 3]).await.unwrap();
        drop(peer);
        assert!(tracked.write(&[0]).await.is_err());
        let udp = stats.open(flow(), decision("DIRECT"), "udp");
        udp.upload(5);
        udp.download(8);
        udp.download(2);
        let active = stats.connections();
        assert_eq!(active["connections"][1]["metadata"]["network"], "udp");
        assert_eq!(active["connections"][1]["download"], 10);
        drop(udp);
        drop(tracked);
        let closed = stats.connections();
        assert_eq!(closed["connections"], json!([]));
        assert_eq!(closed["uploadTotal"], 9);
        assert_eq!(closed["downloadTotal"], 13);
        assert_eq!(
            closed["outbounds"]["edge"],
            json!({"upload":4,"download":3})
        );
        assert_eq!(closed["inbounds"], active["inbounds"]);
        assert_eq!(closed["outbounds"], active["outbounds"]);
    }

    #[test]
    fn detailed_stats_aggregates_apps_domains_and_resets_closed() {
        let stats = Arc::new(Stats::default());
        let mut f1 = flow();
        f1.inbound = "tun".into();
        f1.host = "198.18.0.5".into();
        let d1 = Decision {
            chains: vec!["hk-01".into(), "Proxy".into()],
            rule: None,
            process: Some("com.android.chrome".into()),
            path: None,
            uid: Some(10145),
            sniff_host: Some("Api.GitHub.com.".into()),
            user_name: Some(Arc::from("alice")),
        };
        let m1 = stats.open_for_flow(
            f1,
            d1,
            "tcp",
            None,
            Some(Arc::from("alice")),
            stats.retired.child_token(),
        );
        m1.upload(120);
        m1.download(480);
        let meta = m1.capture_metadata();
        assert_eq!(meta["process"], "com.android.chrome");
        assert_eq!(meta["uid"], 10145);
        assert_eq!(meta["outbound"], "hk-01");
        drop(m1);

        let mut f2 = flow();
        f2.inbound = "mixed".into();
        f2.host = "example.org".into();
        let d2 = Decision {
            chains: vec!["DIRECT".into()],
            rule: None,
            process: None,
            path: None,
            uid: Some(10200),
            sniff_host: None,
            user_name: None,
        };
        let m2 = stats.open(f2, d2, "udp");
        m2.upload(50);
        m2.download(150);

        let snap = stats.detailed_stats();
        assert_eq!(snap["uploadTotal"], 170);
        assert_eq!(snap["downloadTotal"], 630);
        assert_eq!(snap["activeConnections"], 1);
        assert_eq!(snap["closedConnections"], 1);
        assert_eq!(snap["apps"][0]["key"], "com.android.chrome");
        assert_eq!(snap["apps"][0]["uid"], 10145);
        assert_eq!(snap["apps"][1]["key"], "uid:10200");
        assert_eq!(snap["users"][0]["key"], "alice");
        assert_eq!(snap["users"][0]["upload"], 120);
        assert_eq!(snap["users"][0]["download"], 480);
        assert_eq!(snap["domains"][0]["key"], "api.github.com");
        assert_eq!(snap["domains"][1]["key"], "example.org");

        stats.reset();
        let after_reset = stats.detailed_stats();
        assert_eq!(after_reset["uploadTotal"], 50);
        assert_eq!(after_reset["downloadTotal"], 150);
        assert_eq!(after_reset["closedConnections"], 0);
        assert_eq!(after_reset["activeConnections"], 1);
        drop(m2);
    }

    #[tokio::test]
    async fn disabled_function_pointers_bypass_wrapping_and_user_only_mode_skips_registry() {
        let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
            persist: false,
            users: false,
            connections: false,
            apps: false,
        }));
        let (duplex, _peer) = tokio::io::duplex(64);
        let wrapped = stats.wrap_tcp_for_flow(
            Box::new(duplex),
            flow(),
            decision("edge"),
            false,
            None,
            Some(Arc::from("alice")),
            stats.retired.child_token(),
        );
        // Must remain a raw DuplexStream without Tracked wrapper allocation!
        assert!((wrapped.as_ref() as &dyn std::any::Any).is::<tokio::io::DuplexStream>());
        assert_eq!(stats.dirty_seq(), 0);
        assert_eq!(stats.connections()["connections"], json!([]));

        // Switch dynamically via function-pointer table to user-only + persist
        stats.set_flags(ResolvedStatsConfig {
            persist: true,
            users: true,
            connections: false,
            apps: false,
        });
        let m = stats.open_for_flow(
            flow(),
            decision("edge"),
            "tcp",
            None,
            Some(Arc::from("bob")),
            stats.retired.child_token(),
        );
        // Active connection registry remains empty in user-only mode!
        assert_eq!(stats.connections()["connections"], json!([]));
        m.upload(300);
        m.download(700);
        drop(m);
        let snap = stats.detailed_stats();
        assert_eq!(snap["users"][0]["key"], "bob");
        assert_eq!(snap["users"][0]["upload"], 300);
        assert_eq!(snap["users"][0]["download"], 700);
        assert!(snap["apps"].as_array().unwrap().is_empty());
        assert!(snap["outbounds"].as_array().unwrap().is_empty());
        assert!(stats.dirty_seq() > 0);
    }

    #[test]
    fn sharded_counters_accumulate_exact_totals() {
        let stats = Arc::new(Stats::default());
        let mut expected_up = 0u64;
        let mut expected_down = 0u64;
        let mut meters = Vec::new();
        for i in 1u64..=32 {
            let m = stats.open(flow(), decision("edge"), "tcp");
            let up = i * 17;
            let down = i * 31;
            m.upload(up as usize);
            m.download(down as usize);
            expected_up += up;
            expected_down += down;
            meters.push(m);
        }
        let traffic = stats.traffic();
        assert_eq!(traffic["upTotal"], expected_up);
        assert_eq!(traffic["downTotal"], expected_down);
        let detailed = stats.detailed_stats();
        assert_eq!(detailed["uploadTotal"], expected_up);
        assert_eq!(detailed["downloadTotal"], expected_down);

        // Verify reset redistributes active connections back across shards accurately.
        stats.reset();
        let after_reset = stats.traffic();
        assert_eq!(after_reset["upTotal"], expected_up);
        assert_eq!(after_reset["downTotal"], expected_down);

        drop(meters);
        let closed = stats.traffic();
        assert_eq!(closed["upTotal"], expected_up);
        assert_eq!(closed["downTotal"], expected_down);
    }

    #[tokio::test]
    async fn tracked_batches_and_flushes_on_threshold_pending_flush_and_drop() {
        let stats = Arc::new(Stats::default());
        let (stream, mut peer) = tokio::io::duplex(256 * 1024);
        let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));

        // 1. Small write stays batched until poll_flush.
        tracked.write_all(&[1u8; 1024]).await.unwrap();
        assert_eq!(stats.traffic()["upTotal"], 0);
        tracked.flush().await.unwrap();
        let mut expected_up = 1024u64;
        assert_eq!(stats.traffic()["upTotal"], expected_up);

        // 2. Write reaching TCP_FLUSH_BYTES flushes immediately.
        let big = vec![2u8; TCP_FLUSH_BYTES as usize];
        tracked.write_all(&big).await.unwrap();
        expected_up += TCP_FLUSH_BYTES;
        assert_eq!(stats.traffic()["upTotal"], expected_up);

        // 3. Repeated small writes flush on TCP_FLUSH_OPS.
        for _ in 0..(TCP_FLUSH_OPS - 1) {
            assert_eq!(tracked.write(&[3u8; 1]).await.unwrap(), 1);
            assert_eq!(stats.traffic()["upTotal"], expected_up);
        }
        assert_eq!(tracked.write(&[3u8; 1]).await.unwrap(), 1);
        expected_up += TCP_FLUSH_OPS as u64;
        assert_eq!(stats.traffic()["upTotal"], expected_up);

        // 4. Small read stays batched until Poll::Pending.
        peer.write_all(&[4u8; 512]).await.unwrap();
        tracked.read_exact(&mut [0u8; 512]).await.unwrap();
        assert_eq!(stats.traffic()["downTotal"], 0);
        std::future::poll_fn(|cx| {
            let mut b = [0u8; 16];
            let mut rb = ReadBuf::new(&mut b);
            assert!(Pin::new(&mut tracked).poll_read(cx, &mut rb).is_pending());
            Poll::Ready(())
        })
        .await;
        let mut expected_down = 512u64;
        assert_eq!(stats.traffic()["downTotal"], expected_down);

        // 5. Pending upload and download flush on Drop.
        tracked.write_all(&[5u8; 100]).await.unwrap();
        peer.write_all(&[6u8; 200]).await.unwrap();
        tracked.read_exact(&mut [0u8; 200]).await.unwrap();
        assert_eq!(stats.traffic()["upTotal"], expected_up);
        assert_eq!(stats.traffic()["downTotal"], expected_down);
        drop(tracked);
        expected_up += 100;
        expected_down += 200;
        assert_eq!(stats.traffic()["upTotal"], expected_up);
        assert_eq!(stats.traffic()["downTotal"], expected_down);
        let closed = stats.connections();
        assert_eq!(closed["uploadTotal"], expected_up);
        assert_eq!(closed["downloadTotal"], expected_down);
    }

    #[test]
    fn dirty_seq_coalesces_until_cleared() {
        let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
            persist: true,
            users: true,
            connections: true,
            apps: false,
        }));
        assert_eq!(stats.dirty_seq(), 0);

        let m1 = stats.open_for_flow(
            flow(),
            decision("edge"),
            "tcp",
            None,
            Some(Arc::from("alice")),
            stats.retired.child_token(),
        );
        m1.upload(100);
        assert_eq!(stats.dirty_seq(), 1);
        m1.download(200);
        m1.upload(50);
        assert_eq!(stats.dirty_seq(), 1);

        stats.clear_dirty_flag();
        assert_eq!(stats.dirty_seq(), 1);

        m1.upload(25);
        assert_eq!(stats.dirty_seq(), 2);
        m1.download(25);
        drop(m1);
        assert_eq!(stats.dirty_seq(), 2);

        stats.clear_dirty_flag();
        let m2 = stats.open_for_flow(
            flow(),
            decision("edge"),
            "udp",
            None,
            Some(Arc::from("bob")),
            stats.retired.child_token(),
        );
        drop(m2);
        assert_eq!(stats.dirty_seq(), 3);

        // reset() and set_flags() always advance dirty_seq even when already dirty.
        stats.reset();
        assert_eq!(stats.dirty_seq(), 4);
        stats.set_flags(ResolvedStatsConfig {
            persist: true,
            users: true,
            connections: true,
            apps: false,
        });
        assert_eq!(stats.dirty_seq(), 5);
    }

    #[test]
    fn reset_drops_prereset_user_only_session_bytes() {
        let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
            persist: false,
            users: true,
            connections: false,
            apps: false,
        }));
        let m = stats.open_for_flow(
            flow(),
            decision("edge"),
            "tcp",
            None,
            Some(Arc::from("alice")),
            stats.retired.child_token(),
        );
        m.upload(10_000);
        m.download(20_000);

        stats.reset();
        assert_eq!(stats.traffic()["upTotal"], 0);
        assert_eq!(stats.traffic()["downTotal"], 0);

        // Only upload after reset; pre-reset upload and untouched download must not resurrect.
        m.upload(123);
        drop(m);

        let snap = stats.detailed_stats();
        assert_eq!(snap["uploadTotal"], 123);
        assert_eq!(snap["downloadTotal"], 0);
        assert_eq!(snap["users"][0]["key"], "alice");
        assert_eq!(snap["users"][0]["upload"], 123);
        assert_eq!(snap["users"][0]["download"], 0);

        // A session with zero post-reset traffic must not resurrect a user bucket on drop.
        let m2 = stats.open_for_flow(
            flow(),
            decision("edge"),
            "udp",
            None,
            Some(Arc::from("bob")),
            stats.retired.child_token(),
        );
        m2.upload(5_000);
        m2.download(8_000);
        stats.reset();
        drop(m2);

        let after_second_reset = stats.detailed_stats();
        assert_eq!(after_second_reset["uploadTotal"], 0);
        assert_eq!(after_second_reset["downloadTotal"], 0);
        assert!(after_second_reset["users"].as_array().unwrap().is_empty());
    }

    #[test]
    fn totals_remain_accurate_when_connections_disabled_after_traffic() {
        let stats = Arc::new(Stats::with_config(ResolvedStatsConfig {
            persist: false,
            users: false,
            connections: true,
            apps: true,
        }));
        let m1 = stats.open(flow(), decision("edge"), "tcp");
        m1.upload(100);
        m1.download(200);
        drop(m1);

        let before = stats.detailed_stats();
        assert_eq!(before["uploadTotal"], 100);
        assert_eq!(before["downloadTotal"], 200);

        stats.set_flags(ResolvedStatsConfig {
            persist: false,
            users: false,
            connections: false,
            apps: true,
        });
        let m2 = stats.open(flow(), decision("edge"), "tcp");
        m2.upload(50);
        m2.download(75);
        drop(m2);

        let detailed = stats.detailed_stats_with_accounts(None);
        assert_eq!(detailed["uploadTotal"], 150);
        assert_eq!(detailed["downloadTotal"], 275);

        let conns = stats.connections();
        assert_eq!(conns["uploadTotal"], 150);
        assert_eq!(conns["downloadTotal"], 275);
    }

    #[tokio::test]
    async fn custom_stats_tuning_overrides_batch_thresholds_and_bucket_cap() {
        let tuning = StatsTuning {
            tcp_flush_bytes: 16,
            tcp_flush_ops: 2,
            udp_flush_bytes: 12,
            udp_flush_ops: 3,
            max_buckets: 2,
        };
        let stats = Arc::new(Stats::with_config_and_tuning(
            ResolvedStatsConfig::default(),
            tuning,
        ));
        assert_eq!(stats.tuning(), tuning);

        // Verify custom TCP op threshold (2 writes) and byte threshold (16 bytes).
        let (stream, _peer) = tokio::io::duplex(4096);
        let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));
        assert_eq!(tracked.write(&[1u8; 8]).await.unwrap(), 8);
        assert_eq!(stats.traffic()["upTotal"], 0);
        assert_eq!(tracked.write(&[1u8; 1]).await.unwrap(), 1);
        assert_eq!(stats.traffic()["upTotal"], 9);
        assert_eq!(tracked.write(&[2u8; 16]).await.unwrap(), 16);
        assert_eq!(stats.traffic()["upTotal"], 25);
        drop(tracked);

        // Verify custom max_buckets == 2 keeps echo.test + a.test and collapses b/c/d into "(other)".
        for host in ["a.test", "b.test", "c.test", "d.test"] {
            let mut f = flow();
            f.host = host.into();
            let m = stats.open(f, decision("edge"), "tcp");
            m.upload(10);
            drop(m);
        }
        let detailed = stats.detailed_stats();
        let domains = detailed["domains"].as_array().unwrap();
        assert_eq!(domains.len(), 3);
        let other = domains
            .iter()
            .find(|entry| entry["key"] == "(other)")
            .expect("excess domains should collapse into (other)");
        assert_eq!(other["upload"], 30);
        assert_eq!(other["connections"], 3);
    }
}
