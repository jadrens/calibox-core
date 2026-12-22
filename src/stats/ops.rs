use super::{
    ConnSession, Connection, Decision, Meter, MeterInner, SHARD_MASK, Stats, UserOnlySession,
    totals::Totals,
    wrappers::{DirectPassthrough, MeteredUdp, Tracked},
};
use crate::accounting::UnlimitedGuard;
use calibox_config::{Mode, ProcessMode, ResolvedStatsConfig};
use calibox_route::OwnerLookup;
use calibox_transport::{CancellationToken, Flow, Stream, udp::Association};
use parking_lot::RwLock;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering, Ordering::Relaxed},
};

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

fn meter_conn_upload<const CONN: bool, const USERS: bool, const PERSIST: bool>(
    inner: &MeterInner,
    n: usize,
) {
    if let MeterInner::Conn(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .up
            .fetch_add(n as u64, Relaxed);
        if !CONN {
            let cur = s.stats.reset_epoch.load(Ordering::Acquire);
            if cur != s.up_epoch.load(Relaxed) {
                s.up_epoch.store(cur, Relaxed);
                s.connection.upload.store(n as u64, Ordering::Release);
            } else {
                s.connection.upload.fetch_add(n as u64, Ordering::Release);
            }
        } else {
            s.connection.upload.fetch_add(n as u64, Ordering::Release);
        }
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

fn meter_conn_download<const CONN: bool, const USERS: bool, const PERSIST: bool>(
    inner: &MeterInner,
    n: usize,
) {
    if let MeterInner::Conn(s) = inner {
        s.stats.shards[s.shard_idx & SHARD_MASK]
            .down
            .fetch_add(n as u64, Relaxed);
        if !CONN {
            let cur = s.stats.reset_epoch.load(Ordering::Acquire);
            if cur != s.down_epoch.load(Relaxed) {
                s.down_epoch.store(cur, Relaxed);
                s.connection.download.store(n as u64, Ordering::Release);
            } else {
                s.connection.download.fetch_add(n as u64, Ordering::Release);
            }
        } else {
            s.connection.download.fetch_add(n as u64, Ordering::Release);
        }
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
        if CONN {
            registry.active.remove(&s.id);
            let c = &s.connection;
            registry.closed.record_selective::<CONN, APPS, USERS>(
                c,
                c.upload.load(Relaxed),
                c.download.load(Relaxed),
                false,
                s.stats.tuning.max_buckets,
            );
        } else {
            let cur = s.stats.reset_epoch.load(Ordering::Acquire);
            let up_cur = s.up_epoch.load(Relaxed) == cur;
            let down_cur = s.down_epoch.load(Relaxed) == cur;
            if up_cur || down_cur {
                let c = &s.connection;
                let up = if up_cur { c.upload.load(Relaxed) } else { 0 };
                let down = if down_cur {
                    c.download.load(Relaxed)
                } else {
                    0
                };
                registry.closed.record_selective::<CONN, APPS, USERS>(
                    c,
                    up,
                    down,
                    false,
                    s.stats.tuning.max_buckets,
                );
            }
        }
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
        upload: meter_conn_upload::<CONN, USERS, PERSIST>,
        download: meter_conn_download::<CONN, USERS, PERSIST>,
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
    let epoch = stats.reset_epoch.load(Ordering::Acquire);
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
            up_epoch: AtomicU64::new(epoch),
            down_epoch: AtomicU64::new(epoch),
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
        last_flush: std::time::Instant::now(),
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
pub(super) fn ops_ptr_for(flags: ResolvedStatsConfig) -> *mut StatsOps {
    (&STATS_OPS_TABLE[ops_index(flags)] as *const StatsOps).cast_mut()
}
