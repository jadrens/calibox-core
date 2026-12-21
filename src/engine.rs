use crate::accounting::Account;
use crate::stats::Decision;
use crate::{platform::Platform, stats::Stats};
use anyhow::{Context as _, Result, ensure};
use calibox_config::{Config, LogLevel, Mode, ProcessMode};
use calibox_dns::Resolver;
use calibox_group::Groups;
use calibox_route::{Context, OwnerLookup, Router};
use calibox_transport::{Flow, Handler, Stream};
use calibox_webapi::{Control, ControlError};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::time::timeout;

type Bindings = HashMap<String, Vec<Option<Arc<Account>>>>;

#[derive(Clone, Copy)]
struct Routing {
    mode: Mode,
    log_level: LogLevel,
    process: ProcessMode,
    sniffing: bool,
    unified_delay: bool,
}

impl Routing {
    #[inline]
    fn pack(self) -> u32 {
        let mode = match self.mode {
            Mode::Rule => 0u32,
            Mode::Global => 1,
            Mode::Direct => 2,
        };
        let log_level = match self.log_level {
            LogLevel::Debug => 0u32,
            LogLevel::Info => 1,
            LogLevel::Warning => 2,
            LogLevel::Error => 3,
            LogLevel::Silent => 4,
        };
        let process = match self.process {
            ProcessMode::Strict => 0u32,
            ProcessMode::Always => 1,
            ProcessMode::Off => 2,
        };
        mode | (log_level << 2)
            | (process << 5)
            | (u32::from(self.sniffing) << 7)
            | (u32::from(self.unified_delay) << 8)
    }

    #[inline]
    fn unpack(bits: u32) -> Self {
        let mode = match bits & 0b11 {
            1 => Mode::Global,
            2 => Mode::Direct,
            _ => Mode::Rule,
        };
        let log_level = match (bits >> 2) & 0b111 {
            0 => LogLevel::Debug,
            2 => LogLevel::Warning,
            3 => LogLevel::Error,
            4 => LogLevel::Silent,
            _ => LogLevel::Info,
        };
        let process = match (bits >> 5) & 0b11 {
            1 => ProcessMode::Always,
            2 => ProcessMode::Off,
            _ => ProcessMode::Strict,
        };
        Self {
            mode,
            log_level,
            process,
            sniffing: ((bits >> 7) & 1) != 0,
            unified_delay: ((bits >> 8) & 1) != 0,
        }
    }
}

/// Lock-free atomic snapshot of runtime routing flags (`mode`, `log_level`, `process`,
/// `sniffing`, `unified_delay`). Eliminates per-connection `RwLock` read contention on
/// hot TCP/UDP paths when sniffing/capture/MITM are disabled.
struct AtomicRouting(AtomicU32);

impl AtomicRouting {
    fn new(routing: Routing) -> Self {
        Self(AtomicU32::new(routing.pack()))
    }

    #[inline]
    fn load(&self) -> Routing {
        Routing::unpack(self.0.load(Ordering::Relaxed))
    }

    #[inline]
    fn store(&self, routing: Routing) {
        self.0.store(routing.pack(), Ordering::Release);
    }
}

pub(crate) struct PreSniff {
    pub(crate) original: Option<std::net::SocketAddr>,
    pub(crate) restored_host: String,
    pub(crate) is_fake_ip: bool,
    pub(crate) unmapped_fake_ip: bool,
}

#[derive(Clone)]
struct UserIdentity {
    name: Arc<str>,
    id: Option<Arc<str>>,
}

struct WarmIcmpTunnel {
    stream: Stream,
    last_used: std::time::Instant,
}

type IcmpTunnelPool = Arc<parking_lot::Mutex<HashMap<String, Vec<WarmIcmpTunnel>>>>;

#[derive(Clone)]
pub(crate) struct Dispatcher {
    platform: Arc<dyn Platform>,
    dns: Resolver,
    router: Arc<Router>,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    direct_binds: Arc<HashMap<String, calibox_transport::net::BindOptions>>,
    reject_nodes: Arc<HashSet<String>>,
    inbound_users: Arc<HashMap<String, Vec<Option<UserIdentity>>>>,
    stats: Arc<Stats>,
    dialers: Arc<crate::dialer::Dialers>,
    switches: crate::switch::SwitchRegistry,
    routing: Arc<AtomicRouting>,
    pipeline: Arc<crate::pipeline::CompiledPipeline>,
    pub(crate) sniffer: Arc<calibox_sniffer::Sniffer>,
    relay_buffer_size: usize,
    icmp_tunnels: IcmpTunnelPool,
    icmp_mux_pool_size: usize,
    icmp_mux_idle: Duration,
}

pub struct Engine {
    pub runtime: Option<Arc<crate::Runtime>>,
    accounts: HashMap<String, Arc<Account>>,
    bindings: Bindings,
    inbound_users: Arc<HashMap<String, Vec<Option<UserIdentity>>>>,
    pub(crate) udp_endpoints: crate::fullcone::Mappings,
    icmp_tunnels: IcmpTunnelPool,
    platform: Arc<dyn Platform>,
    pub dns: Resolver,
    dns_enabled: bool,
    tun_dns_ips: HashSet<std::net::IpAddr>,
    router: parking_lot::RwLock<Arc<Router>>,
    inactive_route_rules: parking_lot::Mutex<Vec<calibox_route::InactiveRouteRule>>,
    route_rules: Vec<String>,
    route_perf: calibox_route::RoutePerf,
    route_store: Option<Arc<calibox_route::RouteStore>>,
    data_dir: std::path::PathBuf,
    perf: calibox_config::ResolvedPerf,
    relay_buffer_size: usize,
    splice_pipe_size: usize,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    direct_binds: Arc<HashMap<String, calibox_transport::net::BindOptions>>,
    reject_nodes: Arc<HashSet<String>>,
    pub stats: Arc<Stats>,
    public_config: Value,
    has_active_tun: bool,
    tun_enable_override: std::sync::atomic::AtomicU8,
    public_nodes: Value,
    dialers: Arc<crate::dialer::Dialers>,
    switches: crate::switch::SwitchRegistry,
    runtime_config_store: parking_lot::Mutex<Option<Arc<crate::state::RuntimeConfigStore>>>,
    persist_runtime_enabled: std::sync::atomic::AtomicBool,
    yaml_persist_runtime_default: bool,
    session_overrides: parking_lot::Mutex<crate::state::SavedRuntimeConfig>,
    stat_store: parking_lot::Mutex<Option<Arc<crate::state::StatStore>>>,
    stat_loaded: std::sync::atomic::AtomicBool,
    config_persist_lock: parking_lot::Mutex<()>,
    history: crate::delay::History,
    probes: tokio::sync::Semaphore,
    routing: Arc<AtomicRouting>,
    pipeline: Arc<crate::pipeline::CompiledPipeline>,
    sniffer: Arc<calibox_sniffer::Sniffer>,
    mitm: Option<Arc<calibox_mitm::MitmRuntime>>,
    disabled_nodes: HashSet<String>,
    capabilities: calibox_transport::privilege::Capabilities,
    warnings: Vec<calibox_transport::privilege::RuntimeWarning>,
}
impl Engine {
    pub fn build(
        cfg: &Config,
        platform: Arc<dyn Platform>,
        check: bool,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let mut selectors = crate::dialer::selectors(cfg)?;
        if !selectors.iter().any(|group| group.name == "GLOBAL")
            && !cfg.outbounds.iter().any(|node| node.name == "GLOBAL")
        {
            let mut proxies: Vec<String> = selectors
                .iter()
                .map(|g| g.name.clone())
                .chain(cfg.outbounds.iter().map(|n| n.name.clone()))
                .collect();
            for builtin in ["DIRECT", "REJECT"] {
                if !cfg.outbounds.iter().any(|node| node.name == builtin) {
                    proxies.push(builtin.into());
                }
            }
            selectors.push(calibox_group::Group {
                name: "GLOBAL".into(),
                kind: "select".into(),
                hidden: None,
                switch_behavior: calibox_group::SwitchBehavior::ResetConn,
                proxies,
            });
        }
        let mut groups = Groups::new(cfg.outbounds.iter().map(|n| n.name.clone()), selectors)?;
        let data_dir = cfg.config.data_dir.as_deref().context("missing data-dir")?;
        let perf = cfg.perf.resolve();
        if !check {
            crate::apply_runtime_perf(&perf);
        }
        crate::state::set_sqlite_cache_kb(perf.sqlite_cache_kb);
        let select_store = if check {
            None
        } else {
            // select.db only remembers choices; without it groups start from their defaults.
            match crate::state::SelectStore::open(data_dir)
                .and_then(|store| Ok((store.load_group_selections()?, store)))
            {
                Ok((selections, store)) => {
                    groups.restore(selections);
                    Some(Arc::new(store))
                }
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "select.db unavailable; group and dialer selections will not be restored or saved"
                    );
                    None
                }
            }
        };
        let route_store = if check {
            None
        } else {
            match calibox_route::RouteStore::open(data_dir) {
                Ok(store) => Some(Arc::new(store)),
                // Existing rules are routing policy: refuse to run without them.
                Err(error) if data_dir.join("route.db").exists() => return Err(error),
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "route.db cannot be created; dynamic route rules are disabled"
                    );
                    None
                }
            }
        };
        let dynamic_route_rules = match &route_store {
            Some(store) => store.list_rules()?,
            None => Vec::new(),
        };
        let route_perf = calibox_route::RoutePerf {
            ip_matcher: match perf.ip_matcher {
                calibox_config::ResolvedIpMatcher::BinarySearch => {
                    calibox_route::IpMatcher::BinarySearch
                }
                calibox_config::ResolvedIpMatcher::Dir24_8 => calibox_route::IpMatcher::Dir24_8,
            },
            domain_matcher: match perf.domain_matcher {
                calibox_config::ResolvedDomainMatcher::Compact => {
                    calibox_route::DomainMatcher::Compact
                }
                calibox_config::ResolvedDomainMatcher::Fast => calibox_route::DomainMatcher::Fast,
            },
            dir24_8_min_ranges: perf.dir24_8_min_ranges,
            huge_pages: perf.huge_pages,
            route_cache_min: perf.route_cache_min,
            route_cache_max: perf.route_cache_max,
            route_cache_ttl: Duration::from_secs(perf.route_cache_ttl_secs),
            dynamic_scaling: perf.dynamic_scaling,
        };
        let (router, inactive_route_rules) = build_route_table(
            &cfg.route,
            &dynamic_route_rules,
            data_dir,
            route_perf,
            &groups,
        )?;
        let mut settings = cfg.dns.clone();
        if check {
            settings.cache.database = None;
            settings.restart_snapshot = None;
        } else if settings.cache.database.is_none() {
            settings.restart_snapshot = Some(data_dir.join("fakeip.db"));
        }
        let system_hosts = if settings.enable && settings.hosts.enable && settings.hosts.use_system
        {
            platform.system_hosts()?
        } else {
            String::new()
        };
        let previous_pool = if check {
            None
        } else {
            previous.and_then(|prev| prev.dns.pool.as_ref())
        };
        let dns_perf = calibox_dns::DnsPerf {
            answer_cache_min: perf.dns_answer_cache_min,
            answer_cache_max: perf.dns_answer_cache_max,
            message_cache_min: perf.dns_message_cache_min,
            message_cache_max: perf.dns_message_cache_max,
            max_concurrent: perf.dns_max_concurrent,
            dynamic_scaling: perf.dynamic_scaling,
        };
        let dns = Resolver::new_with_perf(settings, &system_hosts, previous_pool, dns_perf)?;
        let server_dns = dns.clone();
        let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
            let dns = server_dns.clone();
            Box::pin(async move {
                dns.proxy_server_addresses(&host, port)
                    .await
                    .map_err(std::io::Error::other)
            })
        });
        let dialers = crate::dialer::Dialers::new(cfg, &groups, Some(resolver), select_store)?;
        let direct_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Direct::new(dns.clone()));
        let reject_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Reject);
        let mut direct_nodes = HashSet::from(["DIRECT".to_owned()]);
        let mut direct_binds = HashMap::from([(
            "DIRECT".to_owned(),
            calibox_transport::net::BindOptions::default(),
        )]);
        let mut reject_nodes = HashSet::from(["REJECT".to_owned()]);
        let mut nodes: HashMap<String, Arc<dyn Handler>> = HashMap::new();
        nodes.insert("DIRECT".into(), direct_handler.clone());
        nodes.insert("REJECT".into(), reject_handler.clone());
        let mut public_nodes = json!({
            "DIRECT": {"name":"DIRECT", "type":"Direct", "udp":true, "history":[]},
            "REJECT": {"name":"REJECT", "type":"Reject", "history":[]}
        });
        for node in &cfg.outbounds {
            match node.kind.as_str() {
                "direct" => {
                    let options: calibox_outbound::DirectOptions = node.decode()?;
                    options.validate()?;
                    let bind = calibox_outbound::node_bind_options(node);
                    if let Some(iface) = bind.interface.as_deref() {
                        calibox_transport::net::validate_interface_name(iface)?;
                    }
                    direct_nodes.insert(node.name.clone());
                    direct_binds.insert(node.name.clone(), bind.clone());
                    reject_nodes.remove(&node.name);
                    nodes.insert(
                        node.name.clone(),
                        Arc::new(calibox_outbound::Direct::with_options_and_bind(
                            dns.clone(),
                            options,
                            bind,
                        )),
                    );
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": "Direct",
                        "udp": true,
                        "history": []
                    });
                }
                "reject" => {
                    reject_nodes.insert(node.name.clone());
                    direct_nodes.remove(&node.name);
                    direct_binds.remove(&node.name);
                    nodes.insert(node.name.clone(), reject_handler.clone());
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": "Reject",
                        "history": []
                    });
                }
                other => {
                    direct_nodes.remove(&node.name);
                    direct_binds.remove(&node.name);
                    reject_nodes.remove(&node.name);
                    let outbound = dialers.handler(&node.name);
                    nodes.insert(node.name.clone(), outbound);
                    let kind = match other {
                        "http" | "https" => "Http",
                        "socks5" => "Socks5",
                        "hy2" => "Hysteria2",
                        "vless" => "VLESS",
                        k => k,
                    };
                    let mut entry = json!({
                        "name": node.name,
                        "type": kind,
                        "udp": node.udp_enabled(),
                        "history": []
                    });
                    if let Some(dialer_proxy) = &node.dialer_proxy {
                        entry["dialer-proxy"] = json!(dialer_proxy);
                    }
                    if node.disabled_reason().is_some() {
                        entry["alive"] = json!(false);
                    }
                    public_nodes[&node.name] = entry;
                }
            }
        }
        let allow_lan = cfg
            .inbounds
            .iter()
            .any(|listener| !listener.listen.ip().is_loopback());
        let mut public_config = json!({
            "mode-list": ["rule", "global", "direct"],
            "allow-lan": allow_lan,
            "log-level": "info",
            "perf": perf,
            "dns": {
                "ipv6": cfg.dns.ipv6,
                "cache": cfg.dns.cache,
                "hosts": cfg.dns.hosts,
                "enable": cfg.dns.enable,
                "mode": cfg.dns.mode,
                "prefer": cfg.dns.prefer,
                "fake-ip": cfg.dns.fake_ip,
                "dns-hijack": cfg.dns.dns_hijack,
                "ns": cfg.dns.ns,
                "core-ns": cfg.dns.core_ns,
                "proxy-ns": cfg.dns.proxy_ns,
                "update-ns": cfg.dns.update_ns,
            },
            "on-unprivileged": cfg.config.on_unprivileged.resolve(),
            "tun": {"enable": cfg.proxy.tun.is_some()}
        });
        if let Some(tun) = &cfg.proxy.tun {
            public_config["tun"] = json!(tun.options);
            public_config["tun"]["enable"] = json!(true);
        }
        let mut unauth_ports = HashSet::new();
        for listener in &cfg.inbounds {
            let key = match listener.node.kind.as_str() {
                "mixed" => "mixed-port",
                "tproxy" => "tproxy-port",
                "http" => "port",
                "socks5" => "socks-port",
                _ => continue,
            };
            let has_auth = listener
                .node
                .option("users")
                .and_then(Value::as_array)
                .is_some_and(|u| !u.is_empty());
            if has_auth && unauth_ports.contains(key) {
                continue;
            }
            public_config[key] = json!(listener.listen.port());
            if !has_auth {
                unauth_ports.insert(key);
            }
        }
        let tun_dns_ips = cfg
            .proxy
            .tun
            .as_ref()
            .map(|tun| tun.options.dns_intercept_ips())
            .unwrap_or_default();
        let mut reused_accounts = HashSet::new();
        let accounts: HashMap<_, _> = cfg
            .users
            .iter()
            .map(|user| {
                let account = if let Some(existing) = previous
                    .and_then(|engine| engine.accounts.get(&user.name))
                    .filter(|account| account.matches(user))
                    .cloned()
                {
                    reused_accounts.insert(user.name.clone());
                    existing
                } else {
                    Arc::new(Account::new(
                        user.name.clone(),
                        user.id.clone(),
                        user.traffic_limit,
                    ))
                };
                (user.name.clone(), account)
            })
            .collect();
        let bindings: Bindings = cfg
            .inbounds
            .iter()
            .map(|i| &i.node)
            .filter(|node| !node.accounts.is_empty())
            .map(|node| {
                let list = node
                    .accounts
                    .iter()
                    .map(|name| name.as_deref().map(|name| accounts[name].clone()))
                    .collect();
                (node.name.clone(), list)
            })
            .collect();
        let inbound_users: HashMap<_, _> = cfg
            .inbounds
            .iter()
            .filter_map(|i| {
                let node = &i.node;
                let inline_users = matches!(node.kind.as_str(), "http" | "https" | "socks5" | "mixed")
                    .then(|| node.option("users").and_then(Value::as_array))
                    .flatten();
                let len = node
                    .accounts
                    .len()
                    .max(inline_users.map_or(0, Vec::len));
                let list: Vec<_> = (0..len)
                    .map(|index| {
                        if let Some(acc_name) =
                            node.accounts.get(index).and_then(|opt| opt.as_deref())
                        {
                            let acc = &accounts[acc_name];
                            Some(UserIdentity {
                                name: Arc::from(acc.name()),
                                id: acc.id().map(Arc::from),
                            })
                        } else {
                            inline_users
                                .and_then(|list| list.get(index))
                                .and_then(|entry| entry.get("username"))
                                .and_then(Value::as_str)
                                .map(|username| UserIdentity {
                                    name: Arc::from(username),
                                    id: None,
                                })
                        }
                    })
                    .collect();
                list.iter()
                    .any(Option::is_some)
                    .then(|| (node.name.clone(), list))
            })
            .collect();
        let sniffer = Arc::new(calibox_sniffer::Sniffer::new(cfg.sniffer.clone())?);
        let mitm = if cfg.mitm.enable || cfg.capture.enable || cfg.api.enable {
            Some(Arc::new(calibox_mitm::MitmRuntime::new(
                &cfg.mitm,
                &cfg.capture,
                data_dir,
                check,
            )?))
        } else {
            None
        };
        let effective_persist_runtime = if check {
            cfg.config.persist_runtime_config
        } else {
            crate::state::RuntimeConfigStore::effective_persist_enabled(
                Some(data_dir),
                cfg.config.persist_runtime_config,
            )?
        };
        let (runtime_config_store, saved_runtime) = if !check && effective_persist_runtime {
            match crate::state::RuntimeConfigStore::open_for_startup(data_dir)? {
                Some(store) => {
                    let saved = store.load()?;
                    (Some(Arc::new(store)), saved)
                }
                None => (None, crate::state::SavedRuntimeConfig::default()),
            }
        } else {
            (None, crate::state::SavedRuntimeConfig::default())
        };
        let has_any_users = !cfg.users.is_empty() || !inbound_users.is_empty();
        let mut resolved_stats = cfg.stats.resolve(cfg.api.enable, has_any_users);
        if let Some(p) = saved_runtime.stats_persist {
            resolved_stats.persist = p;
        }
        if let Some(u) = saved_runtime.stats_users {
            resolved_stats.users = u;
        }
        if let Some(c) = saved_runtime.stats_connections {
            resolved_stats.connections = c;
        }
        if let Some(a) = saved_runtime.stats_apps {
            resolved_stats.apps = a;
        }
        for acc in accounts.values() {
            acc.set_unlimited_enabled(resolved_stats.users);
        }
        let stats_tuning = crate::stats::StatsTuning {
            tcp_flush_bytes: (perf.stats_batch_kb as u64) * 1024,
            tcp_flush_ops: perf.stats_batch_ops,
            udp_flush_bytes: ((perf.stats_batch_kb as u64) * 1024 / 2).max(4096),
            udp_flush_ops: (perf.stats_batch_ops / 2).max(1),
            max_buckets: perf.stats_max_buckets,
        };
        let stats = Arc::new(Stats::with_config_and_tuning(resolved_stats, stats_tuning));
        let (initial_stat_store, initial_stat_loaded) = if !check && resolved_stats.persist {
            if let Some(prev) = previous {
                prev.flush_stats_sync();
            }
            match crate::state::StatStore::open(data_dir)
                .and_then(|store| Ok((store.load()?, store)))
            {
                Ok((snap, store)) => {
                    stats.merge_persisted(&snap);
                    for (name, up, down) in &snap.accounts {
                        if !reused_accounts.contains(name)
                            && let Some(acc) = accounts.get(name)
                        {
                            acc.restore_usage(*up, *down);
                        }
                    }
                    (Some(Arc::new(store)), true)
                }
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "stat.db unavailable; traffic statistics are kept in memory only"
                    );
                    (None, false)
                }
            }
        } else {
            (None, false)
        };
        let history = if !check && cfg.config.save_test_history {
            match crate::state::HistoryStore::open(data_dir)
                .and_then(|store| crate::delay::History::with_store(Arc::new(store)))
            {
                Ok(history) => history,
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "history.db unavailable; delay test history is kept in memory only"
                    );
                    crate::delay::History::new()
                }
            }
        } else {
            crate::delay::History::new()
        };
        let initial_sniffing = saved_runtime
            .sniffing
            .unwrap_or_else(|| sniffer.enabled_by_default());
        let initial_stats_active =
            resolved_stats.connections || resolved_stats.apps || resolved_stats.users;
        let initial_mitm_active = mitm.as_ref().is_some_and(|m| m.is_active());
        let pipeline = Arc::new(crate::pipeline::CompiledPipeline::new(
            crate::pipeline::PipelineFlags {
                sniffing: initial_sniffing,
                mitm_active: initial_mitm_active,
                stats_active: initial_stats_active,
                tcp_splice: perf.tcp_splice,
            },
        ));
        let engine = Self {
            runtime: None,
            udp_endpoints: crate::fullcone::Mappings::with_tuning(
                perf.udp_channel_capacity,
                perf.fullcone_max_bindings,
                Duration::from_secs(perf.udp_session_idle_secs),
            ),
            icmp_tunnels: Default::default(),
            accounts,
            bindings,
            inbound_users: Arc::new(inbound_users),
            platform,
            dns,
            dns_enabled: cfg.dns.enable,
            tun_dns_ips,
            router: parking_lot::RwLock::new(Arc::new(router)),
            inactive_route_rules: parking_lot::Mutex::new(inactive_route_rules),
            route_rules: cfg.route.clone(),
            route_perf,
            route_store,
            data_dir: data_dir.to_path_buf(),
            perf,
            relay_buffer_size: perf.relay_buffer_bytes,
            splice_pipe_size: perf.splice_pipe_bytes,
            groups: Arc::new(groups),
            nodes: Arc::new(nodes),
            direct_nodes: Arc::new(direct_nodes),
            direct_binds: Arc::new(direct_binds),
            reject_nodes: Arc::new(reject_nodes),
            stats,
            public_config,
            has_active_tun: cfg.proxy.tun.is_some(),
            tun_enable_override: std::sync::atomic::AtomicU8::new(0),
            public_nodes,
            dialers,
            switches: crate::switch::SwitchRegistry::new(),
            runtime_config_store: parking_lot::Mutex::new(runtime_config_store),
            persist_runtime_enabled: std::sync::atomic::AtomicBool::new(effective_persist_runtime),
            yaml_persist_runtime_default: cfg.config.persist_runtime_config,
            session_overrides: parking_lot::Mutex::new(crate::state::SavedRuntimeConfig {
                persist_enabled: None,
                ..saved_runtime.clone()
            }),
            stat_store: parking_lot::Mutex::new(initial_stat_store),
            stat_loaded: std::sync::atomic::AtomicBool::new(initial_stat_loaded),
            config_persist_lock: parking_lot::Mutex::new(()),
            history,
            probes: tokio::sync::Semaphore::new(perf.probe_concurrency.max(1)),
            routing: Arc::new(AtomicRouting::new(Routing {
                mode: saved_runtime.mode.unwrap_or(cfg.config.mode),
                log_level: saved_runtime.log_level.unwrap_or(cfg.config.log_level),
                process: saved_runtime.find_process_mode.unwrap_or_else(|| {
                    cfg.config
                        .find_process_mode
                        .unwrap_or(if cfg.api.enable {
                            ProcessMode::Always
                        } else {
                            ProcessMode::Strict
                        })
                }),
                sniffing: initial_sniffing,
                unified_delay: saved_runtime.unified_delay.unwrap_or(cfg.config.unified_delay),
            })),
            pipeline,
            sniffer,
            mitm,
            disabled_nodes: cfg
                .outbounds
                .iter()
                .filter(|n| n.disabled_reason().is_some())
                .map(|n| n.name.clone())
                .collect(),
            capabilities: calibox_transport::privilege::Capabilities::all(),
            warnings: Vec::new(),
        };
        if engine.perf.allocator_trim {
            crate::mem::trim_heap();
        }
        Ok(engine)
    }
    pub(crate) fn set_privilege_report(
        &mut self,
        capabilities: calibox_transport::privilege::Capabilities,
        warnings: Vec<calibox_transport::privilege::RuntimeWarning>,
    ) {
        self.capabilities = capabilities;
        self.warnings = warnings;
    }
    pub(crate) fn log_level(&self) -> LogLevel {
        self.routing.load().log_level
    }
    pub(crate) fn has_active_tun(&self) -> bool {
        self.has_active_tun
    }
    pub fn on_network_changed(&self) {
        self.dns.on_network_changed();
        self.udp_endpoints.clear();
        self.icmp_tunnels.lock().clear();
        self.dialers.on_network_changed();
        for node in self.nodes.values() {
            node.on_network_changed();
        }
    }
    fn evict_icmp_tunnels(&self, names: &HashSet<String>) {
        if names.is_empty() {
            return;
        }
        let mut pool = self.icmp_tunnels.lock();
        for name in names {
            pool.remove(name);
        }
    }
    pub(crate) fn set_inactive_tun_template(&mut self, options: &calibox_tun::Config) {
        self.public_config["tun"] = json!(options);
        self.public_config["tun"]["enable"] = json!(false);
    }
    pub(crate) fn copy_routing_from(&self, previous: &Self) {
        let prev_routing = previous.routing.load();
        self.routing.store(prev_routing);
        let prev_persist = previous.persist_runtime_enabled.load(Ordering::Acquire);
        self.persist_runtime_enabled
            .store(prev_persist, Ordering::Release);
        if let Some(store) = previous.runtime_config_store.lock().clone() {
            *self.runtime_config_store.lock() = Some(store);
        }
        *self.session_overrides.lock() = previous.session_overrides.lock().clone();
        let prev_flags = previous.stats.flags();
        let prev_stat_store = previous.stat_store.lock().clone();
        let prev_stat_loaded = previous.stat_loaded.load(Ordering::Acquire);
        if let Some(store) = prev_stat_store {
            let mut self_store = self.stat_store.lock();
            if self_store.is_none() {
                *self_store = Some(store);
            }
        }
        let self_stat_loaded = self.stat_loaded.load(Ordering::Acquire);
        if !self_stat_loaded {
            let empty_accounts = HashMap::new();
            self.stats
                .merge_persisted(&previous.stats.persisted_snapshot(&empty_accounts));
            if prev_stat_loaded {
                self.stat_loaded.store(true, Ordering::Release);
            }
        } else if !prev_flags.persist {
            let empty_accounts = HashMap::new();
            self.stats
                .replace_with_snapshot(&previous.stats.persisted_snapshot(&empty_accounts));
            self.stat_loaded.store(prev_stat_loaded, Ordering::Release);
        }
        if prev_flags.users {
            for acc in self.accounts.values() {
                acc.set_unlimited_enabled(true);
            }
        }
        self.stats.set_flags(prev_flags);
        self.pipeline.reconfigure(crate::pipeline::PipelineFlags {
            sniffing: prev_routing.sniffing,
            mitm_active: self.mitm.as_ref().is_some_and(|m| m.is_active()),
            stats_active: prev_flags.connections || prev_flags.apps || prev_flags.users,
            tcp_splice: self.perf.tcp_splice,
        });
        if !prev_flags.users {
            for acc in self.accounts.values() {
                acc.set_unlimited_enabled(false);
            }
        }
        if self.perf.allocator_trim {
            crate::mem::trim_heap();
        }
    }
    pub(crate) fn flush_stats_sync(&self) {
        let _ = self.try_flush_stats();
    }
    /// Like `flush_stats_sync`, but reports whether the snapshot reached stat.db.
    fn try_flush_stats(&self) -> Result<()> {
        if !self.stats.flags().persist {
            return Ok(());
        }
        let store = self.stat_store.lock().clone();
        if let Some(store) = store {
            let snap = self.stats.persisted_snapshot(&self.accounts);
            store.save(&snap).inspect_err(|error| {
                tracing::warn!(%error, "failed to flush traffic stats to stat.db");
            })?;
        }
        Ok(())
    }
    /// Periodic flush: `last_flushed_seq` only advances once the data is on disk, so a
    /// failed save is retried on the next round even without new traffic.
    fn flush_stats_if_dirty(&self, last_flushed_seq: &mut u64) {
        let seq = self.stats.dirty_seq();
        if seq != *last_flushed_seq {
            // Clear before flushing so concurrent writes during I/O re-arm dirty_seq.
            self.stats.clear_dirty_flag();
            if self.try_flush_stats().is_ok() {
                *last_flushed_seq = seq;
            }
        }
    }
    /// Apply the in-memory part of `PATCH /configs` on this generation.
    ///
    /// Every fallible storage step runs first and nothing in memory changes until all of
    /// them succeeded, so a failed request leaves no half-applied state. With
    /// `strict == false` storage failures are logged and the affected persistence switch
    /// keeps its old value while the rest is still applied.
    fn apply_config_switches(
        &self,
        next: Routing,
        saved: &crate::state::SavedRuntimeConfig,
        strict: bool,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        let mut clean_saved = saved.clone();
        clean_saved.persist_enabled = None;

        // Phase 1: storage. No engine state is modified here.
        let prev_persist = self.persist_runtime_enabled.load(Ordering::Acquire);
        let mut next_persist = saved.persist_enabled.unwrap_or(prev_persist);
        let mut config_store = self.runtime_config_store.lock().clone();
        let config_result = (|| -> Result<()> {
            let mut write = crate::state::SavedRuntimeConfig::default();
            match saved.persist_enabled {
                Some(true) => {
                    write = self.session_overrides.lock().clone();
                    write.merge_from(&clean_saved);
                    write.persist_enabled = Some(true);
                }
                Some(false) => write.persist_enabled = Some(false),
                None if prev_persist && clean_saved.has_overrides() => {
                    write = clean_saved.clone();
                }
                None => return Ok(()),
            }
            if config_store.is_none() {
                config_store = if saved.persist_enabled == Some(false)
                    && !self.yaml_persist_runtime_default
                {
                    crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)?.map(Arc::new)
                } else {
                    Some(Arc::new(crate::state::RuntimeConfigStore::open(
                        &self.data_dir,
                    )?))
                };
            }
            match &config_store {
                Some(store) => store.save(&write),
                None => Ok(()),
            }
        })();
        if let Err(error) = config_result {
            tracing::warn!(error = %format!("{error:#}"), "failed to persist runtime config to config.db");
            if strict {
                return Err(ControlError::Internal);
            }
            next_persist = prev_persist;
        }

        let has_stats_patch = saved.stats_persist.is_some()
            || saved.stats_users.is_some()
            || saved.stats_connections.is_some()
            || saved.stats_apps.is_some();
        let prev_stats = self.stats.flags();
        let mut next_stats = prev_stats;
        let mut opened_stats = None;
        if has_stats_patch {
            if let Some(p) = saved.stats_persist {
                next_stats.persist = p;
            }
            if let Some(u) = saved.stats_users {
                next_stats.users = u;
            }
            if let Some(c) = saved.stats_connections {
                next_stats.connections = c;
            }
            if let Some(a) = saved.stats_apps {
                next_stats.apps = a;
            }
            if next_stats.persist && self.stat_store.lock().is_none() {
                let opened = crate::state::StatStore::open(&self.data_dir).and_then(|store| {
                    let snap = if self.stat_loaded.load(Ordering::Acquire) {
                        None
                    } else {
                        Some(store.load()?)
                    };
                    Ok((Arc::new(store), snap))
                });
                match opened {
                    Ok(opened) => opened_stats = Some(opened),
                    Err(error) => {
                        tracing::warn!(error = %format!("{error:#}"), "failed to open stat.db");
                        if strict {
                            return Err(ControlError::Internal);
                        }
                        next_stats.persist = prev_stats.persist;
                    }
                }
            }
        }

        // Phase 2: commit. Nothing below can fail.
        if saved.persist_enabled.is_some() {
            self.persist_runtime_enabled
                .store(next_persist, Ordering::Release);
        }
        if let Some(store) = config_store {
            *self.runtime_config_store.lock() = Some(store);
        }
        if has_stats_patch {
            if let Some((store, snap)) = opened_stats {
                if let Some(snap) = snap
                    && !self.stat_loaded.swap(true, Ordering::AcqRel)
                {
                    self.stats.merge_persisted(&snap);
                    for (name, up, down) in &snap.accounts {
                        if let Some(acc) = self.accounts.get(name) {
                            acc.restore_usage(*up, *down);
                        }
                    }
                }
                *self.stat_store.lock() = Some(store);
            } else if prev_stats.persist && !next_stats.persist {
                self.flush_stats_sync();
            }
            if next_stats.users && !prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(true);
                }
            }
            self.stats.set_flags(next_stats);
            self.pipeline
                .set_stats_active(next_stats.connections || next_stats.apps || next_stats.users);
            if !next_stats.users && prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(false);
                }
            }
            if next_stats.persist {
                self.flush_stats_sync();
            }
        }
        self.routing.store(next);
        self.pipeline.set_sniffing(next.sniffing);
        if let Some(level) = saved.log_level {
            calibox_webapi::monitor::set_log_level(level.as_str());
        }
        if clean_saved.has_overrides() {
            self.session_overrides.lock().merge_from(&clean_saved);
        }
        Ok(())
    }
    pub(crate) fn save_fakeip_restart_snapshot(&self) {
        if let Some(pool) = &self.dns.pool
            && let Err(error) = pool.save_restart_snapshot()
        {
            tracing::warn!(%error, "failed to save Fake-IP restart snapshot to fakeip.db");
        }
    }
    pub(crate) async fn run_stats_loop(self: Arc<Self>) {
        let mut previous = {
            let t = self.stats.traffic();
            (
                t["upTotal"].as_u64().unwrap_or(0),
                t["downTotal"].as_u64().unwrap_or(0),
            )
        };
        let mut last_flushed_seq = self.stats.dirty_seq();
        let mut ticks: u64 = 0;
        loop {
            tokio::select! {
                biased;
                _ = self.stats.retired.cancelled() => {
                    self.flush_stats_sync();
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            self.stats.tick_rate_step(&mut previous);
            ticks = ticks.wrapping_add(1);
            if ticks.is_multiple_of(self.perf.dynamic_tick_secs.max(1)) {
                let idle = Duration::from_secs(self.perf.dynamic_shrink_idle_secs);
                let router_shrank = self.router.read().maintain_cache(idle);
                let dns_shrank = self.dns.maintain_caches(idle);
                if (router_shrank || dns_shrank) && self.perf.allocator_trim {
                    crate::mem::trim_heap();
                }
            }
            if ticks.is_multiple_of(15) && self.stats.flags().persist {
                let engine = self.clone();
                let mut seq = last_flushed_seq;
                if let Ok(seq) = tokio::task::spawn_blocking(move || {
                    engine.flush_stats_if_dirty(&mut seq);
                    seq
                })
                .await
                {
                    last_flushed_seq = seq;
                }
            }
        }
    }
    pub(crate) fn persist_runtime_config(
        &self,
        saved: &crate::state::SavedRuntimeConfig,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        self.session_overrides.lock().merge_from(saved);
        if self.persist_runtime_enabled.load(Ordering::Acquire)
            && let Some(store) = self.runtime_config_store.lock().clone()
        {
            store.save(saved).map_err(|_| ControlError::Internal)?;
        }
        Ok(())
    }

    fn persisted_overrides_count(&self) -> usize {
        if let Some(store) = self.runtime_config_store.lock().clone() {
            return store.count_entries().unwrap_or(0);
        }
        crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
            .ok()
            .flatten()
            .and_then(|s| s.count_entries().ok())
            .unwrap_or(0)
    }

    fn baseline_value_for_key(&self, cfg: &Config, key: &str) -> Option<Value> {
        let has_any_users = !cfg.users.is_empty() || !self.inbound_users.is_empty();
        let base_stats = cfg.stats.resolve(cfg.api.enable, has_any_users);
        let base_tun = cfg
            .proxy
            .tun
            .as_ref()
            .map(|t| t.options.clone())
            .or_else(|| {
                self.runtime
                    .as_ref()
                    .and_then(|rt| rt.tun_template.read().as_ref().map(|t| t.options.clone()))
            })
            .unwrap_or_default();
        match key {
            "mode" => serde_json::to_value(cfg.config.mode).ok(),
            "log-level" => Some(json!(cfg.config.log_level.as_str())),
            "find-process-mode" => {
                let pm = cfg.config.find_process_mode.unwrap_or(if cfg.api.enable {
                    ProcessMode::Always
                } else {
                    ProcessMode::Strict
                });
                serde_json::to_value(pm).ok()
            }
            "sniffing" => Some(json!(cfg.sniffer.enable)),
            "unified-delay" => Some(json!(cfg.config.unified_delay)),
            "stats.persist" => Some(json!(base_stats.persist)),
            "stats.users" => Some(json!(base_stats.users)),
            "stats.connections" => Some(json!(base_stats.connections)),
            "stats.apps" => Some(json!(base_stats.apps)),
            "tun.enable" => Some(json!(cfg.proxy.tun.is_some())),
            "tun.stack" => serde_json::to_value(base_tun.stack).ok(),
            "tun.mtu" => Some(json!(base_tun.mtu)),
            "tun.forward-icmp" => serde_json::to_value(base_tun.forward_icmp).ok(),
            "tun.auto-route" => Some(json!(base_tun.auto_route)),
            "tun.auto-redirect" => Some(json!(base_tun.auto_redirect)),
            "tun.strict-route" => Some(json!(base_tun.strict_route)),
            "tun.endpoint-independent-nat" => Some(json!(base_tun.endpoint_independent_nat)),
            "dns.enable" => Some(json!(cfg.dns.enable)),
            "dns.dns-hijack" => Some(json!(cfg.dns.dns_hijack)),
            "dns.ipv6" => Some(json!(cfg.dns.ipv6)),
            "dns.mode" => Some(json!(cfg.dns.mode)),
            "dns.prefer" => serde_json::to_value(cfg.dns.prefer).ok(),
            "dns.cache.algorithm" => serde_json::to_value(cfg.dns.cache.algorithm).ok(),
            "dns.ns" => Some(json!(cfg.dns.ns)),
            "dns.core-ns" => Some(json!(cfg.dns.core_ns)),
            "dns.proxy-ns" => Some(json!(cfg.dns.proxy_ns)),
            "dns.update-ns" => Some(json!(cfg.dns.update_ns)),
            "dns.fake-ip.ipv4-range" => Some(
                serde_json::to_value(&cfg.dns.fake_ip)
                    .ok()
                    .and_then(|v| v.get("ipv4-range").cloned())
                    .unwrap_or_else(|| json!([])),
            ),
            "dns.fake-ip.ipv6-range" => Some(
                serde_json::to_value(&cfg.dns.fake_ip)
                    .ok()
                    .and_then(|v| v.get("ipv6-range").cloned())
                    .unwrap_or_else(|| json!([])),
            ),
            "dns.fake-ip.mode" => serde_json::to_value(cfg.dns.fake_ip.mode).ok(),
            _ => None,
        }
    }

    fn apply_reverted_in_memory_state(
        &self,
        base_cfg: &Config,
        remaining: &crate::state::SavedRuntimeConfig,
    ) -> Result<(), ControlError> {
        let _persist = self.config_persist_lock.lock();
        let has_any_users = !base_cfg.users.is_empty() || !self.inbound_users.is_empty();
        let mut next_stats = base_cfg.stats.resolve(base_cfg.api.enable, has_any_users);
        if let Some(p) = remaining.stats_persist {
            next_stats.persist = p;
        }
        if let Some(u) = remaining.stats_users {
            next_stats.users = u;
        }
        if let Some(c) = remaining.stats_connections {
            next_stats.connections = c;
        }
        if let Some(a) = remaining.stats_apps {
            next_stats.apps = a;
        }
        let prev_stats = self.stats.flags();
        if next_stats != prev_stats {
            if next_stats.persist && self.stat_store.lock().is_none() {
                let store = Arc::new(
                    crate::state::StatStore::open(&self.data_dir)
                        .map_err(|_| ControlError::Internal)?,
                );
                if !self.stat_loaded.swap(true, Ordering::AcqRel) {
                    let snap = store.load().map_err(|_| ControlError::Internal)?;
                    self.stats.merge_persisted(&snap);
                    for (name, up, down) in &snap.accounts {
                        if let Some(acc) = self.accounts.get(name) {
                            acc.restore_usage(*up, *down);
                        }
                    }
                }
                *self.stat_store.lock() = Some(store);
            } else if prev_stats.persist && !next_stats.persist {
                self.flush_stats_sync();
            }
            if next_stats.users && !prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(true);
                }
            }
            self.stats.set_flags(next_stats);
            self.pipeline
                .set_stats_active(next_stats.connections || next_stats.apps || next_stats.users);
            if !next_stats.users && prev_stats.users {
                for acc in self.accounts.values() {
                    acc.set_unlimited_enabled(false);
                }
            }
            if next_stats.persist {
                self.flush_stats_sync();
            }
        }

        let base_process = base_cfg
            .config
            .find_process_mode
            .unwrap_or(if base_cfg.api.enable {
                ProcessMode::Always
            } else {
                ProcessMode::Strict
            });
        let next_routing = Routing {
            mode: remaining.mode.unwrap_or(base_cfg.config.mode),
            log_level: remaining.log_level.unwrap_or(base_cfg.config.log_level),
            process: remaining.find_process_mode.unwrap_or(base_process),
            sniffing: remaining.sniffing.unwrap_or(base_cfg.sniffer.enable),
            unified_delay: remaining
                .unified_delay
                .unwrap_or(base_cfg.config.unified_delay),
        };
        let prev_level = self.routing.load().log_level;
        self.routing.store(next_routing);
        self.pipeline.set_sniffing(next_routing.sniffing);
        if next_routing.log_level != prev_level {
            calibox_webapi::monitor::set_log_level(next_routing.log_level.as_str());
        }
        *self.session_overrides.lock() = remaining.clone();
        Ok(())
    }
    fn intercepts_dns(&self, flow: &Flow) -> bool {
        self.dns.intercepts(flow.port)
            || (self.dns_enabled
                && flow.port == 53
                && flow
                    .host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| self.tun_dns_ips.contains(&ip.to_canonical())))
    }
    pub(crate) fn reload_router(&self) -> Result<()> {
        let dynamic = match &self.route_store {
            Some(store) => store.list_rules()?,
            None => Vec::new(),
        };
        let (router, inactive) = build_route_table(
            &self.route_rules,
            &dynamic,
            &self.data_dir,
            self.route_perf,
            &self.groups,
        )?;
        *self.router.write() = Arc::new(router);
        *self.inactive_route_rules.lock() = inactive;
        Ok(())
    }
    fn selection_guard(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ControlError> {
        let runtime = self.runtime.as_ref().ok_or(ControlError::Internal)?;
        let guard = runtime.operation.blocking_lock();
        if !std::ptr::eq(runtime.current.read().as_ptr(), self) || self.stats.retired.is_cancelled()
        {
            return Err(ControlError::Invalid);
        }
        Ok(guard)
    }
    async fn measure(&self, name: &str, query: &calibox_webapi::Delay) -> u16 {
        let resolved = self.groups.resolve(name).ok();
        let probe = async {
            let node = resolved.as_deref().context("unknown node")?;
            let handler = self.nodes.get(node).context("unavailable node")?;
            let _slot = self.probes.acquire().await?;
            let unified = query
                .unified
                .unwrap_or_else(|| self.routing.load().unified_delay);
            crate::delay::probe(
                handler.as_ref(),
                &query.url,
                query.timeout.unwrap_or(5000),
                query.expected.as_deref(),
                unified,
            )
            .await
        };
        let delay = probe.await.unwrap_or(0);
        if let Some(node) = resolved {
            if self.groups.resolve(name).ok().as_deref() == Some(node.as_str()) {
                self.history.record_async(name, delay).await;
                if node != name {
                    self.history.record_async(&node, delay).await;
                }
            } else if node != name {
                self.history.record_async(&node, delay).await;
            }
        } else {
            self.history.record_async(name, delay).await;
        }
        delay
    }
    fn account(&self, flow: &Flow) -> Result<Option<&Arc<Account>>> {
        ensure!(!self.stats.retired.is_cancelled(), "retired generation");
        let (Some(index), Some(list)) = (flow.user, self.bindings.get(&flow.inbound)) else {
            return Ok(None);
        };
        let account = list
            .get(index)
            .context("invalid authenticated user index")?
            .as_ref();
        if let Some(account) = account {
            account.check()?;
        }
        Ok(account)
    }
    pub(crate) fn dispatcher(&self) -> Dispatcher {
        Dispatcher {
            platform: self.platform.clone(),
            dns: self.dns.clone(),
            router: self.router.read().clone(),
            groups: self.groups.clone(),
            nodes: self.nodes.clone(),
            direct_nodes: self.direct_nodes.clone(),
            direct_binds: self.direct_binds.clone(),
            reject_nodes: self.reject_nodes.clone(),
            inbound_users: self.inbound_users.clone(),
            stats: self.stats.clone(),
            dialers: self.dialers.clone(),
            switches: self.switches.clone(),
            routing: self.routing.clone(),
            pipeline: self.pipeline.clone(),
            sniffer: self.sniffer.clone(),
            relay_buffer_size: self.relay_buffer_size,
            icmp_tunnels: self.icmp_tunnels.clone(),
            icmp_mux_pool_size: self.perf.icmp_mux_pool_size,
            icmp_mux_idle: Duration::from_secs(self.perf.icmp_mux_idle_secs),
        }
    }

    pub(crate) async fn associate_udp(
        &self,
        flow: Flow,
        mappings: Option<&crate::fullcone::PacketHandler>,
    ) -> Result<Option<calibox_transport::udp::Association>> {
        let account = self.account(&flow)?.cloned();
        if self.intercepts_dns(&flow) {
            return Ok(None);
        }
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        if self.routing.load().sniffing
            && let Some(plan) = self.sniffer.udp_plan(
                flow.source,
                pre.original.map(|s| s.ip()),
                &pre.restored_host,
                flow.port,
                pre.is_fake_ip,
            )
        {
            return Ok(Some(Box::new(crate::sniff::SniffingUdp::new(
                dispatcher,
                flow,
                pre,
                account,
                mappings.cloned(),
                plan,
            ))));
        }
        Ok(Some(
            dispatcher
                .establish_udp(flow, pre, account, mappings.cloned(), None)
                .await?,
        ))
    }
}

const MITM_PEEK_FIRST_TIMEOUT: Duration = Duration::from_millis(200);
const MITM_PEEK_MORE_TIMEOUT: Duration = Duration::from_millis(1000);
const MITM_MAX_PEEK_BYTES: usize = 16 * 1024;

/// Peek initial client bytes for MITM / HTTP capture protocol detection.
/// Uses a short first-byte timeout (200 ms) so server-speaks-first protocols
/// (SSH, SMTP, IMAP, MySQL) fall through quickly, while continuing to read
/// fragmented TLS ClientHello or HTTP method prefixes up to 16 KiB.
async fn peek_protocol_prefix<S: tokio::io::AsyncRead + Unpin>(
    client: &mut S,
    prefix: &mut Vec<u8>,
) -> Result<()> {
    use tokio::io::AsyncReadExt;

    let more_deadline = tokio::time::Instant::now() + MITM_PEEK_MORE_TIMEOUT;
    let mut chunk = [0u8; 4096];
    while prefix.len() < MITM_MAX_PEEK_BYTES && calibox_mitm::needs_more_protocol_bytes(prefix) {
        let cap = (MITM_MAX_PEEK_BYTES - prefix.len()).min(chunk.len());
        let read_res = if prefix.is_empty() {
            timeout(MITM_PEEK_FIRST_TIMEOUT, client.read(&mut chunk[..cap])).await
        } else {
            tokio::time::timeout_at(more_deadline, client.read(&mut chunk[..cap])).await
        };
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => prefix.extend_from_slice(&chunk[..n]),
            Ok(Err(err)) => return Err(err.into()),
        }
    }
    Ok(())
}

async fn relay_inspected_tcp(
    mut client: tokio::io::DuplexStream,
    dispatcher: Dispatcher,
    mut flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    close: calibox_transport::CancellationToken,
    mitm: Arc<calibox_mitm::MitmRuntime>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let (mut prefix, sniffed) = if dispatcher.routing.load().sniffing
        && let Some(plan) = dispatcher.sniffer.tcp_plan(
            flow.source,
            pre.original.map(|s| s.ip()),
            &pre.restored_host,
            flow.port,
            pre.is_fake_ip,
        ) {
        crate::sniff::sniff_tcp_prefix(&mut client, &dispatcher.sniffer, &plan).await?
    } else {
        (Vec::new(), None)
    };
    let decision = dispatcher.dispatch(&mut flow, pre, "tcp", sniffed).await?;
    let chains = decision.chains.clone();
    let decision_sniff_host = decision.sniff_host.clone();
    let user_name = decision.user_name.clone();
    let node = dispatcher.nodes[&chains[0]].clone();
    let (unlimited, limited) = match account {
        Some(a) if a.is_unlimited() => (a.enter_unlimited_opt(), None),
        other => (None, other),
    };
    let stats_ref = dispatcher.stats.clone();
    let meter = stats_ref.open_for_flow(
        flow.clone(),
        decision,
        "tcp",
        unlimited,
        user_name,
        close.clone(),
    );
    let _switch_guard = dispatcher.switches.register_tcp(
        &chains,
        dispatcher.dialers.entry_id(&chains[0]),
        close,
        meter.chains_handle(),
    );

    peek_protocol_prefix(&mut client, &mut prefix).await?;
    let detected = calibox_mitm::detect_protocol(&prefix);
    match &detected {
        calibox_mitm::DetectedProtocol::Tls { sni, .. } => {
            let target_host = sni
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| decision_sniff_host.clone())
                .unwrap_or_else(|| flow.host.clone());
            if mitm.should_intercept(&target_host) {
                let conn_meta = meter.capture_metadata();
                let port = flow.port;
                let stats_wrap = stats_ref.clone();
                let upstream_fn = move || async move {
                    let mut stream =
                        timeout(Duration::from_secs(15), node.connect(flow)).await??;
                    if let Some(acc) = limited {
                        stream = acc.stream(stream);
                    }
                    Ok(stats_wrap.wrap_with_meter(stream, meter))
                };
                return calibox_mitm::with_connection_metadata(
                    conn_meta,
                    calibox_mitm::handle_https_mitm(
                        client,
                        prefix,
                        upstream_fn,
                        target_host,
                        port,
                        mitm,
                    ),
                )
                .await;
            }
        }
        calibox_mitm::DetectedProtocol::Http if mitm.should_capture_http() => {
            let conn_meta = meter.capture_metadata();
            let target_host = decision_sniff_host.unwrap_or_else(|| flow.host.clone());
            let port = flow.port;
            let stats_wrap = stats_ref.clone();
            let upstream_fn = move || async move {
                let mut stream = timeout(Duration::from_secs(15), node.connect(flow)).await??;
                if let Some(acc) = limited {
                    stream = acc.stream(stream);
                }
                Ok(stats_wrap.wrap_with_meter(stream, meter))
            };
            return calibox_mitm::with_connection_metadata(
                conn_meta,
                calibox_mitm::handle_http_capture(
                    client,
                    prefix,
                    upstream_fn,
                    target_host,
                    port,
                    mitm,
                ),
            )
            .await;
        }
        _ => {}
    }

    let target_host = decision_sniff_host.unwrap_or_else(|| flow.host.clone());
    let port = flow.port;
    let mut stream = timeout(Duration::from_secs(15), node.connect(flow)).await??;
    if let Some(acc) = limited {
        stream = acc.stream(stream);
    }
    let conn_meta = mitm.capture().is_enabled().then(|| meter.capture_metadata());
    let mut upstream = stats_ref.wrap_with_meter(stream, meter);
    if let Some(meta) = conn_meta {
        return calibox_mitm::with_connection_metadata(
            meta,
            calibox_mitm::handle_passthrough_capture(
                client,
                prefix,
                upstream,
                detected,
                target_host,
                port,
                mitm,
            ),
        )
        .await;
    }
    if !prefix.is_empty() {
        upstream.write_all(&prefix).await?;
        upstream.flush().await?;
    }
    let buf = dispatcher.relay_buffer_size;
    tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, buf, buf).await?;
    Ok(())
}

async fn resolve_route_ip(
    dns: &Resolver,
    domain: &str,
    port: u16,
) -> Option<std::net::IpAddr> {
    timeout(Duration::from_secs(5), dns.direct_addresses(domain, port))
        .await
        .ok()?
        .ok()?
        .first()
        .map(|addr| addr.ip().to_canonical())
}

impl Dispatcher {
    pub(crate) async fn prepare(&self, flow: &Flow) -> Result<PreSniff> {
        ensure!(flow.port != 0 && !flow.host.is_empty(), "invalid target");
        self.prepare_inner(flow).await
    }

    pub(crate) async fn prepare_icmp(&self, flow: &Flow) -> Result<PreSniff> {
        ensure!(!flow.host.is_empty(), "invalid target");
        self.prepare_inner(flow).await
    }

    async fn prepare_inner(&self, flow: &Flow) -> Result<PreSniff> {
        let host = flow.host.clone();
        let source = flow.source;
        let port = flow.port;
        let original = host
            .parse()
            .ok()
            .map(|ip| std::net::SocketAddr::new(ip, port));
        let Some(pool) = self.dns.pool.as_ref() else {
            return Ok(PreSniff {
                original,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
            });
        };
        let Some(addr) = original else {
            return Ok(PreSniff {
                original: None,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
            });
        };
        if !pool.contains(addr.ip()) {
            return Ok(PreSniff {
                original,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
            });
        }
        match pool.restore(&host) {
            Ok(restored) => {
                let is_fake_ip = restored != host;
                Ok(PreSniff {
                    original,
                    restored_host: restored,
                    is_fake_ip,
                    unmapped_fake_ip: false,
                })
            }
            Err(e) => {
                tracing::debug!(%source, %e, "unmapped Fake-IP, deferring to sniffer");
                Ok(PreSniff {
                    original,
                    restored_host: host,
                    is_fake_ip: true,
                    unmapped_fake_ip: true,
                })
            }
        }
    }

    async fn dispatch(
        &self,
        flow: &mut Flow,
        pre: PreSniff,
        network: &'static str,
        sniffed: Option<calibox_sniffer::SniffResult>,
    ) -> Result<Decision> {
        let source = flow.source;
        let routing = self.routing.load();
        let lookup = (self.stats.ops().resolve_owner)(
            routing.mode,
            routing.process,
            self.router.owner_lookup(),
        );
        let platform = (lookup != OwnerLookup::None).then(|| self.platform.clone());
        let router = self.router.clone();
        let inbound = flow.inbound.clone();
        let user_identity = flow
            .user
            .and_then(|index| self.inbound_users.get(&inbound)?.get(index)?.as_ref())
            .cloned();
        let user_name = user_identity.as_ref().map(|u| u.name.clone());
        let port = flow.port;

        let sniff_host = sniffed.as_ref().map(|s| s.domain.clone());
        let sniff_proto = sniffed.as_ref().map(|s| s.protocol.as_str());
        let override_dest = sniffed.as_ref().is_some_and(|s| s.override_destination);
        if pre.unmapped_fake_ip {
            if let Some(domain) = &sniff_host {
                tracing::debug!(
                    %source,
                    host = %pre.restored_host,
                    sniff_host = %domain,
                    "recovered unmapped Fake-IP via sniffer"
                );
            } else {
                tracing::warn!(%source, host = %pre.restored_host, "Fake-IP rejected: unmapped fake IP");
                anyhow::bail!("unmapped fake IP: {}", pre.restored_host);
            }
        }
        let route_host = sniff_host
            .clone()
            .unwrap_or_else(|| pre.restored_host.clone());
        let dial_host = if override_dest || pre.unmapped_fake_ip {
            route_host.clone()
        } else {
            pre.restored_host
        };
        let route_ip = if pre.is_fake_ip {
            None
        } else {
            pre.original.map(|s| s.ip())
        };
        let original = pre.original;

        let mut owner = if let Some(os) = platform {
            let need_process = lookup == OwnerLookup::Process;
            tokio::task::spawn_blocking(move || os.owner(source, original, network, need_process))
                .await?
        } else {
            None
        };
        let ctx = Context {
            ip: route_ip,
            host: route_host,
            source,
            port,
            inbound,
            user: user_identity.as_ref().map(|u| u.name.to_string()),
            user_id: user_identity.and_then(|u| u.id.map(|id| id.to_string())),
            network: network.into(),
            process: owner.as_mut().and_then(|o| o.path.take()),
        };
        let uid = owner.as_ref().map(|o| o.uid);
        let process = owner.and_then(|o| o.name);
        let path = ctx.process.clone();
        let (target, rule) = match routing.mode {
            Mode::Rule => {
                let dns = self.dns.clone();
                let matched = if router.has_lua() {
                    let process_name = process.clone();
                    let handle = tokio::runtime::Handle::current();
                    tokio::task::spawn_blocking(move || {
                        router.matched_with_resolver(&ctx, process_name.as_deref(), uid, |domain| {
                            handle.block_on(resolve_route_ip(&dns, domain, port))
                        })
                    })
                    .await??
                } else {
                    router
                        .matched_async(&ctx, process.as_deref(), uid, |domain| {
                            let dns = dns.clone();
                            let domain = domain.to_owned();
                            async move { resolve_route_ip(&dns, &domain, port).await }
                        })
                        .await?
                };
                let (target, info) = matched.context("no route matched")?;
                (target, Some(info))
            }
            Mode::Global => ("GLOBAL".into(), None),
            Mode::Direct => ("DIRECT".into(), None),
        };
        flow.host = dial_host;
        let chains = self.groups.chains(&target)?;
        let name = &chains[0];
        if let (Some(proto), Some(sniffed_domain)) = (sniff_proto, sniff_host.as_deref()) {
            tracing::debug!(
                inbound=%flow.inbound,
                %source,
                host=%flow.host,
                sniff_protocol=%proto,
                sniff_host=%sniffed_domain,
                override_destination=override_dest,
                port=flow.port,
                network,
                %target,
                %name,
                "route"
            );
        } else {
            tracing::debug!(inbound=%flow.inbound,%source,host=%flow.host,port=flow.port,network,%target,%name,"route");
        }
        calibox_webapi::monitor::route(network, &flow.inbound, name);
        ensure!(!self.reject_nodes.contains(name), "route rejected");
        Ok(Decision {
            chains,
            rule,
            process,
            path,
            uid,
            sniff_host,
            user_name,
        })
    }

    pub(crate) fn is_reject_node(&self, name: &str) -> bool {
        self.reject_nodes.contains(name)
    }

    pub(crate) async fn connect_tcp(
        &self,
        mut flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        close: calibox_transport::CancellationToken,
        sniffed: Option<calibox_sniffer::SniffResult>,
    ) -> Result<Stream> {
        let decision = self.dispatch(&mut flow, pre, "tcp", sniffed).await?;
        let guard = self.switches.register_tcp(
            &decision.chains,
            self.dialers.entry_id(&decision.chains[0]),
            close.clone(),
            crate::stats::ConnChainsHandle::default(),
        );
        let is_direct_node = self.direct_nodes.contains(&decision.chains[0]);
        let user_name = decision.user_name.clone();
        let stream = if is_direct_node
            && flow
                .host
                .eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST)
        {
            self.spawn_icmp_tunnel_exit(flow.clone())
        } else {
            close
                .run_until_cancelled(timeout(
                    Duration::from_secs(15),
                    self.nodes[&decision.chains[0]].connect(flow.clone()),
                ))
                .await
                .context("TCP connection cancelled")???
        };
        let (stream, unlimited_guard, can_direct_splice) = match account {
            Some(a) if a.is_unlimited() => {
                let guard = a.enter_unlimited_opt();
                (stream, guard, is_direct_node)
            }
            Some(a) => (a.stream(stream), None, false),
            None => (stream, None, is_direct_node),
        };
        let wrapped = self.stats.wrap_tcp_for_flow(
            stream,
            flow,
            decision,
            can_direct_splice,
            unlimited_guard,
            user_name,
            close,
        );
        let wrapped = match guard {
            Some(g) => {
                let (wrapped, handle) = crate::stats::attach_tcp_guard(wrapped, None);
                g.set_chains_handle(handle);
                crate::stats::attach_tcp_guard(wrapped, Some(Box::new(g))).0
            }
            None => wrapped,
        };
        Ok(wrapped)
    }

    pub(crate) async fn open_raw_udp_outbound(
        &self,
        leaf: &str,
        flow: &Flow,
        original_v4: Option<bool>,
        preserve_dest: bool,
        has_account: bool,
        mappings: Option<&crate::fullcone::PacketHandler>,
    ) -> Result<calibox_transport::udp::Association> {
        ensure!(!self.reject_nodes.contains(leaf), "route rejected");
        if let Some(mappings) = mappings
            && self.direct_nodes.contains(leaf)
            && (!has_account || mappings.endpoint.is_some())
        {
            let direct_bind = self
                .direct_binds
                .get(leaf)
                .cloned()
                .unwrap_or_default();
            let targets = if let Ok(ip) = flow.host.parse::<std::net::IpAddr>() {
                vec![std::net::SocketAddr::new(ip.to_canonical(), flow.port)]
            } else {
                timeout(
                    Duration::from_secs(15),
                    self.dns.direct_addresses(&flow.host, flow.port),
                )
                .await??
                .into_iter()
                .map(|addr| std::net::SocketAddr::new(addr.ip().to_canonical(), addr.port()))
                .collect()
            };
            let mut targets = direct_bind.filter_addresses(&targets)?;
            if let Some(prefer_v4) = original_v4 {
                targets.sort_by_key(|addr| addr.is_ipv4() != prefer_v4);
            }
            let mut last_err = None;
            let mut bound = None;
            for target in targets {
                match mappings.direct(flow, target, preserve_dest, &direct_bind) {
                    Ok(session) => {
                        bound = Some(session);
                        break;
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            match bound {
                Some(session) => Ok(session),
                None => Err(
                    last_err.unwrap_or_else(|| anyhow::anyhow!("DIRECT found no usable address"))
                ),
            }
        } else {
            let node = self
                .nodes
                .get(leaf)
                .with_context(|| format!("unknown outbound {leaf}"))?;
            timeout(Duration::from_secs(15), node.associate(flow.clone()))
                .await??
                .context("selected outbound does not support UDP")
        }
    }

    pub(crate) async fn establish_udp(
        &self,
        mut flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        mappings: Option<crate::fullcone::PacketHandler>,
        sniffed: Option<calibox_sniffer::SniffResult>,
    ) -> Result<calibox_transport::udp::Association> {
        let pipe = self.pipeline.load();
        let original_v4 = pre.original.map(|s| s.is_ipv4());
        let is_fake_ip = pre.is_fake_ip;
        let decision = self.dispatch(&mut flow, pre, "udp", sniffed).await?;
        let preserve_dest = is_fake_ip || flow.host.parse::<std::net::IpAddr>().is_err();
        let close = self.stats.retired.child_token();
        let mut reg = self.switches.register_udp(
            &decision.chains,
            self.dialers.entry_id(&decision.chains[0]),
            close.clone(),
        );
        let has_account = account.is_some();
        let mut session: calibox_transport::udp::Association = close
            .run_until_cancelled(self.open_raw_udp_outbound(
                &decision.chains[0],
                &flow,
                original_v4,
                preserve_dest,
                has_account,
                mappings.as_ref(),
            ))
            .await
            .context("UDP session cancelled")??;
        let (mut unlimited_guard, mut limited_account) = match account {
            Some(a) if a.is_unlimited() => (a.enter_unlimited_opt(), None),
            other => (None, other),
        };
        let mut decision = Some(decision);
        let mut mappings = mappings;
        let mut meter: Option<crate::stats::Meter> = None;
        for stage in pipe.udp_session_layers {
            match stage {
                crate::pipeline::UdpLayerStage::SwitchUdp => {
                    if let Some((guard, migrate_rx)) = reg.take() {
                        let ctx = Arc::new(crate::switch::UdpReconnectCtx {
                            dispatcher: self.clone(),
                            flow: flow.clone(),
                            original_v4,
                            preserve_dest,
                            has_account,
                            mappings: mappings.take(),
                        });
                        let mut switch_udp = crate::switch::SwitchUdp::new(
                            guard,
                            close.clone(),
                            migrate_rx,
                            ctx,
                            session,
                        );
                        if pipe.flags.stats_active {
                            let d = decision.take().expect("decision available for stats meter");
                            let user_name = d.user_name.clone();
                            let m = self.stats.open_for_flow(
                                flow.clone(),
                                d,
                                "udp",
                                unlimited_guard.take(),
                                user_name,
                                close.clone(),
                            );
                            switch_udp.set_chains_handle(m.chains_handle());
                            meter = Some(m);
                        }
                        session = Box::new(switch_udp);
                    }
                }
                crate::pipeline::UdpLayerStage::AccountLimit => {
                    if let Some(a) = limited_account.take() {
                        session = a.datagram(session);
                    }
                }
                crate::pipeline::UdpLayerStage::StatsMeter => {
                    let m = match meter.take() {
                        Some(m) => m,
                        None => {
                            let d = decision.take().expect("decision available for stats meter");
                            let user_name = d.user_name.clone();
                            self.stats.open_for_flow(
                                flow.clone(),
                                d,
                                "udp",
                                unlimited_guard.take(),
                                user_name,
                                close.clone(),
                            )
                        }
                    };
                    session = self.stats.wrap_udp_with_meter(session, m);
                }
            }
        }
        Ok(session)
    }

    async fn ping_direct_host(
        &self,
        host: &str,
        prefer_v6: bool,
        id: u16,
        seq: u16,
        payload: &[u8],
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        let mut targets: Vec<std::net::IpAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            vec![ip.to_canonical()]
        } else {
            timeout(Duration::from_secs(5), self.dns.direct_addresses(host, 0))
                .await??
                .into_iter()
                .map(|a| a.ip().to_canonical())
                .collect()
        };
        targets.retain(|ip| {
            if ip.is_ipv4() {
                bind.allows_ipv4()
            } else {
                bind.allows_ipv6()
            }
        });
        targets.sort_by_key(|ip| ip.is_ipv6() != prefer_v6);
        ensure!(!targets.is_empty(), "DIRECT ICMP found no usable address for {host}");
        let mut last_err = None;
        for ip in targets {
            match calibox_transport::icmp::send_icmp_echo(
                ip,
                id,
                seq,
                payload,
                bind,
                Duration::from_secs(4),
            )
            .await
            {
                Ok(rep) => return Ok(rep),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DIRECT ICMP failed for {host}")))
    }

    fn take_warm_icmp_tunnel(&self, outbound_name: &str) -> Option<Stream> {
        if self.icmp_mux_pool_size == 0 {
            return None;
        }
        let idle_ttl = self.icmp_mux_idle;
        let now = std::time::Instant::now();
        let mut guard = self.icmp_tunnels.lock();
        let list = guard.get_mut(outbound_name)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < idle_ttl {
                return Some(entry.stream);
            }
        }
        None
    }

    fn put_warm_icmp_tunnel(&self, outbound_name: &str, stream: Stream) {
        if self.icmp_mux_pool_size == 0 {
            return;
        }
        let idle_ttl = self.icmp_mux_idle;
        let now = std::time::Instant::now();
        let mut guard = self.icmp_tunnels.lock();
        let list = guard.entry(outbound_name.to_owned()).or_default();
        list.retain(|entry| now.saturating_duration_since(entry.last_used) < idle_ttl);
        if list.len() < self.icmp_mux_pool_size {
            list.push(WarmIcmpTunnel {
                stream,
                last_used: now,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn ping_via_tunnel(
        &self,
        outbound_name: &str,
        inbound: &str,
        source: std::net::IpAddr,
        target_host: &str,
        prefer_v6: bool,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        use calibox_transport::icmp::{
            TUNNEL_HOST, TUNNEL_PORT, TunnelEchoRequest, read_tunnel_response, write_tunnel_request,
        };

        let node = self
            .nodes
            .get(outbound_name)
            .cloned()
            .with_context(|| format!("unknown ICMP outbound {outbound_name}"))?;
        let wire_req = TunnelEchoRequest {
            host: target_host.to_owned(),
            prefer_v6,
            id,
            seq,
            payload,
        };

        for attempt in 0..2 {
            let (mut stream, was_warm) = if attempt == 0
                && let Some(warm) = self.take_warm_icmp_tunnel(outbound_name)
            {
                (warm, true)
            } else {
                let tunnel_flow = Flow {
                    user: None,
                    inbound: inbound.to_owned(),
                    source: std::net::SocketAddr::new(source, 0),
                    host: TUNNEL_HOST.to_owned(),
                    port: TUNNEL_PORT,
                };
                let fresh = timeout(Duration::from_secs(6), node.connect(tunnel_flow)).await??;
                (fresh, false)
            };

            let exchange = timeout(Duration::from_secs(5), async {
                write_tunnel_request(&mut stream, &wire_req).await?;
                read_tunnel_response(&mut stream).await
            })
            .await;

            match exchange {
                Ok(Ok(resp)) => {
                    self.put_warm_icmp_tunnel(outbound_name, stream);
                    ensure!(resp.ok, "remote ICMP echo failed for {target_host}");
                    return Ok(calibox_transport::icmp::IcmpEchoReply {
                        id: resp.id,
                        seq: resp.seq,
                        ttl: resp.ttl,
                        payload: resp.payload,
                    });
                }
                Ok(Err(_)) | Err(_) if was_warm => continue,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => anyhow::bail!("remote ICMP tunnel timed out for {target_host}"),
            }
        }
        anyhow::bail!("remote ICMP tunnel unavailable for {target_host}")
    }

    pub(crate) fn spawn_icmp_tunnel_exit(&self, tunnel_flow: Flow) -> Stream {
        use calibox_transport::icmp::{
            TunnelEchoResponse, read_tunnel_request, write_tunnel_response,
        };

        let (client_end, bridge) = tokio::io::duplex(64 * 1024);
        let dispatcher = self.clone();
        let close = self.stats.retired.child_token();
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(bridge);
            let (resp_tx, mut resp_rx) = tokio::sync::mpsc::channel::<TunnelEchoResponse>(32);
            let slots = Arc::new(tokio::sync::Semaphore::new(32));

            let writer_task = async {
                while let Some(resp) = resp_rx.recv().await {
                    if write_tunnel_response(&mut writer, &resp).await.is_err() {
                        break;
                    }
                }
            };

            let reader_task = async {
                loop {
                    let next =
                        timeout(Duration::from_secs(60), read_tunnel_request(&mut reader)).await;
                    let Some(req) = (match next {
                        Ok(Ok(opt)) => opt,
                        _ => None,
                    }) else {
                        break;
                    };
                    let Ok(permit) = slots.clone().acquire_owned().await else {
                        break;
                    };
                    let d = dispatcher.clone();
                    let tf = tunnel_flow.clone();
                    let tx = resp_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let res = d.handle_remote_icmp_request(&tf, &req).await;
                        let resp = match res {
                            Ok(rep) => TunnelEchoResponse {
                                ok: true,
                                ttl: rep.ttl,
                                id: rep.id,
                                seq: rep.seq,
                                payload: rep.payload,
                            },
                            Err(error) => {
                                tracing::debug!(%error, host = %req.host, "exit ICMP echo failed");
                                TunnelEchoResponse {
                                    ok: false,
                                    ttl: 0,
                                    id: req.id,
                                    seq: req.seq,
                                    payload: Vec::new(),
                                }
                            }
                        };
                        let _ = tx.send(resp).await;
                    });
                }
                drop(resp_tx);
            };

            let _ = close
                .run_until_cancelled(async {
                    tokio::join!(reader_task, writer_task);
                })
                .await;
        });
        Box::new(client_end)
    }

    async fn handle_remote_icmp_request(
        &self,
        tunnel_flow: &Flow,
        req: &calibox_transport::icmp::TunnelEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        ensure!(
            !req.host.eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST),
            "recursive ICMP tunnel target rejected"
        );
        let mut inner_flow = Flow {
            user: tunnel_flow.user,
            inbound: tunnel_flow.inbound.clone(),
            source: tunnel_flow.source,
            host: req.host.clone(),
            port: 0,
        };
        let pre = self.prepare_icmp(&inner_flow).await?;
        let decision = self.dispatch(&mut inner_flow, pre, "icmp", None).await?;
        let node_name = &decision.chains[0];
        if self.direct_nodes.contains(node_name) {
            let bind = self
                .direct_binds
                .get(node_name)
                .cloned()
                .unwrap_or_default();
            self.ping_direct_host(
                &inner_flow.host,
                req.prefer_v6,
                req.id,
                req.seq,
                &req.payload,
                &bind,
            )
            .await
        } else {
            self.ping_via_tunnel(
                node_name,
                &inner_flow.inbound,
                inner_flow.source.ip(),
                &inner_flow.host,
                req.prefer_v6,
                req.id,
                req.seq,
                req.payload.clone(),
            )
            .await
        }
    }

    pub(crate) async fn execute_tun_icmp(
        &self,
        req: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        use calibox_transport::icmp::IcmpTargetMode;

        let mut flow = Flow {
            user: None,
            inbound: req.inbound.clone(),
            source: std::net::SocketAddr::new(req.source, 0),
            host: req.target.to_string(),
            port: 0,
        };
        let pre = self.prepare_icmp(&flow).await?;
        ensure!(
            !pre.unmapped_fake_ip,
            "unmapped fake IP: {}",
            pre.restored_host
        );
        let prefer_v6 = req.target.is_ipv6();
        match req.mode {
            IcmpTargetMode::Direct { interface } => {
                let bind = calibox_transport::net::BindOptions::default()
                    .with_interface(interface.as_deref());
                self.ping_direct_host(
                    &pre.restored_host,
                    prefer_v6,
                    req.id,
                    req.seq,
                    &req.payload,
                    &bind,
                )
                .await
            }
            IcmpTargetMode::Proxy => {
                let decision = self.dispatch(&mut flow, pre, "icmp", None).await?;
                let node_name = &decision.chains[0];
                if self.direct_nodes.contains(node_name) {
                    let bind = self
                        .direct_binds
                        .get(node_name)
                        .cloned()
                        .unwrap_or_default();
                    self.ping_direct_host(
                        &flow.host,
                        prefer_v6,
                        req.id,
                        req.seq,
                        &req.payload,
                        &bind,
                    )
                    .await
                } else {
                    self.ping_via_tunnel(
                        node_name,
                        &req.inbound,
                        req.source,
                        &flow.host,
                        prefer_v6,
                        req.id,
                        req.seq,
                        req.payload,
                    )
                    .await
                }
            }
        }
    }
}
#[async_trait::async_trait]
impl Handler for Engine {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
        if !self.perf.tcp_splice {
            return None;
        }
        crate::stats::direct_tcp_if(stream, |name| self.direct_nodes.contains(name))
    }

    fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
        Some(Arc::new(crate::fullcone::PacketHandler {
            endpoint: Some(id),
            mappings: self.udp_endpoints.clone(),
            engine: self,
        }))
    }

    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let (stream, close) = self.open_tcp(flow).await?;
        Ok(Box::new(crate::switch::CancelAwareStream::new(
            stream, close,
        )))
    }
    async fn open_tcp(&self, flow: Flow) -> Result<calibox_transport::TcpSession> {
        let account = self.account(&flow)?.cloned();
        if self.intercepts_dns(&flow) {
            let stream: Stream = Box::new(self.dns.connect()?);
            return Ok((
                match account {
                    Some(a) => a.stream(stream),
                    None => stream,
                },
                self.stats.retired.child_token(),
            ));
        }
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        let close = self.stats.retired.child_token();
        // When MITM or HTTP capture is active, run inspection over an in-memory duplex
        // so Smoltcp TUN (Android VpnService), HTTP/HTTPS proxy inbounds, quota-limited
        // accounts, and non-Linux platforms all receive full MITM/capture support.
        // Zero-overhead fast path: skipped completely when both MITM and capture are off.
        if !flow
            .host
            .eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST)
            && let Some(mitm) = self.mitm.as_ref().filter(|m| m.is_active()).cloned()
        {
            let (client_end, bridge) = tokio::io::duplex(64 * 1024);
            let task_close = close.clone();
            tokio::spawn(async move {
                let res = task_close
                    .run_until_cancelled(relay_inspected_tcp(
                        bridge,
                        dispatcher,
                        flow,
                        pre,
                        account,
                        task_close.clone(),
                        mitm,
                    ))
                    .await;
                if let Some(Err(error)) = res {
                    tracing::debug!(%error, "MITM/capture open_tcp relay ended");
                }
            });
            return Ok((Box::new(client_end), close));
        }
        if self.routing.load().sniffing
            && let Some(plan) = self.sniffer.tcp_plan(
                flow.source,
                pre.original.map(|s| s.ip()),
                &pre.restored_host,
                flow.port,
                pre.is_fake_ip,
            )
        {
            return Ok((
                Box::new(crate::sniff::SniffingTcpStream::new(
                    dispatcher,
                    flow,
                    pre,
                    account,
                    close.clone(),
                    plan,
                )),
                close,
            ));
        }
        let stream = dispatcher
            .connect_tcp(flow, pre, account, close.clone(), None)
            .await?;
        Ok((stream, close))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp(
        &self,
        mut client: tokio::net::TcpStream,
        mut flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        use crate::pipeline::{
            StageOutcome, TcpInterceptStage, TcpPreStage, TcpTransportStage,
        };
        use tokio::io::AsyncWriteExt;

        let account = match self.account(&flow) {
            Ok(acc) => acc.cloned(),
            Err(error) => {
                if !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        if account.as_ref().is_some_and(|a| !a.is_unlimited()) || self.intercepts_dns(&flow) {
            let (mut upstream, close) = match self.open_tcp(flow).await {
                Ok(session) => session,
                Err(error) => {
                    if !reply.err.is_empty() {
                        let _ = client.write_all(reply.err).await;
                    }
                    return Err(error);
                }
            };
            if !reply.ok.is_empty() {
                client.write_all(reply.ok).await?;
            }
            let buf = self.relay_buffer_size;
            close
                .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    buf,
                    buf,
                ))
                .await
                .transpose()?;
            return Ok(());
        }
        let pipe = self.pipeline.load();
        let dispatcher = self.dispatcher();
        let pre = match dispatcher.prepare(&flow).await {
            Ok(pre) => pre,
            Err(error) => {
                if !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        let close = self.stats.retired.child_token();
        let mut reply_sent = false;
        let mut prefix = Vec::new();
        let mut sniffed = None;
        for stage in pipe.tcp_pre_dispatch {
            match stage {
                TcpPreStage::Sniff => {
                    if let Some(plan) = self.sniffer.tcp_plan(
                        flow.source,
                        pre.original.map(|s| s.ip()),
                        &pre.restored_host,
                        flow.port,
                        pre.is_fake_ip,
                    ) {
                        if !reply.ok.is_empty() {
                            client.write_all(reply.ok).await?;
                            reply_sent = true;
                        }
                        let (buf, res) =
                            crate::sniff::sniff_tcp_prefix(&mut client, &self.sniffer, &plan)
                                .await?;
                        prefix = buf;
                        sniffed = res;
                    }
                }
            }
        }
        let decision = match dispatcher.dispatch(&mut flow, pre, "tcp", sniffed).await {
            Ok(decision) => decision,
            Err(error) => {
                if !reply_sent && !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        let mut pending_reply = if reply_sent {
            calibox_transport::TcpReply::default()
        } else {
            reply
        };
        let chains = decision.chains.clone();
        let is_direct = self.direct_nodes.contains(&chains[0]);
        let mut decision_sniff_host = decision.sniff_host.clone();
        let user_name = decision.user_name.clone();
        let node = self.nodes[&chains[0]].clone();
        let mut meter = if pipe.flags.stats_active {
            let unlimited = account.as_ref().and_then(|a| a.enter_unlimited_opt());
            Some(self.stats.open_for_flow(
                flow.clone(),
                decision,
                "tcp",
                unlimited,
                user_name,
                close.clone(),
            ))
        } else {
            drop(decision);
            None
        };
        let _switch_guard = self.switches.register_tcp(
            &chains,
            self.dialers.entry_id(&chains[0]),
            close.clone(),
            meter.as_ref().map(|m| m.chains_handle()).unwrap_or_default(),
        );

        let mut client = Some(client);
        let mut flow = Some(flow);
        let mut node = Some(node);

        for stage in pipe.tcp_intercept {
            let outcome = match stage {
                TcpInterceptStage::IcmpTunnel => {
                    let is_tunnel = flow.as_ref().is_some_and(|f| {
                        f.host
                            .eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST)
                    });
                    if is_direct && is_tunnel {
                        let mut c = client.take().expect("client available");
                        let f = flow.take().expect("flow available");
                        let mut upstream = dispatcher.spawn_icmp_tunnel_exit(f);
                        if !pending_reply.ok.is_empty() {
                            c.write_all(pending_reply.ok).await?;
                        }
                        if !prefix.is_empty() {
                            upstream.write_all(&prefix).await?;
                            upstream.flush().await?;
                            if let Some(m) = meter.as_ref() {
                                m.upload(prefix.len());
                            }
                        }
                        let mut tracked = match meter.take() {
                            Some(m) => self.stats.wrap_with_meter(upstream, m),
                            None => upstream,
                        };
                        let buf = self.relay_buffer_size;
                        close
                            .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
                                &mut c,
                                &mut tracked,
                                buf,
                                buf,
                            ))
                            .await
                            .transpose()?;
                        StageOutcome::Handled
                    } else {
                        StageOutcome::Continue
                    }
                }
                TcpInterceptStage::MitmCapture => {
                    let is_tunnel = flow.as_ref().is_some_and(|f| {
                        f.host
                            .eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST)
                    });
                    if !is_tunnel
                        && let Some(mitm) = self.mitm.as_ref().filter(|m| m.is_active())
                    {
                        let c = client.as_mut().expect("client available");
                        if !pending_reply.ok.is_empty() {
                            c.write_all(pending_reply.ok).await?;
                            pending_reply = calibox_transport::TcpReply::default();
                        }
                        peek_protocol_prefix(c, &mut prefix).await?;
                        let detected = calibox_mitm::detect_protocol(&prefix);
                        let mut handled = false;
                        match &detected {
                            calibox_mitm::DetectedProtocol::Tls { sni, .. } => {
                                let target_host = sni
                                    .clone()
                                    .filter(|s| !s.is_empty())
                                    .or_else(|| decision_sniff_host.clone())
                                    .unwrap_or_else(|| {
                                        flow.as_ref().expect("flow available").host.clone()
                                    });
                                if mitm.should_intercept(&target_host) {
                                    let c = client.take().expect("client available");
                                    let f = flow.take().expect("flow available");
                                    let n = node.take().expect("node available");
                                    let m = meter.take();
                                    let mitm = mitm.clone();
                                    let conn_meta = m
                                        .as_ref()
                                        .map(|m| m.capture_metadata())
                                        .unwrap_or_else(|| json!({}));
                                    let port = f.port;
                                    let stats_wrap = self.stats.clone();
                                    let upstream_fn = move || async move {
                                        let stream =
                                            timeout(Duration::from_secs(15), n.connect(f)).await??;
                                        Ok(match m {
                                            Some(m) => stats_wrap.wrap_with_meter(stream, m),
                                            None => stream,
                                        })
                                    };
                                    close
                                        .run_until_cancelled(
                                            calibox_mitm::with_connection_metadata(
                                                conn_meta,
                                                calibox_mitm::handle_https_mitm(
                                                    c,
                                                    std::mem::take(&mut prefix),
                                                    upstream_fn,
                                                    target_host,
                                                    port,
                                                    mitm,
                                                ),
                                            ),
                                        )
                                        .await
                                        .transpose()?;
                                    handled = true;
                                }
                            }
                            calibox_mitm::DetectedProtocol::Http if mitm.should_capture_http() => {
                                let c = client.take().expect("client available");
                                let f = flow.take().expect("flow available");
                                let n = node.take().expect("node available");
                                let m = meter.take();
                                let mitm = mitm.clone();
                                let conn_meta = m
                                    .as_ref()
                                    .map(|m| m.capture_metadata())
                                    .unwrap_or_else(|| json!({}));
                                let target_host = decision_sniff_host
                                    .take()
                                    .unwrap_or_else(|| f.host.clone());
                                let port = f.port;
                                let stats_wrap = self.stats.clone();
                                let upstream_fn = move || async move {
                                    let stream =
                                        timeout(Duration::from_secs(15), n.connect(f)).await??;
                                    Ok(match m {
                                        Some(m) => stats_wrap.wrap_with_meter(stream, m),
                                        None => stream,
                                    })
                                };
                                close
                                    .run_until_cancelled(calibox_mitm::with_connection_metadata(
                                        conn_meta,
                                        calibox_mitm::handle_http_capture(
                                            c,
                                            std::mem::take(&mut prefix),
                                            upstream_fn,
                                            target_host,
                                            port,
                                            mitm,
                                        ),
                                    ))
                                    .await
                                    .transpose()?;
                                handled = true;
                            }
                            _ => {}
                        }
                        if handled {
                            StageOutcome::Handled
                        } else if mitm.capture().is_enabled() {
                            let c = client.take().expect("client available");
                            let f = flow.take().expect("flow available");
                            let n = node.take().expect("node available");
                            let m = meter.take();
                            let mitm = mitm.clone();
                            let target_host = decision_sniff_host
                                .take()
                                .unwrap_or_else(|| f.host.clone());
                            let port = f.port;
                            let Some(connect_res) = close
                                .run_until_cancelled(timeout(Duration::from_secs(15), n.connect(f)))
                                .await
                            else {
                                return Ok(());
                            };
                            let stream = connect_res??;
                            let conn_meta = m
                                .as_ref()
                                .map(|m| m.capture_metadata())
                                .unwrap_or_else(|| json!({}));
                            let upstream = match m {
                                Some(m) => self.stats.wrap_with_meter(stream, m),
                                None => stream,
                            };
                            close
                                .run_until_cancelled(calibox_mitm::with_connection_metadata(
                                    conn_meta,
                                    calibox_mitm::handle_passthrough_capture(
                                        c,
                                        std::mem::take(&mut prefix),
                                        upstream,
                                        detected,
                                        target_host,
                                        port,
                                        mitm,
                                    ),
                                ))
                                .await
                                .transpose()?;
                            StageOutcome::Handled
                        } else {
                            StageOutcome::Continue
                        }
                    } else {
                        StageOutcome::Continue
                    }
                }
            };
            if outcome == StageOutcome::Handled {
                return Ok(());
            }
        }

        let mut upstream: Option<Stream> = None;
        for stage in pipe.tcp_transport {
            let outcome = match stage {
                TcpTransportStage::DirectRelay => {
                    // Fast path 1: outbound directly takes ownership of the kernel TcpStream (e.g. dirtls).
                    let c = client.take().expect("client available");
                    let f = flow.as_ref().expect("flow available").clone();
                    let n = node.as_ref().expect("node available");
                    let splice_meter = meter
                        .as_ref()
                        .map(|m| m as &dyn calibox_transport::splice::Meter);
                    let maybe_client = close
                        .run_until_cancelled(n.relay_direct_tcp(
                            c,
                            f,
                            &prefix,
                            pending_reply,
                            splice_meter,
                        ))
                        .await;
                    let Some(res) = maybe_client else {
                        return Ok(());
                    };
                    match res? {
                        Some(c) => {
                            client = Some(c);
                            StageOutcome::Continue
                        }
                        None => StageOutcome::Handled,
                    }
                }
                TcpTransportStage::DirectSplice => {
                    // Fast path 2: DIRECT outbound — bidirectional Linux splice(2) between raw TcpStreams.
                    let c = client.as_mut().expect("client available");
                    let up = if let Some(up) = upstream.as_mut() {
                        up
                    } else {
                        let f = flow.take().expect("flow available");
                        let n = node.take().expect("node available");
                        let Some(connect_res) = close
                            .run_until_cancelled(timeout(Duration::from_secs(15), n.connect(f)))
                            .await
                        else {
                            return Ok(());
                        };
                        let mut connected = match connect_res {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(error)) => {
                                if !pending_reply.err.is_empty() {
                                    let _ = c.write_all(pending_reply.err).await;
                                }
                                return Err(error);
                            }
                            Err(error) => {
                                if !pending_reply.err.is_empty() {
                                    let _ = c.write_all(pending_reply.err).await;
                                }
                                return Err(error.into());
                            }
                        };
                        if !pending_reply.ok.is_empty() {
                            c.write_all(pending_reply.ok).await?;
                            pending_reply = calibox_transport::TcpReply::default();
                        }
                        if !prefix.is_empty() {
                            connected.write_all(&prefix).await?;
                            connected.flush().await?;
                            if let Some(m) = meter.as_ref() {
                                m.upload(prefix.len());
                            }
                            prefix.clear();
                        }
                        upstream.insert(connected)
                    };
                    if is_direct
                        && let Some(raw_up) = ((*up).as_mut() as &mut dyn std::any::Any)
                            .downcast_mut::<tokio::net::TcpStream>()
                        && let Ok(up_pipe) =
                            calibox_transport::splice::Pipe::with_capacity(self.splice_pipe_size)
                        && let Ok(down_pipe) =
                            calibox_transport::splice::Pipe::with_capacity(self.splice_pipe_size)
                    {
                        tracing::debug!("client DIRECT TCP splice");
                        let c_ref: &tokio::net::TcpStream = &*c;
                        let up_ref: &tokio::net::TcpStream = &*raw_up;
                        match meter.as_ref() {
                            Some(m) => {
                                close
                                    .run_until_cancelled(async {
                                        tokio::try_join!(
                                            up_pipe.copy(c_ref, up_ref, |n| m.upload(n)),
                                            down_pipe.copy(up_ref, c_ref, |n| m.download(n))
                                        )
                                    })
                                    .await
                                    .transpose()?;
                            }
                            None => {
                                close
                                    .run_until_cancelled(async {
                                        tokio::try_join!(
                                            up_pipe.copy(c_ref, up_ref, |_| {}),
                                            down_pipe.copy(up_ref, c_ref, |_| {})
                                        )
                                    })
                                    .await
                                    .transpose()?;
                            }
                        }
                        StageOutcome::Handled
                    } else {
                        StageOutcome::Continue
                    }
                }
                TcpTransportStage::CopyBidirectional => {
                    // Fallback: user-space copy_bidirectional with stats meter.
                    let mut c = client.take().expect("client available");
                    let up = match upstream.take() {
                        Some(up) => up,
                        None => {
                            let f = flow.take().expect("flow available");
                            let n = node.take().expect("node available");
                            let Some(connect_res) = close
                                .run_until_cancelled(timeout(Duration::from_secs(15), n.connect(f)))
                                .await
                            else {
                                return Ok(());
                            };
                            let mut connected = match connect_res {
                                Ok(Ok(stream)) => stream,
                                Ok(Err(error)) => {
                                    if !pending_reply.err.is_empty() {
                                        let _ = c.write_all(pending_reply.err).await;
                                    }
                                    return Err(error);
                                }
                                Err(error) => {
                                    if !pending_reply.err.is_empty() {
                                        let _ = c.write_all(pending_reply.err).await;
                                    }
                                    return Err(error.into());
                                }
                            };
                            if !pending_reply.ok.is_empty() {
                                c.write_all(pending_reply.ok).await?;
                            }
                            if !prefix.is_empty() {
                                connected.write_all(&prefix).await?;
                                connected.flush().await?;
                                if let Some(m) = meter.as_ref() {
                                    m.upload(prefix.len());
                                }
                            }
                            connected
                        }
                    };
                    let mut tracked = match meter.take() {
                        Some(m) => self.stats.wrap_with_meter(up, m),
                        None => up,
                    };
                    let buf = self.relay_buffer_size;
                    close
                        .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
                            &mut c,
                            &mut tracked,
                            buf,
                            buf,
                        ))
                        .await
                        .transpose()?;
                    StageOutcome::Handled
                }
            };
            if outcome == StageOutcome::Handled {
                return Ok(());
            }
        }
        Ok(())
    }
    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        self.associate_udp(flow, None).await
    }
    async fn exchange(&self, flow: Flow, data: Vec<u8>) -> Result<Vec<u8>> {
        match self.associate(flow.clone()).await? {
            Some(session) => calibox_transport::udp::exchange(session, data).await,
            None => match self.account(&flow)? {
                Some(account) => {
                    let session = account.datagram(Box::new(DnsDatagram {
                        resolver: self.dns.clone(),
                        reply: None,
                    }));
                    calibox_transport::udp::exchange(session, data).await
                }
                None => self.dns.exchange_udp(data).await,
            },
        }
    }
    async fn ping_icmp(
        &self,
        req: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        ensure!(!self.stats.retired.is_cancelled(), "retired generation");
        self.dispatcher().execute_tun_icmp(req).await
    }
    fn on_network_changed(&self) {
        Engine::on_network_changed(self);
    }
}

struct DnsDatagram {
    resolver: Resolver,
    reply: Option<Vec<u8>>,
}

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for DnsDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.reply = Some(self.resolver.exchange_udp(packet).await?);
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.reply.take() {
            Some(reply) => Ok(reply),
            None => std::future::pending().await,
        }
    }
}

#[async_trait::async_trait]
impl Control for Engine {
    fn close_connections(&self, id: Option<&str>) -> Result<(), ControlError> {
        self.stats
            .close(id)
            .then_some(())
            .ok_or(ControlError::NotFound)
    }
    async fn delay(
        &self,
        name: &str,
        group: bool,
        query: calibox_webapi::Delay,
    ) -> Result<Value, ControlError> {
        use futures_util::{StreamExt, stream};
        if !(1..=60000).contains(&query.timeout.unwrap_or(5000)) {
            return Err(ControlError::Invalid);
        }
        crate::delay::validate(&query.url, query.expected.as_deref())
            .map_err(|_| ControlError::Invalid)?;
        if !group {
            self.groups
                .resolve(name)
                .map_err(|_| ControlError::NotFound)?;
            let delay = self.measure(name, &query).await;
            if delay == 0 {
                return Err(ControlError::Timeout);
            }
            return Ok(json!({"delay":delay}));
        }
        let (_, members, _) = self
            .groups
            .snapshot()
            .into_iter()
            .find(|(key, _, _)| *key == name)
            .ok_or(ControlError::NotFound)?;
        let query = &query;
        let result: HashMap<String, u16> = stream::iter(members.to_vec())
            .map(|member| async move {
                let delay = self.measure(&member, query).await;
                (member, delay)
            })
            .buffer_unordered(16)
            .collect()
            .await;
        if let Some((_, _, current_selected)) = self
            .groups
            .snapshot()
            .into_iter()
            .find(|(key, _, _)| *key == name)
            && let Some(&delay) = result.get(&current_selected)
        {
            self.history.record_async(name, delay).await;
        }
        Ok(json!(result))
    }
    fn flush_dns(&self) -> Result<(), ControlError> {
        self.dns.flush_dns();
        Ok(())
    }
    async fn dns_query(&self, name: &str, kind: &str) -> Result<Value, ControlError> {
        self.dns
            .query(name, kind)
            .await
            .map_err(|_| ControlError::Invalid)
    }
    async fn manage(&self, action: &str, body: Value) -> Result<(), ControlError> {
        self.runtime
            .as_ref()
            .ok_or(ControlError::Unsupported)?
            .manage(self, action, body)
            .await
    }
    fn users(&self) -> Value {
        Value::Object(
            self.accounts
                .iter()
                .map(|(name, account)| (name.clone(), account.snapshot()))
                .collect(),
        )
    }
    fn configs(&self) -> Value {
        let routing = self.routing.load();
        let mut config = self.public_config.clone();
        config["mode"] = json!(routing.mode);
        config["log-level"] = json!(routing.log_level);
        config["find-process-mode"] = json!(routing.process);
        config["sniffing"] = json!(routing.sniffing);
        config["unified-delay"] = json!(routing.unified_delay);
        config["stats"] = json!(self.stats.flags());
        config["persist-runtime-config"] =
            json!(self.persist_runtime_enabled.load(Ordering::Acquire));
        config["persisted-overrides-count"] = json!(self.persisted_overrides_count());
        config["warnings-count"] = json!(self.warnings.len());
        match self.tun_enable_override.load(Ordering::Acquire) {
            1 => config["tun"]["enable"] = json!(false),
            2 => config["tun"]["enable"] = json!(true),
            _ => {}
        }
        config
    }
    fn warnings(&self) -> Value {
        json!({
            "warnings": self.warnings,
            "capabilities": self.capabilities,
        })
    }
    fn config_overrides(&self) -> Result<Value, ControlError> {
        let _persist = self.config_persist_lock.lock();
        let persist_enabled = self.persist_runtime_enabled.load(Ordering::Acquire);
        let cached_store = self.runtime_config_store.lock().clone();
        let store = match cached_store {
            Some(s) => Some(s),
            None => crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
                .map_err(|_| ControlError::Internal)?
                .map(Arc::new),
        };
        let entries = match store {
            Some(s) => s.list_entries().map_err(|_| ControlError::Internal)?,
            None => Vec::new(),
        };
        let base_cfg = self
            .runtime
            .as_ref()
            .and_then(|rt| rt.load_baseline_config().ok());
        let items: Vec<Value> = entries
            .into_iter()
            .map(|entry| {
                let mut obj = serde_json::Map::new();
                let base_val = base_cfg
                    .as_ref()
                    .and_then(|cfg| self.baseline_value_for_key(cfg, &entry.key));
                obj.insert("key".to_owned(), json!(entry.key));
                obj.insert("category".to_owned(), json!(entry.category));
                obj.insert("value".to_owned(), entry.value);
                if let Some(bv) = base_val {
                    obj.insert("base_value".to_owned(), bv);
                }
                obj.insert("active".to_owned(), json!(persist_enabled));
                obj.insert("updated_at".to_owned(), json!(entry.updated_at));
                Value::Object(obj)
            })
            .collect();
        Ok(json!({
            "persist_enabled": persist_enabled,
            "yaml_default": self.yaml_persist_runtime_default,
            "count": items.len(),
            "items": items,
        }))
    }
    fn delete_config_override(&self, key: Option<&str>) -> Result<Value, ControlError> {
        if let Some(k) = key
            && !crate::state::is_valid_override_key(k)
        {
            return Err(ControlError::Invalid);
        }
        let guard = self.selection_guard()?;
        let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;

        let mut remaining_session = self.session_overrides.lock().clone();
        let cached_store = self.runtime_config_store.lock().clone();
        let store_opt = match cached_store {
            Some(s) => Some(s),
            None => crate::state::RuntimeConfigStore::open_if_exists(&self.data_dir)
                .map_err(|_| ControlError::Internal)?
                .map(Arc::new),
        };

        let needs_gen_reload = match key {
            Some(k) => {
                let removed_db = match &store_opt {
                    Some(s) => s
                        .remove_key(k)
                        .map_err(|_| ControlError::Internal)?
                        .ok_or(ControlError::Invalid)?,
                    None => false,
                };
                let removed_mem = remaining_session
                    .remove_key(k)
                    .ok_or(ControlError::Invalid)?;
                if !removed_db && !removed_mem {
                    return Err(ControlError::NotFound);
                }
                crate::state::override_key_needs_generation_reload(k)
            }
            None => {
                let had_gen_patch = !runtime.dns_patch.read().is_empty()
                    || !runtime.tun_patch.read().is_empty()
                    || runtime.tun_override.read().is_some();
                if let Some(s) = &store_opt {
                    s.clear_overrides().map_err(|_| ControlError::Internal)?;
                }
                remaining_session.clear_overrides();
                had_gen_patch
            }
        };

        if let Some(s) = &store_opt
            && let Ok(db_state) = s.load()
        {
            if self.persist_runtime_enabled.load(Ordering::Acquire) {
                remaining_session = crate::state::SavedRuntimeConfig {
                    persist_enabled: None,
                    ..db_state
                };
            }
        }

        let base_cfg = runtime
            .load_baseline_config()
            .map_err(|_| ControlError::Invalid)?;

        #[cfg(unix)]
        let host_vpn = crate::android_bridge::has_host_vpn_control();
        #[cfg(not(unix))]
        let host_vpn = false;

        let tun_key_touched =
            key.is_none_or(|k| matches!(k, "tun" | "tun-enable" | "tun.enable"));
        if host_vpn && tun_key_touched {
            let wanted = remaining_session
                .tun_enable
                .unwrap_or_else(|| base_cfg.proxy.tun.is_some());
            #[cfg(unix)]
            {
                let _ = crate::android_bridge::request_host_vpn_tun(wanted);
            }
        }

        let active_engine = if needs_gen_reload {
            let next_tun_override = if host_vpn {
                None
            } else {
                remaining_session.tun_enable
            };
            let next_dns = remaining_session.dns_patch.clone().unwrap_or_default();
            let next_tun = remaining_session.tun_patch.clone().unwrap_or_default();
            let rebuilt = runtime.replace_runtime_patches_locked(
                self,
                next_tun_override,
                next_dns,
                next_tun,
                &guard,
            )?;
            rebuilt.apply_reverted_in_memory_state(&base_cfg, &remaining_session)?;
            if host_vpn && tun_key_touched {
                rebuilt.tun_enable_override.store(0, Ordering::Release);
            }
            rebuilt
        } else {
            self.apply_reverted_in_memory_state(&base_cfg, &remaining_session)?;
            if let Some(active) = runtime.current.read().upgrade() {
                active
            } else {
                return self.config_overrides();
            }
        };

        active_engine.config_overrides()
    }
    fn patch_configs(&self, patch: Value) -> Result<(), ControlError> {
        // Pre-validate payload syntax before taking the runtime operation lock.
        parse_config_patch(&patch, self.routing.load())?;
        let guard = self.selection_guard()?;
        let current = self.routing.load();
        let (next, mut saved, tun_wanted) = parse_config_patch(&patch, current)?;

        #[cfg(unix)]
        let host_vpn = crate::android_bridge::has_host_vpn_control();
        #[cfg(not(unix))]
        let host_vpn = false;

        if let Some(wanted) = tun_wanted {
            if host_vpn {
                #[cfg(unix)]
                {
                    crate::android_bridge::request_host_vpn_tun(wanted)?;
                }
            } else {
                let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;
                if runtime.has_inherited_vpn() && !wanted {
                    return Err(ControlError::Unsupported);
                }
            }
        }

        let needs_generation_reload = (!host_vpn && tun_wanted.is_some())
            || saved.dns_patch.is_some()
            || saved.tun_patch.is_some();

        if needs_generation_reload {
            let runtime = self.runtime.as_ref().ok_or(ControlError::Unsupported)?;
            if !host_vpn && let Some(wanted) = tun_wanted {
                saved.tun_enable = Some(wanted);
            }
            let active = runtime.apply_runtime_patches_locked(
                self,
                if host_vpn { None } else { tun_wanted },
                saved.dns_patch.as_ref(),
                saved.tun_patch.as_ref(),
                &guard,
            )?;
            // The generation is already switched: a storage failure here must not turn the
            // request into an error that hides the applied TUN/DNS change.
            active.apply_config_switches(next, &saved, false)?;
            if host_vpn && let Some(wanted) = tun_wanted {
                active
                    .tun_enable_override
                    .store(if wanted { 2 } else { 1 }, Ordering::Release);
            }
            return Ok(());
        }

        if saved != crate::state::SavedRuntimeConfig::default() {
            self.apply_config_switches(next, &saved, true)?;
        }

        if let Some(wanted) = tun_wanted
            && host_vpn
        {
            self.tun_enable_override
                .store(if wanted { 2 } else { 1 }, Ordering::Release);
        }
        Ok(())
    }
    fn proxies(&self) -> Value {
        let mut result = self.public_nodes.clone();
        for (name, all, now) in self.groups.snapshot() {
            let behavior = self.groups.switch_behavior(name).unwrap_or_default().as_str();
            result[name] = json!({
                "name": name,
                "type": "Selector",
                "all": all,
                "now": now,
                "switch-behavior": behavior,
                "history": []
            });
        }
        for (name, proxy) in result.as_object_mut().unwrap() {
            let history = self.history.get(name);
            if self.disabled_nodes.contains(name) {
                proxy["alive"] = json!(false);
            } else if let Some(last) = history.as_array().and_then(|list| list.last()) {
                proxy["alive"] = json!(last["delay"] != 0);
            }
            proxy["history"] = history;
        }
        result
    }
    fn rules(&self) -> Value {
        let router = self.router.read().clone();
        Value::Array(
            router
                .rules()
                .map(|rule| {
                    json!({
                        "type":rule.kind, "payload":rule.payload, "proxy":rule.target
                    })
                })
                .collect(),
        )
    }
    fn connections(&self) -> Value {
        self.stats.connections()
    }
    fn traffic(&self) -> Value {
        self.stats.traffic()
    }
    fn stats(&self) -> Result<Value, ControlError> {
        Ok(self.stats.detailed_stats_with_accounts(Some(&self.accounts)))
    }
    fn reset_stats(&self) -> Result<(), ControlError> {
        if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        }
        self.stats.reset();
        for acc in self.accounts.values() {
            acc.reset_unlimited_usage();
        }
        let open_store = self.stat_store.lock().clone();
        if let Some(store) = open_store {
            store.clear().map_err(|_| ControlError::Internal)?;
        } else if self.data_dir.join("stat.db").is_file() {
            let store =
                crate::state::StatStore::open(&self.data_dir).map_err(|_| ControlError::Internal)?;
            store.clear().map_err(|_| ControlError::Internal)?;
        }
        Ok(())
    }
    fn dialers(&self, name: Option<&str>) -> Result<Value, ControlError> {
        self.dialers.snapshot(name)
    }
    fn set_dialer(&self, name: &str, choice: Option<&str>) -> Result<(), ControlError> {
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let prev_entry_id = self.dialers.entry_id(name);
        self.dialers.change(name, choice)?;
        let mut evicted = self.switches.on_switch(
            None,
            calibox_group::SwitchBehavior::ResetConn,
            &self.groups,
            &self.dialers,
        );
        if self.dialers.entry_id(name) != prev_entry_id {
            evicted.insert(name.to_owned());
        }
        self.evict_icmp_tunnels(&evicted);
        Ok(())
    }
    fn select(&self, group: &str, name: &str) -> Result<(), ControlError> {
        if !self.groups.snapshot().iter().any(|(key, _, _)| *key == group) {
            if self.nodes.contains_key(group) || self.dialers.has_group(group) {
                return Err(ControlError::Invalid);
            }
            return Err(ControlError::NotFound);
        }
        if !self.groups.has_member(group, name) {
            return Err(ControlError::Invalid);
        }
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let prev_leaf = self.groups.resolve(group).ok();
        self.dialers.select(&self.groups, group, name)?;
        let behavior = self.groups.switch_behavior(group).unwrap_or_default();
        if behavior != calibox_group::SwitchBehavior::KeepConn {
            let mut evicted =
                self.switches
                    .on_switch(Some(group), behavior, &self.groups, &self.dialers);
            if let Some(prev) = prev_leaf
                && self.groups.resolve(group).ok().as_deref() != Some(prev.as_str())
            {
                evicted.insert(prev);
            }
            self.evict_icmp_tunnels(&evicted);
        }
        Ok(())
    }
    fn flush_fakeip(&self) -> Result<(), ControlError> {
        self.dns
            .pool
            .as_ref()
            .ok_or(ControlError::Unsupported)?
            .flush()
            .map_err(|_| ControlError::Internal)
    }
    fn mitm_ca_pem(&self) -> Result<String, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let ca = mitm.ca().map_err(|_| ControlError::Internal)?;
        Ok(ca.ca_cert_pem().to_owned())
    }
    fn mitm_ca_info(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        serde_json::to_value(mitm.ca_info()).map_err(|_| ControlError::Internal)
    }
    fn mitm_ca_regenerate(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let info = mitm.regenerate_ca().map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(info).map_err(|_| ControlError::Internal)
    }
    fn mitm_hosts(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let view = mitm.get_hosts().map_err(|_| ControlError::Internal)?;
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn put_mitm_hosts(&self, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let hosts: calibox_mitm::DynamicMitmHosts =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let view = mitm
            .set_dynamic_hosts(hosts)
            .map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn mitm_rules(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let rules = mitm.list_rules().map_err(|_| ControlError::Internal)?;
        Ok(json!({ "rules": rules }))
    }
    fn create_mitm_rule(&self, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_mitm::CreateMitmRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let created = mitm.create_rule(req).map_err(|_| ControlError::Invalid)?;
        serde_json::to_value(created).map_err(|_| ControlError::Internal)
    }
    fn update_mitm_rule(&self, id: i64, body: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_mitm::UpdateMitmRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let updated = mitm
            .update_rule(id, req)
            .map_err(|_| ControlError::Invalid)?
            .ok_or(ControlError::NotFound)?;
        serde_json::to_value(updated).map_err(|_| ControlError::Internal)
    }
    fn delete_mitm_rule(&self, id: i64) -> Result<(), ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let deleted = mitm.delete_rule(id).map_err(|_| ControlError::Internal)?;
        if !deleted {
            return Err(ControlError::NotFound);
        }
        Ok(())
    }
    fn route_slots(&self) -> Result<Value, ControlError> {
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        Ok(json!({ "slots": slots }))
    }
    fn route_rules(&self) -> Result<Value, ControlError> {
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        let rules = match &self.route_store {
            Some(store) => store.list_rules().map_err(|_| ControlError::Internal)?,
            None => Vec::new(),
        };
        let inactive = self.inactive_route_rules.lock().clone();
        let view = calibox_route::RouteRulesView {
            slots,
            rules,
            inactive,
        };
        serde_json::to_value(view).map_err(|_| ControlError::Internal)
    }
    fn create_route_rule(&self, body: Value) -> Result<Value, ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_route::CreateRouteRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        let target_slot = req
            .slot
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(calibox_route::DEFAULT_SLOT);
        if !slots.iter().any(|s| s == target_slot) {
            return Err(ControlError::Invalid);
        }
        // Validate rule syntax & target outbound/group before persisting.
        let probe_router = Router::new(std::slice::from_ref(&req.rule), &self.data_dir)
            .map_err(|_| ControlError::Invalid)?;
        for target in probe_router.targets() {
            self.groups
                .resolve(&target)
                .map_err(|_| ControlError::Invalid)?;
        }
        let created = store.create_rule(req).map_err(|_| ControlError::Invalid)?;
        if self.reload_router().is_err() {
            let _ = store.delete_rule(created.id);
            return Err(ControlError::Invalid);
        }
        serde_json::to_value(created).map_err(|_| ControlError::Internal)
    }
    fn update_route_rule(&self, id: i64, body: Value) -> Result<Value, ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let req: calibox_route::UpdateRouteRule =
            serde_json::from_value(body).map_err(|_| ControlError::Invalid)?;
        let existing = store
            .get_rule(id)
            .map_err(|_| ControlError::Internal)?
            .ok_or(ControlError::NotFound)?;
        let slots =
            calibox_route::extract_slots(&self.route_rules).map_err(|_| ControlError::Internal)?;
        if let Some(ref next_slot) = req.slot
            && !slots.iter().any(|s| s == next_slot.trim())
        {
            return Err(ControlError::Invalid);
        }
        let candidate_rule = req.rule.as_deref().unwrap_or(&existing.rule).to_owned();
        let probe_router = Router::new(std::slice::from_ref(&candidate_rule), &self.data_dir)
            .map_err(|_| ControlError::Invalid)?;
        for target in probe_router.targets() {
            self.groups
                .resolve(&target)
                .map_err(|_| ControlError::Invalid)?;
        }
        let updated = store
            .update_rule(id, req)
            .map_err(|_| ControlError::Invalid)?
            .ok_or(ControlError::NotFound)?;
        if let Err(error) = self.reload_router() {
            tracing::error!(%error, id, "route reload failed after rule update; restoring previous rule");
            if let Err(error) = store.restore_rule(&existing) {
                tracing::error!(%error, id, "failed to restore route rule after reload failure");
            }
            return Err(ControlError::Internal);
        }
        serde_json::to_value(updated).map_err(|_| ControlError::Internal)
    }
    fn delete_route_rule(&self, id: i64) -> Result<(), ControlError> {
        let store = self.route_store.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let existing = store
            .get_rule(id)
            .map_err(|_| ControlError::Internal)?
            .ok_or(ControlError::NotFound)?;
        let deleted = store.delete_rule(id).map_err(|_| ControlError::Internal)?;
        if !deleted {
            return Err(ControlError::NotFound);
        }
        if let Err(error) = self.reload_router() {
            tracing::error!(%error, id, "route reload failed after rule delete; restoring rule");
            if let Err(error) = store.restore_rule(&existing) {
                tracing::error!(%error, id, "failed to restore route rule after reload failure");
            }
            return Err(ControlError::Internal);
        }
        Ok(())
    }
    fn capture_status(&self) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        serde_json::to_value(mitm.status()).map_err(|_| ControlError::Internal)
    }
    fn patch_capture_status(&self, patch: Value) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let _guard = if self.runtime.is_some() {
            Some(self.selection_guard()?)
        } else if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        } else {
            None
        };
        let fields = patch
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or(ControlError::Invalid)?;
        let mut next_capture = None;
        let mut next_mitm = None;
        for (k, v) in fields {
            match k.as_str() {
                "capture_enabled" => {
                    next_capture = Some(v.as_bool().ok_or(ControlError::Invalid)?);
                }
                "mitm_enabled" => {
                    next_mitm = Some(v.as_bool().ok_or(ControlError::Invalid)?);
                }
                _ => return Err(ControlError::Invalid),
            }
        }
        if let Some(enabled) = next_mitm {
            mitm.set_mitm_enabled(enabled)
                .map_err(|_| ControlError::Internal)?;
        }
        if let Some(enabled) = next_capture {
            mitm.capture().set_enabled(enabled);
        }
        self.pipeline.set_mitm_active(mitm.is_active());
        serde_json::to_value(mitm.status()).map_err(|_| ControlError::Internal)
    }
    fn capture_requests(
        &self,
        query: calibox_webapi::CaptureRequestsQuery,
    ) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let q = calibox_mitm::CaptureQuery {
            q: query.q,
            search: query.search,
            protocol: query.protocol,
            host: query.host,
            method: query.method,
            status: query.status,
            mitm: query.mitm,
            rewritten: query.rewritten,
            before_id: query.before_id,
            limit: query.limit,
        };
        let list = mitm.capture().list(&q);
        Ok(json!({ "requests": list }))
    }
    fn capture_request_detail(&self, id: u64) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        let item = mitm.capture().get(id).ok_or(ControlError::NotFound)?;
        serde_json::to_value(item).map_err(|_| ControlError::Internal)
    }
    fn capture_request_frames(
        &self,
        id: u64,
        query: calibox_webapi::CaptureFramesQuery,
    ) -> Result<Value, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        if mitm.capture().get(id).is_none() {
            return Err(ControlError::NotFound);
        }
        let page = mitm
            .capture()
            .list_frames(id, query.offset.unwrap_or(0), query.limit.unwrap_or(200));
        serde_json::to_value(page).map_err(|_| ControlError::Internal)
    }
    fn clear_capture_requests(&self) -> Result<(), ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        if self.stats.retired.is_cancelled() {
            return Err(ControlError::Invalid);
        }
        mitm.capture().clear();
        Ok(())
    }
    fn subscribe_capture(&self) -> Result<tokio::sync::broadcast::Receiver<String>, ControlError> {
        let mitm = self.mitm.as_ref().ok_or(ControlError::Unsupported)?;
        Ok(mitm.capture().subscribe_json())
    }
}

fn parse_string_list(value: &Value) -> Result<Vec<String>, ControlError> {
    let arr = value.as_array().ok_or(ControlError::Invalid)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or(ControlError::Invalid)?.trim();
        if s.is_empty() {
            return Err(ControlError::Invalid);
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_config_patch(
    patch: &Value,
    current: Routing,
) -> Result<(Routing, crate::state::SavedRuntimeConfig, Option<bool>), ControlError> {
    let fields = patch
        .as_object()
        .filter(|o| !o.is_empty())
        .ok_or(ControlError::Invalid)?;
    let mut next = current;
    let mut saved = crate::state::SavedRuntimeConfig::default();
    let mut tun_wanted = None;
    for (key, value) in fields {
        match key.as_str() {
            "mode" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let mode = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.mode = mode;
                saved.mode = Some(mode);
            }
            "log-level" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let level: LogLevel = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.log_level = level;
                saved.log_level = Some(level);
            }
            "find-process-mode" => {
                let value = value
                    .as_str()
                    .ok_or(ControlError::Invalid)?
                    .to_ascii_lowercase();
                let process = serde_json::from_value(Value::String(value))
                    .map_err(|_| ControlError::Invalid)?;
                next.process = process;
                saved.find_process_mode = Some(process);
            }
            "sniffing" => {
                let sniffing = value.as_bool().ok_or(ControlError::Invalid)?;
                next.sniffing = sniffing;
                saved.sniffing = Some(sniffing);
            }
            "unified-delay" => {
                let unified = value.as_bool().ok_or(ControlError::Invalid)?;
                next.unified_delay = unified;
                saved.unified_delay = Some(unified);
            }
            "persist-runtime-config" | "enable-persist-runtime-config" => {
                let persist = value.as_bool().ok_or(ControlError::Invalid)?;
                saved.persist_enabled = Some(persist);
            }
            "tun" => {
                let tun_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                let mut tun_patch = crate::state::TunRuntimePatch::default();
                for (tk, tv) in tun_obj {
                    match tk.as_str() {
                        "enable" => {
                            tun_wanted = Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "stack" => {
                            let s = tv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .to_ascii_lowercase();
                            tun_patch.stack = Some(
                                serde_json::from_value(Value::String(s))
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        "mtu" => {
                            let n = tv.as_u64().ok_or(ControlError::Invalid)?;
                            let mtu = u16::try_from(n).map_err(|_| ControlError::Invalid)?;
                            if mtu < 576 {
                                return Err(ControlError::Invalid);
                            }
                            tun_patch.mtu = Some(mtu);
                        }
                        "auto-route" | "enable-auto-route" => {
                            tun_patch.auto_route =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "auto-redirect" | "enable-auto-redirect" => {
                            tun_patch.auto_redirect =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "strict-route" | "enable-strict-route" => {
                            tun_patch.strict_route =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "endpoint-independent-nat" | "enable-endpoint-independent-nat" => {
                            tun_patch.endpoint_independent_nat =
                                Some(tv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "forward-icmp" => {
                            let raw = tv.as_str().ok_or(ControlError::Invalid)?.trim();
                            tun_patch.forward_icmp = Some(
                                calibox_tun::ForwardIcmp::parse_str(raw)
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        _ => return Err(ControlError::Invalid),
                    }
                }
                if !tun_patch.is_empty() {
                    saved.tun_patch = Some(tun_patch);
                }
            }
            "dns" => {
                let dns_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                let mut dns_patch = crate::state::DnsRuntimePatch::default();
                for (dk, dv) in dns_obj {
                    match dk.as_str() {
                        "enable" => {
                            dns_patch.enable = Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "ipv6" | "enable-ipv6" => {
                            dns_patch.ipv6 = Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "mode" => {
                            let m = dv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .trim()
                                .to_ascii_lowercase();
                            if !matches!(m.as_str(), "fake-ip" | "normal") {
                                return Err(ControlError::Invalid);
                            }
                            dns_patch.mode = Some(m);
                        }
                        "prefer" => {
                            let p = dv
                                .as_str()
                                .ok_or(ControlError::Invalid)?
                                .trim()
                                .to_ascii_lowercase();
                            dns_patch.prefer = Some(
                                serde_json::from_value(Value::String(p))
                                    .map_err(|_| ControlError::Invalid)?,
                            );
                        }
                        "dns-hijack" | "enable-dns-hijack" => {
                            dns_patch.dns_hijack =
                                Some(dv.as_bool().ok_or(ControlError::Invalid)?);
                        }
                        "ns" => dns_patch.ns = Some(parse_string_list(dv)?),
                        "core-ns" => dns_patch.core_ns = Some(parse_string_list(dv)?),
                        "proxy-ns" => dns_patch.proxy_ns = Some(parse_string_list(dv)?),
                        "update-ns" => dns_patch.update_ns = Some(parse_string_list(dv)?),
                        "cache" => {
                            let cache_obj = dv
                                .as_object()
                                .filter(|o| !o.is_empty())
                                .ok_or(ControlError::Invalid)?;
                            for (ck, cv) in cache_obj {
                                match ck.as_str() {
                                    "algorithm" => {
                                        let a = cv
                                            .as_str()
                                            .ok_or(ControlError::Invalid)?
                                            .trim()
                                            .to_ascii_lowercase();
                                        dns_patch.cache_algorithm = Some(
                                            serde_json::from_value(Value::String(a))
                                                .map_err(|_| ControlError::Invalid)?,
                                        );
                                    }
                                    _ => return Err(ControlError::Invalid),
                                }
                            }
                        }
                        "fake-ip" => {
                            let fi_obj = dv
                                .as_object()
                                .filter(|o| !o.is_empty())
                                .ok_or(ControlError::Invalid)?;
                            for (fk, fv) in fi_obj {
                                match fk.as_str() {
                                    "ipv4-range" => {
                                        let list = parse_string_list(fv)?;
                                        let _: calibox_dns::FakeIp = serde_json::from_value(
                                            json!({ "ipv4-range": list }),
                                        )
                                        .map_err(|_| ControlError::Invalid)?;
                                        dns_patch.fake_ip_v4 = Some(list);
                                    }
                                    "ipv6-range" => {
                                        let list = parse_string_list(fv)?;
                                        let _: calibox_dns::FakeIp = serde_json::from_value(
                                            json!({ "ipv6-range": list }),
                                        )
                                        .map_err(|_| ControlError::Invalid)?;
                                        dns_patch.fake_ip_v6 = Some(list);
                                    }
                                    "mode" => {
                                        let m = fv
                                            .as_str()
                                            .ok_or(ControlError::Invalid)?
                                            .trim()
                                            .to_ascii_lowercase();
                                        dns_patch.fake_ip_mode = Some(
                                            serde_json::from_value(Value::String(m))
                                                .map_err(|_| ControlError::Invalid)?,
                                        );
                                    }
                                    _ => return Err(ControlError::Invalid),
                                }
                            }
                        }
                        _ => return Err(ControlError::Invalid),
                    }
                }
                if !dns_patch.is_empty() {
                    saved.dns_patch = Some(dns_patch);
                }
            }
            "stats" => {
                let stats_obj = value
                    .as_object()
                    .filter(|o| !o.is_empty())
                    .ok_or(ControlError::Invalid)?;
                for (sk, sv) in stats_obj {
                    let flag = sv.as_bool().ok_or(ControlError::Invalid)?;
                    match sk.as_str() {
                        "persist" => saved.stats_persist = Some(flag),
                        "users" => saved.stats_users = Some(flag),
                        "connections" => saved.stats_connections = Some(flag),
                        "apps" => saved.stats_apps = Some(flag),
                        _ => return Err(ControlError::Invalid),
                    }
                }
            }
            _ => return Err(ControlError::Invalid),
        }
    }
    Ok((next, saved, tun_wanted))
}

/// Compile the static rules merged with the stored dynamic rules.
///
/// Dynamic rules live in `route.db` and outlive the YAML they were validated against, so a
/// stale one (renamed target, removed RULE-SET or geo file, removed slot) is left out with a
/// warning instead of failing the build. Errors in the static rules still fail.
fn build_route_table(
    static_rules: &[String],
    dynamic: &[calibox_route::DynamicRouteRule],
    data_dir: &std::path::Path,
    perf: calibox_route::RoutePerf,
    groups: &Groups,
) -> Result<(Router, Vec<calibox_route::InactiveRouteRule>)> {
    let compile = |rules: &[String]| -> Result<Router> {
        let router = Router::new_with_perf(rules, data_dir, perf)?;
        for target in router.targets() {
            groups.resolve(&target)?;
        }
        Ok(router)
    };
    let mut inactive = Vec::new();
    for rule in calibox_route::orphaned_slot_rules(static_rules, dynamic)? {
        tracing::warn!(
            id = rule.id,
            slot = %rule.slot,
            rule = %rule.rule,
            "dynamic route rule skipped: its slot is not declared in the static rules"
        );
        inactive.push(calibox_route::InactiveRouteRule {
            id: rule.id,
            reason: format!("slot {:?} is not declared in the static rules", rule.slot),
        });
    }
    let merged = calibox_route::merge_route_rules(static_rules, dynamic)?;
    let merged_error = match compile(&merged) {
        Ok(router) => return Ok((router, inactive)),
        Err(error) => error,
    };
    if !dynamic.iter().any(|rule| rule.enabled) {
        return Err(merged_error);
    }
    // Report static errors with their own rule numbers, not merged positions.
    compile(static_rules)?;
    let mut usable = Vec::with_capacity(dynamic.len());
    for rule in dynamic.iter().filter(|rule| rule.enabled) {
        match compile(std::slice::from_ref(&rule.rule)) {
            Ok(_) => usable.push(rule.clone()),
            Err(error) => {
                tracing::warn!(
                    id = rule.id,
                    rule = %rule.rule,
                    error = %format!("{error:#}"),
                    "dynamic route rule skipped: no longer valid for the current config"
                );
                if !inactive.iter().any(|item| item.id == rule.id) {
                    inactive.push(calibox_route::InactiveRouteRule {
                        id: rule.id,
                        reason: format!("{error:#}"),
                    });
                }
            }
        }
    }
    let merged = calibox_route::merge_route_rules(static_rules, &usable)?;
    let router = compile(&merged)
        .with_context(|| format!("route rules merged with route.db ({merged_error:#})"))?;
    Ok((router, inactive))
}

#[cfg(test)]
mod happy_path_tests {
    use super::*;
    use crate::platform::Native;
    use std::path::Path;

    fn build(dir: &Path, extra: &str, route: &[&str]) -> Result<Engine> {
        let mut yaml = format!(
            "config:\n  data-dir: '{}'\n{extra}\ninbounds: [{{name: local, type: socks5, listen: '127.0.0.1:1080'}}]\ndns: {{enable: false}}\nroute:\n",
            dir.display()
        );
        for rule in route {
            yaml.push_str(&format!("  - '{rule}'\n"));
        }
        let cfg = Config::parse(&dir.join("test.yaml"), &yaml)?;
        Engine::build(&cfg, Arc::new(Native), false, None)
    }

    const EXIT: &str = "outbounds: [{name: exit, type: socks5, server: 127.0.0.1, port: 1081}]";

    fn inactive_ids(engine: &Engine) -> Vec<i64> {
        let view = Control::route_rules(engine).unwrap();
        view["inactive"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_i64().unwrap())
            .collect()
    }

    fn payloads(engine: &Engine) -> Vec<String> {
        engine
            .router
            .read()
            .rules()
            .map(|rule| format!("{},{},{}", rule.kind, rule.payload, rule.target))
            .collect()
    }

    #[tokio::test]
    async fn stale_dynamic_rules_are_skipped_instead_of_failing_the_build() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let route = ["SLOT,mid", "MATCH,DIRECT"];
        let engine = build(dir.path(), EXIT, &route)?;
        let stale_target =
            Control::create_route_rule(&engine, json!({"rule": "DOMAIN,a.test,exit"})).unwrap();
        let stale_slot = Control::create_route_rule(
            &engine,
            json!({"rule": "DOMAIN,b.test,REJECT", "slot": "mid"}),
        )
        .unwrap();
        Control::create_route_rule(&engine, json!({"rule": "DOMAIN,keep.test,REJECT"})).unwrap();
        assert!(inactive_ids(&engine).is_empty());
        drop(engine);

        // The YAML no longer has the outbound nor the slot: start anyway, keep the valid rule.
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        assert_eq!(
            payloads(&engine),
            ["DOMAIN,keep.test,REJECT", "MATCH,,DIRECT"]
        );
        let mut inactive = inactive_ids(&engine);
        inactive.sort_unstable();
        assert_eq!(
            inactive,
            [
                stale_target["id"].as_i64().unwrap(),
                stale_slot["id"].as_i64().unwrap()
            ]
        );
        engine.reload_router()?;
        assert_eq!(inactive_ids(&engine).len(), 2);

        // Errors in the static rules still fail, reported with their own rule number.
        let error = build(dir.path(), "", &["DOMAIN,x.test,DIRECT", "MATCH,missing"])
            .err()
            .expect("static rule with unknown target must fail");
        assert!(format!("{error:#}").contains("unknown target missing"), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn rule_update_and_delete_roll_back_when_reload_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let set = dir.path().join("myset.list");
        std::fs::write(&set, "DOMAIN,set.test\n")?;
        let engine = build(dir.path(), "", &["RULE-SET,myset,REJECT", "MATCH,DIRECT"])?;
        let created =
            Control::create_route_rule(&engine, json!({"rule": "DOMAIN,a.test,REJECT"})).unwrap();
        let id = created["id"].as_i64().unwrap();
        let store = engine.route_store.clone().unwrap();
        let before = store.list_rules()?;

        // A file the static rules need disappears: every reload now fails.
        std::fs::remove_file(&set)?;
        assert!(matches!(
            Control::update_route_rule(&engine, id, json!({"rule": "DOMAIN,b.test,REJECT"})),
            Err(ControlError::Internal)
        ));
        assert_eq!(store.list_rules()?, before);
        assert!(matches!(
            Control::delete_route_rule(&engine, id),
            Err(ControlError::Internal)
        ));
        assert_eq!(store.list_rules()?, before);
        assert!(payloads(&engine).contains(&"DOMAIN,a.test,REJECT".to_owned()));

        std::fs::write(&set, "DOMAIN,set.test\n")?;
        Control::update_route_rule(&engine, id, json!({"rule": "DOMAIN,b.test,REJECT"})).unwrap();
        assert!(payloads(&engine).contains(&"DOMAIN,b.test,REJECT".to_owned()));
        Control::delete_route_rule(&engine, id).unwrap();
        assert!(store.list_rules()?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn unusable_auxiliary_stores_do_not_block_startup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // A directory in place of each database makes SQLite fail to open it.
        for name in ["select.db", "stat.db", "history.db"] {
            std::fs::create_dir(dir.path().join(name))?;
        }
        let extra = "  enable-save-test-history: true\nstats: {persist: true}";
        let engine = build(dir.path(), extra, &["MATCH,DIRECT"])?;
        assert!(engine.stat_store.lock().is_none());
        engine.flush_stats_sync();

        // Stored route rules are policy: an existing route.db that cannot be read is fatal.
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("route.db"))?;
        assert!(build(dir.path(), "", &["MATCH,DIRECT"]).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn failed_stats_flush_is_retried() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "stats: {persist: true}", &["MATCH,DIRECT"])?;
        let seq = engine.stats.dirty_seq();
        let stale = seq.wrapping_sub(1);

        let mut last = stale;
        engine.flush_stats_if_dirty(&mut last);
        assert_eq!(last, seq);

        let conn = rusqlite::Connection::open(dir.path().join("stat.db"))?;
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for table in tables {
            conn.execute_batch(&format!("DROP TABLE \"{table}\""))?;
        }
        drop(conn);
        assert!(engine.try_flush_stats().is_err());
        let mut last = stale;
        engine.flush_stats_if_dirty(&mut last);
        assert_eq!(last, stale, "a failed flush must stay pending");
        Ok(())
    }

    #[tokio::test]
    async fn config_patch_is_all_or_nothing_when_persistence_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        std::fs::create_dir(dir.path().join("config.db"))?;
        std::fs::create_dir(dir.path().join("stat.db"))?;
        let patch = json!({
            "mode": "global",
            "persist-runtime-config": true,
            "stats": {"persist": true}
        });
        let (next, saved, _) = parse_config_patch(&patch, engine.routing.load()).unwrap();

        assert!(matches!(
            engine.apply_config_switches(next, &saved, true),
            Err(ControlError::Internal)
        ));
        assert!(!engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(engine.routing.load().mode == Mode::Rule);
        assert!(!engine.stats.flags().persist);
        assert!(!engine.session_overrides.lock().has_overrides());

        // After a generation switch the same failure only costs persistence.
        engine.apply_config_switches(next, &saved, false).unwrap();
        assert!(engine.routing.load().mode == Mode::Global);
        assert!(!engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(!engine.stats.flags().persist);
        assert!(engine.session_overrides.lock().has_overrides());

        // With working storage everything is applied and saved.
        let dir = tempfile::tempdir()?;
        let engine = build(dir.path(), "", &["MATCH,DIRECT"])?;
        engine.apply_config_switches(next, &saved, true).unwrap();
        assert!(engine.persist_runtime_enabled.load(Ordering::Acquire));
        assert!(engine.stats.flags().persist);
        let stored = crate::state::RuntimeConfigStore::open(dir.path())?.load()?;
        assert_eq!(stored.persist_enabled, Some(true));
        assert_eq!(stored.mode, Some(Mode::Global));
        Ok(())
    }
}

#[cfg(test)]
mod patch_tests {
    use super::*;

    fn default_routing() -> Routing {
        Routing {
            mode: calibox_config::Mode::Rule,
            log_level: LogLevel::Info,
            process: ProcessMode::Strict,
            sniffing: true,
            unified_delay: false,
        }
    }

    #[test]
    fn parse_config_patch_accepts_tun_dns_and_rejects_invalid_shapes() {
        let base = default_routing();

        let (_, saved, tun) =
            parse_config_patch(&json!({"tun": {"enable": false}}), base).unwrap();
        assert_eq!(tun, Some(false));
        assert_eq!(saved, crate::state::SavedRuntimeConfig::default());

        let (next, saved, tun) = parse_config_patch(
            &json!({"mode": "global", "tun": {"enable": true, "stack": "mixed", "forward-icmp": "proxy", "mtu": 1400}}),
            base,
        )
        .unwrap();
        assert_eq!(next.mode, calibox_config::Mode::Global);
        assert_eq!(saved.mode, Some(calibox_config::Mode::Global));
        assert_eq!(tun, Some(true));
        let tp = saved.tun_patch.unwrap();
        assert_eq!(tp.stack, Some(calibox_tun::Stack::Mixed));
        assert_eq!(tp.forward_icmp, Some(calibox_tun::ForwardIcmp::Proxy));
        assert_eq!(tp.mtu, Some(1400));

        let (_, saved, _) = parse_config_patch(
            &json!({
                "dns": {
                    "mode": "normal",
                    "prefer": "ipv4",
                    "ipv6": false,
                    "dns-hijack": true,
                    "cache": { "algorithm": "lfu" },
                    "ns": ["udp://223.5.5.5"],
                    "fake-ip": { "ipv4-range": ["198.18.0.0/15"], "mode": "sequential" }
                }
            }),
            base,
        )
        .unwrap();
        let dp = saved.dns_patch.unwrap();
        assert_eq!(dp.mode.as_deref(), Some("normal"));
        assert_eq!(dp.prefer, Some(calibox_dns::Preference::Ipv4));
        assert_eq!(dp.ipv6, Some(false));
        assert_eq!(dp.dns_hijack, Some(true));
        assert_eq!(dp.cache_algorithm, Some(calibox_dns::Algorithm::Lfu));
        assert_eq!(dp.ns, Some(vec!["udp://223.5.5.5".to_owned()]));
        assert_eq!(
            dp.fake_ip_mode,
            Some(calibox_dns::AllocationMode::Sequential)
        );

        let (_, saved, _) = parse_config_patch(
            &json!({"stats": {"persist": true, "users": false, "connections": true, "apps": false}, "persist-runtime-config": true}),
            base,
        )
        .unwrap();
        assert_eq!(saved.persist_enabled, Some(true));
        assert_eq!(saved.stats_persist, Some(true));
        assert_eq!(saved.stats_users, Some(false));
        assert_eq!(saved.stats_connections, Some(true));
        assert_eq!(saved.stats_apps, Some(false));

        for bad in [
            json!({}),
            json!({"persist-runtime-config": "true"}),
            json!({"tun": true}),
            json!({"tun": {}}),
            json!({"tun": {"enable": "true"}}),
            json!({"tun": {"stack": "bogus"}}),
            json!({"tun": {"mtu": 100}}),
            json!({"tun": {"unknown": true}}),
            json!({"dns": true}),
            json!({"dns": {}}),
            json!({"dns": {"mode": "redir-host"}}),
            json!({"dns": {"fake-ip": {"ipv4-range": ["not-a-cidr"]}}}),
            json!({"dns": {"cache": {}}}),
            json!({"dns": {"unknown": 1}}),
            json!({"stats": true}),
            json!({"stats": {}}),
            json!({"stats": {"persist": "true"}}),
            json!({"stats": {"unknown": true}}),
            json!({"unknown": 1}),
        ] {
            assert!(
                matches!(parse_config_patch(&bad, base), Err(ControlError::Invalid)),
                "expected Invalid for {bad}"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod icmp_e2e_tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use anyhow::Result;
    use calibox_config::Config;
    use calibox_inbound::Listener;
    use calibox_transport::{
        Handler,
        icmp::{IcmpEchoRequest, IcmpTargetMode},
    };
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    use tokio::{
        net::{TcpListener, TcpStream, UdpSocket},
        time::timeout,
    };

    use super::Engine;
    use crate::platform::Platform;

    struct TestPlatform;
    impl Platform for TestPlatform {
        fn system_hosts(&self) -> Result<String> {
            Ok("127.0.0.1 remote.example.test local.example.test forbidden.example.test\n".into())
        }
        fn owner(
            &self,
            _: SocketAddr,
            _: Option<SocketAddr>,
            _: &str,
            _: bool,
        ) -> Option<calibox_linux::SocketOwner> {
            None
        }
        fn system_proxy(&self, _: &str, _: SocketAddr) -> Result<Box<dyn Send>> {
            anyhow::bail!("unused")
        }
    }

    async fn free_tcp_port() -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        Ok(listener.local_addr()?.port())
    }

    async fn free_dns_addr() -> Result<SocketAddr> {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let addr = tcp.local_addr()?;
            if let Ok(udp) = UdpSocket::bind(addr).await {
                drop(udp);
                drop(tcp);
                return Ok(addr);
            }
        }
    }

    async fn resolve_fake_ip(dns_addr: SocketAddr, domain: &str) -> Result<Ipv4Addr> {
        let mut query = Message::new();
        query.set_id(77).add_query(Query::query(
            Name::from_ascii(format!("{domain}."))?,
            RecordType::A,
        ));
        let data = query.to_vec()?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.send_to(&data, dns_addr).await?;
        let mut buf = vec![0u8; 512];
        let n = timeout(Duration::from_secs(3), socket.recv(&mut buf)).await??;
        buf.truncate(n);
        let msg = Message::from_vec(&buf)?;
        let Some(RData::A(addr)) = msg.answers().first().and_then(|a| a.data()) else {
            anyhow::bail!("expected Fake-IP A record for {domain}");
        };
        Ok(addr.0)
    }

    #[tokio::test]
    async fn multihop_proxy_direct_fake_ip_and_reject_icmp_e2e() -> Result<()> {
        let exit_dir = tempfile::tempdir()?;
        let transit_dir = tempfile::tempdir()?;
        let client_dir = tempfile::tempdir()?;

        let exit_port = free_tcp_port().await?;
        let exit_dns_addr = free_dns_addr().await?;
        let transit_port = free_tcp_port().await?;
        let client_in_port = free_tcp_port().await?;
        let dns_addr = free_dns_addr().await?;

        let exit_yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: exit-in
    type: socks5
    listen: '127.0.0.1:{exit_port}'
dns:
  enable: true
  listen: '{exit_dns_addr}'
  hosts:
    enable: true
    enable-system: true
  ns:
    - '127.0.0.1:53'
route:
  - DOMAIN,forbidden.example.test,REJECT
  - MATCH,DIRECT
"#,
            exit_dir.path().display()
        );
        let exit_cfg = Config::parse(&exit_dir.path().join("exit.yaml"), &exit_yaml)?;
        let exit_engine = Arc::new(Engine::build(&exit_cfg, Arc::new(TestPlatform), false, None)?);
        let exit_svc = Listener::new(&exit_cfg.inbounds[0])?
            .start(exit_engine.clone())
            .await?;
        let _exit_task = tokio::spawn(exit_svc);

        let transit_yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: transit-in
    type: socks5
    listen: '127.0.0.1:{transit_port}'
outbounds:
  - name: exit-out
    type: socks5
    server: 127.0.0.1
    port: {exit_port}
route:
  - MATCH,exit-out
"#,
            transit_dir.path().display()
        );
        let transit_cfg = Config::parse(&transit_dir.path().join("transit.yaml"), &transit_yaml)?;
        let transit_engine =
            Arc::new(Engine::build(&transit_cfg, Arc::new(TestPlatform), false, None)?);
        let transit_svc = Listener::new(&transit_cfg.inbounds[0])?
            .start(transit_engine.clone())
            .await?;
        let _transit_task = tokio::spawn(transit_svc);

        let client_yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: mixed-in
    type: mixed
    listen: '127.0.0.1:{client_in_port}'
outbounds:
  - name: transit-out
    type: socks5
    server: 127.0.0.1
    port: {transit_port}
dns:
  enable: true
  listen: '{dns_addr}'
  mode: fake-ip
  hosts:
    enable: false
  ns:
    - '127.0.0.1:53'
route:
  - IP-CIDR,127.0.0.1/32,DIRECT
  - DOMAIN,client-blocked.example.test,REJECT
  - NETWORK,tcp,REJECT
  - NETWORK,icmp,transit-out
  - MATCH,REJECT
"#,
            client_dir.path().display()
        );
        let client_cfg = Config::parse(&client_dir.path().join("client.yaml"), &client_yaml)?;
        let client_engine =
            Arc::new(Engine::build(&client_cfg, Arc::new(TestPlatform), false, None)?);
        let dns_svc =
            calibox_dns::prepare(client_engine.dns.clone(), client_cfg.dns.listen).await?;
        let _dns_task = tokio::spawn(dns_svc);

        for port in [exit_port, transit_port] {
            timeout(Duration::from_secs(3), async {
                while TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                    .await
                    .is_err()
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
        }

        let fake_remote = resolve_fake_ip(dns_addr, "remote.example.test").await?;
        assert_eq!(fake_remote.octets()[0], 198);
        for seq in 1..=3u16 {
            let payload = format!("multihop-seq-{seq}").into_bytes();
            let rep = client_engine
                .ping_icmp(IcmpEchoRequest {
                    inbound: "mixed-in".into(),
                    source: IpAddr::V4(Ipv4Addr::new(172, 17, 20, 101)),
                    target: IpAddr::V4(fake_remote),
                    id: 0x2233,
                    seq,
                    payload: payload.clone(),
                    mode: IcmpTargetMode::Proxy,
                })
                .await?;
            assert_eq!(rep.id, 0x2233);
            assert_eq!(rep.seq, seq);
            assert!(rep.ttl > 0);
            assert_eq!(rep.payload, payload);
        }

        let rep_local = client_engine
            .ping_icmp(IcmpEchoRequest {
                inbound: "mixed-in".into(),
                source: IpAddr::V4(Ipv4Addr::new(172, 17, 20, 101)),
                target: IpAddr::V4(Ipv4Addr::LOCALHOST),
                id: 0x1111,
                seq: 1,
                payload: b"direct-route".to_vec(),
                mode: IcmpTargetMode::Proxy,
            })
            .await?;
        assert_eq!(rep_local.payload, b"direct-route");

        let rep_direct_mode = client_engine
            .ping_icmp(IcmpEchoRequest {
                inbound: "mixed-in".into(),
                source: IpAddr::V4(Ipv4Addr::new(172, 17, 20, 101)),
                target: IpAddr::V4(Ipv4Addr::LOCALHOST),
                id: 0x9999,
                seq: 2,
                payload: b"forced-direct".to_vec(),
                mode: IcmpTargetMode::Direct { interface: None },
            })
            .await?;
        assert_eq!(rep_direct_mode.payload, b"forced-direct");

        let fake_client_rej = resolve_fake_ip(dns_addr, "client-blocked.example.test").await?;
        assert!(
            client_engine
                .ping_icmp(IcmpEchoRequest {
                    inbound: "mixed-in".into(),
                    source: IpAddr::V4(Ipv4Addr::new(172, 17, 20, 101)),
                    target: IpAddr::V4(fake_client_rej),
                    id: 1,
                    seq: 1,
                    payload: b"drop-client".to_vec(),
                    mode: IcmpTargetMode::Proxy,
                })
                .await
                .is_err()
        );

        let fake_srv_rej = resolve_fake_ip(dns_addr, "forbidden.example.test").await?;
        assert!(
            client_engine
                .ping_icmp(IcmpEchoRequest {
                    inbound: "mixed-in".into(),
                    source: IpAddr::V4(Ipv4Addr::new(172, 17, 20, 101)),
                    target: IpAddr::V4(fake_srv_rej),
                    id: 2,
                    seq: 1,
                    payload: b"drop-exit".to_vec(),
                    mode: IcmpTargetMode::Proxy,
                })
                .await
                .is_err()
        );

        Ok(())
    }
}

#[cfg(test)]
mod switch_behavior_tests {
    use super::*;
    use crate::platform::Native;
    use calibox_inbound::Listener;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    async fn free_port() -> Result<u16> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        Ok(listener.local_addr()?.port())
    }

    async fn wait_tcp_ready(port: u16) -> Result<()> {
        timeout(Duration::from_secs(3), async {
            while TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        Ok(())
    }

    async fn spawn_socks5_node(
        dir: &std::path::Path,
        upstream: Option<(&str, u16)>,
    ) -> Result<(u16, Arc<Engine>, tokio::task::JoinHandle<Result<()>>)> {
        let port = free_port().await?;
        let (outbounds_yaml, match_target) = match upstream {
            Some((host, up_port)) => (
                format!(
                    "outbounds:\n  - name: up\n    type: socks5\n    server: {host}\n    port: {up_port}\n"
                ),
                "up",
            ),
            None => (String::new(), "DIRECT"),
        };
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  connections: true
inbounds:
  - name: s5-in
    type: socks5
    listen: '127.0.0.1:{port}'
{outbounds_yaml}dns:
  enable: false
route:
  - MATCH,{match_target}
"#,
            dir.display()
        );
        let cfg = Config::parse(&dir.join(format!("node-{port}.yaml")), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);
        let svc = Listener::new(&cfg.inbounds[0])?.start(engine.clone()).await?;
        let task = tokio::spawn(svc);
        wait_tcp_ready(port).await?;
        Ok((port, engine, task))
    }

    fn test_flow(host: &str, port: u16) -> Flow {
        Flow {
            user: None,
            inbound: "client-in".into(),
            source: "127.0.0.1:40000".parse().unwrap(),
            host: host.into(),
            port,
        }
    }

    #[tokio::test]
    async fn proxies_snapshot_exposes_switch_behavior_and_defaults_to_reset_conn() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:1080'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 11080
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 11081
groups:
  - name: default-group
    type: select
    proxies: [node-a, node-b]
  - name: keep-group
    type: select
    switch-behavior: keep-conn
    proxies: [node-a, node-b]
  - name: trans-group
    type: select
    switch-behaviour: trans-conn
    proxies: [node-a, node-b]
  - name: transit-dialers
    type: dialer
    enable-hidden: false
    switch-behavior: trans-conn
    proxies: [DIRECT, node-a]
dns:
  enable: false
route:
  - MATCH,default-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("cfg.yaml"), &yaml)?;
        let engine = Engine::build(&cfg, Arc::new(Native), false, None)?;
        let raw = Control::proxies(&engine);
        assert_eq!(raw["default-group"]["switch-behavior"], "reset-conn");
        assert_eq!(raw["keep-group"]["switch-behavior"], "keep-conn");
        assert_eq!(raw["trans-group"]["switch-behavior"], "trans-conn");
        assert_eq!(raw["transit-dialers"]["switch-behavior"], "trans-conn");
        assert_eq!(raw["GLOBAL"]["switch-behavior"], "reset-conn");
        Ok(())
    }

    #[tokio::test]
    async fn reset_conn_cancels_active_and_inflight_tcp_and_udp_even_without_connection_stats()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, _eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;

        // Slow blackhole listener that accepts TCP but never responds to SOCKS5 greeting.
        let slow_listener = TcpListener::bind("127.0.0.1:0").await?;
        let slow_port = slow_listener.local_addr()?.port();
        let _slow_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = slow_listener.accept().await {
                held.push(sock);
            }
        });

        // TCP echo + hold server.
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // UDP echo server.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp_srv.local_addr()?.port();
        let _udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  persist: false
  users: false
  connections: false
  apps: false
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
  - name: node-slow
    type: socks5
    server: 127.0.0.1
    port: {slow_port}
groups:
  - name: sub-1
    type: select
    proxies: [node-a, node-b]
  - name: sub-2
    type: select
    proxies: [node-a, node-b]
  - name: reset-group
    type: select
    proxies: [sub-1, sub-2, node-b, node-slow]
dns:
  enable: false
route:
  - MATCH,reset-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. Open active TCP (both Handler::connect and Handler::open_tcp) and active UDP.
        let mut conn_stream = Handler::connect(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        conn_stream.write_all(b"ping").await?;
        let mut pong = [0u8; 4];
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"ping");

        let (mut open_stream, open_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        open_stream.write_all(b"hello").await?;
        let mut echo5 = [0u8; 5];
        open_stream.read_exact(&mut echo5).await?;
        assert_eq!(&echo5, b"hello");

        let mut udp_assoc = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .expect("UDP association");
        udp_assoc.send(b"u1".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u1");

        // 2. Switching reset-group from sub-1 -> sub-2 leaves effective leaf (`node-a`) unchanged:
        //    existing TCP and UDP flows must NOT be killed!
        Control::select(&*engine, "reset-group", "sub-2").unwrap();
        assert!(!open_close.is_cancelled());
        conn_stream.write_all(b"ok!!").await?;
        conn_stream.read_exact(&mut pong).await?;
        assert_eq!(&pong, b"ok!!");
        udp_assoc.send(b"u2".to_vec()).await?;
        assert_eq!(udp_assoc.recv().await?, b"u2");

        // 3. Switching reset-group to node-b changes effective leaf -> immediately cancels all three!
        let blocked_read = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            conn_stream.read(&mut buf).await
        });
        let blocked_udp = tokio::spawn(async move { udp_assoc.recv().await });
        tokio::task::yield_now().await;

        Control::select(&*engine, "reset-group", "node-b").unwrap();
        assert!(open_close.is_cancelled());
        let tcp_res = timeout(Duration::from_secs(1), blocked_read).await??;
        assert!(tcp_res.is_err(), "Handler::connect stream must abort on reset-conn");
        let udp_res = timeout(Duration::from_secs(1), blocked_udp).await??;
        assert!(udp_res.is_err(), "UDP association must abort on reset-conn");

        // 4. In-flight slow handshake is also cancelled immediately on switch.
        Control::select(&*engine, "reset-group", "node-slow").unwrap();
        let eng_clone = engine.clone();
        let inflight = tokio::spawn(async move {
            Handler::open_tcp(&*eng_clone, test_flow("127.0.0.1", tcp_port)).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        Control::select(&*engine, "reset-group", "node-b").unwrap();
        let inflight_res = timeout(Duration::from_millis(500), inflight).await??;
        assert!(inflight_res.is_err(), "in-flight slow handshake must abort immediately");

        Ok(())
    }

    #[tokio::test]
    async fn keep_conn_preserves_existing_tcp_and_udp_while_routing_new_flows_to_new_node()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let (port_a, eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;

        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_srv = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_port = udp_srv.local_addr()?.port();
        let _udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
groups:
  - name: keep-group
    type: select
    switch-behavior: keep-conn
    proxies: [node-a, node-b]
dns:
  enable: false
route:
  - MATCH,keep-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        let (mut tcp_old, tcp_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        let mut udp_old = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .unwrap();
        tcp_old.write_all(b"first").await?;
        let mut buf5 = [0u8; 5];
        tcp_old.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"first");
        udp_old.send(b"udp-1".to_vec()).await?;
        assert_eq!(udp_old.recv().await?, b"udp-1");

        let b_conns_before = Control::connections(&*eng_b)["connections"]
            .as_array()
            .unwrap()
            .len();
        assert_eq!(b_conns_before, 0);

        // Switch keep-group to node-b: old TCP and old UDP stay alive on node-a!
        Control::select(&*engine, "keep-group", "node-b").unwrap();
        assert!(!tcp_close.is_cancelled());
        tcp_old.write_all(b"still").await?;
        tcp_old.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"still");
        udp_old.send(b"udp-2".to_vec()).await?;
        assert_eq!(udp_old.recv().await?, b"udp-2");
        assert!(
            !Control::connections(&*eng_a)["connections"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Control::connections(&*eng_b)["connections"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        // New flow after switch uses node-b!
        let mut tcp_new = Handler::connect(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        tcp_new.write_all(b"fresh").await?;
        tcp_new.read_exact(&mut buf5).await?;
        assert_eq!(&buf5, b"fresh");
        assert_eq!(
            Control::connections(&*eng_b)["connections"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        Ok(())
    }

    #[tokio::test]
    async fn trans_conn_resets_tcp_and_hot_migrates_udp_with_drain_and_dialer_hop_switch()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let dir_c = tempfile::tempdir()?;
        let dir_hop1 = tempfile::tempdir()?;
        let dir_hop2 = tempfile::tempdir()?;

        let (port_a, _eng_a, _task_a) = spawn_socks5_node(dir_a.path(), None).await?;
        let (port_b, _eng_b, _task_b) = spawn_socks5_node(dir_b.path(), None).await?;
        let (port_c, _eng_c, _task_c) = spawn_socks5_node(dir_c.path(), None).await?;
        let (port_hop1, eng_hop1, _task_hop1) =
            spawn_socks5_node(dir_hop1.path(), Some(("127.0.0.1", port_c))).await?;
        let (port_hop2, eng_hop2, _task_hop2) =
            spawn_socks5_node(dir_hop2.path(), Some(("127.0.0.1", port_c))).await?;

        let tcp_srv = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp_srv.local_addr()?.port();
        let _tcp_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // Controlled UDP server so we can inspect exit NAT source ports and inject a late packet
        // on the old exit socket during the 1.5s drain window!
        let udp_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let udp_port = udp_srv.local_addr()?.port();

        let client_port = free_port().await?;
        let yaml = format!(
            r#"config:
  data-dir: '{}'
stats:
  connections: true
inbounds:
  - name: client-in
    type: socks5
    listen: '127.0.0.1:{client_port}'
outbounds:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: {port_a}
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: {port_b}
  - name: hop-1
    type: socks5
    server: 127.0.0.1
    port: {port_hop1}
  - name: hop-2
    type: socks5
    server: 127.0.0.1
    port: {port_hop2}
  - name: exit-via-dialer
    type: socks5
    server: 127.0.0.1
    port: {port_c}
    dialer-proxy: transit-dialers
groups:
  - name: transit-dialers
    type: dialer
    enable-hidden: false
    switch-behavior: trans-conn
    proxies: [hop-1, hop-2]
  - name: trans-group
    type: select
    switch-behavior: trans-conn
    proxies: [node-a, node-b]
  - name: dialer-route
    type: select
    switch-behavior: trans-conn
    proxies: [exit-via-dialer, node-b]
dns:
  enable: false
route:
  - DOMAIN-KEYWORD,dialer,dialer-route
  - MATCH,trans-group
"#,
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("client.yaml"), &yaml)?;
        let engine = Arc::new(Engine::build(&cfg, Arc::new(Native), false, None)?);

        // 1. Open active TCP + active UDP on `trans-group` (initially `node-a`).
        let (_tcp_stream, tcp_close) =
            Handler::open_tcp(&*engine, test_flow("127.0.0.1", tcp_port)).await?;
        let mut udp_assoc = Handler::associate(&*engine, test_flow("127.0.0.1", udp_port))
            .await?
            .unwrap();

        udp_assoc.send(b"before-switch".to_vec()).await?;
        let mut srv_buf = [0u8; 256];
        let (n1, peer_a) = timeout(Duration::from_secs(2), udp_srv.recv_from(&mut srv_buf)).await??;
        assert_eq!(&srv_buf[..n1], b"before-switch");
        udp_srv.send_to(b"reply-from-a", peer_a).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), udp_assoc.recv()).await??,
            b"reply-from-a"
        );

        // Verify live `/connections` shows `chains == ["node-a", "trans-group"]` for the UDP flow.
        let conns_before = Control::connections(&*engine);
        let udp_conn_before = conns_before["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["metadata"]["network"] == "udp")
            .expect("tracked UDP connection");
        let udp_conn_id = udp_conn_before["id"].as_str().unwrap().to_owned();
        assert_eq!(udp_conn_before["chains"], json!(["node-a", "trans-group"]));

        // 2. Switch `trans-group` -> `node-b`:
        //    - TCP must be cancelled immediately (fallback to reset-conn).
        //    - UDP must seamlessly hot-migrate to `node-b`, update `chains` in-place, AND still
        //      drain any in-flight late packet arriving on `peer_a` during the 1.5s drain window!
        Control::select(&*engine, "trans-group", "node-b").unwrap();
        assert!(tcp_close.is_cancelled(), "trans-conn must reset TCP immediately");

        udp_assoc.send(b"after-switch".to_vec()).await?;
        let (n2, peer_b) = timeout(Duration::from_secs(2), udp_srv.recv_from(&mut srv_buf)).await??;
        assert_eq!(&srv_buf[..n2], b"after-switch");
        assert_ne!(peer_a, peer_b, "post-switch UDP datagram must exit via node-b");

        // Inject a late packet back to `peer_a` (old exit-a NAT binding) AND a normal reply to `peer_b`!
        udp_srv.send_to(b"late-drain-a", peer_a).await?;
        udp_srv.send_to(b"reply-from-b", peer_b).await?;

        let r1 = timeout(Duration::from_secs(2), udp_assoc.recv()).await??;
        let r2 = timeout(Duration::from_secs(2), udp_assoc.recv()).await??;
        let mut received = vec![String::from_utf8(r1)?, String::from_utf8(r2)?];
        received.sort();
        assert_eq!(received, vec!["late-drain-a", "reply-from-b"]);

        // Verify the exact same UDP connection ID now reports `chains == ["node-b", "trans-group"]`!
        let conns_after = Control::connections(&*engine);
        let udp_conn_after = conns_after["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some(udp_conn_id.as_str()))
            .expect("same UDP connection still active after hot migration");
        assert_eq!(udp_conn_after["chains"], json!(["node-b", "trans-group"]));
        drop(udp_assoc);

        // 3. Test `type: dialer` (`enable-hidden: false`, `switch-behavior: trans-conn`) hop switch!
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_echo_port = udp_echo.local_addr()?.port();
        let _echo_task = tokio::spawn(async move {
            let mut b = [0u8; 256];
            while let Ok((n, p)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], p).await;
            }
        });

        // Route via `dialer-route` (`exit-via-dialer` with `dialer-proxy: transit-dialers`).
        // Note: `127.0.0.1` doesn't match `DOMAIN-KEYWORD,dialer`, so select `exit-via-dialer` via
        // switching `GLOBAL` / routing `127.0.0.1` or opening flow after adding a rule / using `dialer-route`.
        Control::create_route_rule(
            &*engine,
            json!({"rule": format!("DST-PORT,{udp_echo_port},dialer-route")}),
        )
        .unwrap();

        let mut dialer_udp = Handler::associate(&*engine, test_flow("127.0.0.1", udp_echo_port))
            .await?
            .unwrap();
        dialer_udp.send(b"via-hop-1".to_vec()).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), dialer_udp.recv()).await??,
            b"via-hop-1"
        );
        assert!(
            !Control::connections(&*eng_hop1)["connections"]
                .as_array()
                .unwrap()
                .is_empty(),
            "initial dialer hop-1 should carry the tunnel"
        );
        assert!(
            Control::connections(&*eng_hop2)["connections"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        // Switch `transit-dialers` from `hop-1` to `hop-2`!
        Control::select(&*engine, "transit-dialers", "hop-2").unwrap();

        dialer_udp.send(b"via-hop-2".to_vec()).await?;
        assert_eq!(
            timeout(Duration::from_secs(2), dialer_udp.recv()).await??,
            b"via-hop-2"
        );
        assert!(
            !Control::connections(&*eng_hop2)["connections"]
                .as_array()
                .unwrap()
                .is_empty(),
            "switched dialer hop-2 must carry the reconnected UDP tunnel"
        );

        Ok(())
    }
}

