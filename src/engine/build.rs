use super::dns_route::DnsRoute;
use super::{AtomicRouting, Bindings, Engine, Levels, Routing, UserIdentity};
use crate::{accounting::Account, platform::Platform, stats::Stats};
use anyhow::{Context as _, Result, ensure};
use calibox_config::{Config, FindMode, Level, LoadMode, Role};
use calibox_dns::Resolver;
use calibox_group::Groups;
use calibox_route::Router;
use calibox_transport::{Handler, Path};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

impl Engine {
    pub fn build(
        cfg: &Config,
        platform: Arc<dyn Platform>,
        check: bool,
        previous: Option<&Self>,
    ) -> Result<Self> {
        crate::stat_history::mark_started();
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
            selectors.push(calibox_group::Group::select("GLOBAL", proxies));
        }
        let mut groups = Groups::new(cfg.outbounds.iter().map(|n| n.name.clone()), selectors)?;
        let disabled_nodes: HashSet<String> = cfg
            .outbounds
            .iter()
            .filter(|n| n.disabled_reason().is_some())
            .map(|n| n.name.clone())
            .collect();
        groups.set_disabled_nodes(&disabled_nodes);
        let hc_wake = Arc::new(tokio::sync::Notify::new());
        {
            let wake = Arc::clone(&hc_wake);
            groups.set_wake_hook(Arc::new(move || wake.notify_one()));
        }
        let data_dir = cfg.config.data_dir.as_deref().context("missing data-dir")?;
        let perf = cfg.perf.resolve();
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
        if let Some(prev) = previous.filter(|_| !check) {
            groups.inherit_runtime_state(&prev.groups, &disabled_nodes);
        }
        let route_store = if check {
            None
        } else if !cfg.config.persist.route {
            // Not saved, but a reload keeps the rules.
            match previous
                .and_then(|prev| prev.route_store.as_ref())
                .filter(|store| store.is_in_memory())
            {
                Some(store) => Some(Arc::clone(store)),
                None => Some(Arc::new(calibox_route::RouteStore::open_in_memory()?)),
            }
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
            huge_pages: perf.linux.huge_pages,
            route_cache_min: perf.route_cache_min,
            route_cache_max: perf.route_cache_max,
            route_cache_ttl: Duration::from_secs(perf.route_cache_ttl_secs),
            dynamic_scaling: perf.dynamic_scaling,
            load_asndata: load_time(perf.route.load_asndata),
            load_geoip: load_time(perf.route.load_geoip),
            load_geosite: load_time(perf.route.load_geosite),
            geoip_low_mem: perf.geoip_load_mode == LoadMode::LowMem,
            geosite_low_mem: perf.geosite_load_mode == LoadMode::LowMem,
        };
        let mut levels: Levels = (cfg.outbounds.iter())
            .filter(|node| node.role() != Role::Reject)
            .map(|node| (node.name.clone(), node.level()))
            .collect();
        levels.entry("DIRECT".into()).or_insert(Level::L3);
        let levels = Arc::new(levels);
        let (router, inactive_route_rules) = build_route_table(
            &cfg.route,
            &dynamic_route_rules,
            data_dir,
            route_perf,
            &groups,
            &levels,
        )?;
        for setting in ["load-asndata", "load-geoip", "load-geosite"] {
            let rules = router
                .ignored()
                .iter()
                .filter(|ignored| ignored.setting == setting)
                .count();
            if rules > 0 {
                tracing::warn!(
                    rules,
                    "rules are left out because perf.route.{setting} is off"
                );
            }
        }
        // Unchanged settings keep the learned bandwidth and the filled buckets.
        let qos = cfg.qos.enable.then(|| {
            previous
                .and_then(|prev| prev.qos.as_ref())
                .filter(|qos| !check && *qos.config() == cfg.qos)
                .cloned()
                .unwrap_or_else(|| {
                    let qos = calibox_qos::Qos::new(cfg.qos);
                    qos.set_sharing(router.has_qos_weight());
                    Arc::new(qos)
                })
        });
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
        let mut dns = Resolver::new_with_perf(
            settings,
            &system_hosts,
            previous_pool,
            dns_perf,
            &super::dns_rules(data_dir, route_perf),
        )?;
        if let Some(previous) = previous.filter(|_| !check) {
            dns.keep_mapping(&previous.dns);
        }
        if cfg.proxy.tun.is_some() && dns.hijacks_to_system() {
            tracing::warn!(
                "dns-hijack is enabled while using unmarked system DNS (getaddrinfo); configure explicit IP/DoH/DoT/DoQ upstreams in dns.ns to avoid DNS recursion under TUN"
            );
        }
        let server_dns = dns.clone();
        let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
            let dns = server_dns.clone();
            Box::pin(async move {
                dns.proxy_server_addresses(&host, port)
                    .await
                    .map_err(std::io::Error::other)
            })
        });
        // As with QoS, old connections go on sharing an unchanged limit.
        let limits = (cfg.outbounds.iter())
            .filter_map(|node| {
                let config = node.rate_limit?;
                let limit = previous
                    .and_then(|prev| prev.dialers.limit(&node.name))
                    .filter(|limit| !check && *limit.config() == config)
                    .cloned()
                    .or_else(|| calibox_qos::OutboundLimit::new(config).map(Arc::new))?;
                Some((node.name.clone(), limit))
            })
            .collect();
        let dialers =
            crate::dialer::Dialers::new(cfg, &groups, Some(resolver), select_store, limits)?;
        let direct_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Direct::new(
            "DIRECT",
            calibox_outbound::DirectOptions::default(),
            dns.direct_upstream(),
        ));
        let reject_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Reject);
        let mut direct_nodes = HashSet::from(["DIRECT".to_owned()]);
        let mut direct_udp_transform_nodes = HashSet::new();
        let mut quic_nodes = HashSet::new();
        let mut packet_paths = HashMap::from([("DIRECT".to_owned(), Path::Kernel)]);
        let mut direct_binds = HashMap::from([(
            "DIRECT".to_owned(),
            calibox_transport::net::BindOptions::default(),
        )]);
        let mut reject_nodes = HashSet::from(["REJECT".to_owned()]);
        let mut nodes: HashMap<String, Arc<dyn Handler>> = HashMap::new();
        nodes.insert("DIRECT".into(), direct_handler.clone());
        nodes.insert("REJECT".into(), reject_handler.clone());
        let mut public_nodes = json!({
            "DIRECT": {"name":"DIRECT", "type":"Direct", "udp":true, "layer":"l3", "history":[]},
            "REJECT": {"name":"REJECT", "type":"Reject", "history":[]}
        });
        for node in &cfg.outbounds {
            let label = node.protocol().map_or(node.kind.as_str(), |p| p.label);
            let is_plain = node.kind == "direct"
                && node.option("tcp-congestion").is_none()
                && calibox_outbound::node_bind_options(node) == Default::default();
            let limit = dialers.limit(&node.name);
            let path = match node.kind.as_str() {
                _ if limit.is_some() => Path::Handler,
                _ if is_plain => Path::Kernel,
                "wireguard" | "lfp" => Path::Tunnel,
                _ => Path::Handler,
            };
            packet_paths.insert(node.name.clone(), path);
            match node.role() {
                Role::Direct => {
                    let upstream = dns.direct_upstream();
                    let mut handler = calibox_outbound::build_direct(node, upstream, Some(&dns))?;
                    if let Some(limit) = limit {
                        handler = limit.outbound(handler);
                    }
                    nodes.insert(node.name.clone(), handler);
                    direct_nodes.insert(node.name.clone());
                    reject_nodes.remove(&node.name);
                    direct_binds
                        .insert(node.name.clone(), calibox_outbound::node_bind_options(node));
                    direct_udp_transform_nodes.remove(&node.name);
                    if node.kind == "direct-lab" {
                        let options: calibox_outbound::DirectLabOptions = node.decode()?;
                        if options.prefer_quic.enable {
                            quic_nodes.insert(node.name.clone());
                        }
                        if options.has_udp_transforms() {
                            direct_udp_transform_nodes.insert(node.name.clone());
                        }
                    }
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": label,
                        "udp": true,
                        "layer": node.level().name(),
                        "history": []
                    });
                }
                Role::Reject => {
                    reject_nodes.insert(node.name.clone());
                    direct_nodes.remove(&node.name);
                    direct_udp_transform_nodes.remove(&node.name);
                    direct_binds.remove(&node.name);
                    nodes.insert(node.name.clone(), reject_handler.clone());
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": "Reject",
                        "history": []
                    });
                }
                Role::Proxy => {
                    direct_nodes.remove(&node.name);
                    direct_udp_transform_nodes.remove(&node.name);
                    direct_binds.remove(&node.name);
                    reject_nodes.remove(&node.name);
                    let outbound = dialers.handler(&node.name);
                    nodes.insert(node.name.clone(), outbound);
                    let mut entry = json!({
                        "name": node.name,
                        "type": label,
                        "udp": node.udp_enabled(),
                        "layer": node.level().name(),
                        "history": []
                    });
                    if let Some(transport) = node.transport_name() {
                        entry["transport"] = json!(transport);
                    }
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
        let mut public_config = json!({
            "mode-list": ["rule", "global", "direct"],
            "log-level": "info",
            "perf": perf,
            "qos": cfg.qos,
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
                "base-ns": cfg.dns.base_ns,
                "proxy-ns": cfg.dns.proxy_ns,
                "update-ns": cfg.dns.update_ns,
                "lab": cfg.dns.lab,
            },
            "on-unprivileged": cfg.config.on_unprivileged.resolve(),
            "tun": {"enable": cfg.proxy.tun.is_some()}
        });
        if let Some(allow_lan) = cfg.allow_lan() {
            public_config["allow-lan"] = json!(allow_lan);
        }
        if let Some(tun) = &cfg.proxy.tun {
            public_config["tun"] = json!(tun.options);
            public_config["tun"]["enable"] = json!(true);
        }
        let mut unauth_ports = HashSet::new();
        for listener in cfg.inbounds.iter().filter(|inbound| !inbound.extra) {
            let Some(key) = listener.node.protocol().and_then(|p| p.port_key) else {
                continue;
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
        let outbound_users: HashMap<_, _> = (cfg.outbounds.iter())
            .filter_map(|node| {
                let name = node.accounts.first()?.as_deref()?;
                Some((node.name.clone(), accounts[name].clone()))
            })
            .collect();
        let inbound_users: HashMap<_, _> = cfg
            .inbounds
            .iter()
            .filter_map(|i| {
                let node = &i.node;
                let inline_users = node
                    .protocol()
                    .is_some_and(|p| p.local_proxy)
                    .then(|| node.option("users").and_then(Value::as_array))
                    .flatten();
                let len = node.accounts.len().max(inline_users.map_or(0, Vec::len));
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
                previous.and_then(|prev| prev.mitm.as_deref()),
            )?))
        } else {
            None
        };
        let effective_persist_runtime = if check {
            cfg.config.persist.runtime_config
        } else {
            crate::state::RuntimeConfigStore::effective_persist_enabled(
                Some(data_dir),
                cfg.config.persist.runtime_config,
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
        let mut resolved_stats = cfg
            .stats
            .resolve(cfg.api.enable, has_any_users, cfg.perf.route);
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
        if let Some(h) = saved_runtime.stats_history {
            resolved_stats.history = h;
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
                    let stored = previous
                        .and_then(|prev| prev.stats.stored())
                        .unwrap_or_else(|| Arc::new(snap));
                    stats.set_stored(Some(stored));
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
        let history = if !check && cfg.config.persist.test_history {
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
        if !router.protocols().is_empty() && !router.has_lua() {
            if !initial_sniffing {
                tracing::warn!("PROTOCOL rules match nothing while the sniffer is disabled");
            } else if perf.route.find_protocol == FindMode::Off {
                tracing::warn!(
                    "PROTOCOL rules match nothing while perf.route.find-protocol is off"
                );
            }
        }
        let process = saved_runtime
            .find_process
            .unwrap_or(perf.route.find_process);
        if resolved_stats.apps
            && (process == FindMode::Off || perf.route.find_socket == FindMode::Off)
        {
            tracing::warn!(
                "stats.apps looks up the process of every connection, although find-process or find-socket is off"
            );
        }
        let initial_stats_active =
            resolved_stats.connections || resolved_stats.apps || resolved_stats.users;
        let initial_mitm_active = mitm.as_ref().is_some_and(|m| m.is_active());
        let pipeline = Arc::new(crate::pipeline::CompiledPipeline::new(
            crate::pipeline::PipelineFlags {
                sniffing: initial_sniffing,
                mitm_active: initial_mitm_active,
                stats_active: initial_stats_active,
                tcp_splice: perf.linux.tcp_splice,
            },
        ));
        let routing = Arc::new(AtomicRouting::new(Routing {
            mode: saved_runtime.mode.unwrap_or(cfg.config.mode),
            mode_switch_behavior: saved_runtime
                .mode_switch_behavior
                .unwrap_or(cfg.config.mode_switch_behavior),
            log_level: saved_runtime.log_level.unwrap_or(cfg.config.log_level),
            process,
            sniffing: initial_sniffing,
            unified_delay: saved_runtime
                .unified_delay
                .unwrap_or(cfg.config.unified_delay),
        }));
        let router = Arc::new(parking_lot::RwLock::new(Arc::new(router)));
        let groups = Arc::new(groups);
        let nodes = Arc::new(nodes);
        let direct_binds = Arc::new(direct_binds);
        let reject_nodes = Arc::new(reject_nodes);
        let dns_route = Arc::new(DnsRoute {
            own: parking_lot::RwLock::new(DnsRoute::compile(
                &cfg.dns.dns_route,
                data_dir,
                route_perf,
                &groups,
            )?),
            rules: cfg.dns.dns_route.clone(),
            router: router.clone(),
            groups: groups.clone(),
            nodes: nodes.clone(),
            direct_binds: direct_binds.clone(),
            reject_nodes: reject_nodes.clone(),
            quic_nodes,
            mitm: mitm.clone(),
            routing: routing.clone(),
        });
        // The nodes hold the resolver, so it must not keep them alive.
        let weak = Arc::downgrade(&dns_route);
        dns.set_route(Box::new(move |domain, origin| {
            weak.upgrade()
                .ok_or(calibox_dns::Retired)?
                .route(domain, origin)
        }));
        if !dns_route.quic_nodes.is_empty() {
            let weak = Arc::downgrade(&dns_route);
            dns.set_prefer_quic(Box::new(move |domain| weak.upgrade()?.prefer_quic(domain)));
        }
        for name in cfg
            .dns
            .ns
            .iter()
            .filter_map(|raw| calibox_dns::outbound_server(raw))
        {
            anyhow::ensure!(
                cfg.outbounds
                    .iter()
                    .any(|node| node.name == name && node.kind == "tailscale"),
                "dns.ns: ts://{name} is not the name of a Tailscale outbound"
            );
        }
        let weak = Arc::downgrade(&dns_route);
        dns.set_outbounds(Box::new(move |name| {
            let route = weak.upgrade().ok_or(calibox_dns::Retired)?;
            route.nodes.get(name).cloned().context("unknown outbound")
        }));
        let mode_cancel = Arc::new(parking_lot::RwLock::new(stats.retired.child_token()));
        let engine = Self {
            runtime: None,
            udp_endpoints: crate::fullcone::Mappings::with_tuning(
                perf.udp_channel_capacity,
                perf.fullcone_max_bindings,
                Duration::from_secs(perf.udp_session_idle_secs),
            ),
            accounts,
            bindings,
            inbound_users: Arc::new(inbound_users),
            outbound_users: Arc::new(outbound_users),
            tproxy_inbounds: Arc::new(
                cfg.inbounds
                    .iter()
                    .filter(|inbound| inbound.node.kind == "tproxy")
                    .map(|inbound| inbound.node.name.clone())
                    .collect(),
            ),
            platform,
            dns,
            dns_enabled: cfg.dns.enable,
            tun_dns_ips,
            router,
            dns_route,
            inactive_route_rules: parking_lot::Mutex::new(inactive_route_rules),
            route_rules: cfg.route.clone(),
            route_perf,
            route_store,
            data_dir: data_dir.to_path_buf(),
            perf,
            relay_buffer_size: perf.relay_buffer_bytes,
            splice_pipe_size: perf.linux.splice_pipe_bytes,
            groups,
            nodes,
            direct_nodes: Arc::new(direct_nodes),
            packet_paths: Arc::new(packet_paths),
            direct_udp_transform_nodes: Arc::new(direct_udp_transform_nodes),
            direct_binds,
            reject_nodes,
            levels,
            qos,
            stats,
            public_config,
            has_active_tun: cfg.proxy.tun.is_some(),
            tun_enable_override: std::sync::atomic::AtomicU8::new(0),
            public_nodes,
            dialers,
            switches: crate::switch::SwitchRegistry::new(),
            runtime_config_store: parking_lot::Mutex::new(runtime_config_store),
            persist_runtime_enabled: std::sync::atomic::AtomicBool::new(effective_persist_runtime),
            yaml_persist_runtime_default: cfg.config.persist.runtime_config,
            session_overrides: parking_lot::Mutex::new(crate::state::SavedRuntimeConfig {
                persist_enabled: None,
                ..saved_runtime.clone()
            }),
            stat_store: parking_lot::Mutex::new(initial_stat_store),
            stat_loaded: std::sync::atomic::AtomicBool::new(initial_stat_loaded),
            stats_record: cfg.stats.record(),
            runtime_history: parking_lot::Mutex::new(
                previous.and_then(|prev| prev.runtime_history.lock().clone()),
            ),
            config_persist_lock: parking_lot::Mutex::new(()),
            history,
            probes: tokio::sync::Semaphore::new(perf.probe_concurrency.max(1)),
            hc_wake,
            routing,
            mode_cancel,
            kernel_cancel: Default::default(),
            pipeline,
            sniffer,
            capture: mitm
                .clone()
                .map(|mitm| Arc::new(crate::capture::Capture::new(mitm))),
            mitm,
            disabled_nodes,
            capabilities: calibox_transport::privilege::Capabilities::all(),
            warnings: Vec::new(),
        };
        if engine.perf.linux.allocator_trim {
            crate::mem::trim_heap();
        }
        Ok(engine)
    }
}

fn load_time(mode: FindMode) -> calibox_route::LoadTime {
    match mode {
        FindMode::Always => calibox_route::LoadTime::Always,
        FindMode::OnDemand => calibox_route::LoadTime::OnDemand,
        FindMode::Off => calibox_route::LoadTime::Off,
    }
}

/// Finds rules that can never work. The nodes of a group can change, so those are only checked
/// when the group is used.
pub(super) fn check_levels(router: &Router, levels: &Levels) -> Result<()> {
    for (network, rule) in router.network_targets() {
        if let Some(level) = levels.get(&rule.target) {
            ensure!(
                *level >= Level::needed(network),
                "a rule sends {network} to {}, which only carries {level:?}",
                rule.target
            );
        }
    }
    Ok(())
}

/// Compile the static rules merged with the stored dynamic rules.
///
/// Dynamic rules live in `route.db` and outlive the YAML they were validated against, so a
/// stale one (renamed target, removed RULE-SET or geo file, removed slot) is left out with a
/// warning instead of failing the build. Errors in the static rules still fail.
pub(super) fn build_route_table(
    static_rules: &[String],
    dynamic: &[calibox_route::DynamicRouteRule],
    data_dir: &std::path::Path,
    perf: calibox_route::RoutePerf,
    groups: &Groups,
    levels: &Levels,
) -> Result<(Router, Vec<calibox_route::InactiveRouteRule>)> {
    let compile = |rules: &[String]| -> Result<Router> {
        let router = Router::new_with_perf(rules, data_dir, perf)?;
        for target in router.targets() {
            groups.resolve(&target)?;
        }
        check_levels(&router, levels)?;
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
        Ok(router) => {
            add_ignored(&router, dynamic, &mut inactive);
            return Ok((router, inactive));
        }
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
    add_ignored(&router, &usable, &mut inactive);
    Ok((router, inactive))
}

/// Lists the dynamic rules that the router left out because their data is not loaded.
fn add_ignored(
    router: &Router,
    dynamic: &[calibox_route::DynamicRouteRule],
    inactive: &mut Vec<calibox_route::InactiveRouteRule>,
) {
    for rule in dynamic.iter().filter(|rule| rule.enabled) {
        let ignored = router
            .ignored()
            .iter()
            .find(|ignored| ignored.rule == rule.rule.trim());
        if let Some(ignored) = ignored
            && !inactive.iter().any(|item| item.id == rule.id)
        {
            inactive.push(calibox_route::InactiveRouteRule {
                id: rule.id,
                reason: format!("perf.route.{} is off", ignored.setting),
            });
        }
    }
}
