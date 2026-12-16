use crate::accounting::Account;
use crate::stats::Decision;
use crate::{platform::Platform, stats::Stats};
use anyhow::{Context as _, Result, ensure};
use calibox_config::{Config, Mode, ProcessMode};
use calibox_dns::Resolver;
use calibox_group::Groups;
use calibox_route::{Context, OwnerLookup, Router};
use calibox_transport::{Flow, Handler, Stream};
use calibox_webapi::{Control, ControlError};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

type Bindings = HashMap<String, Vec<Option<Arc<Account>>>>;

#[derive(Clone, Copy)]
struct Routing {
    mode: Mode,
    process: ProcessMode,
    sniffing: bool,
}

pub(crate) struct PreSniff {
    pub(crate) original: Option<std::net::SocketAddr>,
    pub(crate) restored_host: String,
    pub(crate) is_fake_ip: bool,
}

#[derive(Clone)]
pub(crate) struct Dispatcher {
    platform: Arc<dyn Platform>,
    dns: Resolver,
    router: Arc<Router>,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    reject_nodes: Arc<HashSet<String>>,
    stats: Arc<Stats>,
    routing: Arc<parking_lot::RwLock<Routing>>,
    pub(crate) sniffer: Arc<calibox_sniffer::Sniffer>,
}

pub struct Engine {
    pub runtime: Option<Arc<crate::Runtime>>,
    accounts: HashMap<String, Arc<Account>>,
    bindings: Bindings,
    udp_endpoints: crate::fullcone::Mappings,
    platform: Arc<dyn Platform>,
    pub dns: Resolver,
    router: Arc<Router>,
    groups: Arc<Groups>,
    nodes: Arc<HashMap<String, Arc<dyn Handler>>>,
    direct_nodes: Arc<HashSet<String>>,
    reject_nodes: Arc<HashSet<String>>,
    pub stats: Arc<Stats>,
    public_config: Value,
    public_nodes: Value,
    dialers: Arc<crate::dialer::Dialers>,
    runtime_config_store: Option<Arc<crate::state::RuntimeConfigStore>>,
    history: crate::delay::History,
    probes: tokio::sync::Semaphore,
    routing: Arc<parking_lot::RwLock<Routing>>,
    sniffer: Arc<calibox_sniffer::Sniffer>,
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
                proxies,
            });
        }
        let mut groups = Groups::new(cfg.outbounds.iter().map(|n| n.name.clone()), selectors)?;
        let data_dir = cfg.config.data_dir.as_deref().context("missing data-dir")?;
        let select_store = if check {
            None
        } else {
            let store = Arc::new(crate::state::SelectStore::open(data_dir)?);
            groups.restore(store.load_group_selections()?);
            Some(store)
        };
        let router = Router::new(&cfg.route, data_dir)?;
        for target in router.targets() {
            groups.resolve(&target)?;
        }
        let mut settings = cfg.dns.clone();
        if check {
            settings.cache.database = None;
        }
        let system_hosts = if settings.enable && settings.hosts.enable && settings.hosts.use_system
        {
            platform.system_hosts()?
        } else {
            String::new()
        };
        let dns = Resolver::new(settings, &system_hosts)?;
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
        let direct_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Direct(dns.clone()));
        let reject_handler: Arc<dyn Handler> = Arc::new(calibox_outbound::Reject);
        let mut direct_nodes = HashSet::from(["DIRECT".to_owned()]);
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
                    direct_nodes.insert(node.name.clone());
                    reject_nodes.remove(&node.name);
                    nodes.insert(node.name.clone(), direct_handler.clone());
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
                    nodes.insert(node.name.clone(), reject_handler.clone());
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": "Reject",
                        "history": []
                    });
                }
                other => {
                    direct_nodes.remove(&node.name);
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
                    public_nodes[&node.name] = json!({
                        "name": node.name,
                        "type": kind,
                        "udp": node.udp_enabled(),
                        "history": []
                    });
                }
            }
        }
        let mut public_config = json!({
            "mode-list": ["rule", "global", "direct"],
            "dns": {
                "ipv6": cfg.dns.ipv6,
                "cache": cfg.dns.cache,
                "hosts": cfg.dns.hosts,
                "enable": cfg.dns.enable,
                "mode": cfg.dns.mode,
                "prefer": cfg.dns.prefer,
                "fake-ip": cfg.dns.fake_ip,
                "dns-hijack": cfg.dns.dns_hijack,
                "nameserver": cfg.dns.nameserver,
                "default-nameserver": cfg.dns.default_nameserver,
                "proxy-server-nameserver": cfg.dns.proxy_server_nameserver,
            },
            "tun": {"enable": cfg.proxy.tun.is_some()}
        });
        if let Some(tun) = &cfg.proxy.tun {
            public_config["tun"] = json!(tun.options);
            public_config["tun"]["enable"] = json!(true);
        }
        for listener in &cfg.inbounds {
            match listener.node.kind.as_str() {
                "mixed" => public_config["mixed-port"] = json!(listener.listen.port()),
                "tproxy" => public_config["tproxy-port"] = json!(listener.listen.port()),
                "http" => public_config["port"] = json!(listener.listen.port()),
                "socks5" => public_config["socks-port"] = json!(listener.listen.port()),
                _ => {}
            }
        }
        let accounts: HashMap<_, _> = cfg
            .users
            .iter()
            .map(|user| {
                let account = previous
                    .and_then(|engine| engine.accounts.get(&user.name))
                    .filter(|account| account.matches(user))
                    .cloned()
                    .unwrap_or_else(|| {
                        Arc::new(Account::new(
                            user.name.clone(),
                            user.id.clone(),
                            user.traffic_limit,
                        ))
                    });
                (user.name.clone(), account)
            })
            .collect();
        let bindings = cfg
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
        let sniffer = Arc::new(calibox_sniffer::Sniffer::new(cfg.sniffer.clone())?);
        let (runtime_config_store, saved_runtime) = if !check && cfg.config.persist_runtime_config {
            let store = Arc::new(crate::state::RuntimeConfigStore::open(data_dir)?);
            let saved = store.load()?;
            (Some(store), saved)
        } else {
            (None, crate::state::SavedRuntimeConfig::default())
        };
        let history = if !check && cfg.config.save_test_history {
            let store = Arc::new(crate::state::HistoryStore::open(data_dir)?);
            crate::delay::History::with_store(store)?
        } else {
            crate::delay::History::new()
        };
        Ok(Self {
            runtime: None,
            udp_endpoints: Default::default(),
            accounts,
            bindings,
            platform,
            dns,
            router: Arc::new(router),
            groups: Arc::new(groups),
            nodes: Arc::new(nodes),
            direct_nodes: Arc::new(direct_nodes),
            reject_nodes: Arc::new(reject_nodes),
            stats: Arc::default(),
            public_config,
            public_nodes,
            dialers,
            runtime_config_store,
            history,
            probes: tokio::sync::Semaphore::new(16),
            routing: Arc::new(parking_lot::RwLock::new(Routing {
                mode: saved_runtime.mode.unwrap_or(cfg.config.mode),
                process: saved_runtime.find_process_mode.unwrap_or_else(|| {
                    cfg.config
                        .find_process_mode
                        .unwrap_or(if cfg.api.listen.is_some() {
                            ProcessMode::Always
                        } else {
                            ProcessMode::Strict
                        })
                }),
                sniffing: saved_runtime
                    .sniffing
                    .unwrap_or_else(|| sniffer.enabled_by_default()),
            })),
            sniffer,
        })
    }
    fn selection_guard(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ControlError> {
        let runtime = self.runtime.as_ref().ok_or(ControlError::Internal)?;
        let guard = runtime.operation.blocking_lock();
        if !std::ptr::eq(runtime.current.read().as_ptr(), self) {
            return Err(ControlError::Invalid);
        }
        Ok(guard)
    }
    async fn measure(&self, name: &str, query: &calibox_webapi::Delay) -> u16 {
        let probe = async {
            let node = self.groups.resolve(name)?;
            let handler = self.nodes.get(&node).context("unavailable node")?;
            let _slot = self.probes.acquire().await?;
            crate::delay::probe(
                handler.as_ref(),
                &query.url,
                query.timeout.unwrap_or(5000),
                query.expected.as_deref(),
            )
            .await
        };
        let delay = probe.await.unwrap_or(0);
        self.history.record(name, delay);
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
    fn dispatcher(&self) -> Dispatcher {
        Dispatcher {
            platform: self.platform.clone(),
            dns: self.dns.clone(),
            router: self.router.clone(),
            groups: self.groups.clone(),
            nodes: self.nodes.clone(),
            direct_nodes: self.direct_nodes.clone(),
            reject_nodes: self.reject_nodes.clone(),
            stats: self.stats.clone(),
            routing: self.routing.clone(),
            sniffer: self.sniffer.clone(),
        }
    }

    pub(crate) async fn associate_udp(
        &self,
        flow: Flow,
        mappings: Option<&crate::fullcone::PacketHandler>,
    ) -> Result<Option<calibox_transport::udp::Association>> {
        let account = self.account(&flow)?.cloned();
        if self.dns.intercepts(flow.port) {
            return Ok(None);
        }
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        if self.routing.read().sniffing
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

impl Dispatcher {
    pub(crate) async fn prepare(&self, flow: &Flow) -> Result<PreSniff> {
        ensure!(flow.port != 0 && !flow.host.is_empty(), "invalid target");
        let host = flow.host.clone();
        let source = flow.source;
        let port = flow.port;
        let original = host
            .parse()
            .ok()
            .map(|ip| std::net::SocketAddr::new(ip, port));
        let Some(pool) = self.dns.pool.clone() else {
            return Ok(PreSniff {
                original,
                restored_host: host,
                is_fake_ip: false,
            });
        };
        tokio::task::spawn_blocking(move || -> Result<PreSniff> {
            let restored = pool
                .restore(&host)
                .inspect_err(|e| tracing::warn!(%source, %e, "Fake-IP rejected"))?;
            let is_fake_ip = original.is_some() && restored != host;
            Ok(PreSniff {
                original,
                restored_host: restored,
                is_fake_ip,
            })
        })
        .await?
    }

    async fn dispatch(
        &self,
        flow: &mut Flow,
        pre: PreSniff,
        network: &'static str,
        sniffed: Option<calibox_sniffer::SniffResult>,
    ) -> Result<Decision> {
        let source = flow.source;
        let routing = *self.routing.read();
        let lookup = match (routing.process, routing.mode) {
            (ProcessMode::Always, _) => OwnerLookup::Process,
            (_, Mode::Rule) => self.router.owner_lookup(),
            _ => OwnerLookup::None,
        };
        let platform = (lookup != OwnerLookup::None).then(|| self.platform.clone());
        let router = self.router.clone();
        let inbound = flow.inbound.clone();
        let port = flow.port;

        let sniff_host = sniffed.as_ref().map(|s| s.domain.clone());
        let sniff_proto = sniffed.as_ref().map(|s| s.protocol.as_str());
        let override_dest = sniffed.as_ref().is_some_and(|s| s.override_destination);
        let route_host = sniff_host
            .clone()
            .unwrap_or_else(|| pre.restored_host.clone());
        let dial_host = if override_dest {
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

        let (target, rule, process, path, uid) =
            tokio::task::spawn_blocking(move || -> Result<_> {
                let mut owner = platform.and_then(|os| {
                    os.owner(source, original, network, lookup == OwnerLookup::Process)
                });
                let ctx = Context {
                    ip: route_ip,
                    host: route_host,
                    source,
                    port,
                    inbound,
                    network: network.into(),
                    process: owner.as_mut().and_then(|o| o.path.take()),
                };
                let uid = owner.as_ref().map(|o| o.uid);
                let process = owner.and_then(|o| o.name);
                let (target, rule) = match routing.mode {
                    Mode::Rule => {
                        let (target, info) = router
                            .matched(&ctx, process.as_deref(), uid)?
                            .context("no route matched")?;
                        (target, Some(info))
                    }
                    Mode::Global => ("GLOBAL".into(), None),
                    Mode::Direct => ("DIRECT".into(), None),
                };
                Ok((target, rule, process, ctx.process, uid))
            })
            .await??;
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
        })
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
        let stream = timeout(
            Duration::from_secs(15),
            self.nodes[&decision.chains[0]].connect(flow.clone()),
        )
        .await??;
        let stream = match account {
            Some(a) => a.stream(stream),
            None => stream,
        };
        Ok(self.stats.track_with_token(stream, flow, decision, close))
    }

    pub(crate) async fn establish_udp(
        &self,
        mut flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        mappings: Option<crate::fullcone::PacketHandler>,
        sniffed: Option<calibox_sniffer::SniffResult>,
    ) -> Result<calibox_transport::udp::Association> {
        let decision = self.dispatch(&mut flow, pre, "udp", sniffed).await?;
        let session = if let Some(mappings) = mappings
            && self.direct_nodes.contains(&decision.chains[0])
            && (account.is_none() || mappings.endpoint.is_some())
            && let Ok(ip) = flow.host.parse::<std::net::IpAddr>()
        {
            mappings.direct(&flow, std::net::SocketAddr::new(ip, flow.port))?
        } else {
            timeout(
                Duration::from_secs(15),
                self.nodes[&decision.chains[0]].associate(flow.clone()),
            )
            .await??
            .context("selected outbound does not support UDP")?
        };
        let session = match account {
            Some(a) => a.datagram(session),
            None => session,
        };
        Ok(Box::new(TrackedUdp {
            session,
            meter: self.stats.open(flow, decision, "udp"),
        }))
    }
}
#[async_trait::async_trait]
impl Handler for Engine {
    #[cfg(target_os = "linux")]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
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
        Ok(self.open_tcp(flow).await?.0)
    }
    async fn open_tcp(&self, flow: Flow) -> Result<calibox_transport::TcpSession> {
        let account = self.account(&flow)?.cloned();
        if self.dns.intercepts(flow.port) {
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
        if self.routing.read().sniffing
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
    #[cfg(target_os = "linux")]
    async fn relay_tcp(
        &self,
        mut client: tokio::net::TcpStream,
        mut flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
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
        if account.is_some() || self.dns.intercepts(flow.port) {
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
            close
                .run_until_cancelled(tokio::io::copy_bidirectional(&mut client, &mut upstream))
                .await
                .transpose()?;
            return Ok(());
        }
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
        let (prefix, sniffed) = if self.routing.read().sniffing
            && let Some(plan) = self.sniffer.tcp_plan(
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
            crate::sniff::sniff_tcp_prefix(&mut client, &self.sniffer, &plan).await?
        } else {
            (Vec::new(), None)
        };
        let decision = match dispatcher.dispatch(&mut flow, pre, "tcp", sniffed).await {
            Ok(decision) => decision,
            Err(error) => {
                if !reply_sent && !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        let pending_reply = if reply_sent {
            calibox_transport::TcpReply::default()
        } else {
            reply
        };
        let is_direct = self.direct_nodes.contains(&decision.chains[0]);
        let node = self.nodes[&decision.chains[0]].clone();
        let meter = self
            .stats
            .open_with_token(flow.clone(), decision, "tcp", close.clone());

        // Fast path 1: outbound directly takes ownership of the kernel TcpStream (e.g. dirtls).
        let maybe_client = close
            .run_until_cancelled(node.relay_direct_tcp(
                client,
                flow.clone(),
                &prefix,
                pending_reply,
                Some(&meter),
            ))
            .await;
        let Some(res) = maybe_client else {
            return Ok(());
        };
        let Some(mut client) = res? else {
            return Ok(());
        };

        // Fast path 2: DIRECT outbound — bidirectional Linux splice(2) between raw TcpStreams.
        let mut upstream = match timeout(Duration::from_secs(15), node.connect(flow)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                if !pending_reply.err.is_empty() {
                    let _ = client.write_all(pending_reply.err).await;
                }
                return Err(error);
            }
            Err(error) => {
                if !pending_reply.err.is_empty() {
                    let _ = client.write_all(pending_reply.err).await;
                }
                return Err(error.into());
            }
        };
        if !pending_reply.ok.is_empty() {
            client.write_all(pending_reply.ok).await?;
        }
        if !prefix.is_empty() {
            upstream.write_all(&prefix).await?;
            meter.upload(prefix.len());
        }
        if is_direct
            && let Some(raw_up) = (upstream.as_mut() as &mut dyn std::any::Any)
                .downcast_mut::<tokio::net::TcpStream>()
            && let Ok(up) = calibox_transport::splice::Pipe::new()
            && let Ok(down) = calibox_transport::splice::Pipe::new()
        {
            tracing::debug!("client DIRECT TCP splice");
            close
                .run_until_cancelled(async {
                    tokio::try_join!(
                        up.copy(&client, raw_up, |n| meter.upload(n)),
                        down.copy(raw_up, &client, |n| meter.download(n))
                    )
                })
                .await
                .transpose()?;
            return Ok(());
        }

        // Fallback: user-space copy_bidirectional with stats meter.
        let mut tracked = crate::stats::Stats::wrap_with_meter(upstream, meter);
        close
            .run_until_cancelled(tokio::io::copy_bidirectional(&mut client, &mut tracked))
            .await
            .transpose()?;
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

struct TrackedUdp {
    session: calibox_transport::udp::Association,
    meter: crate::stats::Meter,
}

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for TrackedUdp {
    fn reply_peer(&self) -> Option<std::net::SocketAddr> {
        self.session.reply_peer()
    }
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let len = packet.len();
        tokio::select! {
            biased;
            _ = self.meter.cancelled() => anyhow::bail!("UDP session closed"),
            result = self.session.send(packet) => result?,
        }
        self.meter.upload(len);
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        let packet = tokio::select! {
            biased;
            _ = self.meter.cancelled() => anyhow::bail!("UDP session closed"),
            result = self.session.recv() => result?,
        };
        self.meter.download(packet.len());
        Ok(packet)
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
        let (_, members, selected) = self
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
        self.history.record(name, result[&selected]);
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
        let routing = *self.routing.read();
        let mut config = self.public_config.clone();
        config["mode"] = json!(routing.mode);
        config["find-process-mode"] = json!(routing.process);
        config["sniffing"] = json!(routing.sniffing);
        config
    }
    fn patch_configs(&self, patch: Value) -> Result<(), ControlError> {
        let fields = patch
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or(ControlError::Invalid)?;
        let mut routing = self.routing.write();
        let mut next = *routing;
        let mut saved = crate::state::SavedRuntimeConfig::default();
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
                _ => return Err(ControlError::Invalid),
            }
        }
        if let Some(store) = &self.runtime_config_store {
            store.save(&saved).map_err(|_| ControlError::Internal)?;
        }
        *routing = next;
        Ok(())
    }
    fn proxies(&self) -> Value {
        let mut result = self.public_nodes.clone();
        for (name, all, now) in self.groups.snapshot() {
            result[name] = json!({"name":name,"type":"Selector","all":all,"now":now,"history":[]});
        }
        for (name, proxy) in result.as_object_mut().unwrap() {
            let history = self.history.get(name);
            if let Some(last) = history.as_array().and_then(|list| list.last()) {
                proxy["alive"] = json!(last["delay"] != 0);
            }
            proxy["history"] = history;
        }
        result
    }
    fn rules(&self) -> Value {
        Value::Array(
            self.router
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
    fn dialers(&self, name: Option<&str>) -> Result<Value, ControlError> {
        self.dialers.snapshot(name)
    }
    fn set_dialer(&self, name: &str, choice: Option<&str>) -> Result<(), ControlError> {
        let _guard = self.selection_guard()?;
        self.dialers.change(name, choice)
    }
    fn select(&self, group: &str, name: &str) -> Result<(), ControlError> {
        if !self.groups.has_member(group, name) {
            return Err(ControlError::Invalid);
        }
        let _guard = self.selection_guard()?;
        self.dialers.select(&self.groups, group, name)
    }
    fn flush_fakeip(&self) -> Result<(), ControlError> {
        self.dns
            .pool
            .as_ref()
            .ok_or(ControlError::Unsupported)?
            .flush()
            .map_err(|_| ControlError::Internal)
    }
}
