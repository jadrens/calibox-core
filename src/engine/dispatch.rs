use super::{Dispatcher, PreSniff};
use crate::accounting::Account;
use crate::capture::Capture;
use crate::platform::{Inspect, Platform, SOCKETS_HAVE_IDS};
use crate::stats::{Decision, Relookup, Seen};
use anyhow::{Context as _, Result, ensure};
use calibox_config::{FindMode, Level, Mode};
use calibox_dns::Resolver;
use calibox_mitm::{ConnectionGuard, End};
use calibox_route::{Context, Origin, Owner, OwnerLookup, Router, RuleInfo, Step};
use calibox_sniffer::{Protocol, ProtocolSet, SniffResult, TcpPlan, UdpPlan, server_speaks_first};
use calibox_transport::{Flow, Handler, Host, Path, Stream};
use serde_json::json;
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{sync::oneshot, time::timeout};

/// Reads the first data of the client when a rule asks for the protocol or the domain.
pub(crate) struct Detection<'a> {
    /// Whether the data can show a domain.
    domain: bool,
    read: Pin<Box<dyn Future<Output = Result<Option<SniffResult>>> + Send + 'a>>,
}
pub(crate) type Answer = oneshot::Sender<Option<SniffResult>>;

impl<'a> Detection<'a> {
    /// `domain` is that of the plan. `read` does nothing until it is awaited.
    pub(super) fn new(
        domain: Option<bool>,
        read: impl Future<Output = Result<Option<SniffResult>>> + Send + 'a,
    ) -> Self {
        Self {
            domain: domain.is_some(),
            read: Box::pin(read),
        }
    }
}

/// A detection by someone else, who has the client's data. The receiver gets the place for the
/// answer once the detection is awaited, or an error if it never is.
pub(crate) fn remote_detection(
    domain: Option<bool>,
) -> (Detection<'static>, oneshot::Receiver<Answer>) {
    let (ask, asked) = oneshot::channel();
    let detection = Detection::new(domain, async move {
        let (answer, answered) = oneshot::channel();
        let _ = ask.send(answer);
        answered.await.context("the client is gone")
    });
    (detection, asked)
}

async fn resolve_route_ip(dns: &Resolver, domain: &str, port: u16) -> Option<std::net::IpAddr> {
    timeout(Duration::from_secs(5), dns.direct_addresses(domain, port))
        .await
        .ok()?
        .ok()?
        .first()
        .map(|addr| addr.ip().to_canonical())
}

fn captured_target(flow: &Flow, network: &str) -> String {
    let host = flow.target.host.to_string();
    match network {
        "icmp" => host,
        _ if host.contains(':') => format!("[{host}]:{}", flow.target.port),
        _ => format!("{host}:{}", flow.target.port),
    }
}

/// Finds the owner of the socket of one connection.
struct OwnerSearch {
    platform: Arc<dyn Platform>,
    source: std::net::SocketAddr,
    peer: Option<std::net::SocketAddr>,
    network: &'static str,
    /// What the configuration allows to look up.
    allowed: OwnerLookup,
}

/// The kernel tells these about a socket without a search for the process.
const SOCKET: OwnerLookup = OwnerLookup {
    process: false,
    uid: true,
    gid: false,
    mark: true,
};

impl OwnerSearch {
    /// Returns everything that was found on the way, and what is known now.
    async fn find(&self, wanted: OwnerLookup) -> Result<(OwnerLookup, Owner)> {
        let allowed = self.allowed;
        let inspect = match wanted & allowed {
            wanted if !wanted.any() => return Ok((wanted, Owner::default())),
            OwnerLookup { process: true, .. } => Inspect::Process,
            // Without the process, only eBPF knows it.
            OwnerLookup { gid: true, .. } if allowed.process => Inspect::Gid,
            _ => Inspect::Nothing,
        };
        let (source, peer, network) = (self.source, self.peer, self.network);
        let mut found = self.platform.owner_quick(source, peer, network, inspect);
        if found.is_none() {
            let platform = self.platform.clone();
            found =
                tokio::task::spawn_blocking(move || platform.owner(source, peer, network, inspect))
                    .await?;
        }
        let Some(found) = found else {
            // Another search for the same socket would not find it either.
            return Ok((OwnerLookup::ALL, Owner::default()));
        };
        let known = OwnerLookup {
            process: found.name.is_some() || found.path.is_some(),
            gid: found.gid.is_some(),
            ..SOCKET
        };
        let owner = Owner {
            name: found.name.filter(|_| allowed.process),
            path: found.path.filter(|_| allowed.process),
            uid: Some(found.uid).filter(|_| allowed.uid),
            gid: found.gid.filter(|_| allowed.gid),
            mark: found.mark.filter(|_| allowed.mark),
        };
        Ok((known | wanted, owner))
    }
}

/// The target, its rule, and what was found out about the connection.
struct Routed {
    target: String,
    rule: Arc<RuleInfo>,
    owner: Owner,
    protocol: Option<Protocol>,
    /// What the detection found, if a rule asked for it.
    sniffed: Option<SniffResult>,
    /// The IP resolved on demand when an IP rule evaluated a domain target.
    resolved_ip: Option<std::net::IpAddr>,
}

/// Goes through the rules and looks up what they need on the way. `known` was looked up before.
/// Without a `detection`, no more data is read. `protocol` is whether it can find the protocol.
#[allow(clippy::too_many_arguments)]
async fn route(
    router: &Router,
    dns: &Resolver,
    search: &OwnerSearch,
    ctx: &Context,
    owner: Owner,
    known: OwnerLookup,
    mut detection: Option<Detection<'_>>,
    protocol: bool,
) -> Result<Routed> {
    let mut evaluation = router.evaluate(ctx, owner, known);
    evaluation.can_detect(
        protocol && detection.is_some(),
        detection.as_ref().is_some_and(|detection| detection.domain),
    );
    let mut sniffed = None;
    let mut resolved_ip = None;
    loop {
        match evaluation.step()? {
            Step::Matched(target, rule) => {
                let protocol = evaluation.protocol();
                return Ok(Routed {
                    target,
                    rule,
                    owner: evaluation.into_owner(),
                    protocol,
                    sniffed,
                    resolved_ip,
                });
            }
            Step::Owner(mut need) => {
                if cfg!(target_os = "android") {
                    // Each search asks the system service, which takes longer than the rest.
                    need = need | router.owner_lookup().without(known);
                }
                let (known, owner) = search.find(need).await?;
                evaluation.set_owner(known | need, owner);
            }
            Step::Load(load) => tokio::task::spawn_blocking(move || load.run()).await??,
            Step::Detect => {
                if let Some(detection) = detection.take() {
                    sniffed = detection.read.await?;
                }
                let found = sniffed.as_ref();
                evaluation.set_detected(
                    found.map(|s| s.protocol).filter(|_| protocol),
                    found.and_then(|s| s.domain.clone()),
                );
            }
            Step::Resolve => {
                let ip = match evaluation.domain() {
                    Some(domain) => resolve_route_ip(dns, domain, ctx.port).await,
                    None => None,
                };
                resolved_ip = ip;
                evaluation.set_ip(ip);
            }
            Step::End => anyhow::bail!("no route matched"),
        }
    }
}

impl Dispatcher {
    pub(crate) async fn prepare(&self, flow: &Flow) -> Result<PreSniff> {
        ensure!(
            flow.target.port != 0 && !flow.target.host.is_empty(),
            "invalid target"
        );
        self.prepare_inner(flow).await
    }

    pub(super) async fn prepare_inner(&self, flow: &Flow) -> Result<PreSniff> {
        let host = flow.target.host.clone();
        let source = flow.origin.client.source;
        let original = flow.target.addr();
        let Some(pool) = self.dns.pool.as_ref() else {
            return Ok(PreSniff {
                original,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
                mapped_domain: original.and_then(|addr| self.dns.mapped_domain(addr.ip())),
            });
        };
        let Some(addr) = original else {
            return Ok(PreSniff {
                original: None,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
                mapped_domain: None,
            });
        };
        if !pool.contains(addr.ip()) {
            return Ok(PreSniff {
                original,
                restored_host: host,
                is_fake_ip: false,
                unmapped_fake_ip: false,
                mapped_domain: self.dns.mapped_domain(addr.ip()),
            });
        }
        match pool.restore(&host.text()) {
            Ok(restored) => {
                let restored = Host::from(restored);
                let is_fake_ip = restored != host;
                Ok(PreSniff {
                    original,
                    restored_host: restored,
                    is_fake_ip,
                    unmapped_fake_ip: false,
                    mapped_domain: None,
                })
            }
            Err(e) => {
                tracing::debug!(%source, %e, "unmapped Fake-IP, deferring to sniffer");
                Ok(PreSniff {
                    original,
                    restored_host: host,
                    is_fake_ip: true,
                    unmapped_fake_ip: true,
                    mapped_domain: None,
                })
            }
        }
    }

    /// What the rules and the connection list can need to know about the owner of a socket.
    pub(crate) fn owner_lookup(&self) -> OwnerLookup {
        let routing = self.routing.load();
        let needed = if routing.mode == Mode::Rule {
            self.router.owner_lookup()
        } else {
            OwnerLookup::default()
        };
        self.lookup_wanted(needed)
    }

    /// `needed` as far as it is not switched off, and what is always looked up.
    fn lookup_wanted(&self, needed: OwnerLookup) -> OwnerLookup {
        let (socket, process) = if self.stats.flags().apps {
            // Each connection is counted for its app.
            (FindMode::Always, FindMode::Always)
        } else if self.captures().is_some() {
            // The capture shows where each connection comes from.
            let search = |mode| match mode {
                FindMode::Off => FindMode::Off,
                _ => FindMode::Always,
            };
            (
                search(self.find.find_socket),
                search(self.routing.load().process),
            )
        } else {
            (self.find.find_socket, self.routing.load().process)
        };
        // The search for the process starts with the socket.
        if socket == FindMode::Off {
            return OwnerLookup::default();
        }
        OwnerLookup {
            process: process.wanted(needed.process),
            uid: SOCKETS_HAVE_IDS && socket.wanted(needed.uid),
            gid: SOCKETS_HAVE_IDS && needed.gid,
            mark: SOCKETS_HAVE_IDS && socket.wanted(needed.mark),
        }
    }

    /// When the protocol of a connection to `port` is found out.
    fn find_protocol(&self, network: &str, port: u16) -> FindMode {
        match self.find.find_protocol {
            FindMode::Off => FindMode::Off,
            _ if network == "tcp" && server_speaks_first(port) => {
                self.find.find_server_first_protocol
            }
            mode => mode,
        }
    }

    /// The protocols to look for.
    fn wanted_protocols(&self, mode: FindMode) -> ProtocolSet {
        match mode {
            FindMode::Always => ProtocolSet::ALL,
            FindMode::OnDemand if self.routing.load().mode == Mode::Rule => self.router.protocols(),
            _ => ProtocolSet::NONE,
        }
    }

    /// Whether the first data is read before the rules are checked: it has to be if it can show
    /// where to connect to. `domain` is that of the plan.
    fn sniffs_first(mode: FindMode, domain: Option<bool>, pre: &PreSniff) -> bool {
        mode == FindMode::Always || domain.is_some_and(|replaces| replaces || pre.unmapped_fake_ip)
    }

    /// What to look for in the first data, and whether that is before the rules are checked.
    fn tcp_sniffing(&self, flow: &Flow, pre: &PreSniff) -> Option<(TcpPlan, bool)> {
        let ip = pre.original.map(|s| s.ip());
        let (host, port) = (&*pre.known_host(), flow.target.port);
        let plan =
            self.sniffer
                .tcp_plan(flow.origin.client.source, ip, host, port, pre.is_mapped());
        let mode = self.find_protocol("tcp", port);
        let wanted = self.wanted_protocols(mode);
        let plan = self
            .sniffer
            .detect_tcp(plan, flow.origin.client.source, ip, port, wanted)?;
        Some((plan, Self::sniffs_first(mode, plan.domain(), pre)))
    }

    fn udp_sniffing(&self, flow: &Flow, pre: &PreSniff) -> Option<(UdpPlan, bool)> {
        let ip = pre.original.map(|s| s.ip());
        let (host, port) = (&*pre.known_host(), flow.target.port);
        let plan =
            self.sniffer
                .udp_plan(flow.origin.client.source, ip, host, port, pre.is_mapped());
        let mode = self.find_protocol("udp", port);
        let wanted = self.wanted_protocols(mode);
        let plan = self
            .sniffer
            .detect_udp(plan, flow.origin.client.source, ip, wanted)?;
        Some((plan, Self::sniffs_first(mode, plan.domain(), pre)))
    }

    /// What to look for in the first data before the rules are checked.
    pub(crate) fn tcp_plan(&self, flow: &Flow, pre: &PreSniff) -> Option<TcpPlan> {
        self.tcp_sniffing(flow, pre)
            .filter(|(_, first)| *first)
            .map(|(plan, _)| plan)
    }

    pub(crate) fn udp_plan(&self, flow: &Flow, pre: &PreSniff) -> Option<UdpPlan> {
        self.udp_sniffing(flow, pre)
            .filter(|(_, first)| *first)
            .map(|(plan, _)| plan)
    }

    /// What to look for in the first data when a rule asks for the protocol or the domain. Only for
    /// connections without a [`Self::tcp_plan`].
    pub(crate) fn tcp_detection(&self, flow: &Flow, pre: &PreSniff) -> Option<TcpPlan> {
        self.rules_ask()
            .then(|| self.tcp_sniffing(flow, pre))?
            .map(|(plan, _)| plan)
    }

    /// See [`Self::tcp_detection`].
    pub(crate) fn udp_detection(&self, flow: &Flow, pre: &PreSniff) -> Option<UdpPlan> {
        self.rules_ask()
            .then(|| self.udp_sniffing(flow, pre))?
            .map(|(plan, _)| plan)
    }

    fn rules_ask(&self) -> bool {
        self.routing.load().mode == Mode::Rule
    }

    /// The remote address of the client's own socket. A client of a proxy inbound is connected to
    /// the listener, and the kernel gives both ends of a connection to an own address that address.
    pub(super) fn client_peer(
        &self,
        flow: &Flow,
        original: Option<std::net::SocketAddr>,
    ) -> Option<std::net::SocketAddr> {
        match flow.origin.ingress.port {
            // Android asks the system with the destination.
            Some(port)
                if !cfg!(target_os = "android")
                    && !self.tproxy_inbounds.contains(&flow.origin.client.inbound) =>
            {
                let mut peer = flow.origin.client.source;
                peer.set_port(port);
                Some(peer)
            }
            _ => original,
        }
    }

    /// Which way the packets of a flow have to go, see [`Handler::path`].
    pub(super) async fn path(&self, mut flow: Flow, network: &'static str) -> Result<Path> {
        ensure!(!flow.target.host.is_empty(), "invalid target");
        let pre = self.prepare_inner(&flow).await?;
        ensure!(!pre.unmapped_fake_ip, "nothing is known about this Fake-IP");
        let is_fake_ip = pre.is_fake_ip;
        let sniffing = self.routing.load().sniffing;
        let asks = match network {
            "tcp" if sniffing => {
                if self.tcp_plan(&flow, &pre).is_some() {
                    return Ok(Path::Handler);
                }
                self.tcp_detection(&flow, &pre).map(|plan| plan.domain())
            }
            "udp" if sniffing => {
                if self.udp_plan(&flow, &pre).is_some() {
                    return Ok(Path::Handler);
                }
                self.udp_detection(&flow, &pre).map(|plan| plan.domain())
            }
            _ => None,
        };
        // The data only comes once there is a connection. If a rule asks for it, stop here.
        let asked = AtomicBool::new(false);
        let detection = asks.map(|domain| {
            Detection::new(domain, async {
                asked.store(true, Relaxed);
                anyhow::bail!("needs the data of the client")
            })
        });
        let decision = self.decide(&mut flow, pre, network, None, detection, false);
        let decision = match decision.await {
            Err(_) if asked.load(Relaxed) => return Ok(Path::Handler),
            decision => decision?,
        };
        let (leaf, groups) = decision.chains.split_first().context("no outbound")?;
        if groups.iter().any(|group| self.groups.takes_turns(group))
            || self.flow_qos(&decision).is_some()
            || decision.user_name.is_none()
                && (self.outbound_users.get(leaf)).is_some_and(|account| !account.is_unlimited())
        {
            return Ok(Path::Handler);
        }
        Ok(match self.packet_paths.get(leaf) {
            Some(Path::Tunnel) if network != "tcp" => Path::Handler,
            // Only the core and the outbounds know the address behind it.
            Some(Path::Kernel) if is_fake_ip => Path::Handler,
            Some(path) => *path,
            None => Path::Handler,
        })
    }

    pub(super) async fn dispatch(
        &self,
        flow: &mut Flow,
        pre: PreSniff,
        network: &'static str,
        sniffed: Option<SniffResult>,
        detection: Option<Detection<'_>>,
    ) -> Result<Decision> {
        let decision = self.decide(flow, pre, network, sniffed, detection, true);
        let decision = decision.await?;
        let name = &decision.chains[0];
        if self.reject_nodes.contains(name) {
            if network != "icmp" {
                let user = decision.user_name.clone();
                let close = self.stats.retired.child_token();
                let flow = flow.clone();
                drop(
                    self.stats
                        .open_for_flow(flow, decision, network, None, user, close),
                );
            }
            anyhow::bail!("route rejected");
        }
        if let Some(level) = self.levels.get(name)
            && *level < Level::needed(network)
        {
            tracing::info!(inbound=%flow.origin.client.inbound, host=%flow.target.host, "{network} refused: {name} only carries {level:?}");
            anyhow::bail!("{name} only carries {level:?}, not {network}");
        }
        Ok(decision)
    }

    /// `sniffed` is the result if the first data was already read. `detection` reads it when a rule
    /// asks for the protocol or the domain. Without `opens`, this only looks.
    async fn decide(
        &self,
        flow: &mut Flow,
        pre: PreSniff,
        network: &'static str,
        sniffed: Option<SniffResult>,
        detection: Option<Detection<'_>>,
        opens: bool,
    ) -> Result<Decision> {
        let source = flow.origin.client.source;
        let routing = self.routing.load();
        let inbound = flow.origin.client.inbound.clone();
        let user_identity = flow
            .origin
            .client
            .user
            .and_then(|index| self.inbound_users.get(&inbound)?.get(index)?.as_ref())
            .cloned();
        let user_name = user_identity.as_ref().map(|u| u.name.clone());
        let port = flow.target.port;

        let mut sniff_host = sniffed.as_ref().and_then(|s| s.domain.clone());
        let finds_protocol = self.find_protocol(network, port) != FindMode::Off;
        let sniff_proto = sniffed
            .as_ref()
            .filter(|_| finds_protocol)
            .map(|s| s.protocol);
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
            .or_else(|| pre.mapped_domain.clone())
            .unwrap_or_else(|| pre.restored_host.to_string());
        let dial_host = if override_dest || pre.unmapped_fake_ip {
            route_host.as_str().into()
        } else {
            pre.restored_host
        };
        let sniffed_replaces_ip = override_dest
            && pre.original.is_some()
            && !pre.is_fake_ip
            && sniff_host
                .as_deref()
                .is_some_and(|h| h.parse::<std::net::IpAddr>().is_err());
        let mut route_ip = if pre.is_fake_ip || sniffed_replaces_ip {
            None
        } else {
            pre.original.map(|s| s.ip())
        };
        let peer = self.client_peer(flow, pre.original);

        let search = OwnerSearch {
            platform: self.platform.clone(),
            source,
            peer,
            network,
            // Without a port, nothing leads to the socket.
            allowed: if matches!(network, "tcp" | "udp") {
                self.lookup_wanted(OwnerLookup::ALL)
            } else {
                OwnerLookup::default()
            },
        };
        // The rest is looked up when a rule asks for it.
        let (known, owner) = search
            .find(self.lookup_wanted(OwnerLookup::default()))
            .await?;
        let ctx = Context {
            ip: route_ip,
            host: route_host,
            source,
            port,
            inbound,
            user: user_identity.as_ref().map(|u| u.name.to_string()),
            user_id: user_identity.and_then(|u| u.id.map(|id| id.to_string())),
            network: network.into(),
            process: None,
            origin: Origin {
                port: flow.origin.ingress.port,
                interface: flow.origin.ingress.interface.as_deref().map(str::to_owned),
                dscp: flow.origin.ingress.dscp,
                mark: flow.origin.ingress.mark,
                label: flow.origin.ingress.label.as_deref().map(str::to_owned),
                gid: None,
                protocol: sniff_proto,
            },
        };
        let mut routed_resolved_ip = None;
        let (target, rule, owner, protocol) = match routing.mode {
            Mode::Rule => {
                let router = self.router.clone();
                let routed = if router.has_lua() {
                    let dns = self.dns.clone();
                    let runtime = tokio::runtime::Handle::current();
                    let domain = detection.as_ref().and_then(|d| d.domain.then_some(false));
                    let (remote, asked) = remote_detection(domain);
                    let remote = detection.is_some().then_some(remote);
                    let mut routing = Box::pin(async move {
                        route(
                            &router,
                            &dns,
                            &search,
                            &ctx,
                            owner,
                            known,
                            remote,
                            finds_protocol,
                        )
                        .await
                    });
                    // Scripts only run once the protocol is known, so no blocking thread waits for
                    // the client.
                    let routed = match detection {
                        Some(detection) => tokio::select! {
                            routed = &mut routing => Some(routed?),
                            Ok(answer) = asked => {
                                let _ = answer.send(detection.read.await?);
                                None
                            }
                        },
                        None => None,
                    };
                    match routed {
                        Some(routed) => routed,
                        None => {
                            tokio::task::spawn_blocking(move || runtime.block_on(routing)).await??
                        }
                    }
                } else {
                    let dns = &self.dns;
                    route(
                        &router,
                        dns,
                        &search,
                        &ctx,
                        owner,
                        known,
                        detection,
                        finds_protocol,
                    )
                    .await?
                };
                routed_resolved_ip = routed.resolved_ip;
                route_ip = route_ip.or(routed_resolved_ip);
                sniff_host = sniff_host.or(routed.sniffed.and_then(|s| s.domain));
                (
                    routed.target,
                    Some(routed.rule),
                    routed.owner,
                    routed.protocol,
                )
            }
            Mode::Global => ("GLOBAL".into(), None, owner, sniff_proto),
            Mode::Direct => ("DIRECT".into(), None, owner, sniff_proto),
        };
        let protocol = protocol.map(Protocol::as_str);
        let relookup = pre
            .mapped_domain
            .as_ref()
            .filter(|domain| {
                !override_dest
                    && sniff_host
                        .as_deref()
                        .is_none_or(|sniffed| sniffed.eq_ignore_ascii_case(domain))
                    && self.dns.relooks_up(domain)
            })
            .map(|domain| Relookup {
                ip: flow.target.host.to_string(),
                domain: domain.clone(),
            })
            .or_else(|| {
                let ip = routed_resolved_ip.filter(|_| sniffed_replaces_ip)?;
                Some(Relookup {
                    ip: ip.to_string(),
                    domain: dial_host.to_string(),
                })
            });
        flow.target.host = dial_host;
        let flow_key = calibox_group::FlowKey {
            source_ip: Some(source.ip().to_canonical()),
            host: &flow.target.host.text(),
            port: flow.target.port,
            in_user: user_name.as_deref(),
        };
        let chains = if opens {
            self.groups.chains_for_flow(&target, flow_key)?
        } else {
            self.groups.peek_chains(&target, flow_key)?
        };
        let name = &chains[0];
        // The domain that was used for routing: another one can share the address, and
        // can have been looked up since.
        if let Some(relookup) = &relookup {
            flow.target.host = relookup.host(self.direct_nodes.contains(name)).into();
        }
        if opens {
            if let Some(sniffed_domain) = sniff_host.as_deref() {
                tracing::debug!(
                    inbound=%flow.origin.client.inbound,
                    %source,
                    host=%flow.target.host,
                    protocol,
                    sniff_host=%sniffed_domain,
                    override_destination=override_dest,
                    port=flow.target.port,
                    network,
                    %target,
                    %name,
                    "route"
                );
            } else {
                tracing::debug!(inbound=%flow.origin.client.inbound,%source,host=%flow.target.host,protocol,port=flow.target.port,network,%target,%name,"route");
            }
            calibox_webapi::monitor::route(network, &flow.origin.client.inbound, name);
        }
        let system = route_ip.and_then(|ip| self.router.autonomous_system(ip));
        let (asn, as_name) = system.unzip();
        let seen = Seen {
            gid: owner.gid,
            mark: owner.mark,
            protocol,
            ip: route_ip,
            asn,
            as_name: as_name.flatten(),
        };
        Ok(Decision {
            chains,
            rule,
            seen,
            process: owner.name,
            path: owner.path,
            uid: owner.uid,
            // Also shown for connections to an address.
            sniff_host: sniff_host.or(pre.mapped_domain),
            user_name,
            relookup,
        })
    }

    /// Who the traffic counts for: the user of the inbound, or else the one that the outbound
    /// references. It is settled once, before the connection opens, so nothing counts twice.
    pub(super) fn charge(
        &self,
        inbound: Option<Arc<Account>>,
        decision: &mut Decision,
    ) -> Result<Option<Arc<Account>>> {
        if inbound.is_some() || decision.user_name.is_some() {
            return Ok(inbound);
        }
        let Some(account) = self.outbound_users.get(&decision.chains[0]) else {
            return Ok(None);
        };
        account.check()?;
        decision.user_name = Some(account.name().into());
        Ok(Some(account.clone()))
    }

    /// Where a connection comes from and where it goes, for the capture.
    pub(super) fn captured_connection(
        &self,
        capture: &Capture,
        flow: &Flow,
        decision: &Decision,
        network: &'static str,
        end: Arc<End>,
    ) -> ConnectionGuard {
        let seen = &decision.seen;
        let rule = decision.rule.as_ref().map(|rule| match &*rule.payload {
            "" => rule.kind.clone(),
            payload => format!("{}:{payload}", rule.kind),
        });
        let metadata = crate::capture::object(json!({
            "inbound": flow.origin.client.inbound,
            "outbound": decision.chains.first(),
            "chains": decision.chains,
            "rule": rule,
            "user": decision.user_name.as_deref(),
            "process": decision.process,
            "process_path": decision.path,
            "uid": decision.uid,
            "gid": seen.gid,
            "mark": seen.mark,
            "protocol": seen.protocol,
            "destination_ip": seen.ip,
            "asn": seen.asn,
            "as_name": seen.as_name,
        }));
        ConnectionGuard::new(
            capture.store().clone(),
            network,
            flow.origin.client.source.to_string(),
            captured_target(flow, network),
            metadata,
            end,
        )
    }

    /// The same for a query that calibox answers itself.
    pub(super) async fn captured_query(
        &self,
        capture: &Capture,
        flow: &Flow,
        network: &'static str,
        end: Arc<End>,
    ) -> ConnectionGuard {
        let source = flow.origin.client.source;
        let original = flow.target.host.ip();
        let original = original.map(|ip| std::net::SocketAddr::new(ip, flow.target.port));
        let search = OwnerSearch {
            platform: self.platform.clone(),
            source,
            peer: self.client_peer(flow, original),
            network,
            allowed: self.lookup_wanted(OwnerLookup::ALL),
        };
        let found = search.find(self.lookup_wanted(OwnerLookup::default()));
        let owner = found.await.map(|(_, owner)| owner).unwrap_or_default();
        let metadata = crate::capture::object(json!({
            "inbound": flow.origin.client.inbound,
            "process": owner.name,
            "process_path": owner.path,
            "uid": owner.uid,
            "gid": owner.gid,
            "mark": owner.mark,
        }));
        ConnectionGuard::new(
            capture.store().clone(),
            network,
            source.to_string(),
            captured_target(flow, network),
            metadata,
            end,
        )
    }

    fn flow_qos(&self, decision: &Decision) -> Option<calibox_qos::FlowQos> {
        let qos = self.qos.as_ref()?;
        qos.attach(decision.rule.as_ref().and_then(|rule| rule.qos.as_ref()))
    }

    /// The outbound a TCP flow connects through, shaped when QoS applies to it.
    pub(super) fn tcp_outbound(&self, decision: &Decision) -> Arc<dyn Handler> {
        let node = self.nodes[&decision.chains[0]].clone();
        match self.flow_qos(decision) {
            Some(qos) => qos.outbound(node),
            None => node,
        }
    }

    pub(crate) fn is_reject_node(&self, name: &str) -> bool {
        self.reject_nodes.contains(name)
    }

    pub(crate) fn on_outbound_dial_failure(&self, leaf: &str) {
        let changed = self.groups.record_dial_failure(leaf);
        for group in &changed {
            let behavior = self
                .groups
                .switch_behavior(group)
                .or_else(|| self.dialers.group_behavior(group))
                .unwrap_or_default();
            self.switches
                .on_switch(Some(group), None, behavior, &self.groups, &self.dialers);
        }
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub(crate) fn record_tcp_dial_result(
        &self,
        leaf: &str,
        ok: bool,
        close: &calibox_transport::CancellationToken,
    ) {
        if ok {
            self.groups.record_dial_success(leaf);
        } else if !close.is_cancelled() {
            self.on_outbound_dial_failure(leaf);
        }
    }

    pub(crate) async fn dial_tcp_node(
        &self,
        node: &dyn Handler,
        flow: Flow,
        leaf: &str,
        close: &calibox_transport::CancellationToken,
    ) -> Result<Option<Stream>> {
        let Some(connect_res) = close
            .run_until_cancelled(timeout(Duration::from_secs(15), node.connect(flow)))
            .await
        else {
            return Ok(None);
        };
        match connect_res {
            Ok(Ok(stream)) => {
                self.groups.record_dial_success(leaf);
                Ok(Some(stream))
            }
            Ok(Err(error)) => {
                if !close.is_cancelled() {
                    self.on_outbound_dial_failure(leaf);
                }
                Err(error)
            }
            Err(error) => {
                if !close.is_cancelled() {
                    self.on_outbound_dial_failure(leaf);
                }
                Err(error.into())
            }
        }
    }

    pub(crate) async fn connect_tcp(
        &self,
        mut flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        close: calibox_transport::CancellationToken,
        sniffed: Option<SniffResult>,
        detection: Option<Detection<'_>>,
    ) -> Result<Stream> {
        let mut decision = self
            .dispatch(&mut flow, pre, "tcp", sniffed, detection)
            .await?;
        let account = self.charge(account, &mut decision)?;
        let guard = self.switches.register_tcp(
            &decision.chains,
            self.dialers.entry_id(&decision.chains[0]),
            close.clone(),
            crate::stats::ConnChainsHandle::default(),
        );
        let leaf = decision.chains[0].clone();
        let user_name = decision.user_name.clone();
        let node = self.tcp_outbound(&decision);
        let stream = self
            .dial_tcp_node(&*node, flow.clone(), &leaf, &close)
            .await?
            .context("TCP connection cancelled")?;
        let is_raw_tcp = (stream.as_ref() as &dyn std::any::Any).is::<tokio::net::TcpStream>();
        let (stream, unlimited_guard, can_direct_splice) = match account {
            Some(a) if a.is_unlimited() => {
                let guard = a.enter_unlimited_opt();
                (stream, guard, is_raw_tcp)
            }
            Some(a) => (a.stream(stream), None, false),
            None => (stream, None, is_raw_tcp),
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
        relookup: Option<&Relookup>,
        original_v4: Option<bool>,
        preserve_dest: bool,
        mappings: Option<&crate::fullcone::PacketHandler>,
    ) -> Result<calibox_transport::udp::Association> {
        ensure!(!self.reject_nodes.contains(leaf), "route rejected");
        let mut flow = flow.clone();
        if let Some(relookup) = relookup {
            flow.target.host = relookup.host(self.direct_nodes.contains(leaf)).into();
        }
        let flow = &flow;
        if let Some(mappings) = mappings
            && self.direct_nodes.contains(leaf)
            && !self.direct_udp_transform_nodes.contains(leaf)
        {
            let direct_bind = self.direct_binds.get(leaf).cloned().unwrap_or_default();
            let targets = if let Some(ip) = flow.target.host.ip() {
                vec![std::net::SocketAddr::new(
                    ip.to_canonical(),
                    flow.target.port,
                )]
            } else {
                timeout(
                    Duration::from_secs(15),
                    self.dns
                        .direct_addresses(&flow.target.host.text(), flow.target.port),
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
                Some(session) => {
                    self.groups.record_dial_success(leaf);
                    Ok(match self.dialers.limit(leaf) {
                        Some(limit) => limit.datagram(session),
                        None => session,
                    })
                }
                None => {
                    self.on_outbound_dial_failure(leaf);
                    Err(last_err
                        .unwrap_or_else(|| anyhow::anyhow!("DIRECT found no usable address")))
                }
            }
        } else {
            let node = self
                .nodes
                .get(leaf)
                .with_context(|| format!("unknown outbound {leaf}"))?;
            let res = timeout(Duration::from_secs(15), node.associate(flow.clone()))
                .await
                .map_err(anyhow::Error::from)
                .and_then(|r| r)
                .and_then(|opt| opt.context("selected outbound does not support UDP"));
            match res {
                Ok(session) => {
                    self.groups.record_dial_success(leaf);
                    Ok(session)
                }
                Err(err) => {
                    self.on_outbound_dial_failure(leaf);
                    Err(err)
                }
            }
        }
    }

    pub(crate) async fn establish_udp(
        &self,
        mut flow: Flow,
        pre: PreSniff,
        account: Option<Arc<Account>>,
        mappings: Option<crate::fullcone::PacketHandler>,
        sniffed: Option<SniffResult>,
        detection: Option<Detection<'_>>,
    ) -> Result<calibox_transport::udp::Association> {
        let pipe = self.pipeline.load();
        let original_v4 = pre.original.map(|s| s.is_ipv4());
        let is_fake_ip = pre.is_fake_ip;
        // Before the decision, so that a mode switch in between closes this session too.
        let close = self.flow_close_token();
        let mut decision = self
            .dispatch(&mut flow, pre, "udp", sniffed, detection)
            .await?;
        let account = self.charge(account, &mut decision)?;
        let qos = self.flow_qos(&decision);
        let relookup = decision.relookup.clone();
        // Only matters for DIRECT, which gets the address if there is a choice.
        let preserve_dest = is_fake_ip || (relookup.is_none() && flow.target.host.ip().is_none());
        let captured = self.captures().map(|capture| {
            let end = Arc::default();
            let connection = self.captured_connection(capture, &flow, &decision, "udp", end);
            let host = decision.sniff_host.clone();
            (
                connection,
                decision.seen.protocol,
                host.unwrap_or_else(|| flow.target.host.to_string()),
            )
        });
        let mut reg = self.switches.register_udp(
            &decision.chains,
            self.dialers.entry_id(&decision.chains[0]),
            close.clone(),
        );
        let mut session: calibox_transport::udp::Association = close
            .run_until_cancelled(self.open_raw_udp_outbound(
                &decision.chains[0],
                &flow,
                relookup.as_ref(),
                original_v4,
                preserve_dest,
                mappings.as_ref(),
            ))
            .await
            .context("UDP session cancelled")??;
        let (mut unlimited_guard, mut limited_account) = match account {
            Some(a) if a.is_unlimited() => (a.enter_unlimited_opt(), None),
            other => (None, other),
        };
        let initial_leaf = decision.chains[0].clone();
        let mut decision = Some(decision);
        let mut mappings = mappings;
        let mut meter: Option<crate::stats::Meter> = None;
        let mut cancel_aware = false;
        for stage in pipe.udp_session_layers {
            match stage {
                crate::pipeline::UdpLayerStage::SwitchUdp => {
                    if let Some((guard, migrate_rx)) = reg.take() {
                        let ctx = Arc::new(crate::switch::UdpReconnectCtx {
                            dispatcher: self.clone(),
                            flow: flow.clone(),
                            relookup: relookup.clone(),
                            original_v4,
                            preserve_dest,
                            mappings: mappings.take(),
                        });
                        let mut switch_udp = crate::switch::SwitchUdp::new(
                            guard,
                            close.clone(),
                            migrate_rx,
                            ctx,
                            initial_leaf.clone(),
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
                        cancel_aware = true;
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
                    let (wrapped_session, wrapped) = self.stats.wrap_udp_with_meter(session, m);
                    session = wrapped_session;
                    if wrapped {
                        cancel_aware = true;
                    }
                }
            }
        }
        if !cancel_aware {
            session = Box::new(crate::switch::CancelAwareUdp::new(session, close));
        }
        if let Some((connection, protocol, host)) = captured {
            session = Box::new(crate::capture::CapturedUdp::new(
                session,
                self.sniffer.clone(),
                connection,
                protocol,
                host,
                flow.target.port,
            ));
        }
        // Outermost, so datagrams dropped by the shaper are neither metered nor billed.
        if let Some(qos) = qos {
            session = qos.datagram(session);
        }
        Ok(session)
    }
}

#[cfg(test)]
mod sniffer_routing_tests {
    use super::*;
    use crate::engine::Engine;
    use crate::platform::Native;
    use calibox_config::Config;
    use calibox_transport::{Origin as FlowOrigin, Target};
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{RData, Record, RecordType, rdata::A},
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn dispatcher_re_evaluates_ip_and_domain_rules_when_sniffer_replaces_destination() {
        let dns_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let changing_hits = Arc::new(AtomicUsize::new(0));
        let queries_srv = Arc::clone(&queries);
        let changing_srv = Arc::clone(&changing_hits);

        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                queries_srv.fetch_add(1, Ordering::SeqCst);
                let mut resp = Message::new();
                resp.set_id(req.id())
                    .set_message_type(MessageType::Response)
                    .set_recursion_desired(req.recursion_desired())
                    .set_recursion_available(true)
                    .set_response_code(ResponseCode::NoError);
                if let Some(q) = req.queries().first() {
                    resp.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        let name = q.name().to_ascii();
                        let (ip, ttl) = match name.trim_end_matches('.') {
                            "service.example.test" => (Ipv4Addr::new(198, 51, 100, 20), 60),
                            "local.example.test" => (Ipv4Addr::LOCALHOST, 60),
                            "changing.example.test" => {
                                let hit = changing_srv.fetch_add(1, Ordering::SeqCst);
                                let ip = if hit == 0 {
                                    Ipv4Addr::new(198, 51, 100, 30)
                                } else {
                                    Ipv4Addr::LOCALHOST
                                };
                                (ip, 0)
                            }
                            _ => (Ipv4Addr::new(198, 51, 100, 99), 60),
                        };
                        resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = dns_sock.send_to(&wire, peer).await;
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let yaml = format!(
            "config:\n  data-dir: '{}'\n\
             inbounds:\n  - {{ name: in-socks, type: socks5, listen: '127.0.0.1:19870' }}\n\
             outbounds:\n\
             \x20 - {{ name: proxy-orig, type: socks5, server: 127.0.0.1, port: 19871 }}\n\
             \x20 - {{ name: proxy-domain, type: socks5, server: 127.0.0.1, port: 19872 }}\n\
             dns:\n  enable: false\n  ipv6: false\n  ns: ['udp://{dns_addr}']\n\
             sniffer:\n  enable: true\n  override-dest: true\n\
             route:\n\
             \x20 - 'DST-IP-CIDR,9.9.9.9/32,proxy-orig,no-resolve'\n\
             \x20 - 'DOMAIN,fast.example.test,proxy-domain'\n\
             \x20 - 'DST-IP-CIDR,8.8.8.8/32,proxy-orig'\n\
             \x20 - 'DST-IP-CIDR,127.0.0.0/8,REJECT'\n\
             \x20 - 'DOMAIN,service.example.test,proxy-domain'\n\
             \x20 - 'MATCH,DIRECT'\n",
            dir.path().display()
        );
        let cfg = Config::parse(&dir.path().join("config.yaml"), &yaml).unwrap();
        let engine = Engine::build(&cfg, Arc::new(Native), false, None).unwrap();
        let dispatcher = engine.dispatcher();
        let client_src = "127.0.0.1:45678".parse().unwrap();

        // 1. No resolving IP rule reached before DOMAIN match: original IP 9.9.9.9 does not match,
        //    DOMAIN rule matches, and zero DNS queries are issued.
        let mut flow1 = Flow::new(
            Target::new("9.9.9.9", 80),
            FlowOrigin::new("in-socks", client_src),
        );
        let pre1 = dispatcher.prepare(&flow1).await.unwrap();
        let dec1 = dispatcher
            .dispatch(
                &mut flow1,
                pre1,
                "tcp",
                Some(SniffResult {
                    protocol: Protocol::Http,
                    domain: Some("fast.example.test".into()),
                    override_destination: true,
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(dec1.chains, vec!["proxy-domain"]);
        assert_eq!(flow1.target.host, Host::from("fast.example.test"));
        assert_eq!(queries.load(Ordering::SeqCst), 0);

        // 2. Resolving IP rule evaluates sniffed domain's IP (198.51.100.20) instead of original 8.8.8.8,
        //    so 8.8.8.8/32 does not match and DOMAIN rule matches while keeping domain host for proxy.
        let mut flow2 = Flow::new(
            Target::new("8.8.8.8", 80),
            FlowOrigin::new("in-socks", client_src),
        );
        let pre2 = dispatcher.prepare(&flow2).await.unwrap();
        let dec2 = dispatcher
            .dispatch(
                &mut flow2,
                pre2,
                "tcp",
                Some(SniffResult {
                    protocol: Protocol::Http,
                    domain: Some("service.example.test".into()),
                    override_destination: true,
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(dec2.chains, vec!["proxy-domain"]);
        assert_eq!(flow2.target.host, Host::from("service.example.test"));

        // 3. Sniffed domain resolving to 127.0.0.1 is matched by DST-IP-CIDR,127.0.0.0/8,REJECT
        //    rather than using the original 1.1.1.1 target IP.
        let mut flow3 = Flow::new(
            Target::new("1.1.1.1", 80),
            FlowOrigin::new("in-socks", client_src),
        );
        let pre3 = dispatcher.prepare(&flow3).await.unwrap();
        assert!(
            dispatcher
                .dispatch(
                    &mut flow3,
                    pre3,
                    "tcp",
                    Some(SniffResult {
                        protocol: Protocol::Http,
                        domain: Some("local.example.test".into()),
                        override_destination: true,
                    }),
                    None,
                )
                .await
                .is_err()
        );

        // 4. When DIRECT is selected after an IP rule resolved the sniffed domain, the dial host
        //    is pinned to that resolved IP so dialing does not re-resolve to a different address.
        let mut flow4 = Flow::new(
            Target::new("1.1.1.1", 80),
            FlowOrigin::new("in-socks", client_src),
        );
        let pre4 = dispatcher.prepare(&flow4).await.unwrap();
        let dec4 = dispatcher
            .dispatch(
                &mut flow4,
                pre4,
                "tcp",
                Some(SniffResult {
                    protocol: Protocol::Http,
                    domain: Some("changing.example.test".into()),
                    override_destination: true,
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(dec4.chains, vec!["DIRECT"]);
        assert_eq!(
            flow4.target.host,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30)))
        );
        assert_eq!(changing_hits.load(Ordering::SeqCst), 1);

        dns_task.abort();
    }
}
