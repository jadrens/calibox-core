use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use super::{debug::AnswerCache, filter::RuleFilter};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::{Host, Url};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_ADDR_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
const BOOTSTRAP_TTL: Duration = Duration::from_secs(300);
const MAX_DNS_MESSAGE: usize = 65535;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const MAX_IDLE_CONNS_PER_ADDR: usize = 4;

struct PooledStream<S> {
    stream: S,
    last_used: Instant,
}

struct StreamPool<S> {
    idle: Mutex<HashMap<SocketAddr, Vec<PooledStream<S>>>>,
}

impl<S> Default for StreamPool<S> {
    fn default() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
        }
    }
}

impl<S> StreamPool<S> {
    fn take(&self, addr: SocketAddr) -> Option<S> {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.get_mut(&addr)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL {
                return Some(entry.stream);
            }
        }
        map.remove(&addr);
        None
    }

    fn put(&self, addr: SocketAddr, stream: S) {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.entry(addr).or_default();
        list.retain(|e| now.saturating_duration_since(e.last_used) < POOL_IDLE_TTL);
        if list.len() < MAX_IDLE_CONNS_PER_ADDR {
            list.push(PooledStream {
                stream,
                last_used: now,
            });
        }
    }

    fn clear(&self) {
        self.idle.lock().clear();
    }
}

struct PooledDohConn {
    sender: http1::SendRequest<Full<Bytes>>,
    _driver: AbortOnDrop,
    last_used: Instant,
}

#[derive(Default)]
struct DohPool {
    idle: Mutex<HashMap<SocketAddr, Vec<PooledDohConn>>>,
}

impl DohPool {
    fn take(&self, addr: SocketAddr) -> Option<PooledDohConn> {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.get_mut(&addr)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL
                && !entry.sender.is_closed()
            {
                return Some(entry);
            }
        }
        map.remove(&addr);
        None
    }

    fn put(&self, addr: SocketAddr, mut conn: PooledDohConn) {
        if conn.sender.is_closed() {
            return;
        }
        let now = Instant::now();
        conn.last_used = now;
        let mut map = self.idle.lock();
        let list = map.entry(addr).or_default();
        list.retain(|e| {
            now.saturating_duration_since(e.last_used) < POOL_IDLE_TTL && !e.sender.is_closed()
        });
        if list.len() < MAX_IDLE_CONNS_PER_ADDR {
            list.push(conn);
        }
    }

    fn clear(&self) {
        self.idle.lock().clear();
    }
}

type DoqFlightResult = Option<std::result::Result<quinn::Connection, String>>;

#[derive(Default)]
struct DoqPoolState {
    generation: u64,
    next_flight: u64,
    endpoints: (Option<quinn::Endpoint>, Option<quinn::Endpoint>),
    conns: HashMap<SocketAddr, quinn::Connection>,
    in_flight: HashMap<SocketAddr, (u64, tokio::sync::watch::Receiver<DoqFlightResult>)>,
}

#[derive(Default)]
struct DoqPool {
    state: Mutex<DoqPoolState>,
}

struct DoqInFlightGuard<'a> {
    pool: &'a DoqPool,
    addr: SocketAddr,
    flight_id: u64,
}

impl Drop for DoqInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state_lock();
        if state
            .in_flight
            .get(&self.addr)
            .is_some_and(|(id, _)| *id == self.flight_id)
        {
            state.in_flight.remove(&self.addr);
        }
    }
}

impl DoqInFlightGuard<'_> {
    fn state_lock(&self) -> parking_lot::MutexGuard<'_, DoqPoolState> {
        self.pool.state.lock()
    }
}

impl DoqPool {
    fn endpoint_for_locked(
        endpoints: &mut (Option<quinn::Endpoint>, Option<quinn::Endpoint>),
        ipv6: bool,
        quic_config: &quinn::ClientConfig,
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<quinn::Endpoint> {
        let slot = if ipv6 {
            &mut endpoints.1
        } else {
            &mut endpoints.0
        };
        if let Some(ep) = slot {
            return Ok(ep.clone());
        }
        let std_socket = calibox_transport::net::udp_socket_with_bind(!ipv6, bind)?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(quic_config.clone());
        *slot = Some(endpoint.clone());
        Ok(endpoint)
    }

    async fn get_or_connect(
        &self,
        addr: SocketAddr,
        sni: &str,
        quic_config: &quinn::ClientConfig,
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<(quinn::Connection, bool)> {
        let (endpoint, generation, flight_id, tx) = loop {
            let wait_rx = {
                let mut state = self.state.lock();
                if let Some(conn) = state.conns.get(&addr) {
                    if conn.close_reason().is_none() {
                        return Ok((conn.clone(), true));
                    }
                    state.conns.remove(&addr);
                }
                if let Some((_, rx)) = state.in_flight.get(&addr) {
                    Some(rx.clone())
                } else {
                    let endpoint = Self::endpoint_for_locked(
                        &mut state.endpoints,
                        addr.is_ipv6(),
                        quic_config,
                        bind,
                    )?;
                    let flight_id = state.next_flight;
                    state.next_flight = state.next_flight.wrapping_add(1);
                    let generation = state.generation;
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    state.in_flight.insert(addr, (flight_id, rx));
                    break (endpoint, generation, flight_id, tx);
                }
            };

            if let Some(mut rx) = wait_rx {
                match rx.wait_for(|v| v.is_some()).await {
                    Ok(guard) => match guard.as_ref() {
                        Some(Ok(conn)) if conn.close_reason().is_none() => {
                            return Ok((conn.clone(), true));
                        }
                        Some(Ok(_)) => continue,
                        Some(Err(err)) => return Err(anyhow!("{err}")),
                        None => continue,
                    },
                    Err(_) => continue,
                }
            }
        };

        let _guard = DoqInFlightGuard {
            pool: self,
            addr,
            flight_id,
        };
        let connecting = match endpoint.connect(addr, sni) {
            Ok(connecting) => connecting,
            Err(err) => {
                let _ = tx.send(Some(Err(err.to_string())));
                return Err(err.into());
            }
        };
        match connecting.await {
            Ok(conn) => {
                {
                    let mut state = self.state.lock();
                    if state
                        .in_flight
                        .get(&addr)
                        .is_some_and(|(id, _)| *id == flight_id)
                    {
                        state.in_flight.remove(&addr);
                    }
                    if state.generation == generation {
                        state.conns.insert(addr, conn.clone());
                    } else {
                        conn.close(quinn::VarInt::from_u32(0), b"");
                    }
                }
                let _ = tx.send(Some(Ok(conn.clone())));
                Ok((conn, false))
            }
            Err(err) => {
                let _ = tx.send(Some(Err(err.to_string())));
                Err(err.into())
            }
        }
    }

    fn evict_if_same(&self, addr: SocketAddr, stable_id: usize) {
        let mut state = self.state.lock();
        if state
            .conns
            .get(&addr)
            .is_some_and(|c| c.stable_id() == stable_id)
        {
            state.conns.remove(&addr);
        }
    }

    fn clear(&self) {
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        for (_, conn) in state.conns.drain() {
            conn.close(quinn::VarInt::from_u32(0), b"");
        }
        state.in_flight.clear();
        if let Some(ep) = state.endpoints.0.take() {
            ep.close(quinn::VarInt::from_u32(0), b"");
        }
        if let Some(ep) = state.endpoints.1.take() {
            ep.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

#[derive(Clone, Debug)]
enum HostTarget {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Clone)]
enum Transport {
    System,
    Udp {
        host: HostTarget,
        port: u16,
    },
    Tcp {
        host: HostTarget,
        port: u16,
        pool: Arc<StreamPool<TcpStream>>,
    },
    Dot {
        host: HostTarget,
        port: u16,
        sni: String,
        tls: Arc<ClientConfig>,
        pool: Arc<StreamPool<TlsStream<TcpStream>>>,
    },
    Doh {
        host: HostTarget,
        port: u16,
        authority: String,
        path_and_query: String,
        tls: Option<(String, Arc<ClientConfig>)>,
        pool: Arc<DohPool>,
    },
    Doq {
        host: HostTarget,
        port: u16,
        sni: String,
        quic: quinn::ClientConfig,
        pool: Arc<DoqPool>,
    },
}

impl Transport {
    fn clear_pool(&self) {
        match self {
            Transport::System | Transport::Udp { .. } => {}
            Transport::Tcp { pool, .. } => pool.clear(),
            Transport::Dot { pool, .. } => pool.clear(),
            Transport::Doh { pool, .. } => pool.clear(),
            Transport::Doq { pool, .. } => pool.clear(),
        }
    }
}

#[derive(Clone)]
struct Upstream {
    label: String,
    transport: Transport,
}

/// `dns-filter`. An answer is invalid if a rule matches any of its addresses.
#[derive(Clone, Default)]
pub(crate) struct AnswerFilter(pub(crate) RuleFilter);

impl AnswerFilter {
    pub(crate) fn hits(&self, host: &str, ip: IpAddr) -> bool {
        self.0.matches(host, Some(ip.to_canonical()))
    }

    fn check(&self, request: &Message, answer: &Message) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let Some(query) = request.queries().first() else {
            return Ok(());
        };
        let host = query.name().to_ascii();
        for record in answer.answers() {
            let ip = match record.data() {
                Some(RData::A(A(ip))) => IpAddr::V4(*ip),
                Some(RData::AAAA(AAAA(ip))) => IpAddr::V6(*ip),
                _ => continue,
            };
            ensure!(!self.hits(&host, ip), "answer {ip} is rejected by dns-filter");
        }
        Ok(())
    }

    /// The same check for an OS lookup, which returns the A and AAAA answers together.
    pub(crate) fn retain_valid(&self, host: &str, ips: &mut Vec<IpAddr>) -> Result<()> {
        let bad_v4 = ips.iter().any(|ip| ip.is_ipv4() && self.hits(host, *ip));
        let bad_v6 = ips.iter().any(|ip| ip.is_ipv6() && self.hits(host, *ip));
        ips.retain(|ip| !(if ip.is_ipv4() { bad_v4 } else { bad_v6 }));
        ensure!(
            !ips.is_empty() || !(bad_v4 || bad_v6),
            "the system DNS answer is rejected by dns-filter"
        );
        Ok(())
    }
}

/// How a list of servers is queried and which answers count.
#[derive(Clone, Default)]
pub(crate) struct QueryPolicy {
    /// Ask one server at a time, for this long. `None` asks all at once.
    pub(crate) fallback: Option<Duration>,
    pub(crate) filter: AnswerFilter,
}

#[derive(Clone)]
pub(crate) struct UpstreamPool {
    servers: Arc<Vec<Upstream>>,
    bootstrap: Arc<Vec<Upstream>>,
    bootstrap_cache: Arc<AnswerCache>,
    system_cache: Arc<AnswerCache>,
    bind: calibox_transport::net::BindOptions,
    policy: QueryPolicy,
}

impl UpstreamPool {
    #[allow(dead_code)]
    pub(crate) fn new(nameservers: &[String], default_nameservers: &[String]) -> Result<Self> {
        Self::new_with_policy(nameservers, default_nameservers, None, QueryPolicy::default())
    }

    pub(crate) fn new_with_policy(
        nameservers: &[String],
        default_nameservers: &[String],
        interface: Option<&str>,
        policy: QueryPolicy,
    ) -> Result<Self> {
        if let Some(iface) = interface {
            calibox_transport::net::validate_interface_name(iface)?;
        }
        let bind = calibox_transport::net::BindOptions::default().with_interface(interface);
        let mut bootstrap = Vec::with_capacity(default_nameservers.len());
        for (i, raw) in default_nameservers.iter().enumerate() {
            bootstrap.push(
                parse_upstream(raw, true)
                    .with_context(|| format!("dns.base-ns[{i}] {raw:?}"))?,
            );
        }
        let mut servers = Vec::with_capacity(nameservers.len());
        for (i, raw) in nameservers.iter().enumerate() {
            servers.push(
                parse_upstream(raw, false)
                    .with_context(|| format!("dns.ns[{i}] {raw:?}"))?,
            );
        }
        let has_domain_server = servers
            .iter()
            .any(|u| matches!(u.host_port(), Some((HostTarget::Domain(_), _))));
        let has_ip_bootstrap = bootstrap
            .iter()
            .any(|u| matches!(u.host_port(), Some((HostTarget::Ip(_), _))));
        if has_domain_server && !has_ip_bootstrap {
            tracing::warn!(
                "domain-based DNS upstream configured without an IP-based server in base-ns or ns; bootstrap will fall back to unmarked OS getaddrinfo (risk of recursion under TUN)"
            );
        }
        Ok(Self {
            servers: Arc::new(servers),
            bootstrap: Arc::new(bootstrap),
            bootstrap_cache: Arc::new(AnswerCache::with_config(
                BOOTSTRAP_TTL,
                nameservers.len().max(16),
            )),
            system_cache: Arc::new(AnswerCache::default()),
            bind,
            policy,
        })
    }

    pub(crate) fn is_configured(&self) -> bool {
        !self.servers.is_empty()
    }

    pub(crate) fn uses_system(&self) -> bool {
        self.servers
            .iter()
            .any(|u| matches!(u.transport, Transport::System))
    }

    pub(crate) fn flush(&self) {
        self.bootstrap_cache.flush();
        self.system_cache.flush();
        for u in self.servers.iter() {
            u.transport.clear_pool();
        }
        for u in self.bootstrap.iter() {
            u.transport.clear_pool();
        }
    }

    pub(crate) async fn exchange<F>(
        &self,
        request: &Message,
        ipv6: bool,
        usable: F,
    ) -> Result<Message>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        ensure!(
            !self.servers.is_empty(),
            "no upstream nameserver configured"
        );
        self.exchange_group(&self.servers, request, ipv6, usable)
            .await
    }

    pub(crate) async fn lookup_ips<F>(
        &self,
        host: &str,
        ipv6: bool,
        usable: F,
    ) -> Result<(Vec<IpAddr>, Duration)>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        let mut name = Name::from_utf8(host.trim_end_matches('.'))
            .with_context(|| format!("invalid hostname {host:?}"))?;
        name.set_fqdn(true);
        let q4 = make_query(name.clone(), RecordType::A);
        if !ipv6 {
            let r4 = self.exchange(&q4, false, usable.clone()).await?;
            return Ok((extract_ips(&r4, false, &usable), answer_ttl(&r4)));
        }
        let q6 = make_query(name, RecordType::AAAA);
        // A fast family may already have expired while the other was pending.
        let started = Instant::now();
        let mut ttl = Duration::MAX;
        let (res4, res6) = tokio::join!(
            self.exchange(&q4, true, usable.clone()),
            self.exchange(&q6, true, usable.clone())
        );
        let mut ips = Vec::new();
        let mut seen = HashSet::new();
        let mut last_err = None;
        for (res, is_v6) in [(res4, false), (res6, true)] {
            match res {
                Ok(msg) => {
                    ttl = ttl.min(answer_ttl(&msg));
                    for ip in extract_ips(&msg, is_v6, &usable) {
                        if seen.insert(ip) {
                            ips.push(ip);
                        }
                    }
                }
                Err(err) => last_err = Some(err),
            }
        }
        if ips.is_empty()
            && let Some(err) = last_err
        {
            return Err(err);
        }
        Ok((ips, ttl.saturating_sub(started.elapsed())))
    }

    async fn exchange_group<F>(
        &self,
        group: &[Upstream],
        request: &Message,
        ipv6: bool,
        usable: F,
    ) -> Result<Message>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        // NSS can only answer address queries. An empty synthetic answer must
        // not cancel the network resolvers for other types.
        let skip_system = group
            .iter()
            .any(|server| !matches!(server.transport, Transport::System))
            && request
                .queries()
                .first()
                .is_some_and(|q| !system_supports(q, ipv6));
        let servers = group
            .iter()
            .filter(|server| !(skip_system && matches!(server.transport, Transport::System)))
            .cloned()
            .collect();
        query_servers(servers, self.policy.fallback, |upstream, limit| {
            let pool = self.clone();
            let req = request.clone();
            let usable = usable.clone();
            async move {
                // Looking up the server itself does not count towards its time limit.
                let addrs = pool.resolve_upstream(&upstream, ipv6, &usable).await?;
                let msg = exchange_with_addrs(
                    &upstream,
                    &addrs,
                    &req,
                    ipv6,
                    &usable,
                    &pool.system_cache,
                    &pool.bind,
                    limit,
                )
                .await?;
                pool.policy.filter.check(&req, &msg)?;
                Ok(msg)
            }
        })
        .await
    }

    async fn resolve_upstream<F>(
        &self,
        upstream: &Upstream,
        ipv6: bool,
        usable: &F,
    ) -> Result<Vec<SocketAddr>>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        let Some((host, port)) = upstream.host_port() else {
            return Ok(Vec::new());
        };
        let domain = match host {
            HostTarget::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, port)]),
            HostTarget::Domain(domain) => domain,
        };
        let ips = self
            .bootstrap_cache
            .lookup_or_resolve(domain, || async {
                let collected: Vec<IpAddr> = if !self.bootstrap.is_empty() {
                    let mut name = Name::from_utf8(domain.trim_end_matches('.'))?;
                    name.set_fqdn(true);
                    let q4 = make_query(name.clone(), RecordType::A);
                    let mut collected = Vec::new();
                    let mut seen = HashSet::new();
                    if ipv6 {
                        let q6 = make_query(name, RecordType::AAAA);
                        let (r4, r6) = tokio::join!(
                            exchange_bootstrap_group(
                                &self.bootstrap,
                                &q4,
                                true,
                                usable.clone(),
                                Arc::clone(&self.system_cache),
                                self.bind.clone(),
                                self.policy.clone(),
                            ),
                            exchange_bootstrap_group(
                                &self.bootstrap,
                                &q6,
                                true,
                                usable.clone(),
                                Arc::clone(&self.system_cache),
                                self.bind.clone(),
                                self.policy.clone(),
                            ),
                        );
                        for (res, is_v6) in [(r4, false), (r6, true)] {
                            if let Ok(msg) = res {
                                for ip in extract_ips(&msg, is_v6, usable) {
                                    if seen.insert(ip) {
                                        collected.push(ip);
                                    }
                                }
                            }
                        }
                    } else if let Ok(msg) = exchange_bootstrap_group(
                        &self.bootstrap,
                        &q4,
                        false,
                        usable.clone(),
                        Arc::clone(&self.system_cache),
                        self.bind.clone(),
                        self.policy.clone(),
                    )
                    .await
                    {
                        for ip in extract_ips(&msg, false, usable) {
                            if seen.insert(ip) {
                                collected.push(ip);
                            }
                        }
                    }
                    collected
                } else {
                    let addrs = timeout(
                        UPSTREAM_TIMEOUT,
                        tokio::net::lookup_host((domain.as_str(), port)),
                    )
                    .await
                    .with_context(|| format!("DNS bootstrap lookup for {domain} timed out"))?
                    .with_context(|| format!("failed to resolve DNS server {domain}"))?;
                    let mut raw_count = 0usize;
                    let mut seen = HashSet::new();
                    let mut out = Vec::new();
                    for addr in addrs {
                        raw_count += 1;
                        let ip = addr.ip();
                        if (ipv6 || ip.is_ipv4()) && usable(ip) && seen.insert(ip) {
                            out.push(ip);
                        }
                    }
                    if raw_count > 0 && out.is_empty() {
                        tracing::warn!(
                            %domain,
                            "OS bootstrap lookup for DNS server returned only fake-IP addresses; configure IP-based base-ns to avoid getaddrinfo recursion"
                        );
                    }
                    self.policy.filter.retain_valid(domain, &mut out)?;
                    out
                };
                ensure!(!collected.is_empty(), "no usable IP for DNS server {domain}");
                Ok::<_, anyhow::Error>((collected, BOOTSTRAP_TTL))
            })
            .await?;
        let addrs: Vec<_> = ips
            .into_iter()
            .filter(|ip| (ipv6 || ip.is_ipv4()) && usable(*ip))
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        ensure!(!addrs.is_empty(), "no usable IP for DNS server {domain}");
        Ok(addrs)
    }
}

impl Upstream {
    fn host_port(&self) -> Option<(&HostTarget, u16)> {
        match &self.transport {
            Transport::System => None,
            Transport::Udp { host, port }
            | Transport::Tcp { host, port, .. }
            | Transport::Dot { host, port, .. }
            | Transport::Doh { host, port, .. }
            | Transport::Doq { host, port, .. } => Some((host, *port)),
        }
    }

    fn static_addrs(&self) -> Result<Vec<SocketAddr>> {
        match self.host_port() {
            None => Ok(Vec::new()),
            Some((HostTarget::Ip(ip), port)) => Ok(vec![SocketAddr::new(*ip, port)]),
            Some((HostTarget::Domain(domain), _)) => {
                bail!("bootstrap DNS server must use an IP address, got {domain:?}")
            }
        }
    }
}

async fn exchange_bootstrap_group<F>(
    group: &[Upstream],
    request: &Message,
    ipv6: bool,
    usable: F,
    system_cache: Arc<AnswerCache>,
    bind: calibox_transport::net::BindOptions,
    policy: QueryPolicy,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    query_servers(group.to_vec(), policy.fallback, |upstream, limit| {
        let req = request.clone();
        let usable = usable.clone();
        let system_cache = Arc::clone(&system_cache);
        let bind = bind.clone();
        let filter = policy.filter.clone();
        async move {
            let addrs = upstream.static_addrs()?;
            let msg = exchange_with_addrs(
                &upstream,
                &addrs,
                &req,
                ipv6,
                &usable,
                &system_cache,
                &bind,
                limit,
            )
            .await?;
            filter.check(&req, &msg)?;
            Ok(msg)
        }
    })
    .await
}

/// Calls `query` with each server and its time limit, all at once or in order.
async fn query_servers<Q, Fut>(
    mut servers: Vec<Upstream>,
    fallback: Option<Duration>,
    query: Q,
) -> Result<Message>
where
    Q: Fn(Upstream, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<Message>> + Send + 'static,
{
    if servers.len() == 1 {
        return query(servers.remove(0), UPSTREAM_TIMEOUT).await;
    }
    let Some(limit) = fallback else {
        let mut set = JoinSet::new();
        for upstream in servers {
            let label = upstream.label.clone();
            let answer = query(upstream, UPSTREAM_TIMEOUT);
            set.spawn(async move { (label, answer.await) });
        }
        return collect_first_ok(set).await;
    };
    let mut failures = Failures::default();
    let last = servers.len().saturating_sub(1);
    for (i, upstream) in servers.into_iter().enumerate() {
        let label = upstream.label.clone();
        // There is nothing left to try after the last server, so it gets the full time.
        let limit = if i == last { UPSTREAM_TIMEOUT } else { limit };
        if let Some(msg) = failures.accept(&label, query(upstream, limit).await) {
            return Ok(msg);
        }
    }
    failures.finish()
}

fn is_retryable_rcode(code: ResponseCode) -> bool {
    matches!(
        code,
        ResponseCode::ServFail
            | ResponseCode::Refused
            | ResponseCode::FormErr
            | ResponseCode::NotImp
    )
}

/// The outcomes of the servers that gave no valid answer.
#[derive(Default)]
struct Failures {
    response: Option<Message>,
    error: Option<anyhow::Error>,
}

impl Failures {
    /// Returns the answer if it is final, or records why it is not.
    fn accept(&mut self, label: &str, result: Result<Message>) -> Option<Message> {
        match result {
            Ok(msg) if !is_retryable_rcode(msg.response_code()) => return Some(msg),
            Ok(msg) => {
                tracing::debug!(
                    upstream = %label,
                    rcode = ?msg.response_code(),
                    "DNS upstream returned retryable error rcode"
                );
                self.response.get_or_insert(msg);
            }
            Err(err) => {
                tracing::debug!(upstream = %label, %err, "DNS upstream query failed");
                self.error = Some(err);
            }
        }
        None
    }

    fn finish(self) -> Result<Message> {
        if let Some(msg) = self.response {
            return Ok(msg);
        }
        Err(self
            .error
            .unwrap_or_else(|| anyhow!("all DNS upstreams failed")))
    }
}

async fn collect_first_ok(mut set: JoinSet<(String, Result<Message>)>) -> Result<Message> {
    let mut failures = Failures::default();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((label, result)) => {
                if let Some(msg) = failures.accept(&label, result) {
                    set.abort_all();
                    return Ok(msg);
                }
            }
            Err(err) => failures.error = Some(err.into()),
        }
    }
    failures.finish()
}

#[allow(clippy::too_many_arguments)]
async fn exchange_with_addrs<F>(
    upstream: &Upstream,
    addrs: &[SocketAddr],
    request: &Message,
    ipv6: bool,
    usable: &F,
    system_cache: &AnswerCache,
    bind: &calibox_transport::net::BindOptions,
    limit: Duration,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    let fut = async {
        match &upstream.transport {
            Transport::System => exchange_system(request, ipv6, usable, system_cache).await,
            Transport::Udp { .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| exchange_udp(addr, &wire, request.id(), bind)).await
            }
            Transport::Tcp { pool, .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_tcp(addr, &wire, request.id(), Some(pool), bind)
                })
                .await
            }
            Transport::Dot { sni, tls, pool, .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_dot(addr, sni, tls.clone(), &wire, request.id(), pool, bind)
                })
                .await
            }
            Transport::Doh {
                authority,
                path_and_query,
                tls,
                pool,
                ..
            } => {
                let mut zero_req = request.clone();
                zero_req.set_id(0);
                let wire = zero_req.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_doh(
                        addr,
                        authority,
                        path_and_query,
                        tls.as_ref(),
                        &wire,
                        request.id(),
                        pool,
                        bind,
                    )
                })
                .await
            }
            Transport::Doq {
                sni, quic, pool, ..
            } => {
                let mut zero_req = request.clone();
                zero_req.set_id(0);
                let wire = zero_req.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_doq(addr, sni, quic.clone(), &wire, request.id(), pool, bind)
                })
                .await
            }
        }
    };
    timeout(limit, fut)
        .await
        .with_context(|| format!("DNS upstream {} timed out", upstream.label))?
}

pub(crate) fn resolve_ca_in_spec(raw: &str, base: &Path) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains("://") {
        return raw.to_owned();
    }
    let Ok(mut url) = Url::parse(trimmed) else {
        return raw.to_owned();
    };
    let mut changed = false;
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            if k == "ca" && !v.is_empty() {
                let p = Path::new(v.as_ref());
                if p.is_relative() {
                    changed = true;
                    return (k.into_owned(), base.join(p).to_string_lossy().into_owned());
                }
            }
            (k.into_owned(), v.into_owned())
        })
        .collect();
    if !changed {
        return raw.to_owned();
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
    url.into()
}

/// `local` and `system` both name the operating system's resolver.
fn is_system(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("local") || raw.eq_ignore_ascii_case("system")
}

/// The servers that can resolve the hostnames of other upstreams: `base-ns`, or by default the
/// `ns` entries that need no lookup themselves. If there are none, the OS resolver is used.
pub(crate) fn base_nameservers(base_ns: &[String], ns: &[String]) -> Vec<String> {
    if !base_ns.is_empty() {
        return base_ns.to_vec();
    }
    ns.iter()
        .filter(|raw| parse_upstream(raw, true).is_ok())
        .cloned()
        .collect()
}

fn parse_upstream(raw: &str, require_ip: bool) -> Result<Upstream> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "DNS server must not be empty");
    if is_system(trimmed) {
        return Ok(Upstream {
            label: "system".into(),
            transport: Transport::System,
        });
    }
    if !trimmed.contains("://") {
        let (ip, port) = if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            ensure!(addr.port() != 0, "DNS server port must be nonzero");
            (addr.ip(), addr.port())
        } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
            (ip, 53)
        } else if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (
                inner
                    .parse::<IpAddr>()
                    .with_context(|| format!("invalid IPv6 address {trimmed:?}"))?,
                53,
            )
        } else {
            bail!(
                "invalid DNS server {trimmed:?}: expected scheme (udp://, tcp://, tls://, https://, http://, quic://), 'local', 'system', or IP[:port]"
            );
        };
        return Ok(Upstream {
            label: format!("udp://{}:{port}", format_ip(ip)),
            transport: Transport::Udp {
                host: HostTarget::Ip(ip),
                port,
            },
        });
    }

    let url = Url::parse(trimmed).with_context(|| format!("invalid DNS URL {trimmed:?}"))?;
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "credentials are not supported in DNS URL"
    );
    let scheme = url.scheme().to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" => 443,
        "http" => 80,
        other => bail!("unsupported DNS scheme {other:?}"),
    };
    let port = url.port().unwrap_or(default_port);
    ensure!(port != 0, "DNS server port must be nonzero");

    let (host, host_str) = match url.host() {
        Some(Host::Ipv4(ip)) => (HostTarget::Ip(IpAddr::V4(ip)), ip.to_string()),
        Some(Host::Ipv6(ip)) => (HostTarget::Ip(IpAddr::V6(ip)), ip.to_string()),
        Some(Host::Domain(domain)) => {
            ensure!(!domain.is_empty(), "empty DNS server host");
            if let Ok(ip) = domain.parse::<IpAddr>() {
                (HostTarget::Ip(ip), ip.to_string())
            } else {
                ensure!(
                    !require_ip,
                    "base-ns must use IP addresses, 'local' or 'system', not domain {domain:?}"
                );
                (HostTarget::Domain(domain.to_owned()), domain.to_owned())
            }
        }
        None => bail!("missing host in DNS URL {trimmed:?}"),
    };

    let mut sni: Option<String> = None;
    let mut skip_cert_verify = false;
    let mut ca: Option<PathBuf> = None;
    let mut passthrough_query: Vec<(String, String)> = Vec::new();
    let tls_capable = matches!(scheme.as_str(), "tls" | "https" | "quic");
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "sni" if tls_capable => {
                ensure!(!v.trim().is_empty(), "sni parameter must not be empty");
                sni = Some(v.into_owned());
            }
            "skip-cert-verify" if tls_capable => {
                skip_cert_verify = parse_bool(&v)
                    .with_context(|| format!("invalid skip-cert-verify value {v:?}"))?;
            }
            "ca" if tls_capable => {
                ensure!(!v.trim().is_empty(), "ca parameter must not be empty");
                ca = Some(PathBuf::from(v.as_ref()));
            }
            _ if matches!(scheme.as_str(), "http" | "https") => {
                passthrough_query.push((k.into_owned(), v.into_owned()));
            }
            other => bail!("unsupported query parameter {other:?} for {scheme}:// DNS server"),
        }
    }

    if matches!(scheme.as_str(), "udp" | "tcp" | "tls" | "quic") {
        ensure!(
            url.path().is_empty() || url.path() == "/",
            "path is not supported for {scheme}:// DNS server"
        );
    }

    let label = format!("{scheme}://{}:{port}", format_host_display(&host));
    let transport = match scheme.as_str() {
        "udp" => Transport::Udp { host, port },
        "tcp" => Transport::Tcp {
            host,
            port,
            pool: Arc::default(),
        },
        "tls" => {
            let server_name = sni.unwrap_or(host_str);
            validate_server_name(&server_name)?;
            let tls = build_tls_config(ca.as_deref(), skip_cert_verify, vec![b"dot".to_vec()])?;
            Transport::Dot {
                host,
                port,
                sni: server_name,
                tls,
                pool: Arc::default(),
            }
        }
        "https" | "http" => {
            let path = if url.path().is_empty() || url.path() == "/" {
                "/dns-query".to_owned()
            } else {
                url.path().to_owned()
            };
            let path_and_query = if passthrough_query.is_empty() {
                path
            } else {
                let mut tmp = Url::parse("http://placeholder.invalid")?;
                tmp.set_path(&path);
                tmp.query_pairs_mut().extend_pairs(passthrough_query);
                match tmp.query() {
                    Some(q) => format!("{}?{q}", tmp.path()),
                    None => tmp.path().to_owned(),
                }
            };
            let authority_host = sni.clone().unwrap_or_else(|| format_host_display(&host));
            let authority = if port == default_port {
                authority_host
            } else {
                format!("{authority_host}:{port}")
            };
            let tls = if scheme == "https" {
                let server_name = sni.unwrap_or(host_str);
                validate_server_name(&server_name)?;
                let cfg =
                    build_tls_config(ca.as_deref(), skip_cert_verify, vec![b"http/1.1".to_vec()])?;
                Some((server_name, cfg))
            } else {
                None
            };
            Transport::Doh {
                host,
                port,
                authority,
                path_and_query,
                tls,
                pool: Arc::default(),
            }
        }
        "quic" => {
            let server_name = sni.unwrap_or(host_str);
            validate_server_name(&server_name)?;
            let tls = build_tls_config(ca.as_deref(), skip_cert_verify, vec![b"doq".to_vec()])?;
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
                .map_err(|e| anyhow!("invalid DoQ TLS config: {e}"))?;
            let quic = quinn::ClientConfig::new(Arc::new(crypto));
            Transport::Doq {
                host,
                port,
                sni: server_name,
                quic,
                pool: Arc::default(),
            }
        }
        _ => unreachable!(),
    };

    Ok(Upstream { label, transport })
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn format_host_display(host: &HostTarget) -> String {
    match host {
        HostTarget::Ip(ip) => format_ip(*ip),
        HostTarget::Domain(d) => d.clone(),
    }
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => bail!("expected true or false"),
    }
}

fn validate_server_name(name: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(name.to_owned()).map_err(|_| anyhow!("invalid TLS server name {name:?}"))
}

fn build_tls_config(
    ca: Option<&Path>,
    skip_cert_verify: bool,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if skip_cert_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = ca {
            let mut count = 0usize;
            for cert in CertificateDer::pem_file_iter(ca_path)
                .with_context(|| format!("failed to read CA file {}", ca_path.display()))?
            {
                let cert = cert.context("invalid PEM certificate in CA file")?;
                roots.add(cert)?;
                count += 1;
            }
            ensure!(
                count > 0,
                "CA file {} contains no certificates",
                ca_path.display()
            );
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn make_query(name: Name, kind: RecordType) -> Message {
    let mut msg = Message::new();
    msg.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, kind));
    msg
}

fn answer_ttl(msg: &Message) -> Duration {
    // Include CNAMEs: a cached address is only valid while its chain is valid.
    msg.answers()
        .iter()
        .map(|record| Duration::from_secs(record.ttl().into()))
        .min()
        .unwrap_or(Duration::MAX)
}

fn extract_ips<F>(msg: &Message, v6: bool, usable: &F) -> Vec<IpAddr>
where
    F: Fn(IpAddr) -> bool,
{
    let mut out = Vec::new();
    for rec in msg.answers() {
        let Some(rdata) = rec.data() else {
            continue;
        };
        let ip = match rdata {
            RData::A(A(v4)) if !v6 => IpAddr::V4(*v4),
            RData::AAAA(AAAA(v6_addr)) if v6 => IpAddr::V6(*v6_addr),
            _ => continue,
        };
        if usable(ip) {
            out.push(ip);
        }
    }
    out
}

async fn try_addrs<F, Fut>(addrs: &[SocketAddr], limit: Duration, f: F) -> Result<Message>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    try_addrs_with_timeout(addrs, limit, MIN_ADDR_ATTEMPT_TIMEOUT.min(limit / 4), f).await
}

async fn try_addrs_with_timeout<F, Fut>(
    addrs: &[SocketAddr],
    total_timeout: Duration,
    min_attempt_timeout: Duration,
    mut f: F,
) -> Result<Message>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    let deadline = Instant::now() + total_timeout;
    let mut last_err = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let left = (addrs.len() - idx) as u32;
        let attempt_timeout = (remaining / left).max(min_attempt_timeout).min(remaining);
        match timeout(attempt_timeout, f(addr)).await {
            Ok(Ok(msg)) => return Ok(msg),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => last_err = Some(anyhow!("DNS server {addr} timed out")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no DNS server address available")))
}

fn system_supports(query: &Query, ipv6: bool) -> bool {
    query.query_class() == DNSClass::IN
        && (query.query_type() == RecordType::A || (ipv6 && query.query_type() == RecordType::AAAA))
}

async fn exchange_system<F>(
    request: &Message,
    ipv6: bool,
    usable: &F,
    system_cache: &AnswerCache,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool,
{
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true);
    let Some(query) = request.queries().first() else {
        response.set_response_code(ResponseCode::FormErr);
        return Ok(response);
    };
    response.add_query(query.clone());
    let v6 = query.query_type() == RecordType::AAAA;
    if !system_supports(query, ipv6) {
        return Ok(response);
    }
    let name = query.name().to_ascii();
    let host = name.trim_end_matches('.');
    match system_cache
        .lookup_or_resolve(host, || async {
            let addrs = timeout(UPSTREAM_TIMEOUT, tokio::net::lookup_host((host, 0)))
                .await
                .context("system DNS lookup timed out")??;
            let mut raw_count = 0usize;
            let mut seen = HashSet::new();
            let mut ips = Vec::new();
            for addr in addrs {
                raw_count += 1;
                let ip = addr.ip();
                if usable(ip) && seen.insert(ip) {
                    ips.push(ip);
                }
            }
            if raw_count > 0 && ips.is_empty() {
                tracing::warn!(
                    host,
                    "system DNS upstream returned only fake-IP addresses; possible getaddrinfo recursion"
                );
            }
            Ok::<_, anyhow::Error>((ips, Duration::MAX))
        })
        .await
    {
        Ok(ips) => {
            for ip in ips {
                if !usable(ip) {
                    continue;
                }
                let data = match ip {
                    IpAddr::V4(v4) if !v6 => RData::A(A(v4)),
                    IpAddr::V6(v6_addr) if v6 => RData::AAAA(AAAA(v6_addr)),
                    _ => continue,
                };
                response.add_answer(Record::from_rdata(query.name().clone(), 0, data));
            }
        }
        Err(_) => {
            response.set_response_code(ResponseCode::ServFail);
        }
    }
    Ok(response)
}

async fn exchange_udp(
    addr: SocketAddr,
    wire: &[u8],
    expected_id: u16,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Message> {
    let std_socket = calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), bind)?;
    let socket = UdpSocket::from_std(std_socket)?;
    socket.connect(addr).await?;
    socket.send(wire).await?;
    let mut buf = vec![0u8; MAX_DNS_MESSAGE];
    let n = socket.recv(&mut buf).await?;
    let resp = match Message::from_vec(&buf[..n]) {
        Ok(resp) => resp,
        Err(udp_err) => {
            tracing::debug!(
                %addr,
                %udp_err,
                "failed to parse UDP DNS response; retrying over TCP"
            );
            return exchange_tcp(addr, wire, expected_id, None, bind)
                .await
                .map_err(|_| udp_err.into());
        }
    };
    ensure!(
        resp.message_type() == MessageType::Response,
        "DNS UDP reply is not a response"
    );
    ensure!(resp.id() == expected_id, "DNS UDP response ID mismatch");
    if resp.truncated() {
        return exchange_tcp(addr, wire, expected_id, None, bind).await;
    }
    Ok(resp)
}

async fn exchange_framed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &[u8],
    expected_id: u16,
    label: &str,
) -> Result<Message> {
    write_framed(stream, wire).await?;
    let resp_bytes = read_framed(stream).await?;
    let resp = Message::from_vec(&resp_bytes)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "{label} reply is not a response"
    );
    ensure!(resp.id() == expected_id, "{label} response ID mismatch");
    Ok(resp)
}

async fn exchange_tcp(
    addr: SocketAddr,
    wire: &[u8],
    expected_id: u16,
    pool: Option<&StreamPool<TcpStream>>,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Message> {
    if let Some(pool) = pool
        && let Some(mut stream) = pool.take(addr)
        && let Ok(resp) = exchange_framed(&mut stream, wire, expected_id, "DNS TCP").await
    {
        pool.put(addr, stream);
        return Ok(resp);
    }
    let mut stream = calibox_transport::net::connect_with_tfo_and_bind(addr, false, bind).await?;
    let resp = exchange_framed(&mut stream, wire, expected_id, "DNS TCP").await?;
    if let Some(pool) = pool {
        pool.put(addr, stream);
    }
    Ok(resp)
}

async fn exchange_dot(
    addr: SocketAddr,
    sni: &str,
    tls_config: Arc<ClientConfig>,
    wire: &[u8],
    expected_id: u16,
    pool: &StreamPool<TlsStream<TcpStream>>,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Message> {
    if let Some(mut tls) = pool.take(addr)
        && let Ok(resp) = exchange_framed(&mut tls, wire, expected_id, "DoT").await
    {
        pool.put(addr, tls);
        return Ok(resp);
    }
    let tcp = calibox_transport::net::connect_with_tfo_and_bind(addr, false, bind).await?;
    let server_name = validate_server_name(sni)?;
    let mut tls = TlsConnector::from(tls_config)
        .connect(server_name, tcp)
        .await?;
    let resp = exchange_framed(&mut tls, wire, expected_id, "DoT").await?;
    pool.put(addr, tls);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn exchange_doh(
    addr: SocketAddr,
    authority: &str,
    path_and_query: &str,
    tls: Option<&(String, Arc<ClientConfig>)>,
    zero_id_wire: &[u8],
    orig_id: u16,
    pool: &DohPool,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Message> {
    if let Some(mut pooled) = pool.take(addr)
        && let Ok(body) =
            send_doh_on_sender(&mut pooled.sender, authority, path_and_query, zero_id_wire).await
    {
        pool.put(addr, pooled);
        let mut resp = Message::from_vec(&body)?;
        ensure!(
            resp.message_type() == MessageType::Response,
            "DoH reply is not a response"
        );
        resp.set_id(orig_id);
        return Ok(resp);
    }
    let mut conn = dial_doh(addr, tls, bind).await?;
    let body =
        send_doh_on_sender(&mut conn.sender, authority, path_and_query, zero_id_wire).await?;
    pool.put(addr, conn);
    let mut resp = Message::from_vec(&body)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "DoH reply is not a response"
    );
    resp.set_id(orig_id);
    Ok(resp)
}

async fn dial_doh(
    addr: SocketAddr,
    tls: Option<&(String, Arc<ClientConfig>)>,
    bind: &calibox_transport::net::BindOptions,
) -> Result<PooledDohConn> {
    let tcp = calibox_transport::net::connect_with_tfo_and_bind(addr, false, bind).await?;
    if let Some((sni, tls_config)) = tls {
        let server_name = validate_server_name(sni)?;
        let stream = TlsConnector::from(tls_config.clone())
            .connect(server_name, tcp)
            .await?;
        handshake_doh_http1(stream).await
    } else {
        handshake_doh_http1(tcp).await
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn handshake_doh_http1<S>(stream: S) -> Result<PooledDohConn>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));
    Ok(PooledDohConn {
        sender,
        _driver: driver,
        last_used: Instant::now(),
    })
}

async fn send_doh_on_sender(
    sender: &mut http1::SendRequest<Full<Bytes>>,
    authority: &str,
    path_and_query: &str,
    wire: &[u8],
) -> Result<Vec<u8>> {
    sender.ready().await?;
    let req = Request::post(path_and_query)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire)))?;
    let res = sender.send_request(req).await?;
    let status = res.status();
    ensure!(status.is_success(), "DoH server returned HTTP {status}");
    let mut body = res.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            ensure!(
                out.len().saturating_add(data.len()) <= MAX_DNS_MESSAGE,
                "invalid DoH response length: > {MAX_DNS_MESSAGE}"
            );
            out.extend_from_slice(&data);
        }
    }
    ensure!(!out.is_empty(), "invalid DoH response length: 0");
    Ok(out)
}

async fn exchange_doq(
    addr: SocketAddr,
    sni: &str,
    quic_config: quinn::ClientConfig,
    zero_id_wire: &[u8],
    orig_id: u16,
    pool: &DoqPool,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Message> {
    let (conn, reused) = pool.get_or_connect(addr, sni, &quic_config, bind).await?;
    match doq_query(&conn, zero_id_wire, orig_id).await {
        Ok(resp) => Ok(resp),
        Err(_) if reused => {
            pool.evict_if_same(addr, conn.stable_id());
            let (fresh, _) = pool.get_or_connect(addr, sni, &quic_config, bind).await?;
            match doq_query(&fresh, zero_id_wire, orig_id).await {
                Ok(resp) => Ok(resp),
                Err(err) => {
                    pool.evict_if_same(addr, fresh.stable_id());
                    Err(err)
                }
            }
        }
        Err(err) => {
            pool.evict_if_same(addr, conn.stable_id());
            Err(err)
        }
    }
}

async fn doq_query(
    conn: &quinn::Connection,
    zero_id_wire: &[u8],
    orig_id: u16,
) -> Result<Message> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let len = u16::try_from(zero_id_wire.len()).context("DNS message too large for DoQ")?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(zero_id_wire).await?;
    send.finish()?;
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    ensure!(resp_len > 0, "empty DoQ response");
    let mut resp_bytes = vec![0u8; resp_len];
    recv.read_exact(&mut resp_bytes).await?;
    let mut resp = Message::from_vec(&resp_bytes)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "DoQ reply is not a response"
    );
    resp.set_id(orig_id);
    Ok(resp)
}

async fn write_framed<S: AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) -> Result<()> {
    let len = u16::try_from(payload.len()).context("DNS message too large for framed transport")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let len = stream.read_u16().await? as usize;
    ensure!(len > 0, "empty framed DNS response");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp_with_code(code: ResponseCode) -> Message {
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response)
            .set_response_code(code);
        msg
    }

    #[test]
    fn base_nameservers_default_to_ns_entries_without_hostnames() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let ns = list(&["https://dns.google/dns-query", "tls://1.1.1.1", "local", "8.8.8.8"]);
        assert_eq!(base_nameservers(&[], &ns), list(&["tls://1.1.1.1", "local", "8.8.8.8"]));
        assert_eq!(base_nameservers(&list(&["9.9.9.9"]), &ns), list(&["9.9.9.9"]));
        assert!(base_nameservers(&[], &ns[..1]).is_empty());
    }

    #[tokio::test]
    async fn collect_first_ok_skips_refused_formerr_notimp_and_servfail() -> Result<()> {
        for rcode in [
            ResponseCode::Refused,
            ResponseCode::FormErr,
            ResponseCode::NotImp,
            ResponseCode::ServFail,
        ] {
            let mut set = JoinSet::new();
            set.spawn(async move { ("fast-bad".to_owned(), Ok(resp_with_code(rcode))) });
            set.spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                (
                    "slow-good".to_owned(),
                    Ok(resp_with_code(ResponseCode::NoError)),
                )
            });
            let winner = collect_first_ok(set).await?;
            assert_eq!(winner.response_code(), ResponseCode::NoError);
        }
        Ok(())
    }

    #[tokio::test]
    async fn collect_first_ok_returns_first_retryable_rcode_when_all_fail() -> Result<()> {
        let mut set = JoinSet::new();
        set.spawn(async move {
            (
                "first-refused".to_owned(),
                Ok(resp_with_code(ResponseCode::Refused)),
            )
        });
        set.spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            (
                "second-servfail".to_owned(),
                Ok(resp_with_code(ResponseCode::ServFail)),
            )
        });
        set.spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            ("third-err".to_owned(), Err(anyhow!("network error")))
        });
        let fallback = collect_first_ok(set).await?;
        assert_eq!(fallback.response_code(), ResponseCode::Refused);
        Ok(())
    }
}
