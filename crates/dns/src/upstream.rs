use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use super::{
    debug::AnswerCache,
    dial::{Dial, FindOutbound, Peer, PoolKey, QueryNode},
    filter::RuleFilter,
    lab::{
        DnsLabConfig, DnsLabOverrides, DnsLabQ2Type, DnsLabStrategy, MAX_PADDING_BYTES,
        MAX_POINTER_CHAIN_DEPTH, MIN_PADDING_BYTES, MIN_POINTER_CHAIN_DEPTH, build_lab_dns_query,
        parse_decoy_domain,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use calibox_transport::Stream;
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
use parking_lot::{Mutex, RwLock};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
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
const UNAVAILABLE_THRESHOLD: u64 = 2;
const UNAVAILABLE_COOLDOWN: Duration = Duration::from_secs(30);
const PROBE_HEAD_START: Duration = Duration::from_millis(50);

const FAILURES_MASK: u64 = 0xff;
const RETRY_SHIFT: u32 = 8;

#[derive(Debug)]
struct Unavailable(anyhow::Error);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Unavailable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

fn unavailable<E: Into<anyhow::Error>>(err: E) -> anyhow::Error {
    let err = err.into();
    if err.downcast_ref::<crate::Retired>().is_some() || err.downcast_ref::<Unavailable>().is_some()
    {
        return err;
    }
    Unavailable(err).into()
}

fn is_unavailable(err: &anyhow::Error) -> bool {
    err.downcast_ref::<crate::Retired>().is_none() && err.downcast_ref::<Unavailable>().is_some()
}

struct AtomicHealth {
    base: tokio::time::Instant,
    state: AtomicU64,
}

impl Default for AtomicHealth {
    fn default() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            state: AtomicU64::new(0),
        }
    }
}

impl AtomicHealth {
    fn is_clean(&self) -> bool {
        self.state.load(Ordering::Relaxed) == 0
    }

    fn is_demoted(&self) -> bool {
        (self.state.load(Ordering::Acquire) >> RETRY_SHIFT) != 0
    }

    fn offset_ms(&self, now: tokio::time::Instant) -> u64 {
        now.duration_since(self.base).as_millis() as u64
    }

    fn record_alive(&self) {
        if self.state.load(Ordering::Relaxed) != 0 {
            self.state.store(0, Ordering::Release);
        }
    }

    fn record_unavailable(&self, now: tokio::time::Instant) {
        let retry_enc = self
            .offset_ms(now)
            .saturating_add(UNAVAILABLE_COOLDOWN.as_millis() as u64)
            .saturating_add(1);
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let failures = ((cur & FAILURES_MASK) + 1).min(FAILURES_MASK);
            let next = if failures >= UNAVAILABLE_THRESHOLD {
                failures | (retry_enc << RETRY_SHIFT)
            } else {
                failures
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_begin_probe(&self, now: tokio::time::Instant) -> bool {
        let now_ms = self.offset_ms(now);
        let next_retry_enc = now_ms
            .saturating_add(UNAVAILABLE_COOLDOWN.as_millis() as u64)
            .saturating_add(1);
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let retry_enc = cur >> RETRY_SHIFT;
            if retry_enc == 0 || now_ms < retry_enc - 1 {
                return false;
            }
            let next = (cur & FAILURES_MASK) | (next_retry_enc << RETRY_SHIFT);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

fn is_alive_response(res: &Result<Message>) -> bool {
    match res {
        Ok(_) => true,
        Err(err) => err.downcast_ref::<Rejected>().is_some(),
    }
}

#[derive(Default)]
pub(crate) struct ServerHealth {
    direct: Arc<AtomicHealth>,
    has_node_failures: AtomicBool,
    by_node: RwLock<HashMap<Arc<str>, Arc<AtomicHealth>>>,
}

impl ServerHealth {
    fn is_clean(&self, node: Option<&Arc<str>>) -> bool {
        match node {
            None => self.direct.is_clean(),
            Some(_) if !self.has_node_failures.load(Ordering::Relaxed) => true,
            Some(name) => self
                .by_node
                .read()
                .get(name.as_ref())
                .is_none_or(|slot| slot.is_clean()),
        }
    }

    fn is_demoted(&self, node: Option<&Arc<str>>) -> bool {
        match node {
            None => self.direct.is_demoted(),
            Some(_) if !self.has_node_failures.load(Ordering::Acquire) => false,
            Some(name) => self
                .by_node
                .read()
                .get(name.as_ref())
                .is_some_and(|slot| slot.is_demoted()),
        }
    }

    fn slot_or_create(&self, node: Option<&Arc<str>>) -> Arc<AtomicHealth> {
        let Some(name) = node else {
            return Arc::clone(&self.direct);
        };
        if let Some(slot) = self.by_node.read().get(name.as_ref()) {
            return Arc::clone(slot);
        }
        let mut map = self.by_node.write();
        let slot = Arc::clone(map.entry(Arc::clone(name)).or_default());
        self.has_node_failures.store(true, Ordering::Release);
        slot
    }

    fn try_begin_probe(&self, node: Option<&Arc<str>>, now: tokio::time::Instant) -> bool {
        match node {
            None => self.direct.try_begin_probe(now),
            Some(_) if !self.has_node_failures.load(Ordering::Acquire) => false,
            Some(name) => self
                .by_node
                .read()
                .get(name.as_ref())
                .is_some_and(|slot| slot.try_begin_probe(now)),
        }
    }

    fn record_alive(&self, node: Option<&Arc<str>>) {
        match node {
            None => self.direct.record_alive(),
            Some(_) if !self.has_node_failures.load(Ordering::Relaxed) => {}
            Some(name) => {
                if let Some(slot) = self.by_node.read().get(name.as_ref()) {
                    slot.record_alive();
                }
            }
        }
    }

    fn forget(&self) {
        self.direct.record_alive();
        for slot in self.by_node.read().values() {
            slot.record_alive();
        }
    }

    fn observe(&self, node: Option<&Arc<str>>, res: &Result<Message>) {
        if is_alive_response(res) {
            self.record_alive(node);
        } else if let Err(err) = res
            && is_unavailable(err)
        {
            self.slot_or_create(node)
                .record_unavailable(tokio::time::Instant::now());
        }
    }
}

#[derive(Default)]
pub(crate) struct ServerHealthMap(HashMap<String, Arc<ServerHealth>>);

impl ServerHealthMap {
    fn get_or_insert(&mut self, key: String) -> Arc<ServerHealth> {
        Arc::clone(self.0.entry(key).or_default())
    }
}

struct PooledStream<S> {
    stream: S,
    last_used: Instant,
}

struct StreamPool<S> {
    idle: Mutex<HashMap<PoolKey, Vec<PooledStream<S>>>>,
}

impl<S> Default for StreamPool<S> {
    fn default() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
        }
    }
}

impl<S> StreamPool<S> {
    fn take(&self, key: &PoolKey) -> Option<S> {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.get_mut(key)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL {
                return Some(entry.stream);
            }
        }
        map.remove(key);
        None
    }

    fn put(&self, key: PoolKey, stream: S) {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.entry(key).or_default();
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
    idle: Mutex<HashMap<PoolKey, Vec<PooledDohConn>>>,
}

impl DohPool {
    fn take(&self, key: &PoolKey) -> Option<PooledDohConn> {
        let now = Instant::now();
        let mut map = self.idle.lock();
        let list = map.get_mut(key)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL
                && !entry.sender.is_closed()
            {
                return Some(entry);
            }
        }
        map.remove(key);
        None
    }

    fn put(&self, key: PoolKey, mut conn: PooledDohConn) {
        if conn.sender.is_closed() {
            return;
        }
        let now = Instant::now();
        conn.last_used = now;
        let mut map = self.idle.lock();
        let list = map.entry(key).or_default();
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
    conns: HashMap<PoolKey, quinn::Connection>,
    in_flight: HashMap<PoolKey, (u64, tokio::sync::watch::Receiver<DoqFlightResult>)>,
}

#[derive(Default)]
struct DoqPool {
    state: Mutex<DoqPoolState>,
}

struct DoqInFlightGuard<'a> {
    pool: &'a DoqPool,
    key: PoolKey,
    flight_id: u64,
}

impl Drop for DoqInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state_lock();
        if state
            .in_flight
            .get(&self.key)
            .is_some_and(|(id, _)| *id == self.flight_id)
        {
            state.in_flight.remove(&self.key);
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
        peer: &Peer,
        sni: &str,
        quic_config: &quinn::ClientConfig,
        dial: &Dial,
    ) -> Result<(quinn::Connection, bool)> {
        let key = dial.key(peer);
        let (endpoint, generation, flight_id, tx) = loop {
            let wait_rx = {
                let mut state = self.state.lock();
                if let Some(conn) = state.conns.get(&key) {
                    if conn.close_reason().is_none() {
                        return Ok((conn.clone(), true));
                    }
                    state.conns.remove(&key);
                }
                if let Some((_, rx)) = state.in_flight.get(&key) {
                    Some(rx.clone())
                } else {
                    // Direct connections share a socket per address family.
                    let endpoint = match (&dial.node, peer) {
                        (None, Peer::Ip(addr)) => Some((
                            Self::endpoint_for_locked(
                                &mut state.endpoints,
                                addr.is_ipv6(),
                                quic_config,
                                &dial.bind,
                            )?,
                            *addr,
                        )),
                        _ => None,
                    };
                    let flight_id = state.next_flight;
                    state.next_flight = state.next_flight.wrapping_add(1);
                    let generation = state.generation;
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    state.in_flight.insert(key.clone(), (flight_id, rx));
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
                        Some(Err(err)) => return Err(unavailable(anyhow!("{err}"))),
                        None => continue,
                    },
                    Err(_) => continue,
                }
            }
        };

        let _guard = DoqInFlightGuard {
            pool: self,
            key: key.clone(),
            flight_id,
        };
        let connect = async {
            let (endpoint, addr) = match endpoint {
                Some(endpoint) => endpoint,
                None => dial.quic_endpoint(peer).await?,
            };
            Ok::<_, anyhow::Error>(
                endpoint
                    .connect_with(quic_config.clone(), addr, sni)?
                    .await?,
            )
        };
        match connect.await {
            Ok(conn) => {
                {
                    let mut state = self.state.lock();
                    if state
                        .in_flight
                        .get(&key)
                        .is_some_and(|(id, _)| *id == flight_id)
                    {
                        state.in_flight.remove(&key);
                    }
                    if state.generation == generation {
                        state.conns.insert(key, conn.clone());
                    } else {
                        conn.close(quinn::VarInt::from_u32(0), b"");
                    }
                }
                let _ = tx.send(Some(Ok(conn.clone())));
                Ok((conn, false))
            }
            Err(err) => {
                let _ = tx.send(Some(Err(err.to_string())));
                Err(err)
            }
        }
    }

    fn evict_if_same(&self, key: &PoolKey, stable_id: usize) {
        let mut state = self.state.lock();
        if state
            .conns
            .get(key)
            .is_some_and(|c| c.stable_id() == stable_id)
        {
            state.conns.remove(key);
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
    /// The network behind an outbound, asked before the other servers.
    Outbound(String),
    Udp {
        host: HostTarget,
        port: u16,
    },
    Tcp {
        host: HostTarget,
        port: u16,
        pool: Arc<StreamPool<Stream>>,
    },
    Dot {
        host: HostTarget,
        port: u16,
        sni: String,
        tls: Arc<ClientConfig>,
        pool: Arc<StreamPool<TlsStream<Stream>>>,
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
    Lab {
        host: HostTarget,
        port: u16,
        overrides: DnsLabOverrides,
    },
}

impl Transport {
    fn clear_pool(&self) {
        match self {
            Transport::System
            | Transport::Outbound(_)
            | Transport::Udp { .. }
            | Transport::Lab { .. } => {}
            Transport::Tcp { pool, .. } => pool.clear(),
            Transport::Dot { pool, .. } => pool.clear(),
            Transport::Doh { pool, .. } => pool.clear(),
            Transport::Doq { pool, .. } => pool.clear(),
        }
    }
}

#[derive(Clone)]
struct Upstream {
    label: Arc<str>,
    transport: Transport,
    health: Arc<ServerHealth>,
}

/// `dns-filter`. An answer is invalid if a rule matches any of its addresses.
#[derive(Clone, Default)]
pub(crate) struct AnswerFilter {
    pub(crate) rules: RuleFilter,
    /// What clients get if a rule leaves no valid answer, for each rule.
    codes: Arc<Vec<ResponseCode>>,
}

/// The error for an answer that `dns-filter` rejects.
#[derive(Debug)]
pub(crate) struct Rejected {
    /// The first matching rule of the list.
    rule: usize,
    pub(crate) code: ResponseCode,
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the answer is rejected by rule {} of dns-filter",
            self.rule + 1
        )
    }
}

impl std::error::Error for Rejected {}

/// Splits the response code off the end of a `dns-filter` rule. The default is `NXDOMAIN`.
fn split_code(rule: String) -> (String, ResponseCode) {
    if let Some((condition, code)) = rule.rsplit_once(',')
        // In `DOMAIN-KEYWORD,refused`, the last field is the keyword.
        && condition.contains(',')
        && let Some(code) = match code.trim().to_ascii_uppercase().as_str() {
            "NXDOMAIN" => Some(ResponseCode::NXDomain),
            "REFUSED" => Some(ResponseCode::Refused),
            "NOTIMP" => Some(ResponseCode::NotImp),
            "SERVFAIL" => Some(ResponseCode::ServFail),
            "FORMERR" => Some(ResponseCode::FormErr),
            _ => None,
        }
    {
        return (condition.to_owned(), code);
    }
    (rule, ResponseCode::NXDomain)
}

impl AnswerFilter {
    pub(crate) fn new(rules: Vec<String>) -> Self {
        let (rules, codes) = rules.into_iter().map(split_code).unzip();
        Self {
            rules: RuleFilter::new(rules),
            codes: Arc::new(codes),
        }
    }

    /// Fails with [`Rejected`] if a rule matches any of the addresses.
    pub(crate) fn check(&self, host: &str, ips: impl IntoIterator<Item = IpAddr>) -> Result<()> {
        if self.rules.is_empty() {
            return Ok(());
        }
        let rule = ips
            .into_iter()
            .filter_map(|ip| self.rules.first_match(host, Some(ip.to_canonical())))
            .min();
        match rule {
            Some(rule) => Err(Rejected {
                rule,
                code: self.codes[rule],
            }
            .into()),
            None => Ok(()),
        }
    }

    /// The code of the first rule that rejects every address of the name.
    pub(crate) fn blocks(&self, host: &str) -> Option<ResponseCode> {
        let rule = self.rules.first_match(host, None)?;
        Some(self.codes[rule])
    }

    fn check_message(&self, request: &Message, answer: &Message) -> Result<()> {
        let Some(query) = request.queries().first() else {
            return Ok(());
        };
        let ips = answer
            .answers()
            .iter()
            .filter_map(|record| match record.data() {
                Some(RData::A(A(ip))) => Some(IpAddr::V4(*ip)),
                Some(RData::AAAA(AAAA(ip))) => Some(IpAddr::V6(*ip)),
                _ => None,
            });
        self.check(&query.name().to_ascii(), ips)
    }

    /// The same check for an OS lookup, which returns the A and AAAA answers together.
    pub(crate) fn retain_valid(&self, host: &str, ips: &mut Vec<IpAddr>) -> Result<()> {
        let v4 = self.check(host, ips.iter().copied().filter(IpAddr::is_ipv4));
        let v6 = self.check(host, ips.iter().copied().filter(IpAddr::is_ipv6));
        ips.retain(|ip| if ip.is_ipv4() { v4.is_ok() } else { v6.is_ok() });
        if ips.is_empty() { v4.and(v6) } else { Ok(()) }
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
    lab: Arc<DnsLabConfig>,
    outbounds: Arc<OnceLock<Box<FindOutbound>>>,
}

impl UpstreamPool {
    #[allow(dead_code)]
    pub(crate) fn new(nameservers: &[String], default_nameservers: &[String]) -> Result<Self> {
        Self::new_with_policy(
            nameservers,
            default_nameservers,
            None,
            QueryPolicy::default(),
            DnsLabConfig::default(),
        )
    }

    pub(crate) fn new_with_policy(
        nameservers: &[String],
        default_nameservers: &[String],
        interface: Option<&str>,
        policy: QueryPolicy,
        lab: DnsLabConfig,
    ) -> Result<Self> {
        let mut health = ServerHealthMap::default();
        Self::new_with_health(
            nameservers,
            default_nameservers,
            interface,
            policy,
            lab,
            &mut health,
        )
    }

    pub(crate) fn new_with_health(
        nameservers: &[String],
        default_nameservers: &[String],
        interface: Option<&str>,
        policy: QueryPolicy,
        lab: DnsLabConfig,
        health: &mut ServerHealthMap,
    ) -> Result<Self> {
        lab.validate()?;
        if let Some(iface) = interface {
            calibox_transport::net::validate_interface_name(iface)?;
        }
        let bind = calibox_transport::net::BindOptions::default().with_interface(interface);
        let mut bootstrap = Vec::with_capacity(default_nameservers.len());
        for (i, raw) in default_nameservers.iter().enumerate() {
            let parsed = parse_upstream_with_health(raw, true, health)
                .with_context(|| format!("dns.base-ns[{i}] {raw:?}"))?;
            if let Transport::Lab { ref overrides, .. } = parsed.transport {
                lab.apply_lab_overrides(overrides)
                    .with_context(|| format!("dns.base-ns[{i}] {raw:?}"))?;
            }
            bootstrap.push(parsed);
        }
        let mut servers = Vec::with_capacity(nameservers.len());
        for (i, raw) in nameservers.iter().enumerate() {
            let parsed = parse_upstream_with_health(raw, false, health)
                .with_context(|| format!("dns.ns[{i}] {raw:?}"))?;
            if let Transport::Lab { ref overrides, .. } = parsed.transport {
                lab.apply_lab_overrides(overrides)
                    .with_context(|| format!("dns.ns[{i}] {raw:?}"))?;
            }
            servers.push(parsed);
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
            lab: Arc::new(lab),
            outbounds: Arc::default(),
        })
    }

    /// Servers that are only asked through an outbound, which looks up their hostnames itself.
    pub(crate) fn for_tunnel(servers: &[String], fallback: Duration) -> Result<Self> {
        let mut health = ServerHealthMap::default();
        let mut parsed = Vec::with_capacity(servers.len());
        for (i, raw) in servers.iter().enumerate() {
            let server = parse_upstream_with_health(raw, false, &mut health)
                .with_context(|| format!("dns[{i}] {raw:?}"))?;
            ensure!(
                !matches!(server.transport, Transport::System | Transport::Outbound(_)),
                "dns[{i}]: {} cannot be reached through a tunnel",
                server.label
            );
            parsed.push(server);
        }
        Ok(Self {
            servers: Arc::new(parsed),
            bootstrap: Arc::default(),
            bootstrap_cache: Arc::default(),
            system_cache: Arc::default(),
            bind: Default::default(),
            policy: QueryPolicy {
                fallback: Some(fallback),
                ..Default::default()
            },
            lab: Arc::default(),
            outbounds: Arc::default(),
        })
    }

    /// The servers that are given by address.
    pub(crate) fn server_ips(&self) -> impl Iterator<Item = IpAddr> {
        self.servers
            .iter()
            .filter_map(|server| match server.host_port() {
                Some((HostTarget::Ip(ip), _)) => Some(*ip),
                _ => None,
            })
    }

    pub(crate) fn is_configured(&self) -> bool {
        !self.servers.is_empty()
    }

    /// Enough for every server to be asked, with some time to look up their hostnames.
    pub(crate) fn total_timeout(&self) -> Duration {
        let before_last = self.servers.len().saturating_sub(1) as u32;
        self.policy.fallback.unwrap_or_default() * before_last + 2 * UPSTREAM_TIMEOUT
    }

    pub(crate) fn uses_system(&self) -> bool {
        self.servers
            .iter()
            .any(|u| matches!(u.transport, Transport::System))
    }

    /// Servers that did not answer on the old network may answer on the new one.
    pub(crate) fn forget_health(&self) {
        for u in self.servers.iter().chain(self.bootstrap.iter()) {
            u.health.forget();
        }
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
        node: Option<&QueryNode>,
    ) -> Result<Message>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        ensure!(
            !self.servers.is_empty(),
            "no upstream nameserver configured"
        );
        let (own, others): (Vec<_>, Vec<_>) = (self.servers.iter().cloned())
            .partition(|server| matches!(server.transport, Transport::Outbound(_)));
        if let Some(answer) = self
            .ask_outbounds(&own, request, others.is_empty(), node)
            .await?
        {
            return Ok(answer);
        }
        self.exchange_group(&others, request, ipv6, usable, node)
            .await
    }

    pub(crate) fn set_outbounds(&self, find: Box<FindOutbound>) {
        let _ = self.outbounds.set(find);
    }

    /// Asks the `ts://` servers. They come first whatever the order is, because other servers
    /// would say that the names of a private network do not exist. `None` means that the name
    /// belongs to none of these networks. After an error the other servers are not asked, so that
    /// they do not see private names.
    async fn ask_outbounds(
        &self,
        servers: &[Upstream],
        request: &Message,
        any: bool,
        node: Option<&QueryNode>,
    ) -> Result<Option<Message>> {
        let mut failure = None;
        for server in servers {
            let Transport::Outbound(name) = &server.transport else {
                continue;
            };
            let ask = async {
                let find = self
                    .outbounds
                    .get()
                    .context("outbounds are not available here")?;
                // A name whose connections go there is worth waiting for.
                let wait = any || node.is_some_and(|node| *node.name == **name);
                let answer = find(name)?.query_dns(request.to_vec()?, any, wait).await?;
                let answer = answer
                    .map(|answer| crate::decode_dns_message(&answer))
                    .transpose()?;
                if let Some(answer) = &answer {
                    self.policy.filter.check_message(request, answer)?;
                }
                anyhow::Ok(answer)
            };
            let answer = timeout(UPSTREAM_TIMEOUT, ask).await;
            match answer.with_context(|| format!("DNS upstream {} timed out", server.label)) {
                Ok(Ok(Some(answer))) => return Ok(Some(answer)),
                Ok(Ok(None)) => {}
                Ok(Err(error)) | Err(error) => {
                    tracing::debug!(upstream = %server.label, %error, "DNS upstream query failed");
                    failure = Some(error);
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => {
                ensure!(!any, "no DNS server for this name");
                Ok(None)
            }
        }
    }

    pub(crate) async fn lookup_ips<F>(
        &self,
        host: &str,
        ipv6: bool,
        usable: F,
        node: Option<&QueryNode>,
    ) -> Result<(Vec<IpAddr>, Duration)>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        let mut name = Name::from_utf8(host.trim_end_matches('.'))
            .with_context(|| format!("invalid hostname {host:?}"))?;
        name.set_fqdn(true);
        let q4 = make_query(name.clone(), RecordType::A);
        if !ipv6 {
            let r4 = self.exchange(&q4, false, usable.clone(), node).await?;
            return Ok((extract_ips(&r4, false, &usable), answer_ttl(&r4)));
        }
        let q6 = make_query(name, RecordType::AAAA);
        // A fast family may already have expired while the other was pending.
        let started = Instant::now();
        let mut ttl = Duration::MAX;
        let (res4, res6) = tokio::join!(
            self.exchange(&q4, true, usable.clone(), node),
            self.exchange(&q6, true, usable.clone(), node)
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
        node: Option<&QueryNode>,
    ) -> Result<Message>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        // NSS can only answer address queries. An empty synthetic answer must
        // not cancel the network resolvers for other types. It also cannot send
        // queries through an outbound.
        let skip_system = group
            .iter()
            .any(|server| !matches!(server.transport, Transport::System))
            && (node.is_some()
                || request
                    .queries()
                    .first()
                    .is_some_and(|q| !system_supports(q, ipv6)));
        let servers = group
            .iter()
            .filter(|server| !(skip_system && matches!(server.transport, Transport::System)))
            .cloned()
            .collect();
        let dial = Dial {
            bind: self.bind.clone(),
            node: node.cloned(),
        };
        let node_name = dial.node.as_ref().map(|n| n.name.clone());
        query_servers(
            servers,
            self.policy.fallback,
            node_name.as_ref(),
            |upstream, limit| {
                let pool = self.clone();
                let req = request.clone();
                let usable = usable.clone();
                let dial = dial.clone();
                async move {
                    // Looking up the server itself does not count towards its time limit.
                    let addrs = pool
                        .resolve_upstream(&upstream, ipv6, &usable, &dial)
                        .await
                        .map_err(unavailable)?;
                    let msg = exchange_with_addrs(
                        &upstream,
                        &addrs,
                        &req,
                        ipv6,
                        &usable,
                        &pool.system_cache,
                        &dial,
                        &pool.lab,
                        limit,
                    )
                    .await?;
                    pool.policy.filter.check_message(&req, &msg)?;
                    Ok(msg)
                }
            },
        )
        .await
    }

    async fn resolve_upstream<F>(
        &self,
        upstream: &Upstream,
        ipv6: bool,
        usable: &F,
        dial: &Dial,
    ) -> Result<Vec<Peer>>
    where
        F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
    {
        let Some((host, port)) = upstream.host_port() else {
            return Ok(Vec::new());
        };
        let domain = match host {
            HostTarget::Ip(ip) => return Ok(vec![Peer::Ip(SocketAddr::new(*ip, port))]),
            HostTarget::Domain(domain) => domain,
        };
        if dial.node.as_ref().is_some_and(|node| node.remote_dns) {
            return Ok(vec![Peer::Name(domain.clone(), port)]);
        }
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
                                Arc::clone(&self.lab),
                            ),
                            exchange_bootstrap_group(
                                &self.bootstrap,
                                &q6,
                                true,
                                usable.clone(),
                                Arc::clone(&self.system_cache),
                                self.bind.clone(),
                                self.policy.clone(),
                                Arc::clone(&self.lab),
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
                        Arc::clone(&self.lab),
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
                    // Not `Rejected`: this is about the server, not the answer for the client.
                    self.policy
                        .filter
                        .retain_valid(domain, &mut out)
                        .map_err(|err| anyhow!("{err}"))?;
                    out
                };
                ensure!(!collected.is_empty(), "no usable IP for DNS server {domain}");
                Ok::<_, anyhow::Error>((collected, BOOTSTRAP_TTL))
            })
            .await?;
        let addrs: Vec<_> = ips
            .into_iter()
            .filter(|ip| (ipv6 || ip.is_ipv4()) && usable(*ip))
            .map(|ip| Peer::Ip(SocketAddr::new(ip, port)))
            .collect();
        ensure!(!addrs.is_empty(), "no usable IP for DNS server {domain}");
        Ok(addrs)
    }
}

impl Upstream {
    fn host_port(&self) -> Option<(&HostTarget, u16)> {
        match &self.transport {
            Transport::System | Transport::Outbound(_) => None,
            Transport::Udp { host, port }
            | Transport::Tcp { host, port, .. }
            | Transport::Dot { host, port, .. }
            | Transport::Doh { host, port, .. }
            | Transport::Doq { host, port, .. }
            | Transport::Lab { host, port, .. } => Some((host, *port)),
        }
    }

    fn static_addrs(&self) -> Result<Vec<Peer>> {
        match self.host_port() {
            None => Ok(Vec::new()),
            Some((HostTarget::Ip(ip), port)) => Ok(vec![Peer::Ip(SocketAddr::new(*ip, port))]),
            Some((HostTarget::Domain(domain), _)) => {
                bail!("bootstrap DNS server must use an IP address, got {domain:?}")
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn exchange_bootstrap_group<F>(
    group: &[Upstream],
    request: &Message,
    ipv6: bool,
    usable: F,
    system_cache: Arc<AnswerCache>,
    bind: calibox_transport::net::BindOptions,
    policy: QueryPolicy,
    lab: Arc<DnsLabConfig>,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    query_servers(group.to_vec(), policy.fallback, None, |upstream, limit| {
        let req = request.clone();
        let usable = usable.clone();
        let system_cache = Arc::clone(&system_cache);
        let dial = Dial {
            bind: bind.clone(),
            node: None,
        };
        let filter = policy.filter.clone();
        let lab = Arc::clone(&lab);
        async move {
            let addrs = upstream.static_addrs()?;
            let msg = exchange_with_addrs(
                &upstream,
                &addrs,
                &req,
                ipv6,
                &usable,
                &system_cache,
                &dial,
                &lab,
                limit,
            )
            .await?;
            filter.check_message(&req, &msg)?;
            Ok(msg)
        }
    })
    .await
}

struct ProbeOutcome {
    label: Arc<str>,
    result: Result<Message>,
}

async fn query_sequential<Q, Fut>(
    servers: Vec<Upstream>,
    limit: Duration,
    node: Option<&Arc<str>>,
    query: &Q,
) -> Result<Message>
where
    Q: Fn(Upstream, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    let mut failures = Failures::default();
    let last = servers.len().saturating_sub(1);
    for (i, upstream) in servers.into_iter().enumerate() {
        let label = Arc::clone(&upstream.label);
        let health = Arc::clone(&upstream.health);
        // There is nothing left to try after the last server, so it gets the full time.
        let step_limit = if i == last { UPSTREAM_TIMEOUT } else { limit };
        let res = query(upstream, step_limit).await;
        health.observe(node, &res);
        if let Some(msg) = failures.accept(&label, res) {
            return Ok(msg);
        }
    }
    failures.finish()
}

async fn await_with_probe<Fut>(
    active_probe: &mut Option<tokio::sync::oneshot::Receiver<ProbeOutcome>>,
    failures: &mut Failures,
    label: Arc<str>,
    health: Arc<ServerHealth>,
    node: Option<&Arc<str>>,
    fut: Fut,
) -> Option<Message>
where
    Fut: std::future::Future<Output = Result<Message>>,
{
    let Some(mut rx) = active_probe.take() else {
        let res = fut.await;
        health.observe(node, &res);
        return failures.accept(&label, res);
    };
    tokio::pin!(fut);
    tokio::select! {
        probe = &mut rx => {
            if let Ok(ProbeOutcome { label: p_label, result: p_res }) = probe
                && let Some(msg) = failures.accept(&p_label, p_res)
            {
                return Some(msg);
            }
            let res = fut.await;
            health.observe(node, &res);
            failures.accept(&label, res)
        }
        res = &mut fut => {
            health.observe(node, &res);
            if let Some(msg) = failures.accept(&label, res) {
                return Some(msg);
            }
            *active_probe = Some(rx);
            None
        }
    }
}

/// Calls `query` with each server and its time limit, all at once or in order.
async fn query_servers<Q, Fut>(
    mut servers: Vec<Upstream>,
    fallback: Option<Duration>,
    node: Option<&Arc<str>>,
    query: Q,
) -> Result<Message>
where
    Q: Fn(Upstream, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<Message>> + Send + 'static,
{
    if servers.len() == 1 {
        let upstream = servers.remove(0);
        let health = Arc::clone(&upstream.health);
        let res = query(upstream, UPSTREAM_TIMEOUT).await;
        health.observe(node, &res);
        return res;
    }
    let Some(limit) = fallback else {
        let mut set = JoinSet::new();
        for upstream in servers {
            let label = Arc::clone(&upstream.label);
            let answer = query(upstream, UPSTREAM_TIMEOUT);
            set.spawn(async move { (label, answer.await) });
        }
        return collect_first_ok(set).await;
    };
    if servers.iter().all(|u| u.health.is_clean(node)) {
        return query_sequential(servers, limit, node, &query).await;
    }

    let mut healthy_remaining = 0usize;
    let mut queue = VecDeque::with_capacity(servers.len());
    for u in servers {
        let demoted = u.health.is_demoted(node);
        if !demoted {
            healthy_remaining += 1;
        }
        queue.push_back((u, demoted));
    }
    if healthy_remaining == 0 || healthy_remaining == queue.len() {
        let plain = queue.into_iter().map(|(u, _)| u).collect();
        return query_sequential(plain, limit, node, &query).await;
    }

    let mut failures = Failures::default();
    let mut deferred = VecDeque::new();
    let mut probed_once = false;
    let mut active_probe: Option<tokio::sync::oneshot::Receiver<ProbeOutcome>> = None;

    while let Some((upstream, demoted)) = queue.pop_front() {
        if demoted && healthy_remaining > 0 {
            let can_probe = !probed_once
                && upstream
                    .health
                    .try_begin_probe(node, tokio::time::Instant::now());
            if !can_probe {
                deferred.push_back(upstream);
                continue;
            }
            probed_once = true;
            let label = Arc::clone(&upstream.label);
            let health = Arc::clone(&upstream.health);
            let probe_node = node.cloned();
            let fut = query(upstream, limit);
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let res = fut.await;
                if is_alive_response(&res) {
                    health.record_alive(probe_node.as_ref());
                }
                let _ = tx.send(ProbeOutcome { label, result: res });
            });
            let head_start = PROBE_HEAD_START.min(limit / 4);
            match timeout(head_start, &mut rx).await {
                Ok(Ok(ProbeOutcome { label, result })) => {
                    if let Some(msg) = failures.accept(&label, result) {
                        return Ok(msg);
                    }
                }
                Ok(Err(_)) => {}
                Err(_) => active_probe = Some(rx),
            }
            continue;
        }
        if !demoted {
            healthy_remaining -= 1;
        }
        let step_limit = if queue.is_empty() && deferred.is_empty() {
            UPSTREAM_TIMEOUT
        } else {
            limit
        };
        let label = Arc::clone(&upstream.label);
        let health = Arc::clone(&upstream.health);
        let fut = query(upstream, step_limit);
        if let Some(msg) =
            await_with_probe(&mut active_probe, &mut failures, label, health, node, fut).await
        {
            return Ok(msg);
        }
    }

    while let Some(upstream) = deferred.pop_front() {
        let step_limit = if deferred.is_empty() {
            UPSTREAM_TIMEOUT
        } else {
            limit
        };
        let label = Arc::clone(&upstream.label);
        let health = Arc::clone(&upstream.health);
        let fut = query(upstream, step_limit);
        if let Some(msg) =
            await_with_probe(&mut active_probe, &mut failures, label, health, node, fut).await
        {
            return Ok(msg);
        }
    }

    if let Some(rx) = active_probe
        && let Ok(ProbeOutcome { label, result }) = rx.await
        && let Some(msg) = failures.accept(&label, result)
    {
        return Ok(msg);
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
    rejected: bool,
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
                self.fail(err);
            }
        }
        None
    }

    /// `Rejected` is only kept if every server was rejected, with the first rule of the list.
    fn fail(&mut self, err: anyhow::Error) {
        let rule = |err: &anyhow::Error| err.downcast_ref::<Rejected>().map(|r| r.rule);
        self.rejected |= rule(&err).is_some();
        let replace = match (self.error.as_ref().map(rule), rule(&err)) {
            (Some(None), Some(_)) => false,
            (Some(Some(old)), Some(new)) => new < old,
            _ => true,
        };
        if replace {
            self.error = Some(err);
        }
    }

    fn finish(self) -> Result<Message> {
        if let Some(msg) = self.response {
            // The code of one server would look like the code of a `dns-filter` rule.
            ensure!(
                !self.rejected,
                "DNS upstreams gave a rejected answer and {}",
                msg.response_code()
            );
            return Ok(msg);
        }
        Err(self
            .error
            .unwrap_or_else(|| anyhow!("all DNS upstreams failed")))
    }
}

async fn collect_first_ok<L: AsRef<str> + Send + 'static>(
    mut set: JoinSet<(L, Result<Message>)>,
) -> Result<Message> {
    let mut failures = Failures::default();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((label, result)) => {
                if let Some(msg) = failures.accept(label.as_ref(), result) {
                    set.abort_all();
                    return Ok(msg);
                }
            }
            Err(err) => failures.fail(err.into()),
        }
    }
    failures.finish()
}

#[allow(clippy::too_many_arguments)]
async fn exchange_with_addrs<F>(
    upstream: &Upstream,
    addrs: &[Peer],
    request: &Message,
    ipv6: bool,
    usable: &F,
    system_cache: &AnswerCache,
    dial: &Dial,
    lab: &DnsLabConfig,
    limit: Duration,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    let fut = async {
        match &upstream.transport {
            Transport::System => exchange_system(request, ipv6, usable, system_cache).await,
            Transport::Outbound(_) => bail!("{} was already asked", upstream.label),
            Transport::Udp { .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_udp(addr, &wire, request.id(), dial)
                })
                .await
            }
            Transport::Lab { overrides, .. } => {
                let effective = lab.apply_lab_overrides(overrides)?;
                let wire = build_lab_dns_query(request, &effective)?;
                try_addrs(addrs, limit, |addr| {
                    exchange_udp(addr, &wire, request.id(), dial)
                })
                .await
            }
            Transport::Tcp { pool, .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_tcp(addr, &wire, request.id(), Some(pool), dial)
                })
                .await
            }
            Transport::Dot { sni, tls, pool, .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, limit, |addr| {
                    exchange_dot(addr, sni, tls.clone(), &wire, request.id(), pool, dial)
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
                        dial,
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
                    exchange_doq(addr, sni, quic.clone(), &wire, request.id(), pool, dial)
                })
                .await
            }
        }
    };
    // Boxed because the callers nest many futures, more than rustc accepts in one type.
    timeout(limit, Box::pin(fut))
        .await
        .map_err(unavailable)
        .with_context(|| format!("DNS upstream {} timed out", upstream.label))?
}

/// Makes the `ca-file` path of a server relative to the configuration file.
pub fn resolve_ca_in_spec(raw: &str, base: &Path) -> String {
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
            if k == "ca-file" && !v.is_empty() {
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

/// The name of the outbound in a `ts://` server.
pub fn outbound_server(raw: &str) -> Option<&str> {
    let (scheme, name) = raw.trim().split_once("://")?;
    scheme.eq_ignore_ascii_case("ts").then_some(name)
}

/// What finds proxy servers and updates if there is no list for that. An outbound needs these
/// addresses to connect, so its own DNS cannot provide them.
pub(crate) fn without_outbounds(own: &[String], ns: &[String]) -> Vec<String> {
    if !own.is_empty() || !ns.iter().any(|raw| outbound_server(raw).is_some()) {
        return own.to_vec();
    }
    let others = ns.iter().filter(|raw| outbound_server(raw).is_none());
    let others: Vec<_> = others.cloned().collect();
    if others.is_empty() {
        vec!["system".into()]
    } else {
        others
    }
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
    let mut health = ServerHealthMap::default();
    parse_upstream_with_health(raw, require_ip, &mut health)
}

fn parse_upstream_with_health(
    raw: &str,
    require_ip: bool,
    health: &mut ServerHealthMap,
) -> Result<Upstream> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "DNS server must not be empty");
    if is_system(trimmed) {
        return Ok(Upstream {
            label: "system".into(),
            transport: Transport::System,
            health: health.get_or_insert("system".to_owned()),
        });
    }
    if let Some(name) = outbound_server(trimmed) {
        ensure!(
            !name.is_empty(),
            "ts:// needs the name of a Tailscale outbound"
        );
        ensure!(!require_ip, "ts:// is only possible in dns.ns");
        let key = format!("ts://{name}");
        return Ok(Upstream {
            label: trimmed.into(),
            transport: Transport::Outbound(name.to_owned()),
            health: health.get_or_insert(key),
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
                "invalid DNS server {trimmed:?}: expected scheme (udp://, tcp://, tls://, https://, http://, quic://, lab://, ts://), 'local', 'system', or IP[:port]"
            );
        };
        let label = format!("udp://{}:{port}", format_ip(ip));
        let server_health = health.get_or_insert(label.clone());
        return Ok(Upstream {
            label: label.into(),
            transport: Transport::Udp {
                host: HostTarget::Ip(ip),
                port,
            },
            health: server_health,
        });
    }

    let url = Url::parse(trimmed).with_context(|| format!("invalid DNS URL {trimmed:?}"))?;
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "credentials are not supported in DNS URL"
    );
    let scheme = url.scheme().to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "udp" | "tcp" | "lab" => 53,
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
    let mut lab_overrides = DnsLabOverrides::default();
    let tls_capable = matches!(scheme.as_str(), "tls" | "https" | "quic");
    let is_lab = scheme == "lab";
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "sni" if tls_capable => {
                ensure!(!v.trim().is_empty(), "sni parameter must not be empty");
                sni = Some(v.into_owned());
            }
            "disable-cert-verify" if tls_capable => {
                skip_cert_verify = parse_bool(&v)
                    .with_context(|| format!("invalid disable-cert-verify value {v:?}"))?;
            }
            "ca-file" if tls_capable => {
                ensure!(!v.trim().is_empty(), "ca-file parameter must not be empty");
                ca = Some(PathBuf::from(v.as_ref()));
            }
            "strategy" if is_lab => {
                lab_overrides.strategy = Some(
                    v.parse::<DnsLabStrategy>()
                        .with_context(|| format!("invalid strategy value {v:?}"))?,
                );
            }
            "depth" if is_lab => {
                let depth = v
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid depth value {v:?}"))?;
                ensure!(
                    (MIN_POINTER_CHAIN_DEPTH..=MAX_POINTER_CHAIN_DEPTH).contains(&depth),
                    "depth parameter must be {MIN_POINTER_CHAIN_DEPTH}..={MAX_POINTER_CHAIN_DEPTH}, got {depth}"
                );
                lab_overrides.pointer_chain_depth = Some(depth);
            }
            "decoy" if is_lab => {
                parse_decoy_domain(&v).with_context(|| format!("invalid decoy value {v:?}"))?;
                lab_overrides.decoy_domain = Some(v.trim().to_owned());
            }
            "q2-type" if is_lab => {
                lab_overrides.q2_type = Some(
                    v.parse::<DnsLabQ2Type>()
                        .with_context(|| format!("invalid q2-type value {v:?}"))?,
                );
            }
            "padding" if is_lab => {
                let padding = v
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid padding value {v:?}"))?;
                ensure!(
                    (MIN_PADDING_BYTES..=MAX_PADDING_BYTES).contains(&padding),
                    "padding parameter must be {MIN_PADDING_BYTES}..={MAX_PADDING_BYTES}, got {padding}"
                );
                lab_overrides.padding_bytes = Some(padding);
            }
            _ if matches!(scheme.as_str(), "http" | "https") => {
                passthrough_query.push((k.into_owned(), v.into_owned()));
            }
            other => bail!("unsupported query parameter {other:?} for {scheme}:// DNS server"),
        }
    }

    if matches!(scheme.as_str(), "udp" | "tcp" | "tls" | "quic" | "lab") {
        ensure!(
            url.path().is_empty() || url.path() == "/",
            "path is not supported for {scheme}:// DNS server"
        );
    }

    let label = format!("{scheme}://{}:{port}", format_host_display(&host));
    let mut health_key = label.clone();
    let transport = match scheme.as_str() {
        "udp" => Transport::Udp { host, port },
        "lab" => {
            health_key = format!("{label}?{lab_overrides:?}");
            Transport::Lab {
                host,
                port,
                overrides: lab_overrides,
            }
        }
        "tcp" => Transport::Tcp {
            host,
            port,
            pool: Arc::default(),
        },
        "tls" => {
            let server_name = sni.unwrap_or(host_str);
            validate_server_name(&server_name)?;
            health_key = format!("{label}?sni={server_name}&skip={skip_cert_verify}&ca={ca:?}");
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
            health_key = format!(
                "{label}{path_and_query}?auth={authority}&skip={skip_cert_verify}&ca={ca:?}"
            );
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
            health_key = format!("{label}?sni={server_name}&skip={skip_cert_verify}&ca={ca:?}");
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

    Ok(Upstream {
        label: label.into(),
        transport,
        health: health.get_or_insert(health_key),
    })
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

pub(crate) fn build_tls_config(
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

async fn try_addrs<'a, A, F, Fut>(addrs: &'a [A], limit: Duration, f: F) -> Result<Message>
where
    A: std::fmt::Display,
    F: FnMut(&'a A) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    try_addrs_with_timeout(addrs, limit, MIN_ADDR_ATTEMPT_TIMEOUT.min(limit / 4), f).await
}

async fn try_addrs_with_timeout<'a, A, F, Fut>(
    addrs: &'a [A],
    total_timeout: Duration,
    min_attempt_timeout: Duration,
    mut f: F,
) -> Result<Message>
where
    A: std::fmt::Display,
    F: FnMut(&'a A) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    let deadline = Instant::now() + total_timeout;
    let mut last_err = None;
    for (idx, addr) in addrs.iter().enumerate() {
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
            Err(elapsed) => {
                last_err =
                    Some(unavailable(elapsed).context(format!("DNS server {addr} timed out")))
            }
        }
    }
    Err(last_err.unwrap_or_else(|| unavailable(anyhow!("no DNS server address available"))))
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
                .map_err(unavailable)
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
        Err(err) if is_unavailable(&err) => return Err(err),
        Err(_) => {
            response.set_response_code(ResponseCode::ServFail);
        }
    }
    Ok(response)
}

async fn exchange_udp(addr: &Peer, wire: &[u8], expected_id: u16, dial: &Dial) -> Result<Message> {
    let mut socket = match dial.udp(addr).await {
        Ok(socket) => socket,
        // Not every outbound supports UDP.
        Err(error) if dial.node.is_some() => {
            tracing::debug!(%addr, %error, "DNS over UDP is unavailable; using TCP");
            return exchange_tcp(addr, wire, expected_id, None, dial).await;
        }
        Err(error) => return Err(unavailable(error)),
    };
    socket.send(wire.to_vec()).await.map_err(unavailable)?;
    let raw = socket.recv().await.map_err(unavailable)?;
    let resp = match crate::decode_dns_message(&raw) {
        Ok(resp) => resp,
        Err(udp_err) => {
            tracing::debug!(
                %addr,
                %udp_err,
                "failed to parse UDP DNS response; retrying over TCP"
            );
            return exchange_tcp(addr, wire, expected_id, None, dial)
                .await
                .map_err(|_| udp_err);
        }
    };
    ensure!(
        resp.message_type() == MessageType::Response,
        "DNS UDP reply is not a response"
    );
    ensure!(resp.id() == expected_id, "DNS UDP response ID mismatch");
    if resp.truncated() {
        return exchange_tcp(addr, wire, expected_id, None, dial).await;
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
    let resp = crate::decode_dns_message(&resp_bytes)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "{label} reply is not a response"
    );
    ensure!(resp.id() == expected_id, "{label} response ID mismatch");
    Ok(resp)
}

async fn exchange_tcp(
    addr: &Peer,
    wire: &[u8],
    expected_id: u16,
    pool: Option<&StreamPool<Stream>>,
    dial: &Dial,
) -> Result<Message> {
    let key = dial.key(addr);
    if let Some(pool) = pool
        && let Some(mut stream) = pool.take(&key)
        && let Ok(resp) = exchange_framed(&mut stream, wire, expected_id, "DNS TCP").await
    {
        pool.put(key, stream);
        return Ok(resp);
    }
    let mut stream = dial.tcp(addr).await.map_err(unavailable)?;
    let resp = exchange_framed(&mut stream, wire, expected_id, "DNS TCP").await?;
    if let Some(pool) = pool {
        pool.put(key, stream);
    }
    Ok(resp)
}

async fn exchange_dot(
    addr: &Peer,
    sni: &str,
    tls_config: Arc<ClientConfig>,
    wire: &[u8],
    expected_id: u16,
    pool: &StreamPool<TlsStream<Stream>>,
    dial: &Dial,
) -> Result<Message> {
    let key = dial.key(addr);
    if let Some(mut tls) = pool.take(&key)
        && let Ok(resp) = exchange_framed(&mut tls, wire, expected_id, "DoT").await
    {
        pool.put(key, tls);
        return Ok(resp);
    }
    let tcp = dial.tcp(addr).await.map_err(unavailable)?;
    let server_name = validate_server_name(sni)?;
    let mut tls = TlsConnector::from(tls_config)
        .connect(server_name, tcp)
        .await
        .map_err(unavailable)?;
    let resp = exchange_framed(&mut tls, wire, expected_id, "DoT").await?;
    pool.put(key, tls);
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn exchange_doh(
    addr: &Peer,
    authority: &str,
    path_and_query: &str,
    tls: Option<&(String, Arc<ClientConfig>)>,
    zero_id_wire: &[u8],
    orig_id: u16,
    pool: &DohPool,
    dial: &Dial,
) -> Result<Message> {
    let key = dial.key(addr);
    if let Some(mut pooled) = pool.take(&key)
        && let Ok(body) =
            send_doh_on_sender(&mut pooled.sender, authority, path_and_query, zero_id_wire).await
    {
        pool.put(key, pooled);
        let mut resp = crate::decode_dns_message(&body)?;
        ensure!(
            resp.message_type() == MessageType::Response,
            "DoH reply is not a response"
        );
        resp.set_id(orig_id);
        return Ok(resp);
    }
    let mut conn = dial_doh(addr, tls, dial).await.map_err(unavailable)?;
    let body =
        send_doh_on_sender(&mut conn.sender, authority, path_and_query, zero_id_wire).await?;
    pool.put(key, conn);
    let mut resp = crate::decode_dns_message(&body)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "DoH reply is not a response"
    );
    resp.set_id(orig_id);
    Ok(resp)
}

async fn dial_doh(
    addr: &Peer,
    tls: Option<&(String, Arc<ClientConfig>)>,
    dial: &Dial,
) -> Result<PooledDohConn> {
    let tcp = dial.tcp(addr).await?;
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
    sender.ready().await.map_err(unavailable)?;
    let req = Request::post(path_and_query)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire)))?;
    let res = sender.send_request(req).await.map_err(unavailable)?;
    let status = res.status();
    ensure!(status.is_success(), "DoH server returned HTTP {status}");
    let mut body = res.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(unavailable)?;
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
    addr: &Peer,
    sni: &str,
    quic_config: quinn::ClientConfig,
    zero_id_wire: &[u8],
    orig_id: u16,
    pool: &DoqPool,
    dial: &Dial,
) -> Result<Message> {
    let (conn, reused) = pool
        .get_or_connect(addr, sni, &quic_config, dial)
        .await
        .map_err(unavailable)?;
    match doq_query(&conn, zero_id_wire, orig_id).await {
        Ok(resp) => Ok(resp),
        Err(_) if reused => {
            pool.evict_if_same(&dial.key(addr), conn.stable_id());
            let (fresh, _) = pool
                .get_or_connect(addr, sni, &quic_config, dial)
                .await
                .map_err(unavailable)?;
            match doq_query(&fresh, zero_id_wire, orig_id).await {
                Ok(resp) => Ok(resp),
                Err(err) => {
                    pool.evict_if_same(&dial.key(addr), fresh.stable_id());
                    Err(err)
                }
            }
        }
        Err(err) => {
            pool.evict_if_same(&dial.key(addr), conn.stable_id());
            Err(err)
        }
    }
}

async fn doq_query(conn: &quinn::Connection, zero_id_wire: &[u8], orig_id: u16) -> Result<Message> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(unavailable)?;
    let len = u16::try_from(zero_id_wire.len()).context("DNS message too large for DoQ")?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(unavailable)?;
    send.write_all(zero_id_wire).await.map_err(unavailable)?;
    send.finish().map_err(unavailable)?;
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await.map_err(unavailable)?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    ensure!(resp_len > 0, "empty DoQ response");
    let mut resp_bytes = vec![0u8; resp_len];
    recv.read_exact(&mut resp_bytes)
        .await
        .map_err(unavailable)?;
    let mut resp = crate::decode_dns_message(&resp_bytes)?;
    ensure!(
        resp.message_type() == MessageType::Response,
        "DoQ reply is not a response"
    );
    resp.set_id(orig_id);
    Ok(resp)
}

async fn write_framed<S: AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) -> Result<()> {
    let len = u16::try_from(payload.len()).context("DNS message too large for framed transport")?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(unavailable)?;
    stream.write_all(payload).await.map_err(unavailable)?;
    stream.flush().await.map_err(unavailable)?;
    Ok(())
}

async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let len = stream.read_u16().await.map_err(unavailable)? as usize;
    ensure!(len > 0, "empty framed DNS response");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(unavailable)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| (*entry).to_owned()).collect()
    }

    fn resp_with_code(code: ResponseCode) -> Message {
        let mut msg = Message::new();
        msg.set_message_type(MessageType::Response)
            .set_response_code(code);
        msg
    }

    #[test]
    fn base_nameservers_default_to_ns_entries_without_hostnames() {
        let ns = list(&[
            "https://dns.google/dns-query",
            "tls://1.1.1.1",
            "local",
            "8.8.8.8",
        ]);
        assert_eq!(
            base_nameservers(&[], &ns),
            list(&["tls://1.1.1.1", "local", "8.8.8.8"])
        );
        assert_eq!(
            base_nameservers(&list(&["9.9.9.9"]), &ns),
            list(&["9.9.9.9"])
        );
        assert!(base_nameservers(&[], &ns[..1]).is_empty());
    }

    #[test]
    fn outbound_servers_never_find_proxy_servers() {
        let ns = list(&["ts://my net", "8.8.8.8"]);
        assert_eq!(outbound_server(&ns[0]), Some("my net"));
        assert_eq!(base_nameservers(&[], &ns), list(&["8.8.8.8"]));
        assert_eq!(without_outbounds(&[], &ns), list(&["8.8.8.8"]));
        assert_eq!(without_outbounds(&[], &ns[..1]), list(&["system"]));
        assert_eq!(
            without_outbounds(&list(&["9.9.9.9"]), &ns),
            list(&["9.9.9.9"])
        );
        // As before, these lists stay empty and `ns` is used.
        assert!(without_outbounds(&[], &ns[1..]).is_empty());
        assert!(UpstreamPool::new(&list(&["ts://"]), &[]).is_err());
        assert!(UpstreamPool::new(&ns, &ns[..1]).is_err());
        assert!(UpstreamPool::for_tunnel(&ns, Duration::from_secs(1)).is_err());
    }

    struct Network;

    #[async_trait::async_trait]
    impl calibox_transport::Handler for Network {
        async fn connect(&self, _: calibox_transport::Flow) -> Result<Stream> {
            bail!("not used")
        }
        async fn query_dns(&self, query: Vec<u8>, any: bool, _: bool) -> Result<Option<Vec<u8>>> {
            let request = Message::from_vec(&query)?;
            let name = request.queries()[0].name().to_ascii();
            ensure!(name != "broken.net.", "not connected");
            let mut answer = resp_with_code(ResponseCode::NXDomain);
            answer.set_id(request.id());
            Ok((any || name == "own.net.").then_some(answer.to_vec()?))
        }
    }

    #[tokio::test]
    async fn outbound_servers_are_asked_first() {
        let public = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = public.local_addr().unwrap().to_string();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0; 1500];
            while let Ok((len, from)) = public.recv_from(&mut buf).await {
                let request = Message::from_vec(&buf[..len]).unwrap();
                seen.lock().push(request.queries()[0].name().to_ascii());
                let mut answer = resp_with_code(ResponseCode::NoError);
                answer
                    .set_id(request.id())
                    .add_queries(request.queries().to_vec());
                public
                    .send_to(&answer.to_vec().unwrap(), from)
                    .await
                    .unwrap();
            }
        });
        let ask = async |ns: &[&str], name: &str| {
            let pool = UpstreamPool::new(&list(ns), &[]).unwrap();
            pool.set_outbounds(Box::new(|_| Ok(Arc::new(Network))));
            let query = make_query(Name::from_ascii(name).unwrap(), RecordType::A);
            let answer = pool.exchange(&query, true, |_| true, None).await;
            answer.map(|answer| answer.response_code())
        };
        let both = [address.as_str(), "ts://net"];
        assert_eq!(
            ask(&both, "own.net.").await.unwrap(),
            ResponseCode::NXDomain
        );
        assert!(ask(&both, "broken.net.").await.is_err());
        assert_eq!(
            ask(&both, "other.net.").await.unwrap(),
            ResponseCode::NoError
        );
        assert_eq!(
            ask(&both[1..], "other.net.").await.unwrap(),
            ResponseCode::NXDomain
        );
        assert_eq!(*asked.lock(), ["other.net."]);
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
