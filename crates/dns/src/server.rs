use super::{
    dial::{QueryNode, QueryOrigin, QueryRoute, RouteQuery},
    mapping::Mapping,
    quic::QuicSites,
    *,
};
use calibox_transport::Upstream;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

#[cfg(test)]
const MAX_CONCURRENT_QUERIES: usize = 1024;
#[cfg(test)]
const MAX_TCP_CONNECTIONS: usize = 1024;
const CONNECTION_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(3);
const TCP_PRESSURE_IDLE_TIMEOUT: Duration = Duration::from_millis(500);
const QUERY_PERMIT_TIMEOUT: Duration = Duration::from_secs(2);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);
const SYSTEM_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// The same resolver handles explicit queries and intercepted TCP/UDP flows.
#[derive(Clone)]
pub struct Resolver {
    pub pool: Option<Arc<Pool>>,
    /// Only if `enable` is set.
    mapping: Option<Arc<Mapping>>,
    proxy_relookup: bool,
    route: Arc<OnceLock<Box<RouteQuery>>>,
    pub(crate) quic: Arc<QuicSites>,
    /// The TTL of answers from `hosts`.
    ttl: u32,
    ipv6: bool,
    prefer: Preference,
    hosts: Arc<hosts::HostTable>,
    filter: filter::NameFilter,
    answer_filter: upstream::AnswerFilter,
    answers: Arc<debug::AnswerCache>,
    messages: Arc<debug::MessageCache>,
    upstream: upstream::UpstreamPool,
    proxy_server_answers: Arc<debug::AnswerCache>,
    proxy_server_upstream: upstream::UpstreamPool,
    update_answers: Arc<debug::AnswerCache>,
    update_upstream: upstream::UpstreamPool,
    hijack: bool,
    max_concurrent: usize,
    queries: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

impl Resolver {
    pub fn new(config: Config, system_hosts: &str) -> Result<Self> {
        Self::new_with_previous(config, system_hosts, None)
    }

    pub fn new_with_previous(
        config: Config,
        system_hosts: &str,
        previous_pool: Option<&Arc<Pool>>,
    ) -> Result<Self> {
        Self::new_with_perf(
            config,
            system_hosts,
            previous_pool,
            DnsPerf::default(),
            &|_, _| anyhow::bail!("rules are not available here"),
        )
    }

    pub fn new_with_perf(
        mut config: Config,
        system_hosts: &str,
        previous_pool: Option<&Arc<Pool>>,
        perf: DnsPerf,
        compile_rules: filter::CompileRules<'_>,
    ) -> Result<Self> {
        config.normalize();
        config.validate_mode()?;
        let filter = filter::NameFilter::new(std::mem::take(&mut config.fake_ip_filter))
            .map_err(anyhow::Error::msg)?;
        let answer_filter = upstream::AnswerFilter::new(std::mem::take(&mut config.dns_filter));
        compile_filters(&filter, &answer_filter, compile_rules)?;
        if let Some(iface) = config.interface_name.as_deref() {
            calibox_transport::net::validate_interface_name(iface)?;
        }
        let iface = config.interface_name.as_deref();
        let base_ns = upstream::base_nameservers(&config.base_ns, &config.ns);
        ensure!(
            (100..=5000).contains(&config.ns_fallback_timeout),
            "dns.ns-fallback-timeout must be 100..=5000 ms"
        );
        let policy = upstream::QueryPolicy {
            fallback: (config.ns_concurrency_policy == crate::ConcurrencyPolicy::Fallback)
                .then(|| Duration::from_millis(config.ns_fallback_timeout)),
            filter: answer_filter.clone(),
        };
        let lab = config.lab.clone();
        let mut health = upstream::ServerHealthMap::default();
        let mut pool_for = |ns: &[String]| {
            upstream::UpstreamPool::new_with_health(
                ns,
                &base_ns,
                iface,
                policy.clone(),
                lab.clone(),
                &mut health,
            )
        };
        let upstream = pool_for(&config.ns)?;
        // When these are empty, `resolve_specialized` uses `ns`.
        for (list, name) in [
            (&config.proxy_ns, "proxy-ns"),
            (&config.update_ns, "update-ns"),
        ] {
            let has_outbound = list
                .iter()
                .any(|raw| upstream::outbound_server(raw).is_some());
            ensure!(
                !has_outbound,
                "dns.{name}: ts:// is only possible in dns.ns"
            );
        }
        let proxy_server_upstream =
            pool_for(&upstream::without_outbounds(&config.proxy_ns, &config.ns))?;
        let update_upstream =
            pool_for(&upstream::without_outbounds(&config.update_ns, &config.ns))?;
        let ipv6 = config.ipv6;
        let prefer = config.prefer;
        let hosts = if config.enable {
            hosts::HostTable::new(&config.hosts, system_hosts)?
        } else {
            hosts::HostTable::default()
        };
        let hijack = config.dns_hijack;
        let ttl = config.cache.ttl;
        let proxy_relookup = config.proxy_relookup;
        let mapping = config.enable.then(|| Arc::new(Mapping::new(&config.cache)));
        let pool = if config.enable && !config.redir_host() {
            hosts.validate(&config.fake_ip)?;
            if let Some(prev) = previous_pool.filter(|p| p.reusable_for(&config)) {
                Some(Arc::clone(prev))
            } else {
                Some(Arc::new(Pool::open(config)?))
            }
        } else {
            config.cache.validate()?;
            config.fake_ip.validate()?;
            None
        };
        let max_concurrent = perf.max_concurrent.clamp(16, 65536);
        Ok(Self {
            pool,
            mapping,
            proxy_relookup,
            route: Arc::default(),
            quic: Arc::default(),
            ttl,
            ipv6,
            prefer,
            hosts: Arc::new(hosts),
            filter,
            answer_filter,
            answers: Arc::new(debug::AnswerCache::with_perf(
                debug::DEFAULT_CACHE_TTL,
                perf.answer_cache_min,
                perf.answer_cache_max,
                perf.dynamic_scaling,
            )),
            messages: Arc::new(debug::MessageCache::with_perf(
                perf.message_cache_min,
                perf.message_cache_max,
                perf.dynamic_scaling,
            )),
            upstream,
            proxy_server_answers: Arc::new(debug::AnswerCache::with_perf(
                debug::DEFAULT_CACHE_TTL,
                perf.answer_cache_min,
                perf.answer_cache_max,
                perf.dynamic_scaling,
            )),
            proxy_server_upstream,
            update_answers: Arc::new(debug::AnswerCache::with_perf(
                debug::DEFAULT_CACHE_TTL,
                perf.answer_cache_min,
                perf.answer_cache_max,
                perf.dynamic_scaling,
            )),
            update_upstream,
            hijack,
            max_concurrent,
            queries: Arc::new(Semaphore::new(max_concurrent)),
            connections: Arc::new(Semaphore::new(max_concurrent)),
        })
    }

    /// Compiles the filter rules again after the files they refer to changed.
    pub fn reload_filters(&self, compile_rules: filter::CompileRules<'_>) -> Result<()> {
        compile_filters(&self.filter, &self.answer_filter, compile_rules)?;
        // These answers were checked with the old rules.
        if !self.answer_filter.rules.is_empty() {
            self.flush_dns();
        }
        Ok(())
    }

    /// Sets how queries to `ns` are sent. Without this, or for the other lists, they are direct.
    pub fn set_route(&self, route: Box<RouteQuery>) {
        let _ = self.route.set(route);
    }

    /// Sets where the `ts://` servers of `ns` are found.
    pub fn set_outbounds(&self, find: Box<crate::FindOutbound>) {
        self.upstream.set_outbounds(find);
    }

    /// Sets which domains get HTTPS records for HTTP/3.
    pub fn set_prefer_quic(&self, find: Box<crate::PreferQuic>) {
        self.quic.set_find(find);
    }

    /// Whether a client was told shortly before that this site accepts HTTP/3.
    pub fn told_quic(&self, host: &str) -> bool {
        self.quic.told(host)
    }

    fn route(&self, name: &str, origin: QueryOrigin) -> Result<QueryRoute> {
        match self.route.get() {
            Some(route) => route(name, origin),
            None => Ok(QueryRoute::Direct),
        }
    }

    /// The domain a client got this real address for.
    pub fn mapped_domain(&self, ip: IpAddr) -> Option<String> {
        self.mapping.as_ref()?.domain(ip)
    }

    /// Whether a proxy gets this domain instead of its address, with `proxy-relookup`. Addresses
    /// from `hosts` are kept, because the proxy does not know them.
    pub fn relooks_up(&self, domain: &str) -> bool {
        self.proxy_relookup && self.hosts.lookup(domain).is_none()
    }

    /// Clients keep using the addresses they got before a reload.
    pub fn keep_mapping(&mut self, previous: &Self) {
        if let (Some(mapping), Some(previous)) = (&mut self.mapping, &previous.mapping)
            && mapping.same_limits(previous)
        {
            *mapping = previous.clone();
        }
    }

    /// Forgets which addresses belong to which domain.
    pub fn flush_mapping(&self) -> bool {
        self.mapping
            .as_ref()
            .inspect(|mapping| mapping.clear())
            .is_some()
    }

    pub fn flush_dns(&self) {
        self.quic.flush();
        self.flush_answers();
    }

    fn flush_answers(&self) {
        self.answers.flush();
        self.messages.flush();
        self.upstream.flush();
        self.proxy_server_answers.flush();
        self.proxy_server_upstream.flush();
        self.update_answers.flush();
        self.update_upstream.flush();
    }

    pub fn maintain_caches(&self, idle_timeout: Duration) -> bool {
        let mut changed = false;
        changed |= self.answers.maintain(idle_timeout);
        changed |= self.messages.maintain(idle_timeout);
        changed |= self.proxy_server_answers.maintain(idle_timeout);
        changed |= self.update_answers.maintain(idle_timeout);
        changed
    }

    /// Evict upstream DNS socket pools (DoQ QUIC, DoH HTTP, DoT/TCP) and cached A/AAAA answers
    /// after a physical network switch or sleep-wake without discarding Fake-IP leases.
    pub fn on_network_changed(&self) {
        self.quic.expire();
        self.flush_answers();
        self.upstream.forget_health();
        self.proxy_server_upstream.forget_health();
        self.update_upstream.forget_health();
    }

    fn usable(&self, ip: IpAddr) -> bool {
        !self
            .pool
            .as_ref()
            .is_some_and(|pool| pool.contains(ip.to_canonical()))
    }

    #[cfg(test)]
    fn system_answers(&self, name: &str) -> std::io::Result<Vec<IpAddr>> {
        use std::net::ToSocketAddrs;
        if let Some(ips) = self.answers.get(name) {
            return Ok(ips);
        }
        let generation = self.answers.generation();
        let ips: Vec<_> = (name.trim_end_matches('.'), 0)
            .to_socket_addrs()?
            .map(|addr| addr.ip())
            .filter(|ip| self.usable(*ip))
            .collect();
        self.answers
            .insert_for_generation(name, ips.clone(), generation);
        Ok(ips)
    }
    /// Only DIRECT resolves target domains here. Numeric destinations bypass DNS.
    pub async fn direct_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let node = if host.parse::<IpAddr>().is_ok() || self.hosts.lookup(host).is_some() {
            None
        } else {
            match self.route(host, QueryOrigin::Direct)? {
                QueryRoute::Direct => None,
                QueryRoute::Node(node) => Some(node),
                QueryRoute::Reject => anyhow::bail!("dns-route rejects {host}"),
            }
        };
        self.addresses_through(host, port, node.as_ref()).await
    }

    /// What DIRECT connects with. It refuses fake IPs, which would come back through TUN.
    pub fn direct_upstream(&self) -> Upstream {
        let (resolver, pool) = (self.clone(), self.clone());
        Upstream {
            resolver: Some(Arc::new(move |host, port| {
                let resolver = resolver.clone();
                Box::pin(async move {
                    let addresses = resolver.direct_addresses(&host, port).await;
                    addresses.map_err(std::io::Error::other)
                })
            })),
            usable: Some(Arc::new(move |ip| pool.usable(ip))),
            ..Default::default()
        }
    }

    async fn addresses_through(
        &self,
        host: &str,
        port: u16,
        node: Option<&QueryNode>,
    ) -> Result<Vec<SocketAddr>> {
        let key = match node {
            // Hostnames have no spaces, so this cannot be the key of another host.
            Some(node) => format!("{} {host}", node.name),
            None => host.to_owned(),
        };
        let mut addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let mut answers: Vec<_> = match self.hosts.lookup(host) {
                Some(ips) => ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
                None => {
                    let mut ips = self
                    .answers
                    .lookup_or_resolve(&key, || async {
                        if self.upstream.is_configured() {
                            let resolver = self.clone();
                            self.upstream
                                .lookup_ips(host, self.ipv6, move |ip| resolver.usable(ip), node)
                                .await
                        } else {
                            let addresses = timeout(
                                SYSTEM_LOOKUP_TIMEOUT,
                                tokio::net::lookup_host((host, port)),
                            )
                            .await
                            .context("system DNS lookup timed out")??;
                            let mut raw_count = 0usize;
                            let mut seen = HashSet::new();
                            let mut ips = Vec::new();
                            for addr in addresses {
                                raw_count += 1;
                                let ip = addr.ip();
                                if self.usable(ip) && seen.insert(ip) {
                                    ips.push(ip);
                                }
                            }
                            if raw_count > 0 && ips.is_empty() {
                                tracing::warn!(
                                    host,
                                    "system DNS returned only fake-IP addresses; possible getaddrinfo recursion"
                                );
                            }
                            Ok((ips, Duration::MAX))
                        }
                    })
                    .await?;
                    // `upstream` has checked its answers; this covers the OS lookup.
                    self.answer_filter.retain_valid(host, &mut ips)?;
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                }
            };
            if self.ipv6 {
                self.prefer.order(&mut answers);
            } else {
                answers.retain(SocketAddr::is_ipv4);
            }
            answers
        };
        addresses.retain(|addr| self.usable(addr.ip()));
        ensure!(!addresses.is_empty(), "DIRECT found no usable address");
        Ok(addresses)
    }

    /// Resolves outbound proxy server hostnames using `proxy-ns`
    /// when configured, or `ns` by default.
    pub async fn proxy_server_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_specialized(
            host,
            port,
            &self.proxy_server_upstream,
            &self.proxy_server_answers,
            "proxy server DNS found no usable address",
        )
        .await
    }

    /// Resolves update endpoint hostnames using `update-ns`
    /// when configured, or `ns` by default.
    pub async fn update_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.resolve_specialized(
            host,
            port,
            &self.update_upstream,
            &self.update_answers,
            "update DNS found no usable address",
        )
        .await
    }

    async fn resolve_specialized(
        &self,
        host: &str,
        port: u16,
        upstream: &upstream::UpstreamPool,
        cache: &debug::AnswerCache,
        empty_err: &'static str,
    ) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if !upstream.is_configured() {
            // The outbounds need these addresses, so the query cannot depend on an outbound.
            return self.addresses_through(host, port, None).await;
        }
        let mut answers: Vec<_> = match self.hosts.lookup(host) {
            Some(ips) => ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
            None => cache
                .lookup_or_resolve(host, || async {
                    let resolver = self.clone();
                    upstream
                        .lookup_ips(host, self.ipv6, move |ip| resolver.usable(ip), None)
                        .await
                })
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        };
        if self.ipv6 {
            self.prefer.order(&mut answers);
        } else {
            answers.retain(SocketAddr::is_ipv4);
        }
        answers.retain(|addr| self.usable(addr.ip()));
        ensure!(!answers.is_empty(), "{empty_err}");
        Ok(answers)
    }

    /// Whether hijacked queries can be answered by the OS resolver. Its own queries are not
    /// marked, so under TUN they are hijacked again.
    pub fn hijacks_to_system(&self) -> bool {
        self.hijack && (!self.upstream.is_configured() || self.upstream.uses_system())
    }

    pub fn intercepts(&self, port: u16) -> bool {
        self.hijack && port == 53
    }

    pub async fn exchange(&self, data: Vec<u8>) -> Result<Vec<u8>> {
        self.exchange_packet(data, false).await
    }

    pub async fn exchange_udp(&self, data: Vec<u8>) -> Result<Vec<u8>> {
        self.exchange_packet(data, true).await
    }

    /// Failures after the request was accepted are answered with SERVFAIL
    /// (FORMERR when the request cannot be parsed) so that clients do not
    /// have to wait for their own timeout.
    async fn exchange_packet(&self, data: Vec<u8>, udp: bool) -> Result<Vec<u8>> {
        ensure!(data.len() <= 4096, "oversized DNS request");
        match self.exchange_inner(&data, udp).await {
            Ok(response) => Ok(response),
            Err(ExchangeFailure::Retired(error)) => Err(error),
            Err(ExchangeFailure::Decode(error)) => match formerr_response(&data) {
                Some(response) => {
                    tracing::debug!(%error, "DNS request malformed; answering with FORMERR");
                    Ok(response)
                }
                None => Err(error),
            },
            Err(ExchangeFailure::Busy(error)) => match failure_response(&data) {
                Some(response) => {
                    tracing::debug!(%error, "DNS resolver busy; answering with an error response");
                    Ok(response)
                }
                None => Err(error),
            },
            Err(ExchangeFailure::Respond(request, error)) => match servfail(&request).to_vec().ok()
            {
                Some(response) => {
                    tracing::debug!(%error, "DNS request failed; answering with SERVFAIL");
                    Ok(response)
                }
                None => Err(error),
            },
        }
    }

    async fn exchange_inner(
        &self,
        data: &[u8],
        udp: bool,
    ) -> std::result::Result<Vec<u8>, ExchangeFailure> {
        let permit = match timeout(QUERY_PERMIT_TIMEOUT, self.queries.clone().acquire_owned()).await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(err)) => return Err(ExchangeFailure::Busy(err.into())),
            Err(_) => {
                return Err(ExchangeFailure::Busy(anyhow::anyhow!(
                    "DNS query concurrency limit timed out"
                )));
            }
        };
        let request = match crate::decode_dns_message(data) {
            Ok(req) => req,
            Err(err) => return Err(ExchangeFailure::Decode(err)),
        };
        let resolver = self.clone();
        let fut = async {
            let _permit = permit;
            let limit = udp.then(|| usize::from(request.max_payload()).min(65507));
            let mut response = resolver.respond(&request).await?;
            let name = request
                .queries()
                .first()
                .map(|query| query.name().to_ascii());
            if name.is_some_and(|name| resolver.answer_filter.blocks(&name).is_none()) {
                resolver.quic.complete(&request, &mut response).await;
            }
            encode_response(response, limit)
        };
        match timeout(self.upstream.total_timeout().max(EXCHANGE_TIMEOUT), fut).await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(err)) if err.is::<crate::Retired>() => Err(ExchangeFailure::Retired(err)),
            Ok(Err(err)) => Err(ExchangeFailure::Respond(Box::new(request), err)),
            Err(_) => Err(ExchangeFailure::Respond(
                Box::new(request),
                anyhow::anyhow!("DNS exchange timed out"),
            )),
        }
    }

    async fn respond(&self, request: &Message) -> Result<Message> {
        if let Some(local) = local_answer_async(self, request).await? {
            self.record(&local);
            return Ok(local);
        }
        let name = request.queries()[0].name().to_ascii();
        let node = match self.route(&name, QueryOrigin::Client)? {
            QueryRoute::Direct => None,
            QueryRoute::Node(node) => Some(node),
            QueryRoute::Reject => {
                let mut response = servfail(request);
                response.set_response_code(ResponseCode::NXDomain);
                return Ok(response);
            }
        };
        if !self.upstream.is_configured() {
            let response = system_answer_async(self, request).await?;
            self.record(&response);
            return Ok(response);
        }
        let mut response = match self
            .messages
            .lookup_or_exchange(request, node.as_ref().map(|node| &node.name), || {
                let r = self.clone();
                let mut req = request.clone();
                let node = node.clone();
                let edns = req.extensions_mut().get_or_insert_default();
                if edns.max_payload() < 4096 {
                    edns.set_max_payload(4096);
                }
                async move {
                    let r_usable = r.clone();
                    let answer = r
                        .upstream
                        .exchange(&req, r.ipv6, move |ip| r_usable.usable(ip), node.as_ref())
                        .await;
                    let mut resp = match answer {
                        Err(error) => return rejected_response(&req, error),
                        Ok(resp) => resp,
                    };
                    sanitize_upstream_response(&r, &mut resp);
                    Ok(resp)
                }
            })
            .await
        {
            Ok(resp) => resp,
            Err(error) => {
                tracing::warn!(%error, "DNS upstream exchange failed");
                servfail(request)
            }
        };
        self.record(&response);
        if request.extensions().is_none() {
            *response.extensions_mut() = None;
        }
        Ok(response)
    }

    fn record(&self, response: &Message) {
        if let Some(mapping) = &self.mapping {
            // A Fake-IP leads to its domain through the pool.
            mapping.record(response, |ip| self.usable(ip));
        }
    }

    pub fn connect(&self) -> Result<DuplexStream> {
        let (client, server) = duplex(8192);
        let resolver = self.clone();
        let sem = self.connections.clone();
        tokio::spawn(async move {
            let Some(permit) = acquire_connection_permit(sem).await else {
                tracing::debug!("DNS hijack connection rejected after permit wait timeout");
                return;
            };
            resolver.serve_stream(server, permit).await;
        });
        Ok(client)
    }

    async fn serve_stream(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        _permit: OwnedSemaphorePermit,
    ) {
        let mut first = true;
        loop {
            let idle_timeout = if first {
                TCP_FIRST_REQUEST_TIMEOUT
            } else if self.connections.available_permits() < (self.max_concurrent / 8).max(1) {
                TCP_PRESSURE_IDLE_TIMEOUT
            } else {
                TCP_IDLE_KEEPALIVE_TIMEOUT
            };
            let size = match timeout(idle_timeout, stream.read_u16()).await {
                Ok(Ok(size)) => size as usize,
                _ => break,
            };
            first = false;
            if !matches!(
                timeout(
                    TCP_FIRST_REQUEST_TIMEOUT,
                    tcp_request_body(self, &mut stream, size),
                )
                .await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    }
}

/// Nothing is replaced if any rule fails to compile.
fn compile_filters(
    names: &filter::NameFilter,
    answers: &upstream::AnswerFilter,
    compile: filter::CompileRules<'_>,
) -> Result<()> {
    let name_matcher = names
        .rules
        .compile(filter::RuleScope::Domain, compile)
        .context("dns.fake-ip-filter")?;
    let answer_matcher = answers
        .rules
        .compile(filter::RuleScope::Answer, compile)
        .context("dns.dns-filter")?;
    names.rules.install(name_matcher);
    answers.rules.install(answer_matcher);
    Ok(())
}

async fn acquire_connection_permit(sem: Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    match sem.clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => match timeout(CONNECTION_ACQUIRE_TIMEOUT, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            _ => None,
        },
    }
}

async fn local_answer_async(resolver: &Resolver, request: &Message) -> Result<Option<Message>> {
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true);
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        response.set_response_code(ResponseCode::FormErr);
        return Ok(Some(response));
    }
    let query = &request.queries()[0];
    response.add_query(query.clone());
    let v6 = query.query_type() == RecordType::AAAA;
    if v6 && !resolver.ipv6 {
        return Ok(Some(response));
    }
    let name = query.name().to_ascii();
    let Some(pool) = resolver.pool.as_deref() else {
        if query.query_class() == DNSClass::IN
            && (query.query_type() == RecordType::A || v6)
            && let Some(ips) = resolver.hosts.lookup(&name)
        {
            for &ip in ips {
                add_record(&mut response, query.name(), v6, ip, resolver.ttl);
            }
            return Ok(Some(response));
        }
        return Ok(None);
    };
    if query.query_class() != DNSClass::IN || !(query.query_type() == RecordType::A || v6) {
        if resolver.filter.matches(&name) {
            return Ok(None);
        }
        return Ok(Some(response));
    }
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(Some(response));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        response.set_response_code(ResponseCode::NXDomain);
        return Ok(Some(response));
    }
    if let Some(ips) = resolver.hosts.lookup(&name) {
        for &ip in ips {
            add_record(&mut response, query.name(), v6, ip, pool.ttl());
        }
        return Ok(Some(response));
    }
    if !resolver.filter.matches(&name) {
        if let Some(code) = resolver.answer_filter.blocks(&name) {
            response.set_response_code(code);
            return Ok(Some(response));
        }
        if !pool.has_space(v6) {
            return Ok(Some(response));
        }
        match pool.lease_async(&name, now()?, v6).await {
            Ok(ip) => {
                add_record(&mut response, query.name(), v6, ip, pool.ttl());
                tracing::debug!(%name,%ip,"fake-ip lease");
            }
            Err(error) => {
                tracing::warn!(%error,"DNS lease failed");
                response.set_response_code(ResponseCode::ServFail);
            }
        }
        return Ok(Some(response));
    }
    Ok(None)
}

fn add_record(
    response: &mut Message,
    name: &hickory_proto::rr::Name,
    v6: bool,
    ip: IpAddr,
    ttl: u32,
) {
    let data = match ip {
        IpAddr::V4(ip) if !v6 => RData::A(A(ip)),
        IpAddr::V6(ip) if v6 => RData::AAAA(AAAA(ip)),
        _ => return,
    };
    response.add_answer(Record::from_rdata(name.clone(), ttl, data));
}

async fn system_answer_async(resolver: &Resolver, request: &Message) -> Result<Message> {
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true);
    let query = &request.queries()[0];
    response.add_query(query.clone());
    let v6 = query.query_type() == RecordType::AAAA;
    if query.query_class() != DNSClass::IN
        || !(query.query_type() == RecordType::A || (v6 && resolver.ipv6))
    {
        return Ok(response);
    }
    let name = query.name().to_ascii();
    let addresses = resolver
        .answers
        .lookup_or_resolve(&name, || async {
            let host = name.trim_end_matches('.');
            let addrs = timeout(SYSTEM_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0)))
                .await
                .context("system DNS lookup timed out")??;
            let mut raw_count = 0usize;
            let mut seen = HashSet::new();
            let mut ips = Vec::new();
            for addr in addrs {
                raw_count += 1;
                let ip = addr.ip();
                if resolver.usable(ip) && seen.insert(ip) {
                    ips.push(ip);
                }
            }
            if raw_count > 0 && ips.is_empty() {
                tracing::warn!(
                    host,
                    "system DNS returned only fake-IP addresses; possible getaddrinfo recursion"
                );
            }
            Ok::<_, anyhow::Error>((ips, Duration::MAX))
        })
        .await;
    match addresses {
        Ok(addresses) => {
            let answer = addresses.iter().copied().filter(|ip| ip.is_ipv6() == v6);
            if let Err(error) = resolver.answer_filter.check(&name, answer) {
                return rejected_response(request, error);
            }
            for ip in addresses {
                let data = match ip {
                    IpAddr::V4(ip) if !v6 => RData::A(A(ip)),
                    IpAddr::V6(ip) if v6 => RData::AAAA(AAAA(ip)),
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

fn encode_response(response: Message, limit: Option<usize>) -> Result<Vec<u8>> {
    let wire = response.to_vec()?;
    if limit.is_none_or(|max| wire.len() <= max) {
        return Ok(wire);
    }
    // Keep the question intact for TCP retry and avoid splitting an RRset.
    let mut truncated = Message::new();
    truncated
        .set_header(*response.header())
        .set_truncated(true)
        .set_authentic_data(false);
    if let Some(query) = response.queries().first() {
        truncated.add_query(query.clone());
    }
    if let Some(edns) = response.extensions() {
        let mut opt = hickory_proto::op::Edns::new();
        opt.set_max_payload(edns.max_payload())
            .set_dnssec_ok(edns.dnssec_ok());
        truncated.set_edns(opt);
    }
    Ok(truncated.to_vec()?)
}

fn sanitize_upstream_response(resolver: &Resolver, response: &mut Message) {
    let keep = |record: &Record| match record.data() {
        Some(RData::A(A(v4))) => resolver.usable(IpAddr::V4(*v4)),
        Some(RData::AAAA(AAAA(v6))) => resolver.ipv6 && resolver.usable(IpAddr::V6(*v6)),
        _ => true,
    };
    let count =
        |msg: &Message| msg.answers().len() + msg.name_servers().len() + msg.additionals().len();
    let original = count(response);
    response.answers_mut().retain(keep);
    response.name_servers_mut().retain(keep);
    response.additionals_mut().retain(keep);
    if count(response) != original {
        response.set_authentic_data(false);
    }
}

enum ExchangeFailure {
    Retired(anyhow::Error),
    Decode(anyhow::Error),
    Busy(anyhow::Error),
    Respond(Box<Message>, anyhow::Error),
}

fn copy_questions_no_ptr(data: &[u8], qdcount: u16) -> Option<Vec<u8>> {
    if qdcount == 0 {
        return Some(Vec::new());
    }
    if qdcount > 16 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = 0usize;
    for _ in 0..qdcount {
        let mut qname_bytes = 0usize;
        loop {
            let &len = data.get(pos)?;
            if len & 0xc0 != 0 {
                return None;
            }
            pos += 1;
            qname_bytes += 1 + usize::from(len);
            if qname_bytes > 255 {
                return None;
            }
            if len == 0 {
                break;
            }
            labels += 1;
            if labels > 128 {
                return None;
            }
            pos = pos.checked_add(usize::from(len))?;
            if pos > data.len() {
                return None;
            }
        }
        pos = pos.checked_add(4)?;
        if pos > data.len() {
            return None;
        }
    }
    Some(data[12..pos].to_vec())
}

fn formerr_response(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 || data[2] & 0x80 != 0 {
        return None;
    }
    let mut response = vec![0u8; 12];
    response[..2].copy_from_slice(&data[..2]);
    response[2] = 0x80 | (data[2] & 0x79);
    response[3] = 0x80 | 1;
    Some(response)
}

pub(crate) fn failure_response(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 || data[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    if crate::validate_dns_wire_counts(data).is_ok()
        && let Some(qsec) = copy_questions_no_ptr(data, qdcount)
    {
        let mut response = Vec::with_capacity(12 + qsec.len());
        response.extend_from_slice(&data[..2]);
        response.push(0x80 | (data[2] & 0x79));
        response.push(0x80 | 2);
        response.extend_from_slice(&qdcount.to_be_bytes());
        response.extend_from_slice(&[0; 6]);
        response.extend_from_slice(&qsec);
        return Some(response);
    }
    formerr_response(data)
}

/// The response if `dns-filter` rejected every answer. Other errors are returned.
fn rejected_response(request: &Message, error: anyhow::Error) -> Result<Message> {
    let code = error.downcast::<upstream::Rejected>()?.code;
    let mut response = servfail(request);
    response.set_response_code(code);
    Ok(response)
}

fn servfail(request: &Message) -> Message {
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(ResponseCode::ServFail);
    if let Some(query) = request.queries().first() {
        response.add_query(query.clone());
    }
    response
}

#[cfg(test)]
fn answer(resolver: &Resolver, request: &Message) -> Result<Message> {
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true);
    if request.message_type() != MessageType::Query
        || request.op_code() != OpCode::Query
        || request.queries().len() != 1
    {
        response.set_response_code(ResponseCode::FormErr);
        return Ok(response);
    }
    let query = &request.queries()[0];
    response.add_query(query.clone());
    let v6 = query.query_type() == RecordType::AAAA;
    if query.query_class() != DNSClass::IN
        || !(query.query_type() == RecordType::A || (v6 && resolver.ipv6))
    {
        return Ok(response);
    }
    let name = query.name().to_ascii();
    let pool = resolver.pool.as_deref();
    let mut add = |ip, ttl| {
        let data = match ip {
            IpAddr::V4(ip) if !v6 => RData::A(A(ip)),
            IpAddr::V6(ip) if v6 => RData::AAAA(AAAA(ip)),
            _ => return,
        };
        response.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
    };
    if let Some(pool) = pool {
        if let Some(ips) = resolver.hosts.lookup(&name) {
            for &ip in ips {
                add(ip, pool.ttl());
            }
            return Ok(response);
        }
        if !resolver.filter.matches(&name) {
            if !pool.has_space(v6) {
                return Ok(response);
            }
            match pool.lease(&name, now()?, v6) {
                Ok(ip) => {
                    add(ip, pool.ttl());
                    tracing::debug!(%name,%ip,"fake-ip lease");
                }
                Err(error) => {
                    tracing::warn!(%error,"DNS lease failed");
                    response.set_response_code(ResponseCode::ServFail);
                }
            }
            return Ok(response);
        }
    }
    // A filtered name or a hijacked request with the pool disabled uses NSS.
    // Never fall back to a synthetic lease on a failed local lookup.
    match resolver.system_answers(&name) {
        Ok(addresses) => {
            for ip in addresses {
                add(ip, 0);
            }
        }
        Err(_) => {
            response.set_response_code(ResponseCode::ServFail);
        }
    }
    Ok(response)
}
async fn tcp_request_body(
    resolver: &Resolver,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    size: usize,
) -> Result<()> {
    ensure!(size <= 4096, "oversized DNS request");
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    let response = resolver.exchange(bytes).await?;
    stream.write_u16(response.len().try_into()?).await?;
    stream.write_all(&response).await?;
    Ok(())
}

pub async fn serve(resolver: Resolver, listen: SocketAddr) -> Result<()> {
    prepare(resolver, listen).await?.await
}

pub async fn prepare(
    resolver: Resolver,
    listen: SocketAddr,
) -> Result<impl Future<Output = Result<()>>> {
    let udp = Arc::new(calibox_transport::net::bind_udp_with_interface(
        listen, None,
    )?);
    let tcp = calibox_transport::net::listen_tcp_with_interface(udp.local_addr()?, false, None)?;
    Ok(run(resolver, udp, tcp))
}

async fn run(resolver: Resolver, udp: Arc<UdpSocket>, tcp: TcpListener) -> Result<()> {
    let mut buf = [0; 4096];
    let udp_inflight = Arc::new(Semaphore::new(
        resolver.max_concurrent.saturating_mul(4).max(64),
    ));
    loop {
        let resolver = resolver.clone();
        tokio::select! {
            result = udp.recv_from(&mut buf) => {
                let (n, addr) = match result {
                    Ok(packet) => packet,
                    Err(error) if calibox_transport::net::is_transient_udp_error(&error) => {
                        tracing::debug!(%error, "ignoring transient DNS UDP recv error");
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let Ok(udp_permit) = udp_inflight.clone().try_acquire_owned() else {
                    tracing::debug!(%addr, "dropping DNS UDP request: in-flight queue full");
                    continue;
                };
                let bytes = buf[..n].to_vec();
                let socket = udp.clone();
                tokio::spawn(async move {
                    let _udp_permit = udp_permit;
                    match resolver.exchange_udp(bytes).await {
                        Ok(response) => {
                            let _ = socket.send_to(&response, addr).await;
                        }
                        Err(error) => {
                            tracing::debug!(%error, %addr, "dropping DNS UDP request without a response");
                        }
                    }
                });
            }
            result = calibox_transport::net::accept(&tcp) => {
                let (stream, _) = result?;
                let sem = resolver.connections.clone();
                tokio::spawn(async move {
                    let Some(permit) = acquire_connection_permit(sem).await else {
                        return;
                    };
                    resolver.serve_stream(stream, permit).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};
    use serde_json::json;

    fn query(resolver: &Resolver, name: &str, kind: RecordType) -> Result<Vec<String>> {
        let mut message = Message::new();
        message.add_query(Query::query(Name::from_ascii(name)?, kind));
        let response = answer(resolver, &message)?;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        Ok(response
            .answers()
            .iter()
            .map(|r| r.data().unwrap().to_string())
            .collect())
    }

    #[test]
    fn filtered_names_resolve_locally_without_consuming_a_lease() -> Result<()> {
        let cfg = serde_json::from_value(json!({
            "fake-ip-filter":["LOCALHOST.", "+.corp.test"],
            "hosts":{"enable":true,"entries":{"db.corp.test":"192.0.2.4"}},
            "fake-ip":{"mode":"sequential"},"cache":{"capacity":1}
        }))?;
        let resolver = Resolver::new(cfg, "")?;
        assert!(
            query(&resolver, "localhost", RecordType::A)?
                .iter()
                .any(|s| s == "127.0.0.1")
        );
        assert_eq!(
            query(&resolver, "db.corp.test", RecordType::A)?,
            ["192.0.2.4"]
        );
        assert!(query(&resolver, "db.corp.test", RecordType::AAAA)?.is_empty());
        assert_eq!(
            query(&resolver, "notcorp.test", RecordType::A)?,
            ["198.18.0.2"]
        );
        Ok(())
    }

    #[tokio::test]
    async fn direct_refuses_fake_ips() -> Result<()> {
        let cfg = serde_json::from_value(json!({ "fake-ip": { "mode": "sequential" } }))?;
        let upstream = Resolver::new(cfg, "")?.direct_upstream();
        assert!(upstream.addresses("198.18.0.9", 80).await.is_err());
        assert!(upstream.addresses("::ffff:198.18.0.9", 80).await.is_err());
        assert_eq!(upstream.addresses("192.0.2.1", 80).await?.len(), 1);
        Ok(())
    }

    #[test]
    fn hosts_sources_override_by_name_and_bypass_leases() -> Result<()> {
        let system = "192.0.2.1 name.test ALIAS.test # comment\n2001:db8::1 name.test";
        for (enabled, system_on, config_on, expected) in [
            (false, true, true, "198.18.0.2"),
            (true, false, false, "198.18.0.2"),
            (true, true, false, "192.0.2.1"),
            (true, false, true, "192.0.2.2"),
            (true, true, true, "192.0.2.2"),
        ] {
            let cfg = serde_json::from_value(json!({
                "hosts":{"enable":enabled,"use-system":system_on,"use-config":config_on,
                         "entries":{"Name.TEST.":"192.0.2.2"}},
                "fake-ip":{"mode":"sequential"},"cache":{"capacity":1}
            }))?;
            let resolver = Resolver::new(cfg, system)?;
            assert_eq!(query(&resolver, "nAme.test.", RecordType::A)?, [expected]);
            if enabled && system_on {
                assert_eq!(
                    query(&resolver, "alias.test", RecordType::A)?,
                    ["192.0.2.1"]
                );
            }
            if enabled && config_on {
                assert!(query(&resolver, "name.test", RecordType::AAAA)?.is_empty());
            }
            if enabled && (config_on || system_on) {
                assert_eq!(
                    query(&resolver, "other.test", RecordType::A)?,
                    ["198.18.0.2"]
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn ipv6_controls_dns_and_direct_domain_results_only() -> Result<()> {
        for ipv6 in [false, true] {
            let cfg = serde_json::from_value(json!({
                "ipv6":ipv6,"prefer":"ipv6",
                "hosts":{"enable":true,"entries":{"dual.test":["127.0.0.1","::1"]}},
                "fake-ip":{"mode":"sequential"}
            }))?;
            let resolver = Resolver::new(cfg, "")?;
            let addresses = resolver.direct_addresses("dual.test", 80).await?;
            assert_eq!(addresses[0].is_ipv6(), ipv6);
            assert_eq!(addresses.len(), if ipv6 { 2 } else { 1 });
            assert!(resolver.direct_addresses("::1", 80).await?[0].is_ipv6());
            assert_eq!(
                query(&resolver, "other.test", RecordType::A)?,
                ["198.18.0.2"]
            );
            for (name, expected) in [("other.test", "2001:2::2"), ("dual.test", "::1")] {
                let result = query(&resolver, name, RecordType::AAAA)?;
                if ipv6 {
                    assert_eq!(result, [expected]);
                } else {
                    assert!(result.is_empty());
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn connect_waits_for_connection_permit_instead_of_immediate_reject() -> Result<()> {
        let cfg = serde_json::from_value(json!({
            "hosts": { "enable": true, "entries": { "ok.test": "192.0.2.10" } },
            "fake-ip": { "mode": "sequential" }
        }))?;
        let resolver = Resolver::new(cfg, "")?;
        // Drain all connection permits temporarily.
        let held = resolver
            .connections
            .clone()
            .acquire_many_owned(MAX_TCP_CONNECTIONS as u32)
            .await?;

        // connect() must not fail immediately while permits are saturated.
        let mut client = resolver.connect()?;
        let mut req = Message::new();
        req.set_id(0x1234)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii("ok.test.")?, RecordType::A));
        let wire = req.to_vec()?;
        client.write_u16(wire.len() as u16).await?;
        client.write_all(&wire).await?;
        client.flush().await?;

        // Release permits shortly after; the waiting connect() task should proceed.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(held);
        });

        let resp_len = timeout(Duration::from_secs(2), client.read_u16()).await?? as usize;
        let mut resp_bytes = vec![0u8; resp_len];
        client.read_exact(&mut resp_bytes).await?;
        let resp = Message::from_vec(&resp_bytes)?;
        assert_eq!(resp.id(), 0x1234);
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn failed_requests_get_an_error_response_instead_of_silence() -> Result<()> {
        let cfg = serde_json::from_value(json!({
            "hosts": { "enable": true, "entries": { "ok.test": "192.0.2.10" } },
            "fake-ip": { "mode": "sequential" }
        }))?;
        let resolver = Resolver::new(cfg, "")?;
        let mut req = Message::new();
        req.set_id(0x4242)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_ascii("ok.test.")?, RecordType::A));
        let wire = req.to_vec()?;

        // Concurrency permits exhausted: SERVFAIL carrying the question.
        let held = resolver
            .queries
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_QUERIES as u32)
            .await?;
        let resp = Message::from_vec(&resolver.exchange_udp(wire.clone()).await?)?;
        assert_eq!(resp.id(), 0x4242);
        assert_eq!(resp.message_type(), MessageType::Response);
        assert_eq!(resp.response_code(), ResponseCode::ServFail);
        assert_eq!(resp.queries(), req.queries());
        drop(held);

        // Valid header with a truncated question: header-only FORMERR.
        let raw = resolver
            .exchange_udp(wire[..wire.len() - 3].to_vec())
            .await?;
        assert_eq!(raw.len(), 12);
        assert_eq!(&raw[..2], &[0x42, 0x42]);
        assert_eq!(raw[2] & 0x80, 0x80);
        assert_eq!(raw[3] & 0x0f, 1);

        // Not a query at all: still no response.
        assert!(resolver.exchange_udp(vec![0; 5]).await.is_err());
        let mut response_bits = wire.clone();
        response_bits[2] |= 0x80;
        response_bits.truncate(wire.len() - 3);
        assert!(resolver.exchange_udp(response_bits).await.is_err());
        Ok(())
    }

    #[test]
    fn dns_interface_name_validates() {
        let ok = Config {
            enable: false,
            interface_name: Some("card4g".into()),
            ..Config::default()
        };
        assert!(Resolver::new(ok, "").is_ok());

        let too_long = "x".repeat(if cfg!(windows) { 256 } else { 16 });
        for bad in ["", "eth/0", &too_long] {
            let cfg = Config {
                enable: false,
                interface_name: Some(bad.into()),
                ..Config::default()
            };
            assert!(
                Resolver::new(cfg, "").is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod failure_bounds_tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};
    use serde_json::json;

    #[tokio::test(start_paused = true)]
    async fn busy_resolver_returns_servfail_with_question_and_rejects_inflated_headers()
    -> Result<()> {
        let cfg = serde_json::from_value(json!({
            "hosts": { "enable": true, "entries": { "busy.example.test": "192.0.2.55" } },
            "fake-ip": { "mode": "sequential" }
        }))?;
        let resolver = Resolver::new(cfg, "")?;

        let mut req = Message::new();
        req.set_id(0x7a7b)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(
                Name::from_ascii("busy.example.test.")?,
                RecordType::A,
            ));
        let wire = req.to_vec()?;

        // 1. Hold all query permits so exchange_udp hits the unparsed busy path;
        //    response must be SERVFAIL echoing the original question.
        let held = resolver
            .queries
            .clone()
            .acquire_many_owned(MAX_CONCURRENT_QUERIES as u32)
            .await?;
        let busy_raw = resolver.exchange_udp(wire.clone()).await?;
        let busy_msg = Message::from_vec(&busy_raw)?;
        assert_eq!(busy_msg.id(), 0x7a7b);
        assert_eq!(busy_msg.message_type(), MessageType::Response);
        assert_eq!(busy_msg.response_code(), ResponseCode::ServFail);
        assert_eq!(busy_msg.queries(), req.queries());
        drop(held);

        // 2. 12-byte header claiming 0xFFFF records in every section is rejected before decoding
        //    and answered with a 12-byte FORMERR.
        let mut inflated = vec![0u8; 12];
        inflated[0..2].copy_from_slice(&[0x11, 0x22]);
        inflated[4..12].copy_from_slice(&[0xff; 8]);
        assert!(crate::decode_dns_message(&inflated).is_err());
        let resp = resolver.exchange_udp(inflated).await?;
        assert_eq!(resp.len(), 12);
        assert_eq!(resp[3] & 0x0f, 1);

        // 3. Intact question section followed by a truncated additional record is unparseable
        //    and must return FORMERR rather than SERVFAIL.
        let mut trailing_bad = wire.clone();
        trailing_bad[10..12].copy_from_slice(&1u16.to_be_bytes());
        trailing_bad.extend_from_slice(&[0x00, 0x00, 0x29]);
        let bad_resp = resolver.exchange_udp(trailing_bad).await?;
        assert_eq!(bad_resp.len(), 12);
        assert_eq!(bad_resp[3] & 0x0f, 1);

        // 4. Compression pointer in question section on the unparsed fallback path falls back to FORMERR.
        let mut ptr_pkt = vec![0u8; 18];
        ptr_pkt[0..2].copy_from_slice(&[0x33, 0x44]);
        ptr_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        ptr_pkt[12] = 0xc0;
        ptr_pkt[13] = 0x0c;
        let resp_ptr = failure_response(&ptr_pkt).expect("response");
        assert_eq!(resp_ptr.len(), 12);
        assert_eq!(resp_ptr[3] & 0x0f, 1);
        Ok(())
    }
}
