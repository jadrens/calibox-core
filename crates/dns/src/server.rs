use super::*;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{net::ToSocketAddrs, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    net::{TcpListener, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

/// The same resolver handles explicit queries and intercepted TCP/UDP flows.
#[derive(Clone)]
pub struct Resolver {
    pub pool: Option<Arc<Pool>>,
    ipv6: bool,
    prefer: Preference,
    hosts: Arc<hosts::HostTable>,
    filter: Arc<filter::FakeIpFilter>,
    answers: Arc<debug::AnswerCache>,
    upstream: upstream::UpstreamPool,
    proxy_server_answers: Arc<debug::AnswerCache>,
    proxy_server_upstream: upstream::UpstreamPool,
    hijack: bool,
    queries: Arc<Semaphore>,
    connections: Arc<Semaphore>,
}

impl Resolver {
    pub fn new(mut config: Config, system_hosts: &str) -> Result<Self> {
        config.normalize();
        let filter = filter::FakeIpFilter::new(&std::mem::take(&mut config.fake_ip_filter))
            .map_err(anyhow::Error::msg)?;
        let upstream = upstream::UpstreamPool::new(&config.nameserver, &config.default_nameserver)?;
        let proxy_server_upstream = if !config.proxy_server_nameserver.is_empty() {
            upstream::UpstreamPool::new(
                &config.proxy_server_nameserver,
                &config.default_nameserver,
            )?
        } else if !config.default_nameserver.is_empty() && config.nameserver.is_empty() {
            upstream::UpstreamPool::new(&config.default_nameserver, &[])?
        } else {
            upstream::UpstreamPool::new(&[], &[])?
        };
        let ipv6 = config.ipv6;
        let prefer = config.prefer;
        let hosts = if config.enable {
            hosts::HostTable::new(&config.hosts, system_hosts)?
        } else {
            hosts::HostTable::default()
        };
        let hijack = config.dns_hijack;
        let pool = if config.enable {
            hosts.validate(&config.fake_ip)?;
            Some(Arc::new(Pool::open(config)?))
        } else {
            config.cache.validate()?;
            config.fake_ip.validate()?;
            None
        };
        Ok(Self {
            pool,
            ipv6,
            prefer,
            hosts: Arc::new(hosts),
            filter: Arc::new(filter),
            answers: Arc::default(),
            upstream,
            proxy_server_answers: Arc::default(),
            proxy_server_upstream,
            hijack,
            queries: Arc::new(Semaphore::new(256)),
            connections: Arc::new(Semaphore::new(128)),
        })
    }

    pub fn flush_dns(&self) {
        self.answers.flush();
        self.upstream.flush();
        self.proxy_server_answers.flush();
        self.proxy_server_upstream.flush();
    }

    fn usable(&self, ip: IpAddr) -> bool {
        !self
            .pool
            .as_ref()
            .is_some_and(|pool| pool.contains(ip.to_canonical()))
    }

    fn system_answers(&self, name: &str) -> std::io::Result<Vec<IpAddr>> {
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
        let mut addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            let mut answers: Vec<_> = match self.hosts.lookup(host) {
                Some(ips) => ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
                None => self
                    .answers
                    .lookup_or_resolve(host, || async {
                        if self.upstream.is_configured() {
                            let resolver = self.clone();
                            self.upstream
                                .lookup_ips(host, self.ipv6, move |ip| resolver.usable(ip))
                                .await
                        } else {
                            let addresses = tokio::net::lookup_host((host, port)).await?;
                            let ips = addresses
                                .map(|addr| addr.ip())
                                .filter(|ip| self.usable(*ip))
                                .collect();
                            Ok((ips, Duration::MAX))
                        }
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
            answers
        };
        addresses.retain(|addr| self.usable(addr.ip()));
        ensure!(!addresses.is_empty(), "DIRECT found no usable address");
        Ok(addresses)
    }

    /// Resolves outbound proxy server hostnames using `proxy-server-nameserver`
    /// when configured, falling back to `nameserver`, `default-nameserver`, or OS DNS.
    pub async fn proxy_server_addresses(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if !self.proxy_server_upstream.is_configured() {
            return self.direct_addresses(host, port).await;
        }
        let mut answers: Vec<_> = match self.hosts.lookup(host) {
            Some(ips) => ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect(),
            None => self
                .proxy_server_answers
                .lookup_or_resolve(host, || async {
                    let resolver = self.clone();
                    self.proxy_server_upstream
                        .lookup_ips(host, self.ipv6, move |ip| resolver.usable(ip))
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
        ensure!(
            !answers.is_empty(),
            "proxy server DNS found no usable address"
        );
        Ok(answers)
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

    async fn exchange_packet(&self, data: Vec<u8>, udp: bool) -> Result<Vec<u8>> {
        ensure!(data.len() <= 4096, "oversized DNS request");
        let permit = self.queries.clone().try_acquire_owned()?;
        let resolver = self.clone();
        let fut = async move {
            let _permit = permit;
            let request = Message::from_vec(&data)?;
            let limit = udp.then(|| usize::from(request.max_payload()).min(65507));
            if !resolver.upstream.is_configured() {
                return tokio::task::spawn_blocking(move || {
                    encode_response(answer(&resolver, &request)?, limit)
                })
                .await?;
            }
            let r = resolver.clone();
            let req_for_local = request.clone();
            if let Some(local) =
                tokio::task::spawn_blocking(move || local_answer(&r, &req_for_local)).await??
            {
                return encode_response(local, limit);
            }
            let r = resolver.clone();
            let response = match resolver
                .upstream
                .exchange(&request, resolver.ipv6, move |ip| r.usable(ip))
                .await
            {
                Ok(mut resp) => {
                    sanitize_upstream_response(&resolver, &mut resp);
                    resp
                }
                Err(error) => {
                    tracing::warn!(%error, "DNS upstream exchange failed");
                    servfail(&request)
                }
            };
            encode_response(response, limit)
        };
        timeout(Duration::from_secs(10), fut).await?
    }

    pub fn connect(&self) -> Result<DuplexStream> {
        let permit = self.connections.clone().try_acquire_owned()?;
        let (client, server) = duplex(8192);
        let resolver = self.clone();
        tokio::spawn(async move { resolver.serve_stream(server, permit).await });
        Ok(client)
    }

    async fn serve_stream(
        &self,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        _permit: OwnedSemaphorePermit,
    ) {
        loop {
            let request = tcp_request(self, &mut stream);
            if !matches!(timeout(Duration::from_secs(10), request).await, Ok(Ok(()))) {
                break;
            }
        }
    }
}

fn local_answer(resolver: &Resolver, request: &Message) -> Result<Option<Message>> {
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
    if query.query_class() != DNSClass::IN || !(query.query_type() == RecordType::A || v6) {
        return Ok(None);
    }
    let Some(pool) = resolver.pool.as_deref() else {
        return Ok(None);
    };
    let name = query.name().to_ascii();
    let mut add = |ip, ttl| {
        let data = match ip {
            IpAddr::V4(ip) if !v6 => RData::A(A(ip)),
            IpAddr::V6(ip) if v6 => RData::AAAA(AAAA(ip)),
            _ => return,
        };
        response.add_answer(Record::from_rdata(query.name().clone(), ttl, data));
    };
    if let Some(ips) = resolver.hosts.lookup(&name) {
        for &ip in ips {
            add(ip, pool.cfg.cache.ttl);
        }
        return Ok(Some(response));
    }
    if !resolver.filter.matches(&name) {
        let space = if v6 { &pool.v6 } else { &pool.v4 };
        if space.size == 0 {
            return Ok(Some(response));
        }
        match pool.lease(&name, now()?, v6) {
            Ok(ip) => {
                add(ip, pool.cfg.cache.ttl);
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
                add(ip, pool.cfg.cache.ttl);
            }
            return Ok(response);
        }
        if !resolver.filter.matches(&name) {
            let space = if v6 { &pool.v6 } else { &pool.v4 };
            if space.size == 0 {
                return Ok(response);
            }
            match pool.lease(&name, now()?, v6) {
                Ok(ip) => {
                    add(ip, pool.cfg.cache.ttl);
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
async fn tcp_request(
    resolver: &Resolver,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<()> {
    let size = stream.read_u16().await? as usize;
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
    let udp = Arc::new(UdpSocket::bind(listen).await?);
    let tcp = TcpListener::bind(udp.local_addr()?).await?;
    Ok(run(resolver, udp, tcp))
}

async fn run(resolver: Resolver, udp: Arc<UdpSocket>, tcp: TcpListener) -> Result<()> {
    let mut buf = [0; 4096];
    loop {
        let resolver = resolver.clone();
        tokio::select! {
            result = udp.recv_from(&mut buf) => {
                let (n, addr) = result?;
                let bytes = buf[..n].to_vec();
                let socket = udp.clone();
                tokio::spawn(async move {
                    if let Ok(response) = resolver.exchange_udp(bytes).await {
                        let _ = socket.send_to(&response, addr).await;
                    }
                });
            }
            result = calibox_transport::net::accept(&tcp) => {
                let (stream, _) = result?;
                let Ok(permit) = resolver.connections.clone().try_acquire_owned() else {continue};
                tokio::spawn(async move {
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
}
