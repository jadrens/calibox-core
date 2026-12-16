use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use super::debug::AnswerCache;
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
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use url::{Host, Url};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const BOOTSTRAP_TTL: Duration = Duration::from_secs(300);
const MAX_DNS_MESSAGE: usize = 65535;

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
    },
    Dot {
        host: HostTarget,
        port: u16,
        sni: String,
        tls: Arc<ClientConfig>,
    },
    Doh {
        host: HostTarget,
        port: u16,
        authority: String,
        path_and_query: String,
        tls: Option<(String, Arc<ClientConfig>)>,
    },
    Doq {
        host: HostTarget,
        port: u16,
        sni: String,
        quic: quinn::ClientConfig,
    },
}

#[derive(Clone)]
struct Upstream {
    label: String,
    transport: Transport,
}

#[derive(Clone)]
pub(crate) struct UpstreamPool {
    servers: Arc<Vec<Upstream>>,
    bootstrap: Arc<Vec<Upstream>>,
    bootstrap_cache: Arc<AnswerCache>,
}

impl UpstreamPool {
    pub(crate) fn new(nameservers: &[String], default_nameservers: &[String]) -> Result<Self> {
        let mut bootstrap = Vec::with_capacity(default_nameservers.len());
        for (i, raw) in default_nameservers.iter().enumerate() {
            bootstrap.push(
                parse_upstream(raw, true)
                    .with_context(|| format!("dns.default-nameserver[{i}] {raw:?}"))?,
            );
        }
        let mut servers = Vec::with_capacity(nameservers.len());
        for (i, raw) in nameservers.iter().enumerate() {
            servers.push(
                parse_upstream(raw, false)
                    .with_context(|| format!("dns.nameserver[{i}] {raw:?}"))?,
            );
        }
        Ok(Self {
            servers: Arc::new(servers),
            bootstrap: Arc::new(bootstrap),
            bootstrap_cache: Arc::new(AnswerCache::with_config(BOOTSTRAP_TTL, nameservers.len())),
        })
    }

    pub(crate) fn is_configured(&self) -> bool {
        !self.servers.is_empty()
    }

    pub(crate) fn flush(&self) {
        self.bootstrap_cache.flush();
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
        if group.len() == 1 {
            let addrs = self.resolve_upstream(&group[0], ipv6, &usable).await?;
            return exchange_with_addrs(&group[0], &addrs, request, ipv6, &usable).await;
        }
        // NSS can only answer address queries. An empty synthetic answer must
        // not cancel the network resolvers for other types.
        let skip_system = group
            .iter()
            .any(|server| !matches!(server.transport, Transport::System))
            && request
                .queries()
                .first()
                .is_some_and(|q| !system_supports(q, ipv6));
        let mut set = JoinSet::new();
        for upstream in group.iter().cloned() {
            if skip_system && matches!(upstream.transport, Transport::System) {
                continue;
            }
            let pool = self.clone();
            let req = request.clone();
            let usable = usable.clone();
            set.spawn(async move {
                let label = upstream.label.clone();
                let res = async {
                    let addrs = pool.resolve_upstream(&upstream, ipv6, &usable).await?;
                    exchange_with_addrs(&upstream, &addrs, &req, ipv6, &usable).await
                }
                .await;
                (label, res)
            });
        }
        collect_first_ok(set).await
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
        let generation = self.bootstrap_cache.generation();
        if let Some(ips) = self.bootstrap_cache.get(domain) {
            let addrs: Vec<_> = ips
                .into_iter()
                .filter(|ip| (ipv6 || ip.is_ipv4()) && usable(*ip))
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            if !addrs.is_empty() {
                return Ok(addrs);
            }
        }
        let ips: Vec<IpAddr> = if !self.bootstrap.is_empty() {
            let mut name = Name::from_utf8(domain.trim_end_matches('.'))?;
            name.set_fqdn(true);
            let q4 = make_query(name.clone(), RecordType::A);
            let mut collected = Vec::new();
            let mut seen = HashSet::new();
            if ipv6 {
                let q6 = make_query(name, RecordType::AAAA);
                let (r4, r6) = tokio::join!(
                    exchange_bootstrap_group(&self.bootstrap, &q4, true, usable.clone()),
                    exchange_bootstrap_group(&self.bootstrap, &q6, true, usable.clone()),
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
            } else if let Ok(msg) =
                exchange_bootstrap_group(&self.bootstrap, &q4, false, usable.clone()).await
            {
                for ip in extract_ips(&msg, false, usable) {
                    if seen.insert(ip) {
                        collected.push(ip);
                    }
                }
            }
            collected
        } else {
            let mut seen = HashSet::new();
            tokio::net::lookup_host((domain.as_str(), port))
                .await
                .with_context(|| format!("failed to resolve DNS server {domain}"))?
                .map(|addr| addr.ip())
                .filter(|ip| (ipv6 || ip.is_ipv4()) && usable(*ip) && seen.insert(*ip))
                .collect()
        };
        ensure!(!ips.is_empty(), "no usable IP for DNS server {domain}");
        self.bootstrap_cache
            .insert_for_generation(domain, ips.clone(), generation);
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

impl Upstream {
    fn host_port(&self) -> Option<(&HostTarget, u16)> {
        match &self.transport {
            Transport::System => None,
            Transport::Udp { host, port }
            | Transport::Tcp { host, port }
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
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    if group.len() == 1 {
        let addrs = group[0].static_addrs()?;
        return exchange_with_addrs(&group[0], &addrs, request, ipv6, &usable).await;
    }
    let mut set = JoinSet::new();
    for upstream in group.iter().cloned() {
        let req = request.clone();
        let usable = usable.clone();
        set.spawn(async move {
            let label = upstream.label.clone();
            let res = async {
                let addrs = upstream.static_addrs()?;
                exchange_with_addrs(&upstream, &addrs, &req, ipv6, &usable).await
            }
            .await;
            (label, res)
        });
    }
    collect_first_ok(set).await
}

async fn collect_first_ok(mut set: JoinSet<(String, Result<Message>)>) -> Result<Message> {
    let mut fallback_response = None;
    let mut last_err = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((_, Ok(msg))) => {
                if msg.response_code() != ResponseCode::ServFail {
                    set.abort_all();
                    return Ok(msg);
                }
                fallback_response = Some(msg);
            }
            Ok((label, Err(err))) => {
                tracing::debug!(upstream = %label, %err, "DNS upstream query failed");
                last_err = Some(err);
            }
            Err(err) => last_err = Some(err.into()),
        }
    }
    if let Some(msg) = fallback_response {
        return Ok(msg);
    }
    Err(last_err.unwrap_or_else(|| anyhow!("all DNS upstreams failed")))
}

async fn exchange_with_addrs<F>(
    upstream: &Upstream,
    addrs: &[SocketAddr],
    request: &Message,
    ipv6: bool,
    usable: &F,
) -> Result<Message>
where
    F: Fn(IpAddr) -> bool + Send + Sync + Clone + 'static,
{
    let fut = async {
        match &upstream.transport {
            Transport::System => exchange_system(request, ipv6, usable).await,
            Transport::Udp { .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, |addr| exchange_udp(addr, &wire, request.id())).await
            }
            Transport::Tcp { .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, |addr| exchange_tcp(addr, &wire, request.id())).await
            }
            Transport::Dot { sni, tls, .. } => {
                let wire = request.to_vec()?;
                try_addrs(addrs, |addr| {
                    exchange_dot(addr, sni, tls.clone(), &wire, request.id())
                })
                .await
            }
            Transport::Doh {
                authority,
                path_and_query,
                tls,
                ..
            } => {
                let mut zero_req = request.clone();
                zero_req.set_id(0);
                let wire = zero_req.to_vec()?;
                try_addrs(addrs, |addr| {
                    exchange_doh(
                        addr,
                        authority,
                        path_and_query,
                        tls.as_ref(),
                        &wire,
                        request.id(),
                    )
                })
                .await
            }
            Transport::Doq { sni, quic, .. } => {
                let mut zero_req = request.clone();
                zero_req.set_id(0);
                let wire = zero_req.to_vec()?;
                try_addrs(addrs, |addr| {
                    exchange_doq(addr, sni, quic.clone(), &wire, request.id())
                })
                .await
            }
        }
    };
    timeout(UPSTREAM_TIMEOUT, fut)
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

fn parse_upstream(raw: &str, require_ip: bool) -> Result<Upstream> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "DNS server must not be empty");
    if trimmed.eq_ignore_ascii_case("system") {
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
                "invalid DNS server {trimmed:?}: expected scheme (udp://, tcp://, tls://, https://, http://, quic://), 'system', or IP[:port]"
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
                    "default-nameserver must use IP addresses or 'system', not domain {domain:?}"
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
        "tcp" => Transport::Tcp { host, port },
        "tls" => {
            let server_name = sni.unwrap_or(host_str);
            validate_server_name(&server_name)?;
            let tls = build_tls_config(ca.as_deref(), skip_cert_verify, vec![b"dot".to_vec()])?;
            Transport::Dot {
                host,
                port,
                sni: server_name,
                tls,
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

async fn try_addrs<F, Fut>(addrs: &[SocketAddr], mut f: F) -> Result<Message>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<Message>>,
{
    let mut last_err = None;
    for &addr in addrs {
        match f(addr).await {
            Ok(msg) => return Ok(msg),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no DNS server address available")))
}

fn system_supports(query: &Query, ipv6: bool) -> bool {
    query.query_class() == DNSClass::IN
        && (query.query_type() == RecordType::A || (ipv6 && query.query_type() == RecordType::AAAA))
}

async fn exchange_system<F>(request: &Message, ipv6: bool, usable: &F) -> Result<Message>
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
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addrs) => {
            let mut seen = HashSet::new();
            for addr in addrs {
                let ip = addr.ip();
                if !usable(ip) || !seen.insert(ip) {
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

async fn exchange_udp(addr: SocketAddr, wire: &[u8], expected_id: u16) -> Result<Message> {
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind_addr).await?;
    calibox_transport::net::mark(&socket)?;
    socket.connect(addr).await?;
    socket.send(wire).await?;
    let mut buf = [0u8; 4096];
    let n = socket.recv(&mut buf).await?;
    let resp = Message::from_vec(&buf[..n])?;
    ensure!(resp.id() == expected_id, "DNS UDP response ID mismatch");
    if resp.truncated() {
        return exchange_tcp(addr, wire, expected_id).await;
    }
    Ok(resp)
}

async fn exchange_tcp(addr: SocketAddr, wire: &[u8], expected_id: u16) -> Result<Message> {
    let mut stream = calibox_transport::net::connect(addr).await?;
    write_framed(&mut stream, wire).await?;
    let resp_bytes = read_framed(&mut stream).await?;
    let resp = Message::from_vec(&resp_bytes)?;
    ensure!(resp.id() == expected_id, "DNS TCP response ID mismatch");
    Ok(resp)
}

async fn exchange_dot(
    addr: SocketAddr,
    sni: &str,
    tls_config: Arc<ClientConfig>,
    wire: &[u8],
    expected_id: u16,
) -> Result<Message> {
    let tcp = calibox_transport::net::connect(addr).await?;
    let server_name = validate_server_name(sni)?;
    let mut tls = TlsConnector::from(tls_config)
        .connect(server_name, tcp)
        .await?;
    write_framed(&mut tls, wire).await?;
    let resp_bytes = read_framed(&mut tls).await?;
    let resp = Message::from_vec(&resp_bytes)?;
    ensure!(resp.id() == expected_id, "DoT response ID mismatch");
    Ok(resp)
}

async fn exchange_doh(
    addr: SocketAddr,
    authority: &str,
    path_and_query: &str,
    tls: Option<&(String, Arc<ClientConfig>)>,
    zero_id_wire: &[u8],
    orig_id: u16,
) -> Result<Message> {
    let tcp = calibox_transport::net::connect(addr).await?;
    let body = if let Some((sni, tls_config)) = tls {
        let server_name = validate_server_name(sni)?;
        let stream = TlsConnector::from(tls_config.clone())
            .connect(server_name, tcp)
            .await?;
        send_doh_http1(stream, authority, path_and_query, zero_id_wire).await?
    } else {
        send_doh_http1(tcp, authority, path_and_query, zero_id_wire).await?
    };
    let mut resp = Message::from_vec(&body)?;
    resp.set_id(orig_id);
    Ok(resp)
}

async fn send_doh_http1<S>(
    stream: S,
    authority: &str,
    path_and_query: &str,
    wire: &[u8],
) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::post(path_and_query)
        .header(header::HOST, authority)
        .header(header::CONTENT_TYPE, "application/dns-message")
        .header(header::ACCEPT, "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(wire)))?;
    let res = sender.send_request(req).await?;
    let status = res.status();
    ensure!(status.is_success(), "DoH server returned HTTP {status}");
    let collected = res.into_body().collect().await?.to_bytes();
    driver.abort();
    ensure!(
        !collected.is_empty() && collected.len() <= MAX_DNS_MESSAGE,
        "invalid DoH response length: {}",
        collected.len()
    );
    Ok(collected.to_vec())
}

async fn exchange_doq(
    addr: SocketAddr,
    sni: &str,
    quic_config: quinn::ClientConfig,
    zero_id_wire: &[u8],
    orig_id: u16,
) -> Result<Message> {
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let std_socket = std::net::UdpSocket::bind(bind_addr)?;
    calibox_transport::net::mark(&std_socket)?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(quic_config);
    let conn = endpoint.connect(addr, sni)?.await?;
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
    conn.close(quinn::VarInt::from_u32(0), b"");
    let mut resp = Message::from_vec(&resp_bytes)?;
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
