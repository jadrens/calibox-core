use crate::{
    HANDSHAKE, adtp_udp,
    config::Id,
    encryption,
    flight_recorder::FlowRecorder,
    guard,
    io::RetryableApp,
    probe::{Guards, read_probe_server_hello},
    relay::{
        ActivityIo, HalfCloseActivity, is_upstream_reset_error, join_half_close,
        observe_splice_verdict, prefix, split_client_hello,
    },
    splice::Identity,
    tls,
    transport::Connection,
    vision::Seed,
    vless, ws, xhttp, xudp,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::{
    io::NOOP_METER,
    relay::{
        MeteredTcp, copy_bidirectional_half_close, copy_tcp_ref, read_tcp_ref, write_all_tcp_ref,
    },
};
use anyhow::{Result, ensure};
use calibox_reality::{RealityClientConfig, RealityClientConnection, fingerprint::Fingerprint};
use calibox_transport::{Flow, Handler, Stream, Target};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::TcpStream,
    time::timeout,
};
use x25519_dalek::PublicKey;

const PROBE: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(15);
const ADTP_DNS_TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Outbound {
    pub(crate) resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    pub(crate) dialer: Option<calibox_transport::Dialer>,
    pub(crate) bind: calibox_transport::net::BindOptions,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) id: Id,
    pub(crate) udp: bool,
    pub(crate) tfo: bool,
    pub(crate) udp443: bool,
    pub(crate) encryption: Option<Arc<encryption::ClientInstance>>,
    pub(crate) tunnels: Arc<xudp::Pool>,
    pub(crate) adtp_udp: Arc<adtp_udp::ClientPool>,
    pub(crate) mode: OutboundMode,
}

#[derive(Clone)]
pub(crate) enum OutboundMode {
    Reality(Box<RealityOutbound>),
    Standard(Box<StandardOutbound>),
}

#[derive(Clone)]
pub(crate) struct RealityOutbound {
    pub(crate) tcp_cc: Option<calibox_transport::net::TcpCongestion>,
    pub(crate) cc_scope: u64,
    pub(crate) public: PublicKey,
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) reality: RealityClientConfig,
    pub(crate) seed: Seed,
    pub(crate) hybrid: bool,
    pub(crate) fingerprint: Fingerprint,
    pub(crate) guards: Arc<Guards>,
}

pub(crate) struct CachedVlessAdtpPool {
    addr: SocketAddr,
    resolved_at: Instant,
    pool: Arc<calibox_adtp::ClientPool>,
}

#[derive(Clone)]
pub(crate) enum VlessAdtpOutbound {
    Static {
        pool: Arc<calibox_adtp::ClientPool>,
        cfg: calibox_adtp::ClientConfig,
    },
    Dynamic {
        base_cfg: calibox_adtp::ClientConfig,
        cached: Arc<tokio::sync::Mutex<Option<CachedVlessAdtpPool>>>,
    },
}

/// A connection to a standard VLESS server, before the stream that the application uses.
struct RawStandard {
    stream: Stream,
    pending_write: Vec<u8>,
    is_0rtt: bool,
    early: Option<calibox_adtp::EarlyGate>,
}

impl VlessAdtpOutbound {
    fn on_network_changed(&self) {
        match self {
            Self::Static { pool, .. } => pool.on_network_changed(),
            // Being resolved right now: its pool is new, or about to be used.
            Self::Dynamic { cached, .. } => {
                if let Ok(entry) = cached.try_lock()
                    && let Some(entry) = &*entry
                {
                    entry.pool.on_network_changed();
                }
            }
        }
    }
}

pub(crate) fn prepare_vless_adtp_client_config(
    mut cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<calibox_adtp::ClientConfig> {
    cfg.server_addr = server_addr;
    cfg.bind = bind.clone();
    if !bind.is_empty() {
        let is_v4 = cfg.server_addr.is_ipv4();
        let local_addr = bind.local_udp_addr(is_v4)?;
        if cfg.bind_addr.is_none() {
            cfg.bind_addr = Some(local_addr);
        }
        if bind.interface.is_some() {
            ensure!(
                cfg.carrier.supports_interface_name(),
                "VLESS ADTP eBPF and TUN Fake-TCP transports use driver-iface or tun-name instead of interface-name"
            );
        }
    }
    Ok(cfg)
}

fn build_vless_adtp_pool_for_addr(
    cfg: calibox_adtp::ClientConfig,
    server_addr: SocketAddr,
    bind: &calibox_transport::net::BindOptions,
) -> Result<Arc<calibox_adtp::ClientPool>> {
    let prepared = prepare_vless_adtp_client_config(cfg, server_addr, bind)?;
    Ok(Arc::new(calibox_adtp::ClientPool::new(prepared)?))
}

#[derive(Clone)]
pub(crate) struct StandardOutbound {
    pub(crate) tls: Option<tls::TlsConnectorWrap>,
    pub(crate) ws: Option<ws::WsOptions>,
    pub(crate) adtp: Option<VlessAdtpOutbound>,
    pub(crate) xhttp: Option<Arc<xhttp::Client>>,
}

/// Raw connection opener for XHTTP; `download-settings` may name another server.
struct XhttpDial {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    dialer: Option<calibox_transport::Dialer>,
    bind: calibox_transport::net::BindOptions,
    tfo: bool,
}

impl xhttp::Dial for XhttpDial {
    fn dial(&self, server: String, port: u16) -> xhttp::BoxFuture<Result<Stream>> {
        let (resolver, dialer, bind, tfo) = (
            self.resolver.clone(),
            self.dialer.clone(),
            self.bind.clone(),
            self.tfo,
        );
        Box::pin(async move {
            if let Some(dialer) = dialer {
                return dialer.tcp(&server, port).await;
            }
            let addresses =
                calibox_transport::net::resolve_host(&server, port, resolver.as_deref()).await?;
            let socket = calibox_transport::net::connect_addresses_with_bind(
                addresses.as_slice(),
                tfo,
                None,
                &bind,
            )
            .await?;
            Ok(Box::new(socket) as Stream)
        })
    }
}

impl Outbound {
    #[cfg(test)]
    pub(crate) fn reality(&self) -> &RealityClientConfig {
        match &self.mode {
            OutboundMode::Reality(r) => &r.reality,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    #[cfg(test)]
    pub(crate) fn guards(&self) -> &Arc<Guards> {
        match &self.mode {
            OutboundMode::Reality(r) => &r.guards,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    fn reality_mode(&self) -> &RealityOutbound {
        match &self.mode {
            OutboundMode::Reality(r) => r,
            OutboundMode::Standard(_) => panic!("expected dirtls-reality-vision outbound"),
        }
    }

    /// Raw relay after a spliced TLS 1.3 ServerHello. The client's first
    /// records tell whether the splice produced a working session.
    async fn spliced(
        &self,
        r: &RealityOutbound,
        app: tokio::io::DuplexStream,
        upstream: Stream,
        host: &str,
        port: u16,
        trailing: &[u8],
        rec: &mut FlowRecorder,
    ) -> Result<()> {
        let guards = &r.guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let uplink_bytes = AtomicUsize::new(0);
        let downlink_after_uplink = AtomicUsize::new(0);
        let upstream_reset = AtomicBool::new(false);
        let failed = AtomicBool::new(false);
        let confirmed = AtomicBool::new(false);
        let activity = HalfCloseActivity::new();
        let (mut app_read, mut app_write) =
            tokio::io::split(ActivityIo::new(app, activity.clone()));
        let (mut up_read, mut up_write) =
            tokio::io::split(ActivityIo::new(upstream, activity.clone()));
        let uplink = async {
            if !trailing.is_empty() {
                observe_splice_verdict(guards, &mut tracker, &failed, host, port, trailing);
                uplink_bytes.fetch_add(trailing.len(), Ordering::Release);
                if let Err(err) = up_write.write_all(trailing).await {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            let mut data = vec![0; 16384];
            loop {
                let n = app_read.read(&mut data).await?;
                if n == 0 {
                    break;
                }
                observe_splice_verdict(guards, &mut tracker, &failed, host, port, &data[..n]);
                uplink_bytes.fetch_add(n, Ordering::Release);
                if let Err(err) = up_write.write_all(&data[..n]).await {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            if let Err(err) = up_write.shutdown().await {
                if is_upstream_reset_error(&err) {
                    upstream_reset.store(true, Ordering::Release);
                }
                return Err(err);
            }
            Ok(())
        };
        let downlink = async {
            let mut data = vec![0; 16384];
            loop {
                let n = match up_read.read(&mut data).await {
                    Ok(n) => n,
                    Err(err) => {
                        if is_upstream_reset_error(&err) {
                            upstream_reset.store(true, Ordering::Release);
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }
                if uplink_bytes.load(Ordering::Acquire) > 0 {
                    let total = downlink_after_uplink.fetch_add(n, Ordering::AcqRel) + n;
                    if total >= 4096
                        && !failed.load(Ordering::Acquire)
                        && !confirmed.swap(true, Ordering::AcqRel)
                    {
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                    }
                }
                app_write.write_all(&data[..n]).await?;
            }
            app_write.shutdown().await
        };
        let result = join_half_close(uplink, downlink, activity).await;
        let now = Instant::now();
        let up = uplink_bytes.load(Ordering::Acquire);
        let down = downlink_after_uplink.load(Ordering::Acquire);
        rec.set_bytes(up as u64, down as u64);
        if upstream_reset.load(Ordering::Acquire) && tracker.is_upstream_reset(now, up, down) {
            tracing::warn!(
                host,
                port,
                uplink_bytes = up,
                downlink_after_uplink = down,
                "dirtls splice hit upstream TCP reset, backing off to REALITY"
            );
            rec.flag("upstream_reset");
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
        } else if tracker.early_close(now) {
            rec.flag("early_close");
            guards.skip.mark_early_close(host, port, now);
        } else if result.is_ok()
            && tracker.is_healthy()
            && !failed.load(Ordering::Acquire)
            && !confirmed.swap(true, Ordering::AcqRel)
        {
            guards.breaker.success();
            guards.skip.clear(host, port);
        }
        if let Err(ref err) = result {
            rec.set_error(err);
        }
        result?;
        Ok(())
    }

    pub fn with_dialer(mut self, dialer: Option<calibox_transport::Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: calibox_transport::net::BindOptions) -> Result<Self> {
        if let OutboundMode::Standard(std) = &mut self.mode
            && let Some(adtp) = &mut std.adtp
        {
            match adtp {
                VlessAdtpOutbound::Static { pool, cfg } => {
                    if !bind.is_empty() || !self.bind.is_empty() {
                        let target = cfg.server_addr;
                        let prepared =
                            prepare_vless_adtp_client_config(cfg.clone(), target, &bind)?;
                        *pool = Arc::new(calibox_adtp::ClientPool::new(prepared.clone())?);
                        *cfg = prepared;
                    } else {
                        cfg.bind = bind.clone();
                    }
                }
                VlessAdtpOutbound::Dynamic { base_cfg, cached } => {
                    if bind.interface.is_some() {
                        ensure!(
                            base_cfg.carrier.supports_interface_name(),
                            "VLESS ADTP eBPF and TUN Fake-TCP transports use driver-iface or tun-name instead of interface-name"
                        );
                    }
                    base_cfg.bind = bind.clone();
                    if !bind.is_empty() || !self.bind.is_empty() {
                        *cached = Arc::new(tokio::sync::Mutex::new(None));
                    }
                }
            }
        }
        self.bind = bind;
        Ok(self)
    }

    async fn resolve_vless_adtp_pool(
        &self,
        base_cfg: &calibox_adtp::ClientConfig,
        cached: &tokio::sync::Mutex<Option<CachedVlessAdtpPool>>,
        force_refresh: bool,
    ) -> Result<Arc<calibox_adtp::ClientPool>> {
        if !force_refresh {
            let guard = cached.lock().await;
            if let Some(entry) = guard.as_ref()
                && entry.resolved_at.elapsed() < ADTP_DNS_TTL
            {
                return Ok(entry.pool.clone());
            }
        }
        let addresses =
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?;
        let filtered = if self.bind.is_empty() {
            addresses
        } else {
            self.bind.filter_addresses(&addresses)?
        };
        let target = *filtered.first().ok_or_else(|| {
            anyhow::anyhow!(
                "failed to resolve VLESS ADTP host {}:{}",
                self.server,
                self.port
            )
        })?;
        let mut guard = cached.lock().await;
        if let Some(entry) = guard.as_mut()
            && entry.addr == target
        {
            entry.resolved_at = Instant::now();
            return Ok(entry.pool.clone());
        }
        let pool = build_vless_adtp_pool_for_addr(base_cfg.clone(), target, &self.bind)?;
        *guard = Some(CachedVlessAdtpPool {
            addr: target,
            resolved_at: Instant::now(),
            pool: pool.clone(),
        });
        Ok(pool)
    }

    async fn get_vless_adtp_connection(
        &self,
        adtp: &VlessAdtpOutbound,
    ) -> Result<calibox_adtp::AdtpConnection> {
        match adtp {
            VlessAdtpOutbound::Static { pool, .. } => Ok(pool.get_connection().await?),
            VlessAdtpOutbound::Dynamic { base_cfg, cached } => {
                let pool = self
                    .resolve_vless_adtp_pool(base_cfg, cached, false)
                    .await?;
                match pool.get_connection().await {
                    Ok(c) => Ok(c),
                    Err(first_err) => {
                        let refreshed =
                            self.resolve_vless_adtp_pool(base_cfg, cached, true).await?;
                        if Arc::ptr_eq(&pool, &refreshed) {
                            Err(first_err.into())
                        } else {
                            Ok(refreshed.get_connection().await?)
                        }
                    }
                }
            }
        }
    }

    async fn open_vless_adtp_stream(
        &self,
        adtp: &VlessAdtpOutbound,
    ) -> Result<calibox_adtp::AdtpStream> {
        match adtp {
            VlessAdtpOutbound::Static { pool, .. } => Ok(pool.open_stream().await?),
            VlessAdtpOutbound::Dynamic { base_cfg, cached } => {
                let pool = self
                    .resolve_vless_adtp_pool(base_cfg, cached, false)
                    .await?;
                match pool.open_stream().await {
                    Ok(s) => Ok(s),
                    Err(first_err) => {
                        let refreshed =
                            self.resolve_vless_adtp_pool(base_cfg, cached, true).await?;
                        if Arc::ptr_eq(&pool, &refreshed) {
                            Err(first_err.into())
                        } else {
                            Ok(refreshed.open_stream().await?)
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn dial_tcp(&self) -> Result<TcpStream> {
        let addresses =
            calibox_transport::net::resolve_host(&self.server, self.port, self.resolver.as_deref())
                .await?;
        let socket = calibox_transport::net::connect_addresses_with_bind(
            addresses.as_slice(),
            self.tfo,
            None,
            &self.bind,
        )
        .await?;
        if let OutboundMode::Reality(r) = &self.mode
            && let Some(cc) = &r.tcp_cc
        {
            calibox_transport::net::apply_tcp_congestion(&socket, cc, r.cc_scope);
        }
        Ok(socket)
    }

    /// Two-phase Linux zero-copy relay after a spliced TLS 1.3 ServerHello:
    /// - Downlink switches immediately to kernel `splice(2)`.
    /// - Uplink observes the first records with `guard::Tracker` in userspace,
    ///   then switches immediately to kernel `splice(2)` once `Verdict::Healthy`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn spliced_tcp(
        &self,
        client: TcpStream,
        upstream: TcpStream,
        host: &str,
        port: u16,
        trailing: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
        rec: &mut FlowRecorder,
    ) -> Result<()> {
        let guards = &self.reality_mode().guards;
        let mut tracker = guard::Tracker::new(Instant::now());
        let uplink_bytes = AtomicUsize::new(0);
        let downlink_after_uplink = AtomicUsize::new(0);
        let upstream_reset = AtomicBool::new(false);
        let failed = AtomicBool::new(false);
        let confirmed = AtomicBool::new(false);
        let activity = HalfCloseActivity::new();
        let up_activity = activity.clone();
        let down_activity = activity.clone();
        let uplink = async {
            let mut data = vec![0u8; 16384];
            let mut healthy = false;
            if !trailing.is_empty() {
                healthy =
                    observe_splice_verdict(guards, &mut tracker, &failed, host, port, trailing);
                uplink_bytes.fetch_add(trailing.len(), Ordering::Release);
                if let Err(err) = write_all_tcp_ref(&upstream, trailing, |written| {
                    if written > 0 {
                        up_activity.touch();
                    }
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await
                {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            while !healthy {
                let n = read_tcp_ref(&client, &mut data).await?;
                if n == 0 {
                    return calibox_transport::splice::shutdown_write(&upstream);
                }
                up_activity.touch();
                healthy =
                    observe_splice_verdict(guards, &mut tracker, &failed, host, port, &data[..n]);
                uplink_bytes.fetch_add(n, Ordering::Release);
                if let Err(err) = write_all_tcp_ref(&upstream, &data[..n], |written| {
                    if written > 0 {
                        up_activity.touch();
                    }
                    if let Some(m) = meter {
                        m.upload(written);
                    }
                })
                .await
                {
                    if is_upstream_reset_error(&err) {
                        upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            let copy_res = if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client uplink TCP splice");
                pipe.copy(&client, &upstream, |n| {
                    if n > 0 {
                        up_activity.touch();
                    }
                    uplink_bytes.fetch_add(n, Ordering::Release);
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            } else {
                copy_tcp_ref(&client, &upstream, |n| {
                    if n > 0 {
                        up_activity.touch();
                    }
                    uplink_bytes.fetch_add(n, Ordering::Release);
                    if let Some(m) = meter {
                        m.upload(n);
                    }
                })
                .await
            };
            if let Err(ref err) = copy_res
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted
                )
            {
                upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let downlink = async {
            let on_down = |n: usize| {
                if n > 0 {
                    down_activity.touch();
                }
                if uplink_bytes.load(Ordering::Acquire) > 0 {
                    let total = downlink_after_uplink.fetch_add(n, Ordering::AcqRel) + n;
                    if total >= 4096
                        && !failed.load(Ordering::Acquire)
                        && !confirmed.swap(true, Ordering::AcqRel)
                    {
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                    }
                }
                if let Some(m) = meter {
                    m.download(n);
                }
            };
            let copy_res = if let Ok(pipe) = calibox_transport::splice::Pipe::new() {
                tracing::debug!("dirtls client downlink TCP splice");
                pipe.copy(&upstream, &client, on_down).await
            } else {
                copy_tcp_ref(&upstream, &client, on_down).await
            };
            if let Err(ref err) = copy_res
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                )
            {
                upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let result = join_half_close(uplink, downlink, activity).await;
        let now = Instant::now();
        let up = uplink_bytes.load(Ordering::Acquire);
        let down = downlink_after_uplink.load(Ordering::Acquire);
        rec.set_bytes(up as u64, down as u64);
        if upstream_reset.load(Ordering::Acquire) && tracker.is_upstream_reset(now, up, down) {
            tracing::warn!(
                host,
                port,
                uplink_bytes = up,
                downlink_after_uplink = down,
                "dirtls splice hit upstream TCP reset, backing off to REALITY"
            );
            rec.flag("upstream_reset");
            guards.breaker.failure(now);
            guards.skip.mark_backoff(host, port, now, false);
        } else if tracker.early_close(now) {
            rec.flag("early_close");
            guards.skip.mark_early_close(host, port, now);
        } else if result.is_ok()
            && tracker.is_healthy()
            && !failed.load(Ordering::Acquire)
            && !confirmed.swap(true, Ordering::AcqRel)
        {
            guards.breaker.success();
            guards.skip.clear(host, port);
        }
        if let Err(ref err) = result {
            rec.set_error(err);
        }
        result?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp_direct(
        &self,
        r: &RealityOutbound,
        mut client: TcpStream,
        mut upstream: TcpStream,
        flow: Flow,
        initial: &[u8],
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<()> {
        let mut original = initial.to_vec();
        // Server-first, plaintext, non-splice REALITY, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if r.identity.is_none()
            || self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.target.port)
            || r.guards
                .skip
                .lookup(&flow.target.host.text(), flow.target.port, Instant::now())
                == Some(true)
        {
            Duration::ZERO
        } else {
            Duration::from_millis(350)
        };
        if !wait.is_zero()
            && let Ok(result) = timeout(wait, prefix(&mut client, &mut original)).await
        {
            result?;
        }
        let host = &*flow.target.host.text();
        let port = flow.target.port;
        let mut rec = FlowRecorder::new_tcp(host, port);
        let guards = &r.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip_cached = guards.skip.lookup(host, port, now).is_some();
        let breaker_open = guards.breaker.is_open(now);
        let skip = r.identity.is_none()
            || self.encryption.is_some()
            || legacy
            || skip_cached
            || breaker_open;
        if skip_cached {
            rec.event("guard_skip", || "cached".into());
        }
        if breaker_open {
            rec.flag("guard_breaker");
            rec.event("guard_breaker", || "open".into());
        }
        let (hello_part, trailing) = split_client_hello(&original);
        if !hello_part.is_empty() {
            rec.set_client_hello(hello_part);
        }
        if !skip
            && let Some(identity) = &r.identity
            && let Ok(sealed) = identity.mask(hello_part, host, port, &r.public)
        {
            let probe_started = Instant::now();
            upstream.write_all(&sealed.record).await?;
            let (response, kind) = read_probe_server_hello(&mut upstream, PROBE).await;
            let probe_ms = probe_started.elapsed().as_millis() as u64;
            rec.event("probe", || {
                format!("kind={kind:?} ms={probe_ms} resp_len={}", response.len())
            });
            if probe_ms >= 3000 {
                rec.flag("slow_probe");
            }
            let first = response
                .get(3..5)
                .map_or(0, |len| 5 + u16::from_be_bytes([len[0], len[1]]) as usize);
            if kind == guard::Kind::Tls13
                && response.len() >= first
                && sealed.upgrade.matches(&response[..first])
            {
                let id = sealed.upgrade.vision;
                let conn = RealityClientConnection::in_place(
                    &sealed.record,
                    sealed.ephemeral,
                    sealed.upgrade,
                )?;
                let stream = timeout(
                    HANDSHAKE,
                    Connection::Client(conn).resume(Box::new(upstream), &response),
                )
                .await;
                return match stream {
                    Ok(Ok(stream)) => {
                        tracing::debug!("dirtls upgraded in place to REALITY");
                        rec.set_path("in_place");
                        rec.event("in_place_upgrade", || "ok".into());
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                        if let Some(m) = meter
                            && !original.is_empty()
                        {
                            m.upload(original.len());
                        }
                        let res = vless::upgraded(
                            stream,
                            MeteredTcp::new(client, meter),
                            id,
                            r.seed.clone(),
                            true,
                            trailing,
                        )
                        .await;
                        if let Err(ref err) = res {
                            rec.set_error(err);
                        }
                        res
                    }
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        rec.set_path("fallback");
                        rec.flag("in_place_upgrade_failed");
                        rec.event("in_place_upgrade", || "failed".into());
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = timeout(DIAL, self.dial()).await??;
                        let stream = timeout(
                            HANDSHAKE,
                            self.fallback_reality(r, upstream, Some(&flow.target)),
                        )
                        .await??;
                        if let Some(m) = meter
                            && !original.is_empty()
                        {
                            m.upload(original.len());
                        }
                        let res = vless::relay(
                            stream,
                            MeteredTcp::new(client, meter),
                            self.id,
                            r.seed.clone(),
                            true,
                            direct,
                            &original,
                        )
                        .await;
                        if let Err(ref err) = res {
                            rec.set_error(err);
                        }
                        res
                    }
                };
            }
            if kind == guard::Kind::Tls13 {
                tracing::debug!("dirtls client splice negotiated");
                rec.set_path("splice");
                if let Some(m) = meter
                    && !hello_part.is_empty()
                {
                    m.upload(hello_part.len());
                }
                client.write_all(&response).await?;
                if let Some(m) = meter {
                    m.download(response.len());
                }
                return self
                    .spliced_tcp(client, upstream, host, port, trailing, meter, &mut rec)
                    .await;
            }
            match kind {
                guard::Kind::Other => guards.legacy.mark(host, port, Instant::now()),
                guard::Kind::Retry | guard::Kind::Alert => {}
                _ => {
                    rec.flag("splice_refused");
                    guards
                        .skip
                        .mark_backoff(host, port, Instant::now(), response.is_empty());
                }
            }
            tracing::debug!(?kind, "dirtls splice refused, using REALITY");
            rec.event("splice_refused", || format!("kind={kind:?}"));
            drop(upstream);
            upstream = timeout(DIAL, self.dial_tcp()).await??;
        }
        rec.set_path("fallback");
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = match timeout(
            HANDSHAKE,
            self.fallback_reality(r, Box::new(upstream), Some(&flow.target)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                rec.set_error(&err);
                return Err(err);
            }
            Err(err) => {
                rec.set_error(&err);
                return Err(err.into());
            }
        };
        tracing::debug!("dirtls REALITY fallback negotiated");
        if let Some(m) = meter
            && !original.is_empty()
        {
            m.upload(original.len());
        }
        if direct && let Ok(raw_up) = stream.duplicate_socket() {
            let res = vless::relay_direct_with(
                stream,
                raw_up,
                calibox_transport::splice::Direct {
                    socket: &mut client,
                    meter: meter.unwrap_or(&NOOP_METER),
                },
                self.id,
                r.seed.clone(),
                true,
                &original,
            )
            .await;
            if let Err(ref err) = res {
                rec.set_error(err);
            }
            return res;
        }
        if stream.is_0rtt() {
            let mut metered = MeteredTcp::new(client, meter);
            let mut tracked = RetryableApp::new(&mut metered);
            match vless::relay(
                stream,
                &mut tracked,
                self.id,
                r.seed.clone(),
                true,
                direct,
                &original,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err)
                    if !tracked.delivered_down
                        && tracked.retryable
                        && encryption::is_new_handshake_needed(&err) =>
                {
                    tracing::debug!("VLESS 0-RTT rejected, retrying with 1-RTT");
                    rec.flag("vless_0rtt_rejected");
                    let mut replay = original;
                    replay.extend_from_slice(&tracked.sent);
                    let upstream = timeout(DIAL, self.dial_tcp()).await??;
                    let stream = timeout(
                        HANDSHAKE,
                        self.fallback_reality(r, Box::new(upstream), Some(&flow.target)),
                    )
                    .await??;
                    let res = vless::relay(
                        stream,
                        metered,
                        self.id,
                        r.seed.clone(),
                        true,
                        direct,
                        &replay,
                    )
                    .await;
                    if let Err(ref err) = res {
                        rec.set_error(err);
                    }
                    return res;
                }
                Err(err) => {
                    rec.set_error(&err);
                    return Err(err);
                }
            }
        }
        let res = vless::relay(
            stream,
            MeteredTcp::new(client, meter),
            self.id,
            r.seed.clone(),
            true,
            direct,
            &original,
        )
        .await;
        if let Err(ref err) = res {
            rec.set_error(err);
        }
        res
    }

    pub(crate) async fn dial(&self) -> Result<Stream> {
        if let Some(dialer) = &self.dialer {
            return dialer.tcp(&self.server, self.port).await;
        }
        Ok(Box::new(self.dial_tcp().await?))
    }

    async fn open_standard_raw(
        &self,
        std: &StandardOutbound,
        tcp: Option<&Target>,
        defer_vless_header: bool,
    ) -> Result<RawStandard> {
        let mut early = None;
        let mut stream: Stream = if let Some(xhttp) = &std.xhttp {
            xhttp
                .open(Arc::new(XhttpDial {
                    resolver: self.resolver.clone(),
                    dialer: self.dialer.clone(),
                    bind: self.bind.clone(),
                    tfo: self.tfo,
                }))
                .await?
        } else if let Some(adtp) = &std.adtp {
            ensure!(
                self.dialer.is_none(),
                "ADTP outbound does not support dialer-proxy"
            );
            let stream = self.open_vless_adtp_stream(adtp).await?;
            early = Some(stream.early_gate());
            Box::new(stream)
        } else {
            self.dial().await?
        };
        if let Some(tls) = &std.tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        if let Some(ws_opts) = &std.ws {
            let ws_host = std.tls.as_ref().map(|t| t.server_name());
            let host = ws_host.as_deref().unwrap_or(&self.server);
            stream = ws::connect_ws(stream, host, self.port, std.tls.is_some(), ws_opts).await?;
        }
        let mut is_0rtt = false;
        if let Some(enc) = &self.encryption {
            let enc_stream = enc.handshake(stream).await?;
            is_0rtt = enc_stream.is_0rtt();
            stream = Box::new(enc_stream);
        }
        if defer_vless_header {
            let header = vless::encode_request_standard(self.id, tcp)?;
            return Ok(RawStandard {
                stream,
                pending_write: header,
                is_0rtt,
                early,
            });
        }
        let mut vstream = vless::VlessStream::raw(stream);
        vless::request_standard(&mut vstream, self.id, tcp).await?;
        Ok(RawStandard {
            stream: vstream.into_raw()?,
            pending_write: Vec::new(),
            is_0rtt,
            early,
        })
    }

    async fn open_standard_stream(
        &self,
        std: &StandardOutbound,
        tcp: Option<&Target>,
    ) -> Result<vless::VlessStream> {
        let raw = self.open_standard_raw(std, tcp, false).await?;
        Ok(vless::VlessStream::raw(raw.stream))
    }

    pub(crate) async fn open_mux(&self) -> Result<(vless::VlessStream, Option<Seed>)> {
        match &self.mode {
            OutboundMode::Reality(r) => {
                let stream = self.fallback_reality(r, self.dial().await?, None).await?;
                Ok((stream, Some(r.seed.clone())))
            }
            OutboundMode::Standard(std) => {
                let stream = self.open_standard_stream(std, None).await?;
                Ok((stream, None))
            }
        }
    }

    async fn fallback_reality(
        &self,
        r: &RealityOutbound,
        socket: Stream,
        tcp: Option<&Target>,
    ) -> Result<vless::VlessStream> {
        let conn = Connection::Client(RealityClientConnection::with_fingerprint(
            r.reality.clone(),
            r.hybrid,
            r.fingerprint,
        )?);
        let stream = conn.resume(socket, &[]).await?;
        let mut stream = if let Some(enc) = &self.encryption {
            vless::VlessStream::Encrypted(Box::new(enc.handshake(stream).await?))
        } else {
            vless::VlessStream::plain(stream)
        };
        vless::request(&mut stream, self.id, tcp).await?;
        Ok(stream)
    }

    async fn relay(
        self,
        mut app: tokio::io::DuplexStream,
        mut upstream: Stream,
        flow: Flow,
    ) -> Result<()> {
        let r = self.reality_mode();
        let mut original = Vec::new();
        // Server-first, plaintext, non-splice REALITY, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if r.identity.is_none()
            || self.encryption.is_some()
            || guard::PLAINTEXT.contains(&flow.target.port)
            || r.guards
                .skip
                .lookup(&flow.target.host.text(), flow.target.port, Instant::now())
                == Some(true)
        {
            Duration::ZERO
        } else {
            Duration::from_millis(350)
        };
        if !wait.is_zero()
            && let Ok(result) = timeout(wait, prefix(&mut app, &mut original)).await
        {
            result?;
        }
        let host = &*flow.target.host.text();
        let port = flow.target.port;
        let mut rec = FlowRecorder::new_tcp(host, port);
        let guards = &r.guards;
        let now = Instant::now();
        // A TLS 1.2 origin keeps Vision padding but never direct copy.
        let legacy = guards.legacy.lookup(host, port, now).is_some();
        let skip_cached = guards.skip.lookup(host, port, now).is_some();
        let breaker_open = guards.breaker.is_open(now);
        let skip = r.identity.is_none()
            || self.encryption.is_some()
            || legacy
            || skip_cached
            || breaker_open;
        if skip_cached {
            rec.event("guard_skip", || "cached".into());
        }
        if breaker_open {
            rec.flag("guard_breaker");
            rec.event("guard_breaker", || "open".into());
        }
        let (hello_part, trailing) = split_client_hello(&original);
        if !hello_part.is_empty() {
            rec.set_client_hello(hello_part);
        }
        if !skip
            && let Some(identity) = &r.identity
            && let Ok(sealed) = identity.mask(hello_part, host, port, &r.public)
        {
            let probe_started = Instant::now();
            upstream.write_all(&sealed.record).await?;
            let (response, kind) = read_probe_server_hello(&mut upstream, PROBE).await;
            let probe_ms = probe_started.elapsed().as_millis() as u64;
            rec.event("probe", || {
                format!("kind={kind:?} ms={probe_ms} resp_len={}", response.len())
            });
            if probe_ms >= 3000 {
                rec.flag("slow_probe");
            }
            // The server may answer a TLS 1.2 or retrying origin with its own
            // ServerHello and continue as REALITY on this connection.
            let first = response
                .get(3..5)
                .map_or(0, |len| 5 + u16::from_be_bytes([len[0], len[1]]) as usize);
            if kind == guard::Kind::Tls13
                && response.len() >= first
                && sealed.upgrade.matches(&response[..first])
            {
                let id = sealed.upgrade.vision;
                let conn = RealityClientConnection::in_place(
                    &sealed.record,
                    sealed.ephemeral,
                    sealed.upgrade,
                )?;
                let stream = timeout(
                    HANDSHAKE,
                    Connection::Client(conn).resume(upstream, &response),
                )
                .await;
                return match stream {
                    Ok(Ok(stream)) => {
                        tracing::debug!("dirtls upgraded in place to REALITY");
                        rec.set_path("in_place");
                        rec.event("in_place_upgrade", || "ok".into());
                        guards.breaker.success();
                        guards.skip.clear(host, port);
                        // The origin already has the ClientHello; forward any prefetched trailing bytes.
                        let res =
                            vless::upgraded(stream, app, id, r.seed.clone(), true, trailing).await;
                        if let Err(ref err) = res {
                            rec.set_error(err);
                        }
                        res
                    }
                    // Like the fork: start over with a plain REALITY
                    // connection and the original ClientHello.
                    _ => {
                        tracing::debug!("dirtls in-place upgrade failed, using REALITY");
                        rec.set_path("fallback");
                        rec.flag("in_place_upgrade_failed");
                        rec.event("in_place_upgrade", || "failed".into());
                        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
                        let upstream = timeout(DIAL, self.dial()).await??;
                        let stream = timeout(
                            HANDSHAKE,
                            self.fallback_reality(r, upstream, Some(&flow.target)),
                        )
                        .await??;
                        let res = vless::relay(
                            stream,
                            app,
                            self.id,
                            r.seed.clone(),
                            true,
                            direct,
                            &original,
                        )
                        .await;
                        if let Err(ref err) = res {
                            rec.set_error(err);
                        }
                        res
                    }
                };
            }
            if kind == guard::Kind::Tls13 {
                tracing::debug!("dirtls splice negotiated");
                rec.set_path("splice");
                app.write_all(&response).await?;
                return self
                    .spliced(r, app, upstream, host, port, trailing, &mut rec)
                    .await;
            }
            match kind {
                guard::Kind::Other => guards.legacy.mark(host, port, Instant::now()),
                // A retry or an alert says nothing about the next attempt.
                guard::Kind::Retry | guard::Kind::Alert => {}
                _ => {
                    rec.flag("splice_refused");
                    guards
                        .skip
                        .mark_backoff(host, port, Instant::now(), response.is_empty());
                }
            }
            tracing::debug!(?kind, "dirtls splice refused, using REALITY");
            rec.event("splice_refused", || format!("kind={kind:?}"));
            drop(upstream);
            upstream = timeout(DIAL, self.dial()).await??;
        }
        rec.set_path("fallback");
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = match timeout(
            HANDSHAKE,
            self.fallback_reality(r, upstream, Some(&flow.target)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                rec.set_error(&err);
                return Err(err);
            }
            Err(err) => {
                rec.set_error(&err);
                return Err(err.into());
            }
        };
        tracing::debug!("dirtls REALITY fallback negotiated");
        if stream.is_0rtt() {
            let mut tracked = RetryableApp::new(&mut app);
            match vless::relay(
                stream,
                &mut tracked,
                self.id,
                r.seed.clone(),
                true,
                direct,
                &original,
            )
            .await
            {
                Ok(()) => return Ok(()),
                Err(err)
                    if !tracked.delivered_down
                        && tracked.retryable
                        && encryption::is_new_handshake_needed(&err) =>
                {
                    tracing::debug!("VLESS 0-RTT rejected, retrying with 1-RTT");
                    rec.flag("vless_0rtt_rejected");
                    let mut replay = original;
                    replay.extend_from_slice(&tracked.sent);
                    let upstream = timeout(DIAL, self.dial()).await??;
                    let stream = timeout(
                        HANDSHAKE,
                        self.fallback_reality(r, upstream, Some(&flow.target)),
                    )
                    .await??;
                    let res =
                        vless::relay(stream, app, self.id, r.seed.clone(), true, direct, &replay)
                            .await;
                    if let Err(ref err) = res {
                        rec.set_error(err);
                    }
                    return res;
                }
                Err(err) => {
                    rec.set_error(&err);
                    return Err(err);
                }
            }
        }
        let res = vless::relay(
            stream,
            app,
            self.id,
            r.seed.clone(),
            true,
            direct,
            &original,
        )
        .await;
        if let Err(ref err) = res {
            rec.set_error(err);
        }
        res
    }
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        match &self.mode {
            OutboundMode::Reality(_) => {
                let upstream = self.dial().await?;
                let (app, transport) = duplex(32768);
                let node = self.clone();
                tokio::spawn(async move {
                    if let Err(error) = node.relay(transport, upstream, flow).await {
                        tracing::debug!(%error, "dirtls outbound ended");
                    }
                });
                Ok(Box::new(app))
            }
            OutboundMode::Standard(std) => {
                let defer = std.ws.as_ref().is_some_and(|w| w.max_early_data > 0);
                let raw = timeout(
                    HANDSHAKE,
                    self.open_standard_raw(std, Some(&flow.target), defer),
                )
                .await??;
                let retry: Option<vless::StandardRetryFn> = if raw.is_0rtt {
                    let node = self.clone();
                    let std_cloned = std.clone();
                    let flow_cloned = flow.clone();
                    Some(Box::new(move || {
                        Box::pin(async move {
                            let raw = timeout(
                                HANDSHAKE,
                                node.open_standard_raw(
                                    &std_cloned,
                                    Some(&flow_cloned.target),
                                    false,
                                ),
                            )
                            .await??;
                            Ok(raw.stream)
                        })
                    }))
                } else {
                    None
                };
                let stream =
                    vless::StandardClientStream::with_options(raw.stream, raw.pending_write, retry);
                Ok(match raw.early {
                    Some(gate) => Box::new(gate.watch(stream)),
                    None => Box::new(stream),
                })
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp(
        &self,
        mut client: TcpStream,
        flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        if let Some(rest) = self
            .relay_direct_tcp(client, flow.clone(), &[], reply, None)
            .await?
        {
            client = rest;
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
                .run_until_cancelled(copy_bidirectional_half_close(
                    &mut client,
                    &mut upstream,
                    65536,
                ))
                .await
                .transpose()?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        mut client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<TcpStream>> {
        let OutboundMode::Reality(r) = &self.mode else {
            return Ok(Some(client));
        };
        if self.dialer.is_some() {
            return Ok(Some(client));
        }
        calibox_transport::net::apply_tcp_stream_options(&client);
        tracing::debug!("dirtls client raw TCP relay");
        // The engine cannot bound this dial without also bounding the relay.
        let dialed = timeout(DIAL, self.dial_tcp())
            .await
            .map_err(anyhow::Error::from)
            .and_then(|socket| socket);
        let upstream = match dialed {
            Ok(socket) => socket,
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
        self.relay_tcp_direct(r, client, upstream, flow, prefix, meter)
            .await?;
        Ok(None)
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        ensure!(
            self.udp && (self.udp443 || flow.target.port != 443),
            "VLESS UDP disabled"
        );
        if self.encryption.is_none()
            && let OutboundMode::Standard(std) = &self.mode
            && let Some(adtp) = &std.adtp
        {
            let conn = self.get_vless_adtp_connection(adtp).await?;
            return Ok(Some(self.adtp_udp.associate(conn, self.id, flow)?));
        }
        Ok(Some(self.tunnels.associate(self, flow).await?))
    }

    fn on_network_changed(&self) {
        self.tunnels.evict_all();
        self.adtp_udp.evict_all();
        if let OutboundMode::Standard(std) = &self.mode
            && let Some(adtp) = &std.adtp
        {
            adtp.on_network_changed();
        }
    }
}
