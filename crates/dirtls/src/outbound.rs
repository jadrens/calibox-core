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
    side::SideChannel,
    splice::{CHROME, EchLimit, EchOverflow, Identity, Masked},
    transport::{Connection, Transport},
    vision::Seed,
    vless, xudp,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::{
    io::NOOP_METER,
    relay::{
        MeteredTcp, copy_bidirectional_half_close, copy_tcp_ref, read_tcp_ref, write_all_tcp_ref,
    },
};
use anyhow::{Result, ensure};
use calibox_link::{Client as Link, Opened};
use calibox_reality::{RealityClientConfig, RealityClientConnection, fingerprint::Fingerprint};
use calibox_transport::{ConnectOptions, Flow, Handler, Stream, Target, Upstream};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::net::TcpStream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    time::timeout,
};
use x25519_dalek::PublicKey;

const PROBE: Duration = Duration::from_secs(10);
const DIAL: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct Outbound {
    pub(crate) upstream: Upstream,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) id: Id,
    pub(crate) udp: bool,
    pub(crate) options: ConnectOptions,
    pub(crate) udp443: bool,
    pub(crate) encryption: Option<Arc<encryption::ClientInstance>>,
    pub(crate) tunnels: Arc<xudp::Pool>,
    pub(crate) adtp_udp: Arc<adtp_udp::ClientPool>,
    pub(crate) mode: OutboundMode,
}

#[derive(Clone)]
pub(crate) enum OutboundMode {
    Reality(Box<RealityOutbound>),
    Standard(Box<Link>),
}

#[derive(Clone)]
pub(crate) struct RealityClient {
    pub(crate) public: PublicKey,
    pub(crate) config: RealityClientConfig,
    pub(crate) hybrid: bool,
    pub(crate) fingerprint: Fingerprint,
}

impl RealityClient {
    pub(crate) async fn connect(&self, socket: Stream, ech: Option<usize>) -> Result<Transport> {
        let conn = Connection::Client(RealityClientConnection::with_ech_payload(
            self.config.clone(),
            self.hybrid,
            self.fingerprint,
            ech,
        )?);
        Ok(conn.resume(socket, &[]).await?)
    }
}

#[derive(Clone)]
pub(crate) struct RealityOutbound {
    pub(crate) client: RealityClient,
    pub(crate) identity: Option<Arc<Identity>>,
    pub(crate) ech: EchLimit,
    /// With [`EchOverflow::SideChannel`].
    pub(crate) side: Option<Arc<SideChannel>>,
    /// Without Vision, REALITY only carries a standard VLESS connection.
    pub(crate) vision: bool,
    pub(crate) seed: Seed,
    pub(crate) guards: Arc<Guards>,
}

/// A connection to a standard VLESS server, before the stream that the application uses.
struct RawStandard {
    stream: Stream,
    pending_write: Vec<u8>,
    is_0rtt: bool,
    early: Option<calibox_adtp::EarlyGate>,
}

struct SpliceSession {
    uplink_bytes: AtomicUsize,
    downlink_after_uplink: AtomicUsize,
    upstream_reset: AtomicBool,
    failed: AtomicBool,
    confirmed: AtomicBool,
}

impl SpliceSession {
    const fn new() -> Self {
        Self {
            uplink_bytes: AtomicUsize::new(0),
            downlink_after_uplink: AtomicUsize::new(0),
            upstream_reset: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
        }
    }

    fn on_downlink(&self, n: usize, guards: &Guards, host: &str, port: u16) {
        if self.uplink_bytes.load(Ordering::Acquire) > 0 {
            let total = self.downlink_after_uplink.fetch_add(n, Ordering::AcqRel) + n;
            if total >= 4096
                && !self.failed.load(Ordering::Acquire)
                && !self.confirmed.swap(true, Ordering::AcqRel)
            {
                guards.breaker.success();
                guards.skip.clear(host, port);
            }
        }
    }

    fn finish(
        &self,
        result: std::io::Result<()>,
        tracker: &mut guard::Tracker,
        guards: &Guards,
        host: &str,
        port: u16,
        rec: &mut FlowRecorder,
    ) -> Result<()> {
        let now = Instant::now();
        let up = self.uplink_bytes.load(Ordering::Acquire);
        let down = self.downlink_after_uplink.load(Ordering::Acquire);
        rec.set_bytes(up as u64, down as u64);
        if self.upstream_reset.load(Ordering::Acquire) && tracker.is_upstream_reset(now, up, down) {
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
            && !self.failed.load(Ordering::Acquire)
            && !self.confirmed.swap(true, Ordering::AcqRel)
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
}

#[allow(clippy::large_enum_variant)]
enum ProbeStep {
    Upgrade {
        conn: RealityClientConnection,
        id: [u8; 16],
        response: Vec<u8>,
        /// The server may not have all of the ClientHello, so it is sent again.
        again: bool,
    },
    Splice(Vec<u8>),
    /// Nothing was sent yet. The connection goes on with REALITY and an ECH payload of this size.
    Reality(Option<usize>),
    Refused,
}

impl Outbound {
    #[cfg(test)]
    pub(crate) fn reality(&self) -> &RealityClientConfig {
        match &self.mode {
            OutboundMode::Reality(r) => &r.client.config,
            OutboundMode::Standard(_) => panic!("expected a REALITY outbound"),
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(crate) fn guards(&self) -> &Arc<Guards> {
        match &self.mode {
            OutboundMode::Reality(r) => &r.guards,
            OutboundMode::Standard(_) => panic!("expected a REALITY outbound"),
        }
    }

    fn reality_mode(&self) -> &RealityOutbound {
        match &self.mode {
            OutboundMode::Reality(r) => r,
            OutboundMode::Standard(_) => panic!("expected a REALITY outbound"),
        }
    }

    /// Raw relay after a spliced TLS 1.3 ServerHello. The client's first
    /// records tell whether the splice produced a working session.
    #[allow(clippy::too_many_arguments)]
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
        let stats = SpliceSession::new();
        let activity = HalfCloseActivity::new();
        let (mut app_read, mut app_write) =
            tokio::io::split(ActivityIo::new(app, activity.clone()));
        let (mut up_read, mut up_write) =
            tokio::io::split(ActivityIo::new(upstream, activity.clone()));
        let uplink = async {
            if !trailing.is_empty() {
                observe_splice_verdict(guards, &mut tracker, &stats.failed, host, port, trailing);
                stats
                    .uplink_bytes
                    .fetch_add(trailing.len(), Ordering::Release);
                if let Err(err) = up_write.write_all(trailing).await {
                    if is_upstream_reset_error(&err) {
                        stats.upstream_reset.store(true, Ordering::Release);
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
                observe_splice_verdict(guards, &mut tracker, &stats.failed, host, port, &data[..n]);
                stats.uplink_bytes.fetch_add(n, Ordering::Release);
                if let Err(err) = up_write.write_all(&data[..n]).await {
                    if is_upstream_reset_error(&err) {
                        stats.upstream_reset.store(true, Ordering::Release);
                    }
                    return Err(err);
                }
            }
            if let Err(err) = up_write.shutdown().await {
                if is_upstream_reset_error(&err) {
                    stats.upstream_reset.store(true, Ordering::Release);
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
                            stats.upstream_reset.store(true, Ordering::Release);
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    break;
                }
                stats.on_downlink(n, guards, host, port);
                app_write.write_all(&data[..n]).await?;
            }
            app_write.shutdown().await
        };
        let result = join_half_close(uplink, downlink, activity).await;
        stats.finish(result, &mut tracker, guards, host, port, rec)
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Result<Self> {
        if let OutboundMode::Standard(link) = &mut self.mode {
            **link = link.clone().with_upstream(upstream.clone())?;
        }
        self.upstream = upstream;
        Ok(self)
    }

    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub(crate) async fn dial_tcp(&self) -> Result<tokio::net::TcpStream> {
        let (host, port) = (&self.server, self.port);
        Ok(self.upstream.connect_tcp(host, port, &self.options).await?)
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
        let stats = SpliceSession::new();
        let activity = HalfCloseActivity::new();
        let up_activity = activity.clone();
        let down_activity = activity.clone();
        let uplink = async {
            let mut data = vec![0u8; 16384];
            let mut healthy = false;
            if !trailing.is_empty() {
                healthy = observe_splice_verdict(
                    guards,
                    &mut tracker,
                    &stats.failed,
                    host,
                    port,
                    trailing,
                );
                stats
                    .uplink_bytes
                    .fetch_add(trailing.len(), Ordering::Release);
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
                        stats.upstream_reset.store(true, Ordering::Release);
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
                healthy = observe_splice_verdict(
                    guards,
                    &mut tracker,
                    &stats.failed,
                    host,
                    port,
                    &data[..n],
                );
                stats.uplink_bytes.fetch_add(n, Ordering::Release);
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
                        stats.upstream_reset.store(true, Ordering::Release);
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
                    stats.uplink_bytes.fetch_add(n, Ordering::Release);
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
                    stats.uplink_bytes.fetch_add(n, Ordering::Release);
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
                stats.upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let downlink = async {
            let on_down = |n: usize| {
                if n > 0 {
                    down_activity.touch();
                }
                stats.on_downlink(n, guards, host, port);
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
                stats.upstream_reset.store(true, Ordering::Release);
            }
            copy_res
        };
        let result = join_half_close(uplink, downlink, activity).await;
        stats.finish(result, &mut tracker, guards, host, port, rec)
    }

    async fn prepare_probe<A: tokio::io::AsyncRead + Unpin>(
        &self,
        r: &RealityOutbound,
        app: &mut A,
        target: &Target,
        original: &mut Vec<u8>,
    ) -> Result<(FlowRecorder, bool)> {
        // Server-first, plaintext, non-splice REALITY, and VLESS-encrypted connections skip the dirtls splice probe.
        let wait = if r.identity.is_none()
            || self.encryption.is_some()
            || guard::PLAINTEXT.contains(&target.port)
            || r.guards
                .skip
                .lookup(&target.host.text(), target.port, Instant::now())
                == Some(true)
        {
            Duration::ZERO
        } else {
            Duration::from_millis(350)
        };
        if !wait.is_zero() {
            self.keep_side_channel(r);
        }
        if !wait.is_zero()
            && let Ok(result) = timeout(wait, prefix(app, original)).await
        {
            result?;
        }
        let host = &*target.host.text();
        let port = target.port;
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
        Ok((rec, skip))
    }

    async fn probe_upstream<U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        r: &RealityOutbound,
        upstream: &mut U,
        hello_part: &[u8],
        host: &str,
        port: u16,
        rec: &mut FlowRecorder,
    ) -> Result<Option<ProbeStep>> {
        let Some(identity) = &r.identity else {
            return Ok(None);
        };
        let mut limit = r.ech;
        let side = r.side.as_ref().filter(|side| side.is_up());
        if limit.overflow == EchOverflow::SideChannel && side.is_none() {
            limit.overflow = EchOverflow::RealityChrome;
        }
        let sealed = match identity.mask(hello_part, host, port, &r.client.public, limit) {
            Ok(Masked::Splice(sealed)) => *sealed,
            Ok(Masked::Reality(ech)) => {
                rec.event("ech_overflow", || format!("payload={ech:?}"));
                return Ok(Some(ProbeStep::Reality(ech)));
            }
            Err(_) => return Ok(None),
        };
        let again = sealed.rest.is_some();
        if let Some(rest) = sealed.rest {
            if !side.is_some_and(|side| side.send(&rest)) {
                return Ok(Some(ProbeStep::Reality(Some(CHROME[0]))));
            }
            rec.event("side_channel", || "sent".into());
        }
        let probe_started = Instant::now();
        upstream.write_all(&sealed.record).await?;
        let (response, kind) = read_probe_server_hello(upstream, PROBE).await;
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
            let conn = RealityClientConnection::in_place(&sealed.record, sealed.upgrade)?;
            return Ok(Some(ProbeStep::Upgrade {
                conn,
                id,
                response,
                again,
            }));
        }
        if kind == guard::Kind::Tls13 {
            return Ok(Some(ProbeStep::Splice(response)));
        }
        match kind {
            guard::Kind::Other => r.guards.legacy.mark(host, port, Instant::now()),
            guard::Kind::Retry | guard::Kind::Alert => {}
            _ => {
                rec.flag("splice_refused");
                r.guards
                    .skip
                    .mark_backoff(host, port, Instant::now(), response.is_empty());
            }
        }
        tracing::debug!(?kind, "dirtls splice refused, using REALITY");
        rec.event("splice_refused", || format!("kind={kind:?}"));
        Ok(Some(ProbeStep::Refused))
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_in_place_upgrade<A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        r: &RealityOutbound,
        conn: RealityClientConnection,
        id: [u8; 16],
        upstream: Stream,
        response: &[u8],
        app: A,
        target: &Target,
        host: &str,
        port: u16,
        original: &[u8],
        trailing: &[u8],
        on_ready: impl FnOnce(),
        rec: &mut FlowRecorder,
    ) -> Result<()> {
        let stream = timeout(
            HANDSHAKE,
            Connection::Client(conn).resume(upstream, response),
        )
        .await;
        match stream {
            Ok(Ok(stream)) => {
                tracing::debug!("dirtls upgraded in place to REALITY");
                rec.set_path("in_place");
                rec.event("in_place_upgrade", || "ok".into());
                r.guards.breaker.success();
                r.guards.skip.clear(host, port);
                on_ready();
                let res = vless::upgraded(stream, app, id, r.seed.clone(), true, trailing).await;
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
                let direct = r.guards.legacy.lookup(host, port, Instant::now()).is_none();
                let upstream = timeout(DIAL, self.dial()).await??;
                let stream = timeout(
                    HANDSHAKE,
                    self.fallback_reality(r, upstream, Some(target), None),
                )
                .await??;
                on_ready();
                let res =
                    vless::relay(stream, app, self.id, r.seed.clone(), true, direct, original)
                        .await;
                if let Err(ref err) = res {
                    rec.set_error(err);
                }
                res
            }
        }
    }

    async fn negotiate_fallback_reality(
        &self,
        r: &RealityOutbound,
        upstream: Stream,
        target: &Target,
        ech: Option<usize>,
        rec: &mut FlowRecorder,
    ) -> Result<vless::VlessStream> {
        let stream = match timeout(
            HANDSHAKE,
            self.fallback_reality(r, upstream, Some(target), ech),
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
        Ok(stream)
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_vless_fallback<A, F>(
        &self,
        r: &RealityOutbound,
        stream: vless::VlessStream,
        mut app: A,
        target: &Target,
        direct: bool,
        original: Vec<u8>,
        rec: &mut FlowRecorder,
        redial: F,
    ) -> Result<()>
    where
        A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        F: AsyncFnOnce() -> Result<Stream>,
    {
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
                    let upstream = timeout(DIAL, redial()).await??;
                    let stream = timeout(
                        HANDSHAKE,
                        self.fallback_reality(r, upstream, Some(target), None),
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
        let (mut rec, skip) = self
            .prepare_probe(r, &mut client, &flow.target, &mut original)
            .await?;
        let host = &*flow.target.host.text();
        let port = flow.target.port;
        let guards = &r.guards;
        let (hello_part, trailing) = split_client_hello(&original);
        if !hello_part.is_empty() {
            rec.set_client_hello(hello_part);
        }
        let mut ech = None;
        if !skip
            && let Some(step) =
                Self::probe_upstream(r, &mut upstream, hello_part, host, port, &mut rec).await?
        {
            match step {
                ProbeStep::Upgrade {
                    conn,
                    id,
                    response,
                    again,
                } => {
                    return self
                        .finish_in_place_upgrade(
                            r,
                            conn,
                            id,
                            Box::new(upstream),
                            &response,
                            MeteredTcp::new(client, meter),
                            &flow.target,
                            host,
                            port,
                            &original,
                            if again { &original } else { trailing },
                            || {
                                if let Some(m) = meter
                                    && !original.is_empty()
                                {
                                    m.upload(original.len());
                                }
                            },
                            &mut rec,
                        )
                        .await;
                }
                ProbeStep::Splice(response) => {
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
                ProbeStep::Reality(size) => ech = size,
                ProbeStep::Refused => {
                    drop(upstream);
                    upstream = timeout(DIAL, self.dial_tcp()).await??;
                }
            }
        }
        rec.set_path("fallback");
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = self
            .negotiate_fallback_reality(r, Box::new(upstream), &flow.target, ech, &mut rec)
            .await?;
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
        self.relay_vless_fallback(
            r,
            stream,
            MeteredTcp::new(client, meter),
            &flow.target,
            direct,
            original,
            &mut rec,
            async || Ok(Box::new(self.dial_tcp().await?) as Stream),
        )
        .await
    }

    pub(crate) async fn dial(&self) -> Result<Stream> {
        let (host, port) = (&self.server, self.port);
        self.upstream.tcp(host, port, &self.options).await
    }

    async fn open_standard_raw(
        &self,
        tcp: Option<&Target>,
        defer_vless_header: bool,
    ) -> Result<RawStandard> {
        let Opened { mut stream, early } = match &self.mode {
            OutboundMode::Standard(link) => link.open().await?,
            OutboundMode::Reality(r) => Opened {
                stream: Box::new(r.client.connect(self.dial().await?, None).await?),
                early: None,
            },
        };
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
            stream: vstream.into_stream(),
            pending_write: Vec::new(),
            is_0rtt,
            early,
        })
    }

    pub(crate) async fn open_mux(&self) -> Result<(vless::VlessStream, Option<Seed>)> {
        match &self.mode {
            OutboundMode::Reality(r) if r.vision => {
                let stream = self
                    .fallback_reality(r, self.dial().await?, None, None)
                    .await?;
                Ok((stream, Some(r.seed.clone())))
            }
            _ => {
                let raw = self.open_standard_raw(None, false).await?;
                Ok((vless::VlessStream::raw(raw.stream), None))
            }
        }
    }

    async fn fallback_reality(
        &self,
        r: &RealityOutbound,
        socket: Stream,
        tcp: Option<&Target>,
        ech: Option<usize>,
    ) -> Result<vless::VlessStream> {
        let stream = r.client.connect(socket, ech).await?;
        let mut stream = if let Some(enc) = &self.encryption {
            vless::VlessStream::Encrypted(Box::new(enc.handshake(stream).await?))
        } else {
            vless::VlessStream::plain(stream)
        };
        vless::request(&mut stream, self.id, tcp).await?;
        Ok(stream)
    }

    /// Opens the side channel, or what is missing of it. The connection at hand does not wait.
    fn keep_side_channel(&self, r: &RealityOutbound) {
        let Some(side) = &r.side else {
            return;
        };
        for index in side.wanted() {
            let (node, side) = (self.clone(), side.clone());
            tokio::spawn(async move {
                let opened = timeout(DIAL, node.open_side_channel()).await;
                // The channel ends when the last clone of the node is gone.
                drop(node);
                match opened.map_err(anyhow::Error::from).flatten() {
                    Ok(stream) => {
                        tracing::debug!(index, "dirtls side channel open");
                        side.run(index, stream).await;
                    }
                    Err(error) => {
                        tracing::debug!(%error, index, "no dirtls side channel");
                        side.failed(index);
                    }
                }
            });
        }
    }

    async fn open_side_channel(&self) -> Result<vless::VlessStream> {
        let client = &self.reality_mode().client;
        let stream = client.connect(self.dial().await?, None).await?;
        let mut stream = vless::VlessStream::plain(stream);
        vless::request_side(&mut stream, self.id).await?;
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
        let (mut rec, skip) = self
            .prepare_probe(r, &mut app, &flow.target, &mut original)
            .await?;
        let host = &*flow.target.host.text();
        let port = flow.target.port;
        let guards = &r.guards;
        let (hello_part, trailing) = split_client_hello(&original);
        if !hello_part.is_empty() {
            rec.set_client_hello(hello_part);
        }
        let mut ech = None;
        if !skip
            && let Some(step) =
                Self::probe_upstream(r, &mut upstream, hello_part, host, port, &mut rec).await?
        {
            match step {
                ProbeStep::Upgrade {
                    conn,
                    id,
                    response,
                    again,
                } => {
                    return self
                        .finish_in_place_upgrade(
                            r,
                            conn,
                            id,
                            upstream,
                            &response,
                            app,
                            &flow.target,
                            host,
                            port,
                            &original,
                            if again { &original } else { trailing },
                            || {},
                            &mut rec,
                        )
                        .await;
                }
                ProbeStep::Splice(response) => {
                    tracing::debug!("dirtls splice negotiated");
                    rec.set_path("splice");
                    app.write_all(&response).await?;
                    return self
                        .spliced(r, app, upstream, host, port, trailing, &mut rec)
                        .await;
                }
                ProbeStep::Reality(size) => ech = size,
                ProbeStep::Refused => {
                    drop(upstream);
                    upstream = timeout(DIAL, self.dial()).await??;
                }
            }
        }
        rec.set_path("fallback");
        let direct = guards.legacy.lookup(host, port, Instant::now()).is_none();
        let stream = self
            .negotiate_fallback_reality(r, upstream, &flow.target, ech, &mut rec)
            .await?;
        self.relay_vless_fallback(
            r,
            stream,
            app,
            &flow.target,
            direct,
            original,
            &mut rec,
            async || self.dial().await,
        )
        .await
    }
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        match &self.mode {
            OutboundMode::Reality(r) if r.vision => {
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
            mode => {
                let defer = matches!(mode, OutboundMode::Standard(link) if link.has_early_data());
                let raw =
                    timeout(HANDSHAKE, self.open_standard_raw(Some(&flow.target), defer)).await??;
                let retry: Option<vless::StandardRetryFn> = if raw.is_0rtt {
                    let node = self.clone();
                    let flow_cloned = flow.clone();
                    Some(Box::new(move || {
                        Box::pin(async move {
                            let raw = timeout(
                                HANDSHAKE,
                                node.open_standard_raw(Some(&flow_cloned.target), false),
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
        client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<TcpStream>> {
        self.relay_direct_tcp_observed(client, flow, prefix, reply, meter, &|_| {})
            .await
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp_observed(
        &self,
        mut client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
        on_dial: &(dyn Fn(bool) + Sync),
    ) -> Result<Option<TcpStream>> {
        let OutboundMode::Reality(r) = &self.mode else {
            return Ok(Some(client));
        };
        if !r.vision || self.upstream.dialer.is_some() {
            return Ok(Some(client));
        }
        calibox_transport::net::apply_tcp_stream_options(&client);
        tracing::debug!("dirtls client raw TCP relay");
        // The engine cannot bound this dial without also bounding the relay.
        let before_reply = !reply.ok.is_empty();
        let dialed = tokio::select! {
            res = timeout(DIAL, self.dial_tcp()) => res
                .map_err(anyhow::Error::from)
                .and_then(|socket| socket),
            () = calibox_transport::splice::wait_client_abort(&client, before_reply) => {
                return Ok(None);
            }
        };
        let upstream = match dialed {
            Ok(socket) => {
                on_dial(true);
                socket
            }
            Err(error) => {
                on_dial(false);
                let bytes = reply.err_for(&error);
                if !bytes.is_empty() {
                    let _ = client.write_all(bytes).await;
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
            && let OutboundMode::Standard(link) = &self.mode
            && let Some(adtp) = link.adtp()
        {
            let conn = adtp.connection().await?;
            return Ok(Some(self.adtp_udp.associate(conn, self.id, flow)?));
        }
        Ok(Some(self.tunnels.associate(self, flow).await?))
    }

    fn on_network_changed(&self) {
        self.tunnels.evict_all();
        self.adtp_udp.evict_all();
        if let OutboundMode::Reality(r) = &self.mode
            && let Some(side) = &r.side
        {
            side.reset();
        }
        if let OutboundMode::Standard(link) = &self.mode {
            link.on_network_changed();
        }
    }
}
