use crate::{
    HANDSHAKE,
    config::Id,
    encryption, fallback, guard, hello,
    http_target::HttpTarget,
    probe::{
        CachedTemplate, TargetTemplateCache, finish_server_flight1, read_probe_server_hello,
        server_hello,
    },
    relay::{SkipStart, close_gracefully, copy_bidirectional_half_close, relay_tls},
    side,
    splice::{Identity, Member},
    transport::{self, Connection, Transport},
    vision::Seed,
    vless,
};
use anyhow::{Context, Result, ensure};
use calibox_link::{Listener, adtp::Streams, xhttp::OnStream};
use calibox_reality::{RealityServerConfig, RealityServerConnection, in_place::InPlace};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{timeout, timeout_at},
};
use x25519_dalek::StaticSecret;

/// How long a splice attempt waits for its target before the server answers by
/// itself. Clients redial after 10 s, counted from when they sent the hello.
const SPLICE_ANSWER: Duration = Duration::from_secs(7);
const TARGET_CACHE_TTL: Duration = Duration::from_secs(300);
const TARGET_CACHE_ERROR_TTL: Duration = Duration::from_secs(30);
const TARGET_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const TARGET_SEPARATE_RECORD_IDLE: Duration = Duration::from_millis(150);
const TARGET_CACHE_MAX_ENTRIES: usize = 64;

#[derive(Clone)]
pub(crate) struct User {
    pub(crate) index: usize,
    /// The Vision padding. A user without it gets no Vision, and thus no direct copy.
    pub(crate) seed: Option<Seed>,
}

pub struct Server {
    pub(crate) users: HashMap<Id, User>,
    pub(crate) decryption: Option<Arc<encryption::ServerInstance>>,
    pub(crate) udp: bool,
    pub(crate) tfo: bool,
    pub(crate) mode: ServerMode,
}

pub(crate) enum ServerMode {
    Reality(Box<RealityServer>),
    Standard(Box<calibox_link::Server>),
}

pub(crate) struct RealityServer {
    pub(crate) congestion: Option<calibox_transport::net::Congestion>,
    pub(crate) covers: Vec<String>,
    pub(crate) identity: Option<Identity>,
    pub(crate) private: StaticSecret,
    pub(crate) recent: Mutex<HashMap<[u8; 32], Instant>>,
    pub(crate) parts: side::Parts,
    pub(crate) tags: HashMap<[u8; 2], Member>,
    pub(crate) reality: RealityServerConfig,
    pub(crate) cover: Cover,
    pub(crate) xver: u8,
    pub(crate) fallbacks: Vec<fallback::FallbackRule>,
    pub(crate) target_templates: TargetTemplateCache,
}

/// Who answers the clients that are not ours.
pub(crate) enum Cover {
    /// `target`: a TLS server that gets their bytes as they are.
    Tls(fallback::TargetAddr),
    /// `ext.http-target`: this server, with its own certificate and an HTTP site.
    Http(Arc<HttpTarget>),
}

impl RealityServer {
    fn matched_cover(&self, ext: &[u8]) -> Option<&str> {
        crate::splice::matched_cover_in(&self.covers, ext)
    }
}

pub(crate) struct InitialRead {
    /// Exact bytes read from the client wire (preserved verbatim for fallback).
    pub(crate) raw: Vec<u8>,
    /// Canonical single-record TLS ClientHello (`[22, 3, minor, len_hi, len_lo, 1, ...]`),
    /// reassembled across multiple TLS handshake records when fragmented.
    pub(crate) client_hello: Option<Vec<u8>>,
}

/// Read the initial client bytes while preserving every byte read verbatim for
/// transparent fallback, and reassemble a fragmented multi-record TLS ClientHello
/// into a canonical single-record buffer for inspection and authentication.
pub(crate) async fn read_initial_from(input: &mut (impl AsyncRead + Unpin)) -> Result<InitialRead> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE;
    let mut raw = Vec::with_capacity(512);
    let mut header = [0u8; 5];
    let first = match tokio::time::timeout_at(deadline, input.read(&mut header)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
    };
    if first == 0 {
        return Ok(InitialRead {
            raw,
            client_hello: None,
        });
    }
    raw.extend_from_slice(&header[..first]);
    // Non-TLS traffic (plaintext HTTP, SSH, raw probes) falls back immediately.
    if raw[0] != 22 {
        return Ok(InitialRead {
            raw,
            client_hello: None,
        });
    }

    let mut offset = 0usize;
    let mut first_version = [0u8; 2];
    let mut handshake = Vec::new();
    let mut record_count = 0usize;

    loop {
        while raw.len() < offset + 5 {
            let mut tmp = [0u8; 5];
            let want = offset + 5 - raw.len();
            match tokio::time::timeout_at(deadline, input.read(&mut tmp[..want])).await {
                Ok(Ok(0)) | Err(_) => {
                    return Ok(InitialRead {
                        raw,
                        client_hello: None,
                    });
                }
                Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                Ok(Err(err)) => return Err(err.into()),
            }
        }

        let rec_type = raw[offset];
        let major = raw[offset + 1];
        let minor = raw[offset + 2];
        let rec_len = u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]) as usize;
        if rec_type != 22
            || major != 3
            || !(1..=4).contains(&minor)
            || !(1..=16384).contains(&rec_len)
            || handshake.len() + rec_len > 16384
        {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }

        if record_count == 0 {
            first_version = [major, minor];
        }

        let rec_end = offset + 5 + rec_len;
        raw.reserve(rec_end.saturating_sub(raw.len()));
        while raw.len() < rec_end {
            let mut tmp = [0u8; 4096];
            let want = (rec_end - raw.len()).min(tmp.len());
            match tokio::time::timeout_at(deadline, input.read(&mut tmp[..want])).await {
                Ok(Ok(0)) | Err(_) => {
                    return Ok(InitialRead {
                        raw,
                        client_hello: None,
                    });
                }
                Ok(Ok(read)) => raw.extend_from_slice(&tmp[..read]),
                Ok(Err(err)) => return Err(err.into()),
            }
        }

        handshake.extend_from_slice(&raw[offset + 5..rec_end]);
        offset = rec_end;
        record_count += 1;

        if handshake[0] != 1 {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
        if handshake.len() < 4 {
            continue;
        }
        let hs_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
        if hs_len == 0 || 4 + hs_len > 16384 {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }
        if handshake.len() < 4 + hs_len {
            continue;
        }
        if handshake.len() > 4 + hs_len {
            return Ok(InitialRead {
                raw,
                client_hello: None,
            });
        }

        let client_hello = if record_count == 1 {
            raw.clone()
        } else {
            let mut canonical = Vec::with_capacity(5 + handshake.len());
            canonical.extend_from_slice(&[22, first_version[0], first_version[1]]);
            canonical.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
            canonical.extend_from_slice(&handshake);
            canonical
        };
        return Ok(InitialRead {
            raw,
            client_hello: Some(client_hello),
        });
    }
}

async fn read_initial(input: &mut TcpStream) -> Result<InitialRead> {
    read_initial_from(input).await
}

/// Returns once the client has closed its connection. A client waiting for a
/// ServerHello sends nothing, so there is no data in front of the end.
async fn client_left(client: &TcpStream) {
    if let Ok(1..) = client.peek(&mut [0]).await {
        std::future::pending().await
    }
}

impl Server {
    #[cfg(test)]
    pub(crate) fn identity(&self) -> &Identity {
        match &self.mode {
            ServerMode::Reality(r) => r.identity.as_ref().expect("expected a REALITY server"),
            ServerMode::Standard(_) => panic!("expected a REALITY server"),
        }
    }

    #[cfg(test)]
    pub(crate) fn reality(&self) -> &RealityServerConfig {
        match &self.mode {
            ServerMode::Reality(r) => &r.reality,
            ServerMode::Standard(_) => panic!("expected a REALITY server"),
        }
    }

    #[cfg(test)]
    pub(crate) async fn probe_target_template_for_test(
        &self,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<bytes::Bytes>> {
        match &self.mode {
            ServerMode::Reality(r) => Self::probe_target_template(r, sni, source, local).await,
            ServerMode::Standard(_) => anyhow::bail!("expected a REALITY server"),
        }
    }

    #[cfg(test)]
    pub(crate) fn validate_reality(
        &self,
        bytes: &[u8],
    ) -> Result<(RealityServerConnection, String)> {
        match &self.mode {
            ServerMode::Reality(r) => Self::validate_reality_with(r, bytes),
            ServerMode::Standard(_) => anyhow::bail!("expected a REALITY server"),
        }
    }

    /// Whether clients may use DirTLS.
    pub(crate) fn splices(&self) -> bool {
        matches!(&self.mode, ServerMode::Reality(r) if r.identity.is_some())
            && self.decryption.is_none()
    }

    pub(crate) fn fallbacks(&self) -> &[fallback::FallbackRule] {
        match &self.mode {
            ServerMode::Reality(r) => &r.fallbacks,
            ServerMode::Standard(_) => &[],
        }
    }

    pub async fn bind(&self, address: SocketAddr) -> Result<Listener> {
        self.bind_with_interface(address, None).await
    }

    pub async fn bind_with_interface(
        &self,
        address: SocketAddr,
        interface: Option<&str>,
    ) -> Result<Listener> {
        match &self.mode {
            ServerMode::Standard(link) => link.bind(address, self.tfo, interface).await,
            ServerMode::Reality(_) => {
                let bind = calibox_transport::net::listen_tcp_with_interface;
                Ok(bind(address, self.tfo, interface)?.into())
            }
        }
    }

    fn remember(r: &RealityServer, nonce: [u8; 32]) -> Result<()> {
        let mut recent = r.recent.lock().unwrap();
        let window = Duration::from_millis(r.reality.max_time_diff.unwrap_or_default())
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(2))
            .max(Duration::from_secs(122));
        if recent.len() >= 65536 {
            recent.retain(|_, instant| instant.elapsed() < window);
        }
        ensure!(
            recent.len() < 65536 && recent.get(&nonce).is_none_or(|t| t.elapsed() >= window),
            "replayed or full"
        );
        recent.insert(nonce, Instant::now());
        Ok(())
    }

    pub(crate) fn validate_reality_with(
        r: &RealityServer,
        bytes: &[u8],
    ) -> Result<(RealityServerConnection, String)> {
        let hello = hello::Hello::parse(bytes)?;
        let matched_sni = hello
            .extensions
            .iter()
            .filter(|(kind, _)| *kind == hello::SNI)
            .find_map(|(_, data)| r.matched_cover(data))
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("unexpected REALITY SNI"))?;
        let mut config = r.reality.clone();
        config.dest = matched_sni.clone();
        let mut conn = RealityServerConnection::new(config)?;
        conn.validate_client_hello(bytes)?;
        Self::remember(r, bytes[11..43].try_into()?)?;
        Ok((conn, matched_sni))
    }

    async fn probe_target_template(
        r: &RealityServer,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Vec<bytes::Bytes>> {
        let probe_hello = calibox_reality::probe_client_hello(sni)?;
        match &r.cover {
            Cover::Tls(target) => {
                let target = timeout(
                    TARGET_PROBE_TIMEOUT,
                    fallback::connect_target(target, r.xver, source, local),
                )
                .await??;
                Self::read_template(target, &probe_hello).await
            }
            Cover::Http(http) => Self::read_template(http.probe(), &probe_hello).await,
        }
    }

    /// The first flight that a TLS server sends in answer to `probe_hello`.
    async fn read_template(
        mut target: impl AsyncRead + tokio::io::AsyncWrite + Unpin,
        probe_hello: &[u8],
    ) -> Result<Vec<bytes::Bytes>> {
        timeout(TARGET_PROBE_TIMEOUT, target.write_all(probe_hello)).await??;
        let sh = timeout(TARGET_PROBE_TIMEOUT, server_hello(&mut target)).await??;
        let mut records: Vec<bytes::Bytes> = vec![sh.into()];
        let mut saw_ccs = false;
        let mut encrypted_count = 0usize;
        for _ in 0..6 {
            let wait = if encrypted_count == 0 {
                TARGET_PROBE_TIMEOUT
            } else {
                TARGET_SEPARATE_RECORD_IDLE
            };
            let mut hdr = [0u8; 5];
            match timeout(wait, target.read_exact(&mut hdr)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err))
                    if encrypted_count > 0
                        || matches!(
                            err.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) =>
                {
                    break;
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
            let rec_type = hdr[0];
            let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if !((1..=16640).contains(&n) && matches!(rec_type, 20 | 23)) {
                if encrypted_count > 0 {
                    break;
                }
                anyhow::bail!("invalid target TLS record type {rec_type} len {n}");
            }
            let mut body = vec![0u8; 5 + n];
            body[..5].copy_from_slice(&hdr);
            match timeout(TARGET_PROBE_TIMEOUT, target.read_exact(&mut body[5..])).await {
                Ok(Ok(_)) => {}
                Ok(Err(_err)) if encrypted_count > 0 => break,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) if encrypted_count > 0 => break,
                Err(err) => return Err(err.into()),
            }
            if rec_type == 20 {
                if !saw_ccs && encrypted_count == 0 {
                    saw_ccs = true;
                    records.push(body.into());
                }
                continue;
            }
            if !saw_ccs && encrypted_count == 0 {
                // Align dest_records[2..] in RealityServerConnection::build_server_response.
                records.push(bytes::Bytes::from_static(&[20, 3, 3, 0, 1, 1]));
                saw_ccs = true;
            }
            let record_len = body.len();
            records.push(body.into());
            encrypted_count += 1;
            if encrypted_count == 1 && record_len > 512 {
                // Combined mode only inspects the first encrypted record.
                break;
            }
            if encrypted_count >= 4 {
                // Separate mode needs at most 4 handshake records (EE, Cert, CV, Finished).
                break;
            }
        }
        ensure!(
            encrypted_count > 0,
            "target sent no encrypted handshake records"
        );
        drop(target);
        Ok(records)
    }

    async fn cached_target_template(
        r: &RealityServer,
        sni: &str,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Vec<bytes::Bytes> {
        let now = Instant::now();
        {
            let entries = r.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let _refresh = r.target_templates.refresh.lock().await;
        let now = Instant::now();
        {
            let entries = r.target_templates.entries.lock().unwrap();
            if let Some(cached) = entries.get(sni)
                && cached.expires_at > now
            {
                return cached.records.clone();
            }
        }
        let (records, ttl) = match Self::probe_target_template(r, sni, source, local).await {
            Ok(records) => (records, TARGET_CACHE_TTL),
            Err(error) => {
                tracing::debug!(
                    %error,
                    sni,
                    "REALITY target template probe failed; using default framing"
                );
                (Vec::new(), TARGET_CACHE_ERROR_TTL)
            }
        };
        let now = Instant::now();
        let mut entries = r.target_templates.entries.lock().unwrap();
        if entries.len() >= TARGET_CACHE_MAX_ENTRIES {
            entries.retain(|_, entry| entry.expires_at > now);
            if entries.len() >= TARGET_CACHE_MAX_ENTRIES
                && let Some(evict) = entries.keys().next().cloned()
            {
                entries.remove(&evict);
            }
        }
        entries.insert(
            sni.to_owned(),
            CachedTemplate {
                records: records.clone(),
                expires_at: now + ttl,
            },
        );
        records
    }

    pub(crate) async fn finish_reality(
        r: &RealityServer,
        mut conn: RealityServerConnection,
        matched_sni: &str,
        client: TcpStream,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<transport::Transport> {
        let records = Self::cached_target_template(r, matched_sni, source, local).await;
        conn.build_server_response(records)?;
        Connection::Server(conn)
            .handshake(client)
            .await
            .map_err(Into::into)
    }

    /// Answers a client that is not ours, as the target would.
    pub(crate) async fn relay_to_target(
        r: &RealityServer,
        client: TcpStream,
        initial: &InitialRead,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<()> {
        let hello = initial.client_hello.as_deref();
        let sni = hello::extract_sni(hello.unwrap_or(&initial.raw));
        let raw = &initial.raw;
        match &r.cover {
            Cover::Tls(target) => {
                let (dest, xver, rxcap, txcap) = fallback::select_tls_target(
                    &r.fallbacks,
                    sni.as_deref(),
                    hello.is_some(),
                    target,
                    r.xver,
                );
                fallback::relay(client, dest, xver, source, local, raw, rxcap, txcap).await
            }
            Cover::Http(http) => {
                match fallback::select_tls_rule(&r.fallbacks, sni.as_deref(), hello.is_some()) {
                    Some(rule) => {
                        let (dest, xver) = (&rule.dest, rule.xver);
                        let (rxcap, txcap) = (rule.rxcap, rule.txcap);
                        fallback::relay(client, dest, xver, source, local, raw, rxcap, txcap).await
                    }
                    None => {
                        http.serve(client, raw, hello.is_some(), source, local)
                            .await
                    }
                }
            }
        }
    }

    /// A connection of `transport`. With XHTTP it carries many streams, each its own VLESS
    /// connection.
    async fn accept_standard(
        self: &Arc<Self>,
        link: &calibox_link::Server,
        stream: Stream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let stream = link.accept(stream).await?;
        let Some(xhttp) = link.xhttp() else {
            return self
                .serve_standard_stream(stream, source, inbound, handler)
                .await;
        };
        let server = self.clone();
        let on_stream: OnStream = Arc::new(move |stream, source| {
            let (server, inbound, handler) = (server.clone(), inbound.clone(), handler.clone());
            tokio::spawn(async move {
                if let Err(error) = server
                    .serve_standard_stream(stream, source, inbound, handler)
                    .await
                {
                    tracing::debug!(%error, "dirtls xhttp inbound stream ended");
                }
            });
        });
        xhttp.serve(stream, source, on_stream).await
    }

    async fn serve_standard_stream(
        &self,
        mut stream: Stream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        if let Some(dec) = &self.decryption {
            stream = Box::new(timeout(HANDSHAKE, dec.handshake(stream, None)).await??);
        }
        let mut vstream = vless::VlessStream::raw(stream);
        let (user, cmd) = timeout(
            HANDSHAKE,
            vless::accept_standard(self, &mut vstream, source, inbound.clone()),
        )
        .await??;
        Self::serve_command(vstream, user, cmd, source, inbound, handler).await
    }

    /// Relays a connection without Vision.
    async fn serve_command(
        vstream: vless::VlessStream,
        user: usize,
        cmd: vless::StandardCommand,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        match cmd {
            vless::StandardCommand::Tcp(flow) => {
                let mut client_stream = vstream.into_stream();
                let (mut upstream, close) = match handler.open_tcp(flow).await {
                    Ok(session) => session,
                    Err(error) => {
                        close_gracefully(client_stream).await;
                        return Err(error);
                    }
                };
                close
                    .run_until_cancelled(copy_bidirectional_half_close(
                        &mut client_stream,
                        &mut upstream,
                        65536,
                    ))
                    .await
                    .transpose()?;
                Ok(())
            }
            vless::StandardCommand::Udp(flow) => {
                let mut stream = vstream.into_stream();
                let result = vless::serve_udp_stream(&mut stream, flow, handler).await;
                if result.is_err() {
                    close_gracefully(stream).await;
                }
                result
            }
            vless::StandardCommand::Mux => {
                vless::Xudp::new_raw(vstream, false)
                    .serve(source, inbound, handler, user)
                    .await
            }
        }
    }

    pub(crate) async fn accept(
        self: &Arc<Self>,
        client: TcpStream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        match &self.mode {
            ServerMode::Reality(r) => {
                self.accept_reality(r, client, source, inbound, handler)
                    .await
            }
            ServerMode::Standard(link) => {
                calibox_transport::net::apply_tcp_stream_options(&client);
                self.accept_standard(link, Box::new(client), source, inbound, handler)
                    .await
            }
        }
    }

    /// Answers a splice attempt with this server's own handshake. The client
    /// then reads the origin, or the end of the stream, through REALITY. A
    /// connection closed without a ServerHello would make it redial instead.
    async fn upgrade_in_place(client: TcpStream, hello: &[u8], keys: InPlace) -> Result<Transport> {
        let conn = match RealityServerConnection::in_place(hello, keys) {
            Ok(conn) => conn,
            Err(error) => {
                close_gracefully(client).await;
                return Err(error.into());
            }
        };
        let transport = timeout(HANDSHAKE, Connection::Server(conn).handshake(client)).await??;
        tracing::debug!("dirtls upgraded in place to REALITY");
        Ok(transport)
    }

    async fn accept_reality(
        &self,
        r: &RealityServer,
        mut client: TcpStream,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        calibox_transport::net::apply_tcp_stream_options(&client);
        let local = client
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 443)));
        let initial = read_initial(&mut client).await?;
        if initial.raw.is_empty() {
            return Ok(());
        }
        if let Some(hello_bytes) = initial.client_hello.as_deref() {
            let client_alpns = hello::extract_alpns(hello_bytes);
            if self.decryption.is_none()
                && let Some(identity) = &r.identity
                && let Ok(mut opened) = identity.open(hello_bytes, &r.private, &r.tags)
                && Self::remember(r, opened.nonce).is_ok()
            {
                let deadline = tokio::time::Instant::now() + SPLICE_ANSWER;
                let mut open = handler.open_tcp(Flow::new(
                    Target::new(opened.host.clone(), opened.port),
                    Origin::new(inbound, source).user(opened.user),
                ));
                // The target is dialed while the end of the ClientHello is on its way.
                let cut = opened.cut;
                let rest = async {
                    match cut {
                        Some(key) => r.parts.take(opened.user, key, side::WAIT).await,
                        None => None,
                    }
                };
                let both = async { tokio::join!(timeout_at(deadline, &mut open), rest) };
                let (session, rest) = tokio::select! {
                    both = both => both,
                    () = client_left(&client) => {
                        tracing::debug!("client left before its target answered");
                        return Ok(());
                    }
                };
                let seed = self
                    .users
                    .values()
                    .find(|user| user.index == opened.user)
                    .and_then(|user| user.seed.clone())
                    .context("a dirtls user needs Vision")?;
                let complete = match rest {
                    Some(rest) => opened.complete(&rest).is_ok(),
                    None => cut.is_none(),
                };
                let (id, keys) = (opened.upgrade.vision, opened.upgrade);
                let (mut stream, close) = match session {
                    Ok(Ok(session)) if complete => session,
                    // The target failed, or it is still being dialed. Or the end of the ClientHello
                    // is missing.
                    session => {
                        let transport = Self::upgrade_in_place(client, hello_bytes, keys).await;
                        let (session, transport) = match (session, transport) {
                            (Ok(session), transport) => (session, transport),
                            (Err(_), Ok(transport)) => (open.await, Ok(transport)),
                            (Err(_), Err(error)) => return Err(error),
                        };
                        let (mut stream, close) = match session {
                            Ok(session) => session,
                            Err(error) => {
                                if let Ok(transport) = transport {
                                    close_gracefully(transport).await;
                                }
                                return Err(error);
                            }
                        };
                        let transport = transport?;
                        return close
                            .run_until_cancelled(async {
                                // Otherwise the client sends it again.
                                if cut.is_none() {
                                    stream.write_all(&opened.original).await?;
                                }
                                vless::upgraded(transport, stream, id, seed, false, &[]).await
                            })
                            .await
                            .unwrap_or(Ok(()));
                    }
                };
                return close
                    .run_until_cancelled(async {
                        stream.write_all(&opened.original).await?;
                        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                        let (mut response, kind) = tokio::select! {
                            answer = read_probe_server_hello(&mut stream, left) => answer,
                            () = client_left(&client) => {
                                tracing::debug!("client left before its target answered");
                                return Ok(());
                            }
                        };
                        if kind == guard::Kind::Tls13 {
                            finish_server_flight1(&mut stream, &mut response).await;
                            client.write_all(&response).await?;
                            return relay_tls(&mut client, &mut stream, handler.as_ref()).await;
                        }
                        // The origin connection and its first bytes are kept, also when
                        // it sent an alert or nothing: a second connection would get the
                        // same answer, and the client reads this one through Vision.
                        let transport = Self::upgrade_in_place(client, hello_bytes, keys).await?;
                        // The client cannot know that its ClientHello was complete.
                        let again = cut.map_or(0, |_| opened.original.len());
                        let stream = SkipStart::new(stream, again);
                        vless::upgraded(transport, stream, id, seed, false, &response).await
                    })
                    .await
                    .unwrap_or(Ok(()));
            }

            match Self::validate_reality_with(r, hello_bytes) {
                Ok((conn, matched_sni)) => {
                    let stream = timeout(
                        HANDSHAKE,
                        Self::finish_reality(r, conn, &matched_sni, client, source, local),
                    )
                    .await??;
                    let mut stream = if let Some(dec) = &self.decryption {
                        let enc = timeout(HANDSHAKE, dec.handshake(stream, None)).await??;
                        vless::VlessStream::Encrypted(Box::new(enc))
                    } else {
                        vless::VlessStream::plain(stream)
                    };
                    return match timeout(
                        HANDSHAKE,
                        vless::accept(self, &mut stream, source, inbound.clone()),
                    )
                    .await??
                    {
                        vless::AcceptOutcome::Vless(id, _user, seed, Some(flow)) => {
                            let seed = *seed;
                            let (upstream, close) = match handler.open_tcp(flow).await {
                                Ok(session) => session,
                                Err(error) => {
                                    close_gracefully(stream).await;
                                    return Err(error);
                                }
                            };
                            close
                                .run_until_cancelled(async {
                                    match stream {
                                        vless::VlessStream::Plain(plain) => {
                                            #[cfg(any(target_os = "linux", target_os = "android"))]
                                            let mut upstream = upstream;
                                            #[cfg(any(target_os = "linux", target_os = "android"))]
                                            if let Some(path) = handler.direct_tcp(&mut upstream)
                                                && let Ok(output) = plain.duplicate_socket()
                                            {
                                                return vless::relay_direct(
                                                    *plain, output, path, id, seed,
                                                )
                                                .await;
                                            }
                                            vless::relay(
                                                vless::VlessStream::Plain(plain),
                                                upstream,
                                                id,
                                                seed,
                                                false,
                                                true,
                                                &[],
                                            )
                                            .await
                                        }
                                        encrypted @ (vless::VlessStream::Encrypted(_)
                                        | vless::VlessStream::Raw(_)) => {
                                            vless::relay(
                                                encrypted,
                                                upstream,
                                                id,
                                                seed,
                                                false,
                                                true,
                                                &[],
                                            )
                                            .await
                                        }
                                    }
                                })
                                .await
                                .unwrap_or(Ok(()))
                        }
                        vless::AcceptOutcome::Vless(id, user, seed, None) => {
                            vless::Xudp::new(stream, id, *seed, false)
                                .serve(source, inbound, handler, user)
                                .await
                        }
                        vless::AcceptOutcome::Side(user) => r.parts.serve(stream, user).await,
                        vless::AcceptOutcome::Standard(user, cmd) => {
                            Self::serve_command(stream, user, cmd, source, inbound, handler).await
                        }
                        vless::AcceptOutcome::Fallback(initial) => {
                            let Some(rule) = fallback::select_vless_fallback(
                                &r.fallbacks,
                                Some(&matched_sni),
                                &client_alpns,
                                &initial,
                            ) else {
                                anyhow::bail!("no matching VLESS fallback");
                            };
                            fallback::relay(
                                stream, &rule.dest, rule.xver, source, local, &initial, rule.rxcap,
                                rule.txcap,
                            )
                            .await
                        }
                    };
                }
                Err(error) => {
                    tracing::debug!(%error, "REALITY authentication failed, falling back");
                }
            }
        }

        Self::relay_to_target(r, client, &initial, source, local).await
    }

    pub async fn serve(
        self,
        listener: impl Into<Listener>,
        name: String,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        match listener.into() {
            Listener::Tcp(listener) => {
                let server = Arc::new(self);
                let limit = Arc::new(tokio::sync::Semaphore::new(1024));
                loop {
                    let permit = limit.clone().acquire_owned().await?;
                    let (client, source) = calibox_transport::net::accept(&listener).await?;
                    calibox_transport::net::apply_tcp_stream_options(&client);
                    if let ServerMode::Reality(r) = &server.mode
                        && let Some(congestion) = &r.congestion
                    {
                        congestion.apply(&client);
                    }
                    let server = server.clone();
                    let handler = calibox_transport::Tagged::accepted(&handler, &client);
                    let name = name.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let result = server.accept(client, source, name, handler).await;
                        if let Err(error) = result {
                            tracing::debug!(%error, "dirtls inbound ended");
                        }
                    });
                }
            }
            Listener::Adtp(listener) => {
                ensure!(
                    matches!(self.mode, ServerMode::Standard(_)),
                    "ADTP listener requires standard VLESS server"
                );
                let server = Arc::new(self);
                let limit = Arc::new(tokio::sync::Semaphore::new(1024));
                let mut streams = Streams::new(listener);
                if server.udp && server.decryption.is_none() {
                    let (server, handler, name) = (server.clone(), handler.clone(), name.clone());
                    streams = streams.with_datagrams(move |connection, peer| {
                        crate::adtp_udp::serve_connection(
                            connection,
                            peer,
                            name.clone(),
                            server.clone(),
                            handler.clone(),
                        )
                    });
                }
                loop {
                    let permit = limit.clone().acquire_owned().await?;
                    let (stream, source) = streams.next().await?;
                    let (server, handler, name) = (server.clone(), handler.clone(), name.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        let stream = Box::new(stream);
                        let result = server.serve_standard_stream(stream, source, name, handler);
                        if let Err(error) = result.await {
                            tracing::debug!(%error, "dirtls ADTP inbound stream ended");
                        }
                    });
                }
            }
        }
    }
}
