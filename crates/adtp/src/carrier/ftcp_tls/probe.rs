//! Target TLS 1.3 post-`ServerHello` record-length prober and TTL cache (`Req 2` & `Req 5`).
//!
//! Connects to the server-configured `target` with a genuine Chrome 155 TLS 1.3 `ClientHello`
//! (carrying a real `X25519MLKEM768` public share so PQ-capable servers respond normally),
//! measures the exact count and byte lengths of `0x17` encrypted handshake records emitted
//! after `ServerHello` while `target` waits for `ClientFinished`, and caches the profile for
//! [`PROBE_CACHE_TTL`]. Before the first probe completes (or while `target` is unreachable),
//! [`DEFAULT_TARGET_RECORD_LENS`] (`[2048]`) is returned without blocking handshakes.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::{agreement, kem};
use calibox_reality::fingerprint::chrome_client_hello_ech_slot;
use calibox_transport::net::BindOptions;
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

use super::handshake::DEFAULT_TARGET_RECORD_LENS;
use super::veil::{
    CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE, RecordSlice,
    TLS_MAX_CIPHERTEXT_LEN, TLS_RECORD_HDR_LEN, next_tls_record,
};
use crate::carrier::quic::{Target, bind_for, is_listener};

/// Successful measurement cache lifetime (15 minutes).
const PROBE_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
/// Backoff before retrying after a failed probe (30 seconds).
const PROBE_RETRY_BACKOFF: Duration = Duration::from_secs(30);
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_OVERALL_TIMEOUT: Duration = Duration::from_secs(3);
/// Once at least one `0x17` record has arrived, `target` pauses waiting for our `ClientFinished`.
const PROBE_FLIGHT_QUIET: Duration = Duration::from_millis(200);
const MAX_PROBE_RECORDS: usize = 16;
const MAX_PROBE_BUF: usize = 64 * 1024;
/// Maximum distinct client SNI profiles cached per listener, matching `quic/shape.rs`.
const MAX_CACHED_NAMES: usize = 32;
/// Fallback SNI used only when probing an IP target without a client SNI hint.
const FALLBACK_PROBE_SNI: &str = "www.example.com";

struct SniEntry {
    lens: Option<Arc<[u16]>>,
    refresh_after: Option<Instant>,
    in_flight: bool,
}

struct ProbeCache {
    lens: Arc<[u16]>,
    by_sni: HashMap<String, SniEntry>,
}

/// Measures and caches `target`'s post-`ServerHello` TLS 1.3 encrypted record lengths.
pub(crate) struct TargetRecordProber {
    target: Target,
    listen_addr: SocketAddr,
    bind: BindOptions,
    cache: std::sync::Mutex<ProbeCache>,
}

impl TargetRecordProber {
    pub(crate) fn new(target: Target, listen_addr: SocketAddr, bind: BindOptions) -> Arc<Self> {
        Arc::new(Self {
            target,
            listen_addr,
            bind,
            cache: std::sync::Mutex::new(ProbeCache {
                lens: Arc::from(DEFAULT_TARGET_RECORD_LENS.as_slice()),
                by_sni: HashMap::new(),
            }),
        })
    }

    pub(crate) fn target(&self) -> &Target {
        &self.target
    }

    fn effective_sni<'a>(&'a self, client_sni: Option<&'a str>) -> &'a str {
        if let Some(sni) = client_sni.map(str::trim).filter(|s| !s.is_empty()) {
            return sni;
        }
        if self.target.host().parse::<IpAddr>().is_ok() {
            FALLBACK_PROBE_SNI
        } else {
            self.target.host()
        }
    }

    /// Returns the cached record-length profile using the target's default SNI and triggers a
    /// background refresh whenever expired.
    pub(crate) fn current_or_trigger(self: &Arc<Self>) -> Arc<[u16]> {
        self.current_or_trigger_for(None)
    }

    /// Returns the cached record-length profile for `client_sni` (falling back to any already
    /// measured profile or `[2048]` before completion) and triggers a background refresh using
    /// `client_sni` whenever expired.
    pub(crate) fn current_or_trigger_for(self: &Arc<Self>, client_sni: Option<&str>) -> Arc<[u16]> {
        let sni = self.effective_sni(client_sni).to_owned();
        let now = Instant::now();
        let (lens, should_spawn) = {
            let mut guard = self.cache.lock().unwrap();
            let fallback = Arc::clone(&guard.lens);
            if !guard.by_sni.contains_key(&sni) && guard.by_sni.len() >= MAX_CACHED_NAMES {
                guard
                    .by_sni
                    .retain(|_, e| e.in_flight || e.refresh_after.is_some_and(|at| at > now));
                if guard.by_sni.len() >= MAX_CACHED_NAMES {
                    return fallback;
                }
            }
            let entry = guard.by_sni.entry(sni.clone()).or_insert(SniEntry {
                lens: None,
                refresh_after: None,
                in_flight: false,
            });
            let due = entry.refresh_after.is_none_or(|at| now >= at);
            let spawn = due && !entry.in_flight;
            if spawn {
                entry.in_flight = true;
            }
            let chosen = entry.lens.as_ref().map_or(fallback, Arc::clone);
            (chosen, spawn)
        };
        if should_spawn {
            let this = Arc::clone(self);
            tokio::spawn(async move {
                this.run_probe(&sni).await;
            });
        }
        lens
    }

    /// Runs one probe immediately and updates the cache, returning the active profile.
    #[cfg(test)]
    pub(crate) async fn probe_now(&self) -> io::Result<Arc<[u16]>> {
        let sni = self.effective_sni(None).to_owned();
        self.probe_now_with_sni(&sni).await
    }

    /// Runs one probe immediately with an explicit client `sni` and updates the cache.
    #[cfg(test)]
    pub(crate) async fn probe_now_with_sni(&self, sni: &str) -> io::Result<Arc<[u16]>> {
        let sni = self.effective_sni(Some(sni));
        let measured = probe_target_once(&self.target, sni, self.listen_addr, &self.bind).await?;
        let arc: Arc<[u16]> = Arc::from(measured);
        let mut guard = self.cache.lock().unwrap();
        guard.lens = Arc::clone(&arc);
        guard.by_sni.insert(
            sni.to_owned(),
            SniEntry {
                lens: Some(Arc::clone(&arc)),
                refresh_after: Some(Instant::now() + PROBE_CACHE_TTL),
                in_flight: false,
            },
        );
        Ok(arc)
    }

    async fn run_probe(&self, sni: &str) {
        match probe_target_once(&self.target, sni, self.listen_addr, &self.bind).await {
            Ok(measured) => {
                let arc: Arc<[u16]> = Arc::from(measured);
                let mut guard = self.cache.lock().unwrap();
                guard.lens = Arc::clone(&arc);
                if let Some(entry) = guard.by_sni.get_mut(sni) {
                    entry.lens = Some(arc);
                    entry.refresh_after = Some(Instant::now() + PROBE_CACHE_TTL);
                    entry.in_flight = false;
                }
            }
            Err(err) => {
                tracing::debug!(
                    target_host = self.target.host(),
                    target_port = self.target.port(),
                    sni,
                    error = %err,
                    "adtp-ftcp-tls target probe failed; keeping cached/fallback record profile"
                );
                let mut guard = self.cache.lock().unwrap();
                if let Some(entry) = guard.by_sni.get_mut(sni) {
                    entry.refresh_after = Some(Instant::now() + PROBE_RETRY_BACKOFF);
                    entry.in_flight = false;
                }
            }
        }
    }
}

/// Resolves `target` (rejecting any address that loops back to `listen_addr`) and opens a bound
/// outbound `TcpStream` using `bind_for`.
pub(crate) async fn connect_target_checked(
    target: &Target,
    listen_addr: SocketAddr,
    bind: &BindOptions,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        timeout,
        tokio::net::lookup_host((target.host(), target.port())),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "target DNS lookup timed out"))??
    .filter(|&addr| !is_listener(addr, listen_addr))
    .collect();

    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "target resolves exclusively to our own listener address or no usable address",
        ));
    }

    let mut last_err = None;
    for addr in addrs {
        let eff_bind = bind_for(addr.ip(), bind);
        match connect_one(addr, &eff_bind, timeout).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to connect to target")))
}

async fn connect_one(
    addr: SocketAddr,
    bind: &BindOptions,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_tcp_nodelay(true);
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind.interface.as_deref() {
        sock.bind_device(Some(iface.as_bytes()))?;
    }
    match addr.ip() {
        IpAddr::V4(_) => {
            if let Some(ip) = bind.ipv4 {
                sock.bind(&SocketAddr::new(IpAddr::V4(ip), 0).into())?;
            }
        }
        IpAddr::V6(_) => {
            if let Some(ip) = bind.ipv6 {
                sock.bind(&SocketAddr::new(IpAddr::V6(ip), 0).into())?;
            }
        }
    }
    let tcp = TcpSocket::from_std_stream(sock.into());
    let stream = tokio::time::timeout(timeout, tcp.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "target connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn build_probe_client_hello(sni: &str) -> io::Result<Vec<u8>> {
    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut x25519_seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut client_random);
    rand::rngs::OsRng.fill_bytes(&mut session_id);
    rand::rngs::OsRng.fill_bytes(&mut x25519_seed);

    let sk = agreement::PrivateKey::from_private_key(&agreement::X25519, &x25519_seed)
        .map_err(|_| io::Error::other("X25519 probe keygen failed"))?;
    let pk_ref = sk
        .compute_public_key()
        .map_err(|_| io::Error::other("X25519 probe pubkey failed"))?;
    let x25519_pk: [u8; 32] = pk_ref
        .as_ref()
        .try_into()
        .map_err(|_| io::Error::other("X25519 probe pubkey size"))?;

    let mlkem_dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
        .map_err(|_| io::Error::other("ML-KEM-768 probe keygen failed"))?;
    let mlkem_ek = mlkem_dk
        .encapsulation_key()
        .and_then(|ek| ek.key_bytes())
        .map_err(|_| io::Error::other("ML-KEM-768 probe ek serialize failed"))?;

    let (mut hello, ech_slot) = chrome_client_hello_ech_slot(
        &client_random,
        &session_id,
        &x25519_pk,
        sni,
        Some(mlkem_ek.as_ref()),
        176,
    )?;
    rand::rngs::OsRng.fill_bytes(&mut hello[ech_slot]);

    let mut rec = Vec::with_capacity(TLS_RECORD_HDR_LEN + hello.len());
    rec.extend_from_slice(&[
        CONTENT_HANDSHAKE,
        0x03,
        0x01,
        (hello.len() >> 8) as u8,
        hello.len() as u8,
    ]);
    rec.extend_from_slice(&hello);
    Ok(rec)
}

async fn probe_target_once(
    target: &Target,
    sni: &str,
    listen_addr: SocketAddr,
    bind: &BindOptions,
) -> io::Result<Vec<u16>> {
    let mut stream =
        connect_target_checked(target, listen_addr, bind, PROBE_CONNECT_TIMEOUT).await?;
    let ch = build_probe_client_hello(sni)?;
    tokio::time::timeout(PROBE_CONNECT_TIMEOUT, stream.write_all(&ch))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "target probe write timed out"))??;

    let deadline = Instant::now() + PROBE_OVERALL_TIMEOUT;
    let mut buf = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];
    let mut saw_server_hello = false;
    let mut measured: Vec<u16> = Vec::new();
    let mut cursor = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline || buf.len() >= MAX_PROBE_BUF || measured.len() >= MAX_PROBE_RECORDS {
            break;
        }
        let step_wait = if !measured.is_empty() {
            PROBE_FLIGHT_QUIET.min(deadline - now)
        } else {
            deadline - now
        };
        match tokio::time::timeout(step_wait, stream.read(&mut scratch)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Err(e)) => {
                if !measured.is_empty() {
                    break;
                }
                return Err(e);
            }
            Ok(Ok(n)) => {
                let take = n.min(MAX_PROBE_BUF - buf.len());
                buf.extend_from_slice(&scratch[..take]);
                loop {
                    match next_tls_record(&buf[cursor..]) {
                        RecordSlice::Incomplete => break,
                        RecordSlice::Invalid => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "target returned invalid TLS record during probe",
                            ));
                        }
                        RecordSlice::Complete {
                            content_type,
                            body,
                            consumed,
                            ..
                        } => {
                            cursor += consumed;
                            match content_type {
                                CONTENT_HANDSHAKE => {
                                    if !saw_server_hello && body.first() == Some(&0x02) {
                                        saw_server_hello = true;
                                    } else {
                                        // TLS 1.2 unencrypted certificate flight; unsuitable for TLS 1.3 0x17 cloning.
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "target negotiated pre-TLS1.3 plaintext handshake records",
                                        ));
                                    }
                                }
                                CONTENT_CHANGE_CIPHER_SPEC => {}
                                CONTENT_APPLICATION_DATA
                                    if saw_server_hello
                                        && !body.is_empty()
                                        && body.len() <= TLS_MAX_CIPHERTEXT_LEN =>
                                {
                                    measured.push(body.len() as u16);
                                    if measured.len() >= MAX_PROBE_RECORDS {
                                        break;
                                    }
                                }
                                _ => break,
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = stream.shutdown().await;
    if measured.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "target probe observed no TLS 1.3 post-ServerHello 0x17 records",
        ));
    }
    Ok(measured)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn prober_measures_multi_record_tls13_flight_and_prevents_self_loop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();

        // Self-loop guard: when listen_addr matches target_addr, connect_target_checked must refuse.
        let self_target = Target::parse(&target_addr.to_string()).unwrap();
        let loop_err = connect_target_checked(
            &self_target,
            target_addr,
            &BindOptions::default(),
            Duration::from_secs(1),
        )
        .await
        .expect_err("self-loop target must be rejected");
        assert_eq!(loop_err.kind(), io::ErrorKind::AddrNotAvailable);

        // Mock TLS 1.3 target server emitting ServerHello + CCS + 3 post-SH 0x17 records [27, 1380, 92],
        // then waiting for ClientFinished just like a real TLS 1.3 server.
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut ch_hdr = [0u8; 5];
            sock.read_exact(&mut ch_hdr).await.unwrap();
            assert_eq!(&ch_hdr[..3], &[0x16, 0x03, 0x01]);
            let ch_len = usize::from(u16::from_be_bytes([ch_hdr[3], ch_hdr[4]]));
            let mut ch_body = vec![0u8; ch_len];
            sock.read_exact(&mut ch_body).await.unwrap();
            assert_eq!(ch_body[0], 0x01);

            let mut resp = Vec::new();
            // Minimal ServerHello handshake record
            let sh_body = [0x02u8, 0x00, 0x00, 0x26, 0x03, 0x03];
            let sh_len = sh_body.len() + 32;
            resp.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, sh_len as u8]);
            resp.extend_from_slice(&sh_body);
            resp.extend_from_slice(&[0xaa; 32]);
            // CCS
            resp.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            // Three post-ServerHello 0x17 records
            for &len in &[27u16, 1380, 92] {
                resp.extend_from_slice(&[0x17, 0x03, 0x03, (len >> 8) as u8, len as u8]);
                resp.extend(std::iter::repeat_n(0x5c, usize::from(len)));
            }
            sock.write_all(&resp).await.unwrap();
            // Hold connection open waiting for client Finished until client closes.
            let mut sink = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut sink)).await;
        });

        let other_listen: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let prober = TargetRecordProber::new(self_target, other_listen, BindOptions::default());
        // Before first probe completes, default fallback is [2048].
        assert_eq!(&*prober.cache.lock().unwrap().lens, &[2048u16]);

        let measured = prober.probe_now().await.unwrap();
        assert_eq!(&*measured, &[27u16, 1380, 92]);
        assert_eq!(&*prober.current_or_trigger(), &[27u16, 1380, 92]);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn prober_measures_loopback_cover_site_with_client_sni_without_loopback_san() {
        // Certificate only covers `own-cover.example` (no `127.0.0.1` SAN).
        let mut names = vec!["own-cover.example".to_owned()];
        names.extend((0..48).map(|i| format!("sub-{i}.own-cover.example")));
        let certified = rcgen::generate_simple_self_signed(names).unwrap();
        let cert_der_len = certified.cert.der().len();
        let lines = |s: String| s.lines().map(str::to_owned).collect::<Vec<_>>();

        let site = Arc::new(
            calibox_cover_site::HttpTargetConfig {
                dest: Some("127.0.0.1:9".into()),
                cert: Some(lines(certified.cert.pem())),
                key: Some(lines(certified.signing_key.serialize_pem())),
                ..Default::default()
            }
            .build_with_label(0, "transport.config.http-target")
            .unwrap(),
        );
        let cover = site.listen(calibox_cover_site::ListenMode::Tls).unwrap();
        let cover_addr = cover.local_addr();
        let target = Target::parse(&cover_addr.to_string()).unwrap();
        let other_listen: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let prober = TargetRecordProber::new(target, other_listen, BindOptions::default());

        for sni in ["own-cover.example", "unlisted.example"] {
            let measured = prober.probe_now_with_sni(sni).await.unwrap();
            assert!(!measured.is_empty());
            let total: usize = measured.iter().map(|&n| usize::from(n)).sum();
            assert!(
                total > cert_der_len,
                "measured encrypted handshake {total} smaller than cert {cert_der_len}"
            );
            assert_eq!(&*prober.current_or_trigger_for(Some(sni)), &*measured);
        }

        drop(cover);
        tokio::task::yield_now().await;
        assert!(std::net::TcpListener::bind(cover_addr).is_ok());
    }
}
