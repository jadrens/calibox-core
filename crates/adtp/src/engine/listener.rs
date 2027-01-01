use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::clock::Instant;

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::mpsc;

use crate::carrier::{PacketCarrier, bind_carrier_for_server};
use crate::cc::RateCap;
use crate::config::ServerConfig;
use crate::crypto::{
    ADTP_VERSION, BASE_HDR_LEN, DirectionKeys, EarlyKeys, EarlyReplayGuard, SessionKeys,
    compute_transcript_hash, derive_handshake_mac_keys, derive_psk_id, generate_x25519_keypair,
};
use crate::error::{AdtpError, Result};
use crate::path_cache::PathProfileCache;
use crate::wire::{
    EXT_CLIENT_VERSION, EXT_NONCE, EXT_PSK_ID, FLAG_ENCRYPTED, PacketHeader, PacketType,
    RetryPacket, ServerHello, VersionNegotiation, find_ext, open_client_hello,
    parse_client_hello_header, seal_retry_packet, seal_server_hello, seal_version_negotiation,
};

use super::connection::AdtpConnection;
use super::datagram::DatagramQueue;
use super::driver::{ConnDriver, ConnInitParams};
use super::types::{
    ConnectionStats, DATAGRAM_RX_QUEUE, InboundPkt, RecvErrorAction, classify_recv_error,
    negotiate_cipher, now_ms, server_capabilities,
};

pub struct AdtpListener {
    local_addr: SocketAddr,
    carrier: Arc<dyn PacketCarrier>,
    _cover: Option<calibox_cover_site::CoverListener>,
    accept_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<AdtpConnection>>,
    path_cache: Arc<PathProfileCache>,
    _task: tokio::task::JoinHandle<()>,
}

impl Drop for AdtpListener {
    fn drop(&mut self) {
        self.carrier.close_listener();
        if let Ok(mut rx) = self.accept_rx.try_lock() {
            while let Ok(conn) = rx.try_recv() {
                conn.close(0, "listener closed");
            }
        }
    }
}

impl AdtpListener {
    pub async fn bind(mut config: ServerConfig) -> Result<Self> {
        config.validate()?;
        let cover = match config.http_target.take() {
            Some(http) => {
                let site = Arc::new(
                    http.build_with_label(0, "transport.config.http-target")
                        .map_err(|e| AdtpError::InvalidConfig(format!("{e:#}")))?,
                );
                let mode = match config.carrier {
                    crate::config::CarrierKind::UdpQuic => calibox_cover_site::ListenMode::H3,
                    crate::config::CarrierKind::FtcpTls => calibox_cover_site::ListenMode::Tls,
                    _ => {
                        return Err(AdtpError::InvalidConfig(
                            "http-target is only valid on adtp-udp-quic or adtp-ftcp-tls transport"
                                .into(),
                        ));
                    }
                };
                let listener = site.listen(mode).map_err(|e| {
                    AdtpError::Io(std::io::Error::other(format!(
                        "cover-site listener failed: {e:#}"
                    )))
                })?;
                config.target = Some(listener.local_addr().to_string());
                Some(listener)
            }
            None => None,
        };
        let mut opts = config.carrier_options();
        if cover.is_some() {
            opts.own_cover = true;
        }
        let carrier = bind_carrier_for_server(config.carrier, config.listen_addr, &opts).await?;
        let mut listener = Self::with_carrier(config, carrier)?;
        listener._cover = cover;
        Ok(listener)
    }

    #[cfg(test)]
    pub(crate) fn cover_local_addr(&self) -> Option<SocketAddr> {
        self._cover.as_ref().map(|c| c.local_addr())
    }

    pub fn with_carrier(config: ServerConfig, carrier: Arc<dyn PacketCarrier>) -> Result<Self> {
        config.validate()?;
        let local_addr = carrier.local_addr()?;
        let listener_carrier = Arc::clone(&carrier);
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        let demux_cache = Arc::clone(&path_cache);

        let task = tokio::spawn(async move {
            run_server_demux(config, carrier, accept_tx, demux_cache).await;
        });

        Ok(Self {
            local_addr,
            carrier: listener_carrier,
            _cover: None,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            path_cache,
            _task: task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn path_cache(&self) -> Arc<PathProfileCache> {
        Arc::clone(&self.path_cache)
    }

    pub async fn accept(&self) -> Result<AdtpConnection> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "listener closed".into(),
        })
    }
}

fn compute_retry_token(secret: &[u8; 32], client_ip: std::net::IpAddr, ts_ms: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(25);
    msg.extend_from_slice(&ts_ms.to_be_bytes());
    match client_ip {
        std::net::IpAddr::V4(v4) => {
            msg.push(4);
            msg.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            msg.push(6);
            msg.extend_from_slice(&v6.octets());
        }
    }
    let tag = blake3::keyed_hash(secret, &msg);
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&ts_ms.to_be_bytes());
    out.extend_from_slice(&tag.as_bytes()[..16]);
    out
}

fn verify_retry_token(
    secret: &[u8; 32],
    client_ip: std::net::IpAddr,
    now_epoch_ms: u64,
    token: &[u8],
) -> Option<u64> {
    if token.len() != 24 {
        return None;
    }
    let ts_ms = u64::from_be_bytes(token[..8].try_into().unwrap());
    if now_epoch_ms.abs_diff(ts_ms) > 30_000 {
        return None;
    }
    let expected = compute_retry_token(secret, client_ip, ts_ms);
    let mut diff = 0u8;
    for (a, b) in token[8..24].iter().zip(&expected[8..24]) {
        diff |= a ^ b;
    }
    if diff == 0 { Some(ts_ms) } else { None }
}

/// Packets kept for connections that do not exist yet.
const MAX_TOO_EARLY: usize = 64;

async fn run_server_demux(
    config: ServerConfig,
    carrier: Arc<dyn PacketCarrier>,
    accept_tx: mpsc::UnboundedSender<AdtpConnection>,
    path_cache: Arc<PathProfileCache>,
) {
    let psk_map: HashMap<u32, [u8; 32]> = config
        .psks
        .iter()
        .map(|&psk| (derive_psk_id(&psk), psk))
        .collect();
    let mut replay_guard =
        EarlyReplayGuard::new(config.replay_window_ms, config.replay_cache_capacity);
    let mut retry_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut retry_secret);
    type ConnMap = Arc<RwLock<HashMap<u32, mpsc::UnboundedSender<InboundPkt>>>>;
    let conns: ConnMap = Arc::new(RwLock::new(HashMap::new()));
    let all_conns_closed = Arc::new(tokio::sync::Notify::new());
    // Cache recent ServerHello packets keyed by CID so a lost ServerHello can be
    // retransmitted immediately when the client resends its authenticated ClientHello.
    let mut recent_server_hellos: HashMap<u32, ([u8; 16], Bytes, Instant)> = HashMap::new();

    // Early packets can overtake their CLIENT_HELLO.
    let mut too_early: VecDeque<(u32, SocketAddr, Bytes)> = VecDeque::new();
    let started = Instant::now();

    let rate_cap = RateCap::new(config.max_rate_bps);
    let mut buf = vec![0u8; 65_535];
    let mut recv_errors = 0u32;
    let mut pending_batch: VecDeque<(Bytes, SocketAddr)> = VecDeque::new();
    loop {
        let (pkt_bytes, src) = if let Some(item) = pending_batch.pop_front() {
            item
        } else {
            let no_active_conns = conns.read().unwrap().is_empty();
            let recv_res = if no_active_conns {
                tokio::select! {
                    () = accept_tx.closed() => break,
                    r = carrier.recv_packet_bytes(&mut buf) => r,
                }
            } else {
                let notified = all_conns_closed.notified();
                if conns.read().unwrap().is_empty() && accept_tx.is_closed() {
                    break;
                }
                tokio::select! {
                    () = notified => {
                        if conns.read().unwrap().is_empty() && accept_tx.is_closed() {
                            break;
                        }
                        continue;
                    }
                    r = carrier.recv_packet_bytes(&mut buf) => r,
                }
            };
            match recv_res {
                Ok(v) => {
                    recv_errors = 0;
                    while let Some(extra) = carrier.try_recv_packet_bytes() {
                        pending_batch.push_back(extra);
                    }
                    v
                }
                Err(e) => {
                    recv_errors += 1;
                    match classify_recv_error(&e, recv_errors) {
                        RecvErrorAction::Retry(backoff) if !accept_tx.is_closed() => {
                            if recv_errors.is_power_of_two() {
                                tracing::warn!(
                                    error = %e,
                                    consecutive = recv_errors,
                                    "adtp server carrier recv failed; continuing"
                                );
                            }
                            if !backoff.is_zero() {
                                tokio::time::sleep(backoff).await;
                            }
                            continue;
                        }
                        _ => {
                            tracing::error!(
                                error = %e,
                                consecutive = recv_errors,
                                "adtp server carrier recv failed; listener stopped"
                            );
                            break;
                        }
                    }
                }
            }
        };
        let pkt = pkt_bytes.as_ref();
        // Ingress 2-bit chk2 validation: immediately drop malformed/garbage packets!
        let Ok(hdr) = PacketHeader::decode(pkt) else {
            continue;
        };

        if matches!(hdr.pkt_type, PacketType::Short | PacketType::EarlyData) {
            let tx_opt = conns.read().unwrap().get(&hdr.cid).cloned();
            if let Some(tx) = tx_opt {
                let _ = tx.send(InboundPkt {
                    local_id: 0,
                    src,
                    pkt: pkt_bytes,
                });
            } else if hdr.pkt_type == PacketType::EarlyData {
                if too_early.len() >= MAX_TOO_EARLY {
                    too_early.pop_front();
                }
                too_early.push_back((hdr.cid, src, pkt_bytes));
            }
            continue;
        }

        if !hdr.is_client_hello() {
            continue;
        }

        let Ok((_, tlvs, _)) = parse_client_hello_header(pkt) else {
            continue;
        };
        let proposed_ver = find_ext(&tlvs, EXT_CLIENT_VERSION)
            .and_then(|b| b.try_into().ok().map(u16::from_be_bytes))
            .unwrap_or(u16::from(hdr.ver));

        // 1) Version check
        if proposed_ver != ADTP_VERSION {
            let vn = VersionNegotiation {
                echoed_version: proposed_ver,
                supported_versions: vec![ADTP_VERSION],
            };
            if let Ok(vn_pkt) = seal_version_negotiation(hdr.cid, &vn) {
                let _ = carrier.send_inner(src, &vn_pkt).await;
            }
            continue;
        }

        // 2) Resolve PSK (required for encrypted cipher or when server has configured PSKs)
        let psk_id = find_ext(&tlvs, EXT_PSK_ID)
            .and_then(|b| b.try_into().ok().map(u32::from_be_bytes))
            .unwrap_or(0);
        let nonce_opt: Option<[u8; 16]> =
            find_ext(&tlvs, EXT_NONCE).and_then(|b| b.try_into().ok());
        let Some(client_nonce) = nonce_opt else {
            continue;
        };

        let psk_opt = if psk_id != 0 {
            psk_map.get(&psk_id).copied()
        } else {
            None
        };
        if (!config.cipher.is_none() || !config.psks.is_empty()) && psk_opt.is_none() {
            continue;
        }

        let early_keys = psk_opt.map(|p| EarlyKeys::derive(&p, &client_nonce, ADTP_VERSION));
        let mac_keys = psk_opt.map(|p| derive_handshake_mac_keys(&p, &client_nonce, ADTP_VERSION));

        let Ok((ch_hdr, ch)) = open_client_hello(
            pkt,
            early_keys.as_ref().map(|e| &e.c2s_early),
            mac_keys.as_ref().map(|(c2s, _)| c2s),
        ) else {
            continue;
        };

        // Promote authenticated fallback peer immediately after ClientHello verification
        // (before sending RetryPacket or ServerHello).
        carrier.confirm_authenticated_peer(src);

        // The answer to this very packet may have been lost.
        if let Some((nonce, answer, at)) = recent_server_hellos.get(&ch_hdr.cid)
            && *nonce == ch.client_nonce
            && at.elapsed() <= Duration::from_secs(30)
            && conns.read().unwrap().contains_key(&ch_hdr.cid)
        {
            let _ = carrier.send_inner(src, answer).await;
            continue;
        }

        // 3) Anti-replay check
        let now_epoch = now_ms();
        let verified_retry_ts = if !ch.retry_token.is_empty() {
            let Some(ts) = verify_retry_token(&retry_secret, src.ip(), now_epoch, &ch.retry_token)
            else {
                continue;
            };
            Some(ts)
        } else {
            None
        };
        let eff_ts = if verified_retry_ts.is_some()
            && now_epoch.abs_diff(ch.timestamp_ms) > config.replay_window_ms
            && now_epoch.abs_diff(ch.timestamp_ms) <= 30_000
        {
            now_epoch
        } else {
            ch.timestamp_ms
        };
        let recorded = replay_guard
            .check_and_record(eff_ts, ch.client_nonce, now_epoch)
            .is_ok();
        // While no more nonces can be recorded, a RETRY token has to do. It is good for a
        // connection, but not for early data.
        #[allow(clippy::nonminimal_bool)]
        if !recorded && !(verified_retry_ts.is_some() && replay_guard.is_full_for(&ch.client_nonce))
        {
            if ch.retry_token.is_empty() {
                let retry = RetryPacket {
                    server_timestamp_ms: now_epoch,
                    retry_token: compute_retry_token(&retry_secret, src.ip(), now_epoch),
                };
                if let Ok(rpkt) = seal_retry_packet(ch_hdr.cid, &retry) {
                    let _ = carrier.send_inner(src, &rpkt).await;
                }
            }
            continue;
        }

        // 4) Negotiate cipher, mode (`cid & 1`), and dial
        let Some(selected_cipher) = negotiate_cipher(config.cipher, &ch.capabilities.cipher_suites)
        else {
            continue;
        };
        let selected_mode = ch.mode;
        let selected_dial = ch.capabilities.dial.clamp(-100, 100);
        let cid = selected_mode.apply_to_cid(ch_hdr.cid);

        if conns.read().unwrap().contains_key(&cid) {
            continue;
        }

        // This process does not know what an earlier one has accepted. A CLIENT_HELLO that may
        // be from before the start gets a connection, but its early data has to come again.
        let age_ms = now_epoch as i64 - ch.timestamp_ms as i64;
        let from_our_time = verified_retry_ts.is_some()
            || started.elapsed().as_millis() as i64 > config.replay_window_ms as i64 + age_ms;
        let zero_rtt_accepted = config.allow_zero_rtt && recorded && from_our_time;

        let (s_sk, s_pk) = generate_x25519_keypair();
        let sh = ServerHello {
            psk_id: ch.psk_id,
            server_ephemeral_pk: s_pk,
            selected_version: ADTP_VERSION,
            selected_cipher,
            selected_mode,
            selected_dial,
            zero_rtt_accepted,
            capabilities: server_capabilities(&config, selected_mode, selected_dial),
            initial_frames: Vec::new(),
        };

        let Ok(sh_pkt) = seal_server_hello(
            cid,
            &sh,
            if selected_cipher.is_none() {
                None
            } else {
                early_keys.as_ref().map(|e| &e.s2c_hs)
            },
            if selected_cipher.is_none() {
                mac_keys.as_ref().map(|(_, s2c)| s2c)
            } else {
                None
            },
        ) else {
            continue;
        };

        let _ = carrier.send_inner(src, &sh_pkt).await;
        if ch.check_only {
            // The answer already tells that the connection is unknown.
            continue;
        }
        if recent_server_hellos.len() >= 256 {
            let now_inst = Instant::now();
            recent_server_hellos
                .retain(|_, (_, _, ts)| now_inst.duration_since(*ts) <= Duration::from_secs(30));
        }
        recent_server_hellos.insert(
            cid,
            (
                ch.client_nonce,
                Bytes::copy_from_slice(&sh_pkt),
                Instant::now(),
            ),
        );

        let (tx_keys, rx_keys) = if selected_cipher.is_none() {
            (DirectionKeys::none(), DirectionKeys::none())
        } else {
            let psk = psk_opt.unwrap();
            let transcript = compute_transcript_hash(
                &pkt[..BASE_HDR_LEN],
                &pkt[BASE_HDR_LEN..],
                &sh_pkt[..BASE_HDR_LEN],
                &sh_pkt[BASE_HDR_LEN..],
            );
            let hybrid = carrier.handshake_secret(src);
            let sess = SessionKeys::derive_with_hybrid(
                &psk,
                &s_sk,
                &ch.client_ephemeral_pk,
                &transcript,
                hybrid.as_ref(),
                selected_cipher,
            );
            (sess.s2c_app, sess.c2s_app)
        };

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);
        let datagram_queue = Arc::new(DatagramQueue::new(
            config.perf.conn_window,
            Arc::new(tokio::sync::Notify::new()),
        ));

        let stats = Arc::new(RwLock::new(ConnectionStats {
            cid,
            mode: selected_mode,
            dial: selected_dial,
            negotiated_version: ADTP_VERSION,
            cipher_suite: selected_cipher,
            fec_allocated: selected_mode.is_fec(),
            zero_rtt_accepted: sh.zero_rtt_accepted,
            peer_addr: src,
            current_mtu: config.mtu.initial,
            ..ConnectionStats::default()
        }));

        too_early.retain(|(early_cid, from, pkt)| {
            let ours = *early_cid == cid && *from == src;
            if ours {
                let _ = inbound_tx.send(InboundPkt {
                    local_id: 0,
                    src,
                    pkt: pkt.clone(),
                });
            }
            !ours
        });
        conns.write().unwrap().insert(cid, inbound_tx);
        let conns_cleanup = Arc::clone(&conns);
        let closed_notify = Arc::clone(&all_conns_closed);

        let driver = ConnDriver::new(ConnInitParams {
            cid,
            is_client: false,
            mode: selected_mode,
            dial: selected_dial,
            peer_addr: src,
            carrier: Arc::clone(&carrier),
            tx_keys,
            rx_keys,
            fec_cfg: config.fec,
            startup: config.startup,
            startup_overrides: config.startup_overrides,
            cc_cfg: config.congestion,
            mtu_cfg: config.mtu,
            perf: config.perf,
            peer_caps: ch.capabilities,
            keepalive: config.keepalive_interval(),
            idle_timeout: config.idle_timeout(),
            initial_frames_in: if sh.zero_rtt_accepted {
                ch.early_frames
            } else {
                Vec::new()
            },
            stats: Arc::clone(&stats),
            accept_stream_tx,
            datagram_tx,
            datagram_queue: Arc::clone(&datagram_queue),
            local_max_streams: config.max_streams,
            on_close: Some(Box::new(move |dead_cid| {
                let empty = {
                    let mut map = conns_cleanup.write().unwrap();
                    map.remove(&dead_cid);
                    map.is_empty()
                };
                if empty {
                    closed_notify.notify_waiters();
                }
            })),
            path_cache: Some(Arc::clone(&path_cache)),
            rate_cap: rate_cap.clone(),
            inbound_tx_mp: None,
            carrier_factory: None,
            initial_stop_tx: None,
            target_sockets: 1,
            hop_interval: None,
            hop_ports: None,
            local_max_paths: config.max_paths,
            doubt: None,
            opened: None,
            early_rx: zero_rtt_accepted.then(|| match early_keys {
                Some(keys) if hdr.flags & FLAG_ENCRYPTED != 0 => keys.c2s_early,
                _ => DirectionKeys::none(),
            }),
            initial_rtt_us: None,
        });
        tokio::spawn(driver.run(inbound_rx, cmd_rx));

        let conn = AdtpConnection {
            cid,
            mode: selected_mode,
            cmd_tx,
            datagram_tx: datagram_queue,
            accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
            datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
            dgram_mux: Arc::new(std::sync::OnceLock::new()),
            stats,
        };
        if let Err(err) = accept_tx.send(conn) {
            err.0.close(0, "listener closed");
            break;
        }
    }
}
