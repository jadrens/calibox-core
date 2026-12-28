//! Client side of the ADTP handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use tokio::sync::{mpsc, watch};

use super::opening::Opening;
use super::pool::{PoolInner, spawn_client_rx_loop};
use super::types::{InboundPkt, client_capabilities, now_ms};
use crate::carrier::PacketCarrier;
use crate::clock::Instant;
use crate::config::{CipherSuite, HopPorts};
use crate::crypto::{
    BASE_HDR_LEN, DirectionKeys, EarlyKeys, SessionKeys, compute_transcript_hash,
    derive_handshake_mac_keys, derive_psk_id, generate_x25519_keypair,
};
use crate::error::{AdtpError, Result};
use crate::wire::{
    ClientHello, PacketHeader, PacketType, ServerHello, open_retry_packet, open_server_hello,
    open_version_negotiation, seal_client_hello,
};

/// What the server agreed to, and the carrier it answered on.
pub(super) struct Handshake {
    pub(super) server_hello: ServerHello,
    pub(super) early_accepted: bool,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    pub(super) tx_keys: DirectionKeys,
    pub(super) rx_keys: DirectionKeys,
    pub(super) hop_ports: Option<HopPorts>,
    /// Feeds the packets of the carrier to the connection.
    pub(super) inbound_tx: mpsc::UnboundedSender<InboundPkt>,
    pub(super) inbound_rx: mpsc::UnboundedReceiver<InboundPkt>,
    pub(super) stop_tx: watch::Sender<bool>,
}

/// A `CLIENT_HELLO` on its way, with what it takes to read the answer.
pub(super) struct Attempt {
    cid: u32,
    c_sk: x25519_dalek::StaticSecret,
    early_keys: Option<EarlyKeys>,
    mac_keys: Option<([u8; 32], [u8; 32])>,
    pub(super) pkt: Vec<u8>,
}

impl Attempt {
    /// The key of early packets. `None` if they are not encrypted.
    pub(super) fn early_tx(&self) -> Option<&DirectionKeys> {
        self.early_keys.as_ref().map(|k| &k.c2s_early)
    }

    /// `None` if the packet does not answer this attempt.
    fn open(
        &self,
        pkt: &[u8],
        psk: Option<[u8; 32]>,
        hybrid_secret: Option<&[u8; 64]>,
    ) -> Option<(ServerHello, DirectionKeys, DirectionKeys)> {
        let (hdr, hello) = open_server_hello(
            pkt,
            self.early_keys.as_ref().map(|k| &k.s2c_hs),
            self.mac_keys.as_ref().map(|(_, s2c)| s2c),
        )
        .ok()?;
        if hdr.cid != self.cid {
            return None;
        }
        if hello.selected_cipher.is_none() {
            return Some((hello, DirectionKeys::none(), DirectionKeys::none()));
        }
        let transcript = compute_transcript_hash(
            &self.pkt[..BASE_HDR_LEN],
            &self.pkt[BASE_HDR_LEN..],
            &pkt[..BASE_HDR_LEN],
            &pkt[BASE_HDR_LEN..],
        );
        let keys = SessionKeys::derive_with_hybrid(
            &psk?,
            &self.c_sk,
            &hello.server_ephemeral_pk,
            &transcript,
            hybrid_secret,
            hello.selected_cipher,
        );
        Some((hello, keys.c2s_app, keys.s2c_app))
    }
}

impl PoolInner {
    /// Open a carrier and shake hands over it, for a connection or for a mere question.
    ///
    /// Without `opening` it only asks whether the server still knows the connection with this
    /// ID. The server answers if not, and keeps silent if it does.
    pub(super) async fn handshake(
        &self,
        cid: u32,
        mut opening: Option<&mut Opening>,
    ) -> Result<Handshake> {
        let config = &self.config;
        let hop_ports = config
            .hop_ports
            .as_deref()
            .map(HopPorts::parse)
            .transpose()?;
        let target = match &hop_ports {
            Some(ports) => SocketAddr::new(
                config.server_addr.ip(),
                ports.pick_different(config.server_addr.port()),
            ),
            None => config.server_addr,
        };
        let carrier = match &mut opening {
            Some(o) => o.during(self.open_carrier(target)).await?,
            None => self.open_carrier(target).await?,
        };
        let max_early = carrier.max_early_payload(1500, target);
        if let (Some(o), None) = (&mut opening, max_early) {
            o.forbid_early_data();
        }
        let packet_size = usize::from(config.mtu.initial)
            .min(max_early.unwrap_or(0))
            .saturating_sub(BASE_HDR_LEN);
        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = watch::channel(false);
        spawn_client_rx_loop(Arc::clone(&carrier), 0, cid, inbound_tx.clone(), stop_rx);

        let mut version = config.protocol_version;
        let mut retry_token = Vec::new();
        let mut clock_offset_ms = 0i64;
        let deadline = Instant::now() + config.handshake_timeout();
        // The same packet is sent again if no answer comes, so that the server recognizes it.
        let mut attempts = vec![self.hello(cid, opening.is_none(), version, 0, &[])?];
        let mut too_early = Vec::new();
        let mut syn_room = carrier.syn_room(target);

        for wait_ms in [200, 350, 600, 900, 1200, 1600, 2000] {
            if Instant::now() >= deadline {
                break;
            }
            let attempt = attempts.last().unwrap();
            match &mut opening {
                Some(o) => {
                    if let Some(room) = syn_room.take() {
                        let room = room.min(usize::from(config.mtu.initial));
                        o.fill_syn(attempt, room).await?;
                    }
                    carrier.send_first(target, &o.flight(attempt)).await?;
                    o.send(attempt, &carrier, target, packet_size).await?;
                }
                None => carrier.send_inner(target, &attempt.pkt).await?,
            }

            let next = (Instant::now() + Duration::from_millis(wait_ms)).min(deadline);
            loop {
                let more = async {
                    match &mut opening {
                        Some(o) => o.wait().await,
                        None => std::future::pending().await,
                    }
                };
                let inbound = tokio::select! {
                    biased;
                    received = tokio::time::timeout_at(next, inbound_rx.recv()) => match received {
                        Ok(Some(inbound)) => inbound,
                        _ => break,
                    },
                    served = more => {
                        served?;
                        if let Some(o) = &mut opening {
                            o.send(attempts.last().unwrap(), &carrier, target, packet_size)
                                .await?;
                        }
                        continue;
                    }
                };
                let pkt = &inbound.pkt[..];
                let Ok(hdr) = PacketHeader::decode(pkt) else {
                    continue;
                };
                if hdr.cid != cid {
                    continue;
                }
                match hdr.pkt_type {
                    PacketType::VersionNeg => {
                        let Ok((_, offer)) = open_version_negotiation(pkt) else {
                            continue;
                        };
                        let common = config
                            .supported_versions
                            .iter()
                            .find(|v| offer.supported_versions.contains(v));
                        match common {
                            // The answer to an earlier packet.
                            Some(v) if *v == version => continue,
                            Some(v) => version = *v,
                            None => {
                                return Err(AdtpError::VersionNegotiation(
                                    offer.supported_versions,
                                ));
                            }
                        }
                    }
                    PacketType::Retry if retry_token.is_empty() => {
                        let Ok((_, retry)) = open_retry_packet(pkt) else {
                            continue;
                        };
                        retry_token = retry.retry_token;
                        clock_offset_ms = retry.server_timestamp_ms as i64 - now_ms() as i64;
                    }
                    PacketType::Init if hdr.is_server_hello() => {
                        let hybrid = carrier.handshake_secret(inbound.src);
                        let opened = attempts.iter().enumerate().find_map(|(i, a)| {
                            Some((i, a.open(pkt, config.psk, hybrid.as_ref())?))
                        });
                        let Some((index, (server_hello, tx_keys, rx_keys))) = opened else {
                            continue;
                        };
                        for early in too_early {
                            let _ = inbound_tx.send(early);
                        }
                        return Ok(Handshake {
                            // The early packets are sealed for the last one.
                            early_accepted: server_hello.zero_rtt_accepted
                                && index + 1 == attempts.len(),
                            server_hello,
                            peer_addr: inbound.src,
                            carrier,
                            tx_keys,
                            rx_keys,
                            hop_ports,
                            inbound_tx,
                            inbound_rx,
                            stop_tx,
                        });
                    }
                    // Overtook the SERVER_HELLO.
                    PacketType::Short if too_early.len() < 64 => {
                        too_early.push(inbound);
                        continue;
                    }
                    _ => continue,
                }
                // The server wants another CLIENT_HELLO.
                let check_only = opening.is_none();
                let attempt =
                    self.hello(cid, check_only, version, clock_offset_ms, &retry_token)?;
                if let Some(o) = &mut opening {
                    o.rekey(&attempt)?;
                }
                attempts.push(attempt);
                break;
            }
        }
        Err(AdtpError::HandshakeTimeout)
    }

    fn hello(
        &self,
        cid: u32,
        check_only: bool,
        version: u16,
        clock_offset_ms: i64,
        retry_token: &[u8],
    ) -> Result<Attempt> {
        let config = &self.config;
        let mut client_nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut client_nonce);
        let (c_sk, c_pk) = generate_x25519_keypair();
        let hello = ClientHello {
            psk_id: config.psk.map_or(0, |p| derive_psk_id(&p)),
            client_nonce,
            timestamp_ms: (now_ms() as i64 + clock_offset_ms).max(0) as u64,
            client_ephemeral_pk: c_pk,
            client_version: version,
            supported_versions: config.supported_versions.clone(),
            mode: config.mode,
            capabilities: client_capabilities(config),
            retry_token: retry_token.to_vec(),
            check_only,
            early_frames: Vec::new(),
        };
        let plain = config.cipher == CipherSuite::None;
        let early_keys = config
            .psk
            .filter(|_| !plain)
            .map(|p| EarlyKeys::derive(&p, &client_nonce, version));
        let mac_keys = config
            .psk
            .filter(|_| plain)
            .map(|p| derive_handshake_mac_keys(&p, &client_nonce, version));
        let pkt = seal_client_hello(
            cid,
            &hello,
            early_keys.as_ref().map(|k| &k.c2s_early),
            mac_keys.as_ref().map(|(c2s, _)| c2s),
        )?;
        Ok(Attempt {
            cid,
            c_sk,
            early_keys,
            mac_keys,
            pkt,
        })
    }
}
