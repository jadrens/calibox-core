//! Client side of the ADTP handshake.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;

use super::pool::PoolInner;
use super::types::{client_capabilities, now_ms};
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
    pub(super) cid: u32,
    pub(super) server_hello: ServerHello,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    pub(super) tx_keys: DirectionKeys,
    pub(super) rx_keys: DirectionKeys,
    pub(super) hop_ports: Option<HopPorts>,
}

/// A `CLIENT_HELLO` on its way, with what it takes to read the answer.
struct Attempt {
    cid: u32,
    c_sk: x25519_dalek::StaticSecret,
    early_keys: Option<EarlyKeys>,
    mac_keys: Option<([u8; 32], [u8; 32])>,
    pkt: Vec<u8>,
}

impl Attempt {
    /// `None` if the packet does not answer this attempt.
    fn open(
        &self,
        pkt: &[u8],
        psk: Option<[u8; 32]>,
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
        let keys = SessionKeys::derive(
            &psk?,
            &self.c_sk,
            &hello.server_ephemeral_pk,
            &transcript,
            hello.selected_cipher,
        );
        Some((hello, keys.c2s_app, keys.s2c_app))
    }
}

impl PoolInner {
    /// Open a carrier and shake hands over it. With `check`, only ask whether the server still
    /// knows the connection with that ID: it answers if not, and keeps silent if it does.
    pub(super) async fn handshake(&self, check: Option<u32>) -> Result<Handshake> {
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
        let carrier = self.open_carrier(target).await?;

        let mut version = config.protocol_version;
        let mut retry_token = Vec::new();
        let mut clock_offset_ms = 0i64;
        let deadline = Instant::now() + config.handshake_timeout();
        let mut buf = vec![0u8; 65_535];
        let mut attempts: Vec<Attempt> = Vec::new();

        for wait_ms in [200, 350, 600, 900, 1200, 1600, 2000] {
            if Instant::now() >= deadline {
                break;
            }
            let attempt = self.hello(check, version, clock_offset_ms, &retry_token)?;
            carrier.send_inner(target, &attempt.pkt).await?;
            attempts.push(attempt);

            let next = (Instant::now() + Duration::from_millis(wait_ms)).min(deadline);
            while let Ok(Ok((n, src))) =
                tokio::time::timeout_at(next, carrier.recv_inner(&mut buf)).await
            {
                let pkt = &buf[..n];
                let Ok(hdr) = PacketHeader::decode(pkt) else {
                    continue;
                };
                if !attempts.iter().any(|a| a.cid == hdr.cid) {
                    continue;
                }
                match hdr.pkt_type {
                    PacketType::VersionNeg => {
                        if let Ok((_, offer)) = open_version_negotiation(pkt) {
                            let common = config
                                .supported_versions
                                .iter()
                                .find(|v| offer.supported_versions.contains(v));
                            version = match common {
                                Some(v) => *v,
                                None => {
                                    return Err(AdtpError::VersionNegotiation(
                                        offer.supported_versions,
                                    ));
                                }
                            };
                            break;
                        }
                    }
                    PacketType::Retry => {
                        if let Ok((_, retry)) = open_retry_packet(pkt) {
                            retry_token = retry.retry_token;
                            clock_offset_ms = retry.server_timestamp_ms as i64 - now_ms() as i64;
                            break;
                        }
                    }
                    PacketType::Init if hdr.is_server_hello() => {
                        let opened = attempts.iter().rev().find_map(|a| a.open(pkt, config.psk));
                        if let Some((server_hello, tx_keys, rx_keys)) = opened {
                            return Ok(Handshake {
                                cid: hdr.cid,
                                server_hello,
                                peer_addr: src,
                                carrier,
                                tx_keys,
                                rx_keys,
                                hop_ports,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        Err(AdtpError::HandshakeTimeout)
    }

    fn hello(
        &self,
        check: Option<u32>,
        version: u16,
        clock_offset_ms: i64,
        retry_token: &[u8],
    ) -> Result<Attempt> {
        let config = &self.config;
        let cid = check.unwrap_or_else(|| {
            let random = rand::thread_rng().next_u32().max(2);
            config.mode.apply_to_cid(random)
        });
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
            check_only: check.is_some(),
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
