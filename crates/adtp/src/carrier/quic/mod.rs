//! `adtp-udp-quic`: ADTP over UDP in the shape of a QUIC v1 connection.
//!
//! Every path looks like a connection of Chrome to a web site, by default with a full handshake:
//!
//! ```text
//! client  Initial (ClientHello, both ends) ... Initial (ClientHello, middle)
//!           the ADTP CLIENT_HELLO is hidden in the ML-KEM key
//! server  Initial (ACK, ServerHello) | Handshake ... | 1-RTT (ADTP SERVER_HELLO)
//! client  Initial (ACK) ... | Handshake (ACK) | Handshake (Finished)
//! both    1-RTT (ADTP packets)
//! ```
//!
//! With `send-earlydata`, connections after the first one resume its session. Their ADTP
//! CLIENT_HELLO and early data follow the ClientHello in 0-RTT packets, and the server sends
//! no certificate.
//!
//! The Initial packets are real: an observer can decrypt and check them. The Handshake packets are
//! random bytes, which is all an observer can see of real ones. What the carriers have to know
//! travels with the ADTP packets, sealed under a key from the ADTP PSK. The server needs the whole
//! ClientHello of a full handshake; the rest of the disguise can be lost, repeated or reordered.
//!
//! The first connection ID of a client proves that it knows the PSK. A server can pass everything
//! without such a proof, and every copy of an opening, on to a real HTTP/3 site.

mod client;
mod cronet;
mod crypto_stream;
mod packet;
mod proof;
mod relay;
mod seen;
mod server;
mod shape;
#[cfg(test)]
mod site_tests;
#[cfg(test)]
mod tests;
mod tls;
mod veil;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::ops::{Deref, Range};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Buf, Bytes};
use calibox_chrome_quic::INITIAL_PACKET_SIZE;
use calibox_transport::net::BindOptions;
use tokio::sync::watch;

#[cfg(any(target_os = "linux", test))]
pub(crate) use self::relay::bind_for;
pub(crate) use self::relay::{Target, is_listener};
use self::server::Arrival;
use super::udp::UdpCarrier;
use super::{CarrierFuture, PacketCarrier};
use crate::clock::Instant;
use crate::config::{CarrierOptions, Fingerprint};
use crate::error::{AdtpError, Result};

/// Supported server connection ID length range (`4..=20` bytes).
pub(super) const MIN_CID: usize = 4;
pub(super) const MAX_CID: usize = 20;
/// Default connection ID length (client Initial DCID and server fallback without `target`).
const CID: usize = 8;
/// No more Initial packets after this many, which keeps their numbers in one byte.
const MAX_INITIALS: u8 = 100;
const MAX_UDP_PAYLOAD: usize = 65_507;

/// Stack-allocated connection ID (`0..=20` bytes).
#[derive(Clone, Copy)]
pub(super) struct Cid {
    len: u8,
    bytes: [u8; MAX_CID],
}

impl Cid {
    pub(super) fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() > MAX_CID {
            return None;
        }
        let mut bytes = [0u8; MAX_CID];
        bytes[..slice.len()].copy_from_slice(slice);
        Some(Self {
            len: slice.len() as u8,
            bytes,
        })
    }

    #[inline]
    pub(super) const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl Deref for Cid {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for Cid {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl From<[u8; CID]> for Cid {
    fn from(raw: [u8; CID]) -> Self {
        let mut bytes = [0u8; MAX_CID];
        bytes[..CID].copy_from_slice(&raw);
        Self {
            len: CID as u8,
            bytes,
        }
    }
}

impl TryFrom<&[u8]> for Cid {
    type Error = ();

    fn try_from(slice: &[u8]) -> std::result::Result<Self, ()> {
        Self::from_slice(slice).ok_or(())
    }
}

impl PartialEq for Cid {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Cid {}

impl PartialEq<[u8]> for Cid {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<Cid> for [u8] {
    fn eq(&self, other: &Cid) -> bool {
        self == other.as_slice()
    }
}

impl PartialOrd for Cid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Cid {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for Cid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_slice(), f)
    }
}

/// Sealed in front of a server's ADTP handshake packet: connection ID length and bytes, first/last
/// server Initial packet numbers, chosen TLS cipher suite, and trailing padding length.
pub(super) struct Note {
    pub(super) scid: Cid,
    pub(super) packets: Range<u8>,
    pub(super) cipher_suite: u16,
    pub(super) padding: usize,
}

impl Note {
    pub(super) const fn encoded_len(scid_len: usize) -> usize {
        1 + scid_len + 6
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let len = self.scid.len();
        let mut out = Vec::with_capacity(Self::encoded_len(len));
        out.push(len as u8);
        out.extend_from_slice(&self.scid);
        if self.packets.is_empty() {
            out.extend_from_slice(&[1, 0]);
        } else {
            out.push(self.packets.start);
            out.push(self.packets.end - 1);
        }
        out.extend_from_slice(&self.cipher_suite.to_be_bytes());
        out.extend_from_slice(&(self.padding as u16).to_be_bytes());
        out
    }

    pub(super) fn decode(slice: &[u8]) -> Option<(Self, &[u8])> {
        let len = usize::from(*slice.first()?);
        if !(MIN_CID..=MAX_CID).contains(&len) {
            return None;
        }
        let note_len = Self::encoded_len(len);
        let (head, rest) = slice.split_at_checked(note_len)?;
        let scid = Cid::from_slice(&head[1..1 + len])?;
        let (first_pn, last_pn) = (head[1 + len], head[2 + len]);
        let packets = if first_pn > last_pn {
            1..1
        } else {
            first_pn..last_pn.checked_add(1)?
        };
        let cipher_suite = u16::from_be_bytes([head[3 + len], head[4 + len]]);
        let padding = usize::from(u16::from_be_bytes([head[5 + len], head[6 + len]]));
        Some((
            Self {
                scid,
                packets,
                cipher_suite,
                padding,
            },
            rest,
        ))
    }
}

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// An encrypted short-header ADTP packet, the only kind without readable fields behind the header.
#[inline]
fn is_data(packet: &[u8]) -> bool {
    packet.len() >= veil::MIN_DATA && packet[0] & 0x0f == 0
}

#[allow(clippy::large_enum_variant)]
enum End {
    Client {
        state: client::Client,
        bind_opts: BindOptions,
    },
    /// Without a relay, strangers get no answer.
    Server(server::Server, Option<relay::Relay>),
}

/// UDP carrier whose datagrams form QUIC connections, one for each path.
pub struct QuicCarrier {
    fixed: OnceLock<Arc<UdpCarrier>>,
    udp_tx: watch::Sender<Arc<UdpCarrier>>,
    end: End,
}

/// Whether `fingerprint: cronet` has what it needs.
pub(crate) fn check_cronet() -> Result<()> {
    cronet::Cronet::installed().map(drop)
}

/// Initial SNI probed against our own loopback `http-target` so the first authenticated client
/// gets the real certificate handshake shape before per-SNI probes complete.
const OWN_COVER_INITIAL_SNI: &str = "localhost";

impl QuicCarrier {
    pub(super) async fn new(
        udp: UdpCarrier,
        is_server: bool,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        if is_server {
            let target = opts.target.as_deref();
            let site = target.map(|target| (target, opts.bind.clone()));
            let carrier = Self::server(udp, &opts.psks, site)?;
            if opts.own_cover
                && let End::Server(server, Some(relay)) = &carrier.end
                && server
                    .shapes()
                    .is_due(OWN_COVER_INITIAL_SNI, Instant::now())
            {
                relay.measure(
                    OWN_COVER_INITIAL_SNI.to_owned(),
                    Arc::clone(server.shapes()),
                );
            }
            return Ok(carrier);
        }
        match (opts.psks.as_slice(), &opts.sni) {
            ([psk], Some(sni)) => {
                let carrier =
                    Self::client_with_bind(udp, psk, sni, opts.zero_rtt, opts.bind.clone());
                match opts.fingerprint {
                    Fingerprint::Basic => Ok(carrier),
                    Fingerprint::Cronet => {
                        let limit = Duration::from_millis(opts.handshake_timeout_ms);
                        let cronet = cronet::Cronet::installed()?;
                        let samples = cronet::Samples::new(cronet, sni, limit).await?;
                        Ok(carrier.with_samples(samples))
                    }
                }
            }
            _ => Err(AdtpError::InvalidConfig(
                "adtp-udp-quic requires a psk and an sni".into(),
            )),
        }
    }

    /// `sni` is the server name in the ClientHello. `zero_rtt` lets paths after the first one
    /// resume its session.
    pub fn client(udp: UdpCarrier, psk: &[u8; 32], sni: &str, zero_rtt: bool) -> Self {
        Self::client_with_bind(udp, psk, sni, zero_rtt, BindOptions::default())
    }

    pub fn client_with_bind(
        udp: UdpCarrier,
        psk: &[u8; 32],
        sni: &str,
        zero_rtt: bool,
        bind_opts: BindOptions,
    ) -> Self {
        Self {
            fixed: OnceLock::new(),
            udp_tx: watch::channel(Arc::new(udp)).0,
            end: End::Client {
                state: client::Client::new(psk, sni, zero_rtt),
                bind_opts,
            },
        }
    }

    /// Take the openings from `samples`.
    fn with_samples(mut self, samples: Arc<cronet::Samples>) -> Self {
        if let End::Client { state, .. } = &mut self.end {
            state.use_samples(samples);
        }
        self
    }

    /// `site` is the address of the HTTP/3 site for strangers, and how to reach it.
    pub fn server(
        udp: UdpCarrier,
        psks: &[[u8; 32]],
        site: Option<(&str, BindOptions)>,
    ) -> Result<Self> {
        if psks.is_empty() || psks.len() > usize::from(u16::MAX) {
            return Err(AdtpError::InvalidConfig(
                "adtp-udp-quic requires 1 to 65535 psks".into(),
            ));
        }
        let udp = Arc::new(udp);
        let relay = site
            .map(|(target, bind)| relay::Relay::new(Arc::clone(&udp), target, bind))
            .transpose()?;
        let server = server::Server::new(psks);
        if let Some(relay) = &relay
            && let Some(name) = relay.site_name()
            && server.shapes().is_due(name, Instant::now())
        {
            relay.measure(name.to_owned(), Arc::clone(server.shapes()));
        }
        Ok(Self {
            fixed: OnceLock::from(Arc::clone(&udp)),
            udp_tx: watch::channel(udp).0,
            end: End::Server(server, relay),
        })
    }

    #[inline]
    pub(super) fn udp(&self) -> Arc<UdpCarrier> {
        self.fixed
            .get()
            .cloned()
            .unwrap_or_else(|| self.udp_tx.borrow().clone())
    }

    fn rotate_client_socket(&self, bind: &BindOptions) -> io::Result<()> {
        let mut addr = self.udp().local_addr()?;
        addr.set_port(0);
        let raw = UdpCarrier::open_socket(addr, bind)?;
        let socket = tokio::net::UdpSocket::from_std(raw.into())?;
        self.udp_tx
            .send_replace(Arc::new(UdpCarrier::from_socket(socket)));
        Ok(())
    }

    /// Bytes in front of every data packet.
    fn header_len(&self) -> usize {
        match &self.end {
            End::Client { state, .. } => 1 + state.scid_len_for_mtu(),
            End::Server(..) => 1,
        }
    }

    fn frame(&self, dst: SocketAddr, packet: &[u8], out: &mut Vec<u8>) -> bool {
        match &self.end {
            End::Client { state, .. } => state.frame(packet, out),
            End::Server(server, _) => server.frame(dst, packet, out),
        }
    }

    fn accept(&self, buf: &mut [u8], src: SocketAddr) -> Option<Range<usize>> {
        match &self.end {
            End::Client { state, .. } => {
                let (packet, replies) = state.accept(buf, src.ip())?;
                if self.fixed.get().is_none() && state.dcid().is_some() {
                    self.fixed.get_or_init(|| self.udp_tx.borrow().clone());
                }
                self.reply(src, &replies);
                packet
            }
            End::Server(server, relay) => match server.accept(buf, src) {
                Arrival::Ours {
                    packet,
                    reply,
                    measure,
                } => {
                    self.reply(src, &reply);
                    if let (Some(relay), Some(name)) = (relay, measure)
                        && server.shapes().is_due(&name, Instant::now())
                    {
                        relay.measure(name, Arc::clone(server.shapes()));
                    }
                    packet
                }
                Arrival::Foreign => {
                    if let Some(relay) = relay {
                        relay.offer(src, buf);
                    }
                    None
                }
            },
        }
    }

    fn reply(&self, dst: SocketAddr, datagrams: &[Vec<u8>]) {
        if datagrams.is_empty() {
            return;
        }
        let udp = self.udp();
        for datagram in datagrams {
            let _ = udp.try_send_inner(dst, datagram);
        }
    }

    /// Frame as many leading segments as fit one GSO send. `None` during the opening.
    fn frame_segments(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: usize,
        out: &mut Vec<u8>,
    ) -> Option<usize> {
        let put = |veil: &veil::Veil, dcid: &[u8], out: &mut Vec<u8>| {
            let header_len = 1 + dcid.len();
            let fits = MAX_UDP_PAYLOAD / (segment + header_len);
            for packet in data.chunks(segment).take(fits) {
                if !is_data(packet) {
                    return None;
                }
                veil.put_data(out, dcid, packet);
            }
            Some(header_len)
        };
        match &self.end {
            End::Client { state, .. } => put(state.veil(), &state.dcid()?, out),
            End::Server(server, _) => server.with_veil(dst, |veil| put(veil, &[], out))?,
        }
    }
}

impl PacketCarrier for QuicCarrier {
    fn mtu_generation(&self) -> u64 {
        match &self.end {
            End::Client { state, .. } => u64::from(state.dcid().is_some()),
            End::Server(server, _) => server.shapes().generation(),
        }
    }

    fn max_datagram_payload(&self, _is_ipv6: bool) -> Option<usize> {
        match &self.end {
            End::Client { .. } => Some(usize::from(INITIAL_PACKET_SIZE)),
            End::Server(server, _) => Some(server.max_datagram_payload()),
        }
    }

    fn max_datagram_payload_for(&self, peer: SocketAddr) -> Option<usize> {
        match &self.end {
            End::Client { .. } => Some(usize::from(INITIAL_PACKET_SIZE)),
            End::Server(server, _) => Some(server.max_datagram_payload_for(peer)),
        }
    }

    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let base = self.udp().max_inner_payload(link_mtu, is_ipv6);
        let cap = self.max_datagram_payload(is_ipv6).unwrap_or(base);
        base.min(cap).saturating_sub(self.header_len())
    }

    fn max_inner_payload_for(&self, link_mtu: usize, peer: SocketAddr) -> usize {
        let base = self.udp().max_inner_payload(link_mtu, peer.is_ipv6());
        let cap = self.max_datagram_payload_for(peer).unwrap_or(base);
        base.min(cap).saturating_sub(self.header_len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp().local_addr()
    }

    fn supports_segments(&self) -> bool {
        self.udp().supports_segments()
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        SCRATCH.with_borrow_mut(|out| {
            out.clear();
            let header_len = self
                .frame_segments(dst, data, usize::from(segment), out)
                .ok_or(io::ErrorKind::WouldBlock)?;
            let outer = usize::from(segment) + header_len;
            let outer = u16::try_from(outer).map_err(|_| io::ErrorKind::InvalidInput)?;
            self.udp().try_send_segments_count(dst, out, outer)
        })
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        SCRATCH.with_borrow_mut(|out| {
            out.clear();
            if !self.frame(dst, packet, out) {
                return None;
            }
            self.udp().try_send_inner(dst, out)
        })
    }

    fn max_early_payload(&self, link_mtu: usize, dst: SocketAddr) -> Option<usize> {
        let End::Client { state, .. } = &self.end else {
            return None;
        };
        let room = self
            .udp()
            .max_inner_payload(link_mtu, dst.is_ipv6())
            .min(usize::from(INITIAL_PACKET_SIZE));
        // 0-RTT packets carry the client's 8-byte Initial DCID.
        let overhead = packet::opaque_overhead(CID, 0) + veil::SEAL_OVERHEAD;
        state
            .resumes(dst.ip())
            .then(|| room.saturating_sub(overhead))
    }

    fn confirm_data(&self, peer: SocketAddr, packet: &[u8]) {
        if let End::Server(server, _) = &self.end {
            server.confirm(peer, packet);
        }
    }

    fn close_listener(&self) {
        if let End::Server(_, Some(relay)) = &self.end {
            relay.close();
        }
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let mut out = Vec::new();
            if self.frame(dst, packet, &mut out) {
                return self.udp().send_inner(dst, &out).await;
            }
            let datagrams = match &self.end {
                End::Client { state, bind_opts } => {
                    state.open_with_rebind(dst.ip(), packet, Instant::now(), || {
                        self.rotate_client_socket(bind_opts)
                    })?
                }
                End::Server(server, _) => server.open_with(dst, packet),
            };
            let udp = self.udp();
            for datagram in datagrams {
                udp.send_inner(dst, &datagram).await?;
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (packet, src) = self.recv_packet_bytes(buf).await?;
            let n = packet.len().min(buf.len());
            buf[..n].copy_from_slice(&packet[..n]);
            Ok((n, src))
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.udp().try_recv_packet_bytes()
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(async move {
            let take = |datagram: &[u8], src, slab: &mut bytes::BytesMut| {
                slab.extend_from_slice(datagram);
                let Some(packet) = self.accept(&mut slab[..], src) else {
                    slab.clear();
                    return None;
                };
                slab.truncate(packet.end);
                slab.advance(packet.start);
                Some(slab.split().freeze())
            };
            if let Some(udp) = self.fixed.get() {
                return udp.recv_batch(take).await;
            }
            let mut rx = self.udp_tx.subscribe();
            loop {
                let udp = rx.borrow_and_update().clone();
                tokio::select! {
                    biased;
                    Ok(()) = rx.changed() => continue,
                    got = udp.recv_batch(take) => return got,
                }
            }
        })
    }
}

#[doc(hidden)]
pub(crate) fn fuzz_entry(data: &[u8]) {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::OnceLock;

    use rand::SeedableRng;
    use rand::rngs::StdRng;

    static SERVER: OnceLock<server::Server> = OnceLock::new();
    static CLIENT: OnceLock<client::Client> = OnceLock::new();

    const PSK: [u8; 32] = [0x5A; 32];
    const DCID: [u8; CID] = *b"fuzzdcid";

    let _ = packet::is_long(data);
    if let Some((dcid, scid)) = packet::connection_ids_of(data) {
        assert!(dcid.len() <= 20 && scid.len() <= 20);
    }
    if let Some(long) = packet::parse_long(data) {
        assert!(long.dcid.end <= data.len() && long.body.end <= data.len());
        assert!(long.dcid.len() <= 20);
        let dcid = &data[long.dcid.clone()];
        let keys_c = packet::InitialKeys::client(dcid);
        let _ = keys_c.open(data, long.body.clone());
        let keys_s = packet::InitialKeys::server(dcid);
        let _ = keys_s.open(data, long.body);
    }
    for f in packet::frames(data).take(64) {
        match f {
            Some(packet::Frame::Crypto(_, slice)) => assert!(slice.len() <= data.len()),
            Some(_) => {}
            None => break,
        }
    }
    let mut cs = crypto_stream::CryptoStream::default();
    let _ = cs.add(data);
    let _ = cs.message();

    let _ = tls::read_client_hello(data);
    if data.len() <= 4096 {
        let _ = tls::ServerHello::parse(data.to_vec());
    }

    let proof = proof::Proof::new(&PSK);
    let now = proof::Ticks(1 << 30);
    if let Ok(cid) = Cid::try_from(&data[..data.len().min(CID)]) {
        let _ = proof.read(&cid, now);
    }
    let mut rng = StdRng::seed_from_u64(u64::from_le_bytes(
        data.get(..8)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 8]),
    ));
    let minted = proof.mint(now, &mut rng);
    assert_eq!(proof.read(&minted, now), Some(now));

    let veil_s = veil::Veil::new(&PSK, true);
    let veil_c = veil::Veil::new(&PSK, false);
    let mut scratch = data.to_vec();
    if let Some(r) = veil_s.open(&DCID, &mut scratch) {
        assert!(r.end <= scratch.len());
    }
    let mut scratch2 = data.to_vec();
    if let Some(r) = veil_s.unhide(&DCID, &mut scratch2) {
        assert!(r.end <= scratch2.len());
    }
    let mut scratch3 = data.to_vec();
    if let Some(short) = veil_s.open_short(&mut scratch3, CID) {
        let r = match short {
            veil::Short::Data(r) | veil::Short::Sealed(r) => r,
        };
        assert!(r.end <= scratch3.len());
    }

    let sample = &data[..data.len().min(256)];
    let mut sealed = veil_c.seal(&DCID, sample);
    let opened = veil_s
        .open(&DCID, &mut sealed)
        .expect("sealed veil packet must open");
    assert_eq!(&sealed[opened], sample);

    let mut hidden = veil_c.hide(&DCID, sample);
    let unhidden = veil_s
        .unhide(&DCID, &mut hidden)
        .expect("hidden veil packet must unhide");
    assert_eq!(&hidden[unhidden], sample);

    let mut short_sealed = Vec::new();
    veil_c.put_sealed(&mut short_sealed, &DCID, &DCID, &[], sample, 0);
    match veil_s.open_short(&mut short_sealed, CID) {
        Some(veil::Short::Sealed(body)) => {
            let body = &mut short_sealed[body];
            let opened = veil_s.open(&DCID, body).expect("sealed short must open");
            assert_eq!(&body[opened], sample);
        }
        other => panic!("expected Short::Sealed roundtrip, got {other:?}"),
    }
    if sample.len() >= veil::MIN_DATA {
        let mut short_data = Vec::new();
        veil_c.put_data(&mut short_data, &DCID, sample);
        match veil_s.open_short(&mut short_data, CID) {
            Some(veil::Short::Data(r)) => assert_eq!(&short_data[r], sample),
            other => panic!("expected Short::Data roundtrip, got {other:?}"),
        }
    }

    let mut frame_buf = Vec::new();
    packet::crypto_frame(&mut frame_buf, 0, sample);
    let keys = packet::InitialKeys::client(&DCID);
    let mut initial = Vec::new();
    keys.seal(&mut initial, &DCID, &[], 1, 1, &frame_buf);
    let long = packet::parse_long(&initial).expect("sealed initial must parse");
    let (pn, opened_frames) = keys
        .open(&initial, long.body)
        .expect("sealed initial must open");
    assert_eq!(pn, 1);
    assert_eq!(opened_frames, frame_buf);
    assert_eq!(
        packet::frames(&opened_frames).next(),
        Some(Some(packet::Frame::Crypto(0, sample)))
    );

    let server = SERVER.get_or_init(|| server::Server::new(&[PSK]));
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let mut srv_buf = data[..data.len().min(4096)].to_vec();
    if let server::Arrival::Ours {
        packet: Some(r), ..
    } = server.accept(&mut srv_buf, peer)
    {
        assert!(r.end <= srv_buf.len());
    }

    let client = CLIENT.get_or_init(|| client::Client::new(&PSK, "example.com", false));
    let mut cli_buf = data[..data.len().min(4096)].to_vec();
    if let Some((Some(r), _)) = client.accept(&mut cli_buf, peer.ip()) {
        assert!(r.end <= cli_buf.len());
    }

    if data.len() <= 4096 {
        let _ = shape::Shape::read(&[data.to_vec()], &[0x42; CID]);
    }
}
