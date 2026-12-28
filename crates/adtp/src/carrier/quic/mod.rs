//! `adtp-udp-quic`: ADTP over UDP in the shape of a QUIC v1 connection.
//!
//! Every path looks like a connection of Chrome to a web site, by default with a full handshake:
//!
//! ```text
//! client  Initial (ClientHello, both ends) ... Initial (ClientHello, middle)
//!           the ADTP CLIENT_HELLO is hidden in the ML-KEM key
//! server  Initial (ACK, ServerHello) | Handshake ... | 1-RTT (ADTP SERVER_HELLO)
//! client  Initial (ACK) | Handshake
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
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;

use bytes::{Buf, Bytes};

pub(crate) use self::relay::Target;
use self::server::Arrival;
use super::udp::UdpCarrier;
use super::{CarrierFuture, PacketCarrier};
use crate::clock::Instant;
use crate::config::CarrierOptions;
use crate::error::{AdtpError, Result};

/// Length of the connection IDs both ends choose for the server. Clients use an empty one.
const CID: usize = 8;
type Cid = [u8; CID];
/// No more Initial packets after this many, which keeps their numbers in one byte.
const MAX_INITIALS: u8 = 100;
/// Sealed in front of a server's ADTP packet: its connection ID, the numbers of its first and last
/// Initial packet, and two bytes for the length of the padding behind the ADTP packet.
const SERVER_NOTE: usize = CID + 4;
const MAX_UDP_PAYLOAD: usize = 65_507;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// An encrypted short-header ADTP packet, the only kind without readable fields behind the header.
#[inline]
fn is_data(packet: &[u8]) -> bool {
    packet.len() >= veil::MIN_DATA && packet[0] & 0x0f == 0
}

enum End {
    Client(client::Client),
    /// Without a relay, strangers get no answer.
    Server(server::Server, Option<relay::Relay>),
}

/// UDP carrier whose datagrams form QUIC connections, one for each path.
pub struct QuicCarrier {
    udp: Arc<UdpCarrier>,
    end: End,
}

impl QuicCarrier {
    pub(super) fn new(udp: UdpCarrier, is_server: bool, opts: &CarrierOptions) -> Result<Self> {
        if is_server {
            let target = opts.target.as_deref();
            let site = target.map(|target| (target, opts.bind.clone()));
            return Self::server(udp, &opts.psks, site);
        }
        match (opts.psks.as_slice(), &opts.sni) {
            ([psk], Some(sni)) => Ok(Self::client(udp, psk, sni, opts.zero_rtt)),
            _ => Err(AdtpError::InvalidConfig(
                "adtp-udp-quic requires a psk and an sni".into(),
            )),
        }
    }

    /// `sni` is the server name in the ClientHello. `zero_rtt` lets paths after the first one
    /// resume its session.
    pub fn client(udp: UdpCarrier, psk: &[u8; 32], sni: &str, zero_rtt: bool) -> Self {
        Self {
            udp: Arc::new(udp),
            end: End::Client(client::Client::new(psk, sni, zero_rtt)),
        }
    }

    /// `site` is the address of the HTTP/3 site for strangers, and how to reach it.
    pub fn server(
        udp: UdpCarrier,
        psks: &[[u8; 32]],
        site: Option<(&str, calibox_transport::net::BindOptions)>,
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
            udp,
            end: End::Server(server, relay),
        })
    }

    /// Bytes in front of every data packet.
    fn header_len(&self) -> usize {
        match self.end {
            End::Client(_) => 1 + CID,
            End::Server(..) => 1,
        }
    }

    fn frame(&self, dst: SocketAddr, packet: &[u8], out: &mut Vec<u8>) -> bool {
        match &self.end {
            End::Client(client) => client.frame(packet, out),
            End::Server(server, _) => server.frame(dst, packet, out),
        }
    }

    fn open_with(&self, dst: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>> {
        match &self.end {
            End::Client(client) => client.open_with(dst.ip(), packet, Instant::now()),
            End::Server(server, _) => server.open_with(dst, packet),
        }
    }

    fn accept(&self, buf: &mut [u8], src: SocketAddr) -> Option<Range<usize>> {
        match &self.end {
            End::Client(client) => {
                let (packet, replies) = client.accept(buf, src.ip())?;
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
        for datagram in datagrams {
            let _ = self.udp.try_send_inner(dst, datagram);
        }
    }

    /// Frame as many leading segments as fit one GSO send. `None` during the opening.
    fn frame_segments(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        let fits = MAX_UDP_PAYLOAD / (segment + self.header_len());
        let put = |veil: &veil::Veil, dcid: &[u8], out: &mut Vec<u8>| {
            for packet in data.chunks(segment).take(fits) {
                if !is_data(packet) {
                    return None;
                }
                veil.put_data(out, dcid, packet);
            }
            Some(())
        };
        match &self.end {
            End::Client(client) => put(client.veil(), &client.dcid()?, out),
            End::Server(server, _) => server.with_veil(dst, |veil| put(veil, &[], out))?,
        }
    }
}

impl PacketCarrier for QuicCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.udp
            .max_inner_payload(link_mtu, is_ipv6)
            .saturating_sub(self.header_len())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn supports_segments(&self) -> bool {
        self.udp.supports_segments()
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
            self.frame_segments(dst, data, usize::from(segment), out)
                .ok_or(io::ErrorKind::WouldBlock)?;
            let outer = usize::from(segment) + self.header_len();
            let outer = u16::try_from(outer).map_err(|_| io::ErrorKind::InvalidInput)?;
            self.udp.try_send_segments_count(dst, out, outer)
        })
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        SCRATCH.with_borrow_mut(|out| {
            out.clear();
            if !self.frame(dst, packet, out) {
                return None;
            }
            self.udp.try_send_inner(dst, out)
        })
    }

    fn max_early_payload(&self, link_mtu: usize, dst: SocketAddr) -> Option<usize> {
        let End::Client(client) = &self.end else {
            return None;
        };
        let room = self.udp.max_inner_payload(link_mtu, dst.is_ipv6());
        let overhead = packet::opaque_overhead(CID, 0) + veil::SEAL_OVERHEAD;
        client
            .resumes(dst.ip())
            .then(|| room.saturating_sub(overhead))
    }

    fn confirm_authenticated_peer(&self, peer: SocketAddr) {
        if let End::Server(server, _) = &self.end {
            server.confirm(peer);
        }
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            let mut out = Vec::new();
            if self.frame(dst, packet, &mut out) {
                return self.udp.send_inner(dst, &out).await;
            }
            for datagram in self.open_with(dst, packet) {
                self.udp.send_inner(dst, &datagram).await?;
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            if let Some((packet, src)) = self.udp.try_recv_packet_bytes() {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                return Ok((n, src));
            }
            loop {
                let (n, src) = self.udp.inner_socket().recv_from(buf).await?;
                if let Some(packet) = self.accept(&mut buf[..n], src) {
                    let len = packet.len();
                    buf.copy_within(packet, 0);
                    return Ok((len, src));
                }
            }
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.udp.try_recv_packet_bytes()
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(self.udp.recv_batch(|datagram, src, slab| {
            slab.extend_from_slice(datagram);
            let Some(packet) = self.accept(&mut slab[..], src) else {
                slab.clear();
                return None;
            };
            slab.truncate(packet.end);
            slab.advance(packet.start);
            Some(slab.split().freeze())
        }))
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
    const DCID: Cid = *b"fuzzdcid";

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
    veil_c.put_sealed(&mut short_sealed, &DCID, &[], sample, 0);
    match veil_s.open_short(&mut short_sealed, CID) {
        Some(veil::Short::Sealed(r)) => assert_eq!(&short_sealed[r], sample),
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
