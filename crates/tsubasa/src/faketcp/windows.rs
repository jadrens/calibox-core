// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Windows x86_64 FakeTCP client carrier built strictly atop `calibox_windows::windivert`
//! (preserving SHA-256 verification of `WinDivert.dll` and `WinDivert64.sys`).

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use calibox_transport::net::{
    BindOptions, bind_interface, effective_outbound_ifindex, mark_with_bind, udp_socket_with_bind,
};
use calibox_windows::windivert::{Address, MAX_BATCH, Receiver, Sender};
use parking_lot::Mutex as SyncMutex;
use rand::RngCore;
use rand::rngs::OsRng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::conn::Endpoint;
use super::wire::{
    AGAIN_MOST, HDR_MOST, IPV4_HDR_LEN, IPV6_HDR_LEN, MAX_PAYLOAD, cut, mss_in, mss_to,
    parse_segment,
};
use super::{DoubtHandler, canonical_addr, canonical_ip};
use crate::mtu::route_mtu;

const PORT_ATTEMPTS: usize = 16;
const DIVERT_BUF_LEN: usize = MAX_BATCH * 1600;
const CHANNEL_BATCHES: usize = 64;
const SYN_RETRY_INTERVAL: Duration = Duration::from_millis(300);

struct RxQueue {
    packets: VecDeque<Vec<u8>>,
    more: Vec<u8>,
    batches: mpsc::Receiver<Vec<Vec<u8>>>,
}

/// Client-side FakeTCP connection on Windows x86_64 using `calibox_windows::windivert`.
pub struct ClientConn {
    sender: Arc<Sender>,
    receiver: Arc<Receiver>,
    _reserved_port: Socket,
    out_addr: Address,
    ep: Endpoint,
    local_addr: SocketAddr,
    remote: SocketAddr,
    bind: BindOptions,
    rx: AsyncMutex<RxQueue>,
    first_rcv_seq: AtomicU32,
    last_acked_seq: AtomicU32,
    ahead_flag: AtomicBool,
    again_count: AtomicUsize,
    syn_rtt: Duration,
    initial_mtu: Option<usize>,
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        if let Some(rst) = self.ep.reset() {
            let _ = self.sender.send_on(&rst, 1, self.out_addr);
        }
        self.receiver.shutdown();
    }
}

impl ClientConn {
    pub async fn connect(
        remote: SocketAddr,
        bind: &BindOptions,
        isn: u32,
        timeout: Duration,
    ) -> io::Result<Self> {
        let remote = canonical_addr(remote);
        let is_v4 = remote.is_ipv4();
        let (local_ip, probed_mtu) = probe_route(remote, bind)?;
        let if_idx = if remote.ip().is_loopback() {
            0
        } else {
            effective_outbound_ifindex(bind, is_v4)?.unwrap_or(0)
        };
        let out_addr = Address::outbound_on(if_idx, !is_v4);

        let sender = Sender::shared()?;
        let (reserved_port, local_addr, receiver) =
            reserve_and_open_divert(local_ip, remote, bind)?;

        let (tx, rx_chan) = mpsc::channel(CHANNEL_BATCHES);
        let recv_ref = Arc::clone(&receiver);
        let local_port = local_addr.port();
        std::thread::Builder::new()
            .name("tsubasa-ftcp-rx".into())
            .spawn(move || divert_read_loop(&recv_ref, local_addr, remote, tx))?;

        let ep = Endpoint::new_client(local_ip, local_port, remote.ip(), remote.port(), isn);
        if let Some(m) = probed_mtu {
            let mss = mss_in(m, remote.ip());
            ep.set_mss(mss);
        }

        let mut conn = Self {
            sender,
            receiver,
            _reserved_port: reserved_port,
            out_addr,
            ep,
            local_addr,
            remote,
            bind: bind.clone(),
            rx: AsyncMutex::new(RxQueue {
                packets: VecDeque::new(),
                more: Vec::new(),
                batches: rx_chan,
            }),
            first_rcv_seq: AtomicU32::new(0),
            last_acked_seq: AtomicU32::new(0),
            ahead_flag: AtomicBool::new(false),
            again_count: AtomicUsize::new(0),
            syn_rtt: Duration::ZERO,
            initial_mtu: probed_mtu,
        };

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let sent_at = Instant::now();
            if let Some(syn) = conn.ep.open() {
                conn.send_raw_packet(&syn)?;
            }
            let wait = SYN_RETRY_INTERVAL.min(deadline.saturating_duration_since(sent_at));
            if wait.is_zero() {
                break;
            }
            let step = tokio::time::timeout(wait, async {
                while !conn.ep.established() && !conn.ep.refused() {
                    let _ = conn.step_incoming_once().await?;
                }
                Ok::<(), io::Error>(())
            })
            .await;

            match step {
                Ok(Ok(())) if conn.ep.established() => {
                    let rcv = conn.ep.rcv_seq();
                    conn.first_rcv_seq.store(rcv, Ordering::Release);
                    conn.last_acked_seq.store(rcv, Ordering::Release);
                    conn.syn_rtt = sent_at.elapsed();
                    return Ok(conn);
                }
                Ok(Ok(())) => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => {}
            }
        }

        if conn.ep.refused() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "faketcp: server refused TCP connection",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "faketcp: TCP SYN handshake timed out",
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn syn_rtt(&self) -> Duration {
        self.syn_rtt
    }

    pub fn route_mtu(&self) -> Option<usize> {
        let negotiated = 1500usize
            .saturating_sub(mss_to(self.remote.ip()) as usize)
            .saturating_add(self.ep.most() as usize);
        Some(self.initial_mtu.map_or(negotiated, |m| m.min(negotiated)))
    }

    pub fn ahead(&self) -> bool {
        self.ahead_flag.load(Ordering::Acquire)
    }

    fn send_raw_packet(&self, pkt: &[u8]) -> io::Result<()> {
        self.sender.send_on(pkt, 1, self.out_addr)
    }

    pub fn send_datagram(&self, pkt: &[u8]) -> io::Result<()> {
        self.send_batch(&[pkt], false)
    }

    pub fn send_batch(&self, pkts: &[&[u8]], joined: bool) -> io::Result<()> {
        for &d in pkts {
            if d.len() > MAX_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "faketcp: datagram exceeds max payload",
                ));
            }
        }
        for chunk in pkts.chunks(MAX_BATCH) {
            let mut hdrs = vec![[0u8; HDR_MOST]; chunk.len()];
            let hlen = self.ep.seal_headers(&mut hdrs, chunk, joined);
            if hlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            }
            let total: usize = chunk.iter().map(|d| hlen + d.len()).sum();
            let mut wire = Vec::with_capacity(total);
            for (i, &d) in chunk.iter().enumerate() {
                wire.extend_from_slice(&hdrs[i][..hlen]);
                wire.extend_from_slice(d);
            }
            self.sender.send_on(&wire, chunk.len(), self.out_addr)?;
            self.last_acked_seq
                .store(self.ep.rcv_seq(), Ordering::Release);
        }
        Ok(())
    }

    pub fn say(&self, slices: &[Vec<u8>]) -> io::Result<()> {
        for s in slices {
            let Some(pkts) = self.ep.say(s) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            };
            self.send_vec_batch(&pkts)?;
        }
        Ok(())
    }

    pub fn again(&self, slices: &[Vec<u8>]) -> io::Result<()> {
        if let Ok((_, Some(m))) = probe_route(self.remote, &self.bind) {
            self.ep.clamp_most(mss_in(m, self.remote.ip()));
        }
        let most = self.ep.most();
        self.send_again_with_most(slices, most)?;
        let prev = self.again_count.fetch_add(1, Ordering::AcqRel);
        if prev >= 1 {
            self.send_again_with_most(slices, AGAIN_MOST)?;
        }
        Ok(())
    }

    fn send_again_with_most(&self, slices: &[Vec<u8>], most: u32) -> io::Result<()> {
        let mut seq = self.ep.syn_seq().wrapping_add(1);
        for s in slices {
            let Some(pkts) = self.ep.again(seq, s, most) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            };
            self.send_vec_batch(&pkts)?;
            seq = seq.wrapping_add(s.len() as u32);
        }
        Ok(())
    }

    fn send_vec_batch(&self, pkts: &[Vec<u8>]) -> io::Result<()> {
        for chunk in pkts.chunks(MAX_BATCH) {
            let total: usize = chunk.iter().map(|p| p.len()).sum();
            let mut wire = Vec::with_capacity(total);
            for p in chunk {
                wire.extend_from_slice(p);
            }
            self.sender.send_on(&wire, chunk.len(), self.out_addr)?;
        }
        self.last_acked_seq
            .store(self.ep.rcv_seq(), Ordering::Release);
        Ok(())
    }

    pub fn arrived(&self) {
        if let Ok(mut rx) = self.rx.try_lock() {
            while let Ok(batch) = rx.batches.try_recv() {
                rx.packets.extend(batch);
            }
            while let Some(raw) = rx.packets.pop_front() {
                let _ = self.process_raw_packet(&raw);
            }
        }
        let first = self.first_rcv_seq.load(Ordering::Acquire);
        if let Some(ack) = self.ep.acks(first) {
            let _ = self.send_raw_packet(&ack);
            self.last_acked_seq
                .store(self.ep.rcv_seq(), Ordering::Release);
        }
    }

    fn process_raw_packet(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let Ok(seg) = parse_segment(raw) else {
            return None;
        };
        if SocketAddr::new(seg.src_ip, seg.src_port) != self.remote {
            return None;
        }
        let (reply, data) = self.ep.take(&seg);
        if let Some(rep) = reply {
            let _ = self.send_raw_packet(&rep);
            self.last_acked_seq
                .store(self.ep.rcv_seq(), Ordering::Release);
        }
        if let Some(payload) = data
            && !payload.is_empty()
        {
            self.ahead_flag.store(
                seg.seq != self.first_rcv_seq.load(Ordering::Acquire),
                Ordering::Release,
            );
            let since = self.last_acked_seq.load(Ordering::Acquire);
            if let Some(ack) = self.ep.acks(since) {
                let _ = self.send_raw_packet(&ack);
                self.last_acked_seq
                    .store(self.ep.rcv_seq(), Ordering::Release);
            }
            return Some(payload.to_vec());
        }
        None
    }

    async fn step_incoming_once(&self) -> io::Result<Option<Vec<u8>>> {
        let mut rx = self.rx.lock().await;
        if rx.packets.is_empty() {
            let Some(batch) = rx.batches.recv().await else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "faketcp: WinDivert receiver closed",
                ));
            };
            rx.packets.extend(batch);
        }
        if let Some(raw) = rx.packets.pop_front() {
            if self.ep.is_over() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "faketcp: peer reset connection",
                ));
            }
            let out = self.process_raw_packet(&raw);
            if self.ep.is_over() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "faketcp: peer reset connection",
                ));
            }
            return Ok(out);
        }
        Ok(None)
    }

    pub async fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            {
                let mut rx = self.rx.lock().await;
                if !rx.more.is_empty() {
                    let (d, rem) = cut(&rx.more);
                    let n = d.len().min(buf.len());
                    buf[..n].copy_from_slice(&d[..n]);
                    rx.more = rem.to_vec();
                    return Ok(n);
                }
                while let Some(raw) = rx.packets.pop_front() {
                    if let Some(payload) = self.process_raw_packet(&raw) {
                        let (d, rem) = cut(&payload);
                        let n = d.len().min(buf.len());
                        buf[..n].copy_from_slice(&d[..n]);
                        rx.more = rem.to_vec();
                        return Ok(n);
                    }
                    if self.ep.is_over() {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "faketcp: peer reset connection",
                        ));
                    }
                }
                let Some(batch) = rx.batches.recv().await else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "faketcp: WinDivert receiver closed",
                    ));
                };
                rx.packets.extend(batch);
            }
        }
    }
}

fn probe_route(remote: SocketAddr, bind: &BindOptions) -> io::Result<(IpAddr, Option<usize>)> {
    let sock = udp_socket_with_bind(remote.is_ipv4(), bind)?;
    sock.connect(remote)?;
    let local_ip = canonical_ip(sock.local_addr()?.ip());
    let mtu = route_mtu(&sock, remote.is_ipv6());
    Ok((local_ip, mtu))
}

fn build_divert_filter(local: SocketAddr, remote: SocketAddr) -> String {
    let (dst_field, src_field) = if remote.is_ipv4() {
        ("ip.DstAddr", "ip.SrcAddr")
    } else {
        ("ipv6.DstAddr", "ipv6.SrcAddr")
    };
    format!(
        "(inbound or loopback) and tcp and {} == {} and tcp.DstPort == {} and {} == {} and tcp.SrcPort == {}",
        dst_field,
        local.ip(),
        local.port(),
        src_field,
        remote.ip(),
        remote.port()
    )
}

fn configure_reserved_socket(sock: &Socket, bind: &BindOptions) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOCKET_ERROR, SOL_SOCKET, setsockopt,
    };

    let val: i32 = 1;
    // SAFETY: `sock` is a live Winsock handle and `val` is a valid 4-byte BOOL option slot.
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            std::ptr::from_ref(&val).cast(),
            size_of::<i32>() as i32,
        )
    };
    if rc == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    mark_with_bind(sock, bind)?;
    if let Some(iface) = bind.interface.as_deref() {
        bind_interface(sock, iface)?;
    }
    Ok(())
}

fn reserve_and_open_divert(
    local_ip: IpAddr,
    remote: SocketAddr,
    bind: &BindOptions,
) -> io::Result<(Socket, SocketAddr, Arc<Receiver>)> {
    let mut last_err = None;
    for _ in 0..PORT_ATTEMPTS {
        let port = 49152 + ((OsRng.next_u32() as u16) % 16384);
        let bind_addr = SocketAddr::new(local_ip, port);
        let sock = Socket::new(
            Domain::for_address(bind_addr),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        configure_reserved_socket(&sock, bind)?;
        if let Err(err) = sock.bind(&bind_addr.into()) {
            last_err = Some(err);
            continue;
        }
        let local = sock
            .local_addr()?
            .as_socket()
            .map(canonical_addr)
            .unwrap_or(bind_addr);
        let filter = build_divert_filter(local, remote);
        let receiver = Receiver::open(&filter)?;
        return Ok((sock, local, Arc::new(receiver)));
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "faketcp: no free ephemeral TCP port found",
        )
    }))
}

fn divert_read_loop(
    receiver: &Receiver,
    local: SocketAddr,
    remote: SocketAddr,
    tx: mpsc::Sender<Vec<Vec<u8>>>,
) {
    let mut buf = vec![0u8; DIVERT_BUF_LEN];
    let mut addrs = [Address::default(); MAX_BATCH];
    loop {
        let (bytes, count) = match receiver.recv(&mut buf, &mut addrs) {
            Ok(Some(got)) => got,
            Ok(None) => return,
            Err(_) => return,
        };
        let mut rest = &buf[..bytes];
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            if rest.len() < IPV4_HDR_LEN {
                break;
            }
            let total = match rest[0] >> 4 {
                4 => usize::from(u16::from_be_bytes([rest[2], rest[3]])),
                6 if rest.len() >= IPV6_HDR_LEN => {
                    IPV6_HDR_LEN + usize::from(u16::from_be_bytes([rest[4], rest[5]]))
                }
                _ => break,
            };
            if total < IPV4_HDR_LEN || total > rest.len() {
                break;
            }
            let pkt = &rest[..total];
            rest = &rest[total..];
            if let Ok(seg) = parse_segment(pkt)
                && seg.dst_port == local.port()
                && seg.dst_ip == local.ip()
                && seg.src_port == remote.port()
                && seg.src_ip == remote.ip()
            {
                batch.push(pkt.to_vec());
            }
        }
        if !batch.is_empty() && tx.blocking_send(batch).is_err() {
            return;
        }
    }
}

/// FakeTCP server listener is intentionally unsupported on Windows (fail at validation/bind).
pub struct ServerListener {
    _priv: SyncMutex<()>,
}

impl ServerListener {
    pub fn bind(
        _listen_ip: IpAddr,
        _ports: &[u16],
        _interface: Option<&str>,
        _on_doubt: Option<DoubtHandler>,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub fn peer_segment(&self, _peer: SocketAddr) -> Option<usize> {
        None
    }

    pub fn mine(&self, _peer: SocketAddr) {}

    pub fn strange(&self, _peer: SocketAddr) {}

    pub fn end_alert(&self, _peer: SocketAddr, _alert: &[u8]) {}

    pub fn close_peer(&self, _peer: SocketAddr) {}

    pub fn say(&self, _slices: &[Vec<u8>], _to: SocketAddr) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub fn again(&self, _slices: &[Vec<u8>], _to: SocketAddr) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub fn send_to(&self, _pkt: &[u8], _to: SocketAddr) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub fn send_batch_to(&self, _pkts: &[&[u8]], _to: SocketAddr, _joined: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }

    pub async fn recv_from(
        &self,
        _buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, isize, usize)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "faketcp server is only supported on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn divert_filter_constrains_destination_ip_for_v4_and_v6() {
        let f4 = build_divert_filter(
            "192.0.2.10:50123".parse().unwrap(),
            "198.51.100.5:443".parse().unwrap(),
        );
        assert_eq!(
            f4,
            "(inbound or loopback) and tcp and ip.DstAddr == 192.0.2.10 and tcp.DstPort == 50123 and ip.SrcAddr == 198.51.100.5 and tcp.SrcPort == 443"
        );

        let f6 = build_divert_filter(
            "[2001:200::10]:50124".parse().unwrap(),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        );
        assert_eq!(
            f6,
            "(inbound or loopback) and tcp and ipv6.DstAddr == 2001:200::10 and tcp.DstPort == 50124 and ipv6.SrcAddr == 2606:4700:4700::1111 and tcp.SrcPort == 443"
        );
    }

    #[test]
    fn reserved_socket_blocks_reuseaddr_hijack() {
        let bind_opts = BindOptions::default();
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock1 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        configure_reserved_socket(&sock1, &bind_opts).unwrap();
        sock1.bind(&bind_addr.into()).unwrap();
        let bound = sock1.local_addr().unwrap().as_socket().unwrap();

        let sock2 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock2.set_reuse_address(true).unwrap();
        assert!(sock2.bind(&bound.into()).is_err());
    }
}
