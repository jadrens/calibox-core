//! Raw sockets: one header-included sender and one filtered receiver per IP family.

use std::collections::VecDeque;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use calibox_transport::net::{BindOptions, bind_interface, mark_with_bind};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::super::ftcp::device::{Inbound, Outbound, in_batches};
use super::super::ftcp::segment::{Encoded, checksum_ok, encode, parse_ipv4, parse_tcp};

const SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;
/// Messages per `sendmmsg` / `recvmmsg`.
const BATCH: usize = 16;
/// GRO and local TSO deliver merged segments of up to 64 KiB.
const SLOT: usize = 65_536;
/// Room for one `in_pktinfo` or `in6_pktinfo` control message.
const CONTROL: usize = 48;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Control([u8; CONTROL]);

fn cvt(rc: isize) -> io::Result<usize> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn setsockopt<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is a live T of the given size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    cvt(rc as isize).map(drop)
}

fn domain(v6: bool) -> Domain {
    if v6 { Domain::IPV6 } else { Domain::IPV4 }
}

fn with_bind(sock: &Socket, bind: &BindOptions) -> io::Result<()> {
    mark_with_bind(sock, bind)?;
    if let Some(ref iface) = bind.interface {
        bind_interface(sock, iface)?;
    }
    Ok(())
}

/// Hold the TCP port with a bound socket that never listens: `connect`, `bind` and `listen` in
/// other programs then skip or refuse it, and the kernel still has nothing to accept with.
pub(super) fn reserve_port(
    addr: SocketAddr,
    bind: &BindOptions,
) -> io::Result<(OwnedFd, SocketAddr)> {
    let sock = Socket::new(domain(addr.is_ipv6()), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    if let Some(ref iface) = bind.interface {
        bind_interface(&sock, iface)?;
    }
    sock.bind(&addr.into()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("raw Fake-TCP: reserving TCP port {addr} failed: {e}"),
        )
    })?;
    let local = sock
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("reserved socket has no IP address"))?;
    Ok((sock.into(), local))
}

/// Ask the routing table which source address and MTU lead to `dst`. Sends nothing.
pub(crate) fn probe_route(
    dst: SocketAddr,
    source: Option<IpAddr>,
    bind: &BindOptions,
) -> io::Result<(IpAddr, u16)> {
    let v6 = dst.is_ipv6();
    let sock = Socket::new(domain(v6), Type::DGRAM, Some(Protocol::UDP))?;
    with_bind(&sock, bind)?;
    if let Some(ip) = source {
        sock.bind(&SocketAddr::new(ip, 0).into())?;
    }
    sock.connect(&dst.into())?;
    let ip = sock
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("no source address"))?
        .ip();
    let mut mtu: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU)
    };
    // SAFETY: `mtu` and `len` are live and sized as the option requires.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            level,
            name,
            std::ptr::from_mut(&mut mtu).cast(),
            &mut len,
        )
    };
    cvt(rc as isize)?;
    Ok((ip, mtu.clamp(1280, 65_535) as u16))
}

const fn stmt(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Classic BPF accepting only TCP segments to `port`, and only from `peer` if given.
///
/// An IPv4 raw socket filters from the IP header, an IPv6 one from the TCP header; the IPv6
/// addresses are reachable through the kernel's negative network-header offset.
pub(super) fn port_filter(v6: bool, port: u16, peer: Option<SocketAddr>) -> Vec<libc::sock_filter> {
    const LD_W_ABS: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    const LD_H_IND: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_IND;
    const NET_OFF: u32 = -0x10_0000i32 as u32; // SKF_NET_OFF

    // X = offset of the TCP header.
    let mut prog = vec![if v6 {
        stmt(libc::BPF_LDX | libc::BPF_W | libc::BPF_IMM, 0)
    } else {
        stmt(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0)
    }];
    let mut checks = vec![(stmt(LD_H_IND, 2), u32::from(port))];
    if let Some(peer) = peer {
        checks.push((stmt(LD_H_IND, 0), u32::from(peer.port())));
        match peer.ip() {
            IpAddr::V4(ip) => checks.push((stmt(LD_W_ABS, 12), u32::from(ip))),
            IpAddr::V6(ip) => {
                for (i, word) in ip.octets().chunks_exact(4).enumerate() {
                    let word = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
                    checks.push((stmt(LD_W_ABS, NET_OFF.wrapping_add(8 + 4 * i as u32)), word));
                }
            }
        }
    }
    let n = checks.len();
    for (i, (load, want)) in checks.into_iter().enumerate() {
        prog.push(load);
        prog.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            // Over the remaining checks and the accept.
            jf: (2 * (n - 1 - i) + 1) as u8,
            k: want,
        });
    }
    prog.push(stmt(libc::BPF_RET | libc::BPF_K, u32::MAX));
    prog.push(stmt(libc::BPF_RET | libc::BPF_K, 0));
    prog
}

fn attach_filter(sock: &Socket, prog: &[libc::sock_filter]) -> io::Result<()> {
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr().cast_mut(),
    };
    setsockopt(
        sock.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_ATTACH_FILTER,
        &fprog,
    )
}

fn sockaddr_ip(addr: SocketAddr) -> SockAddr {
    // Raw sockets take the protocol from the port field, so it has to be zero.
    let mut addr = addr;
    addr.set_port(0);
    addr.into()
}

/// The two raw sockets of one IP family.
struct RawPair {
    v6: bool,
    rx: AsyncFd<Socket>,
    tx: AsyncFd<Socket>,
}

impl RawPair {
    fn open(
        v6: bool,
        local_ip: Option<IpAddr>,
        port: u16,
        peer: Option<SocketAddr>,
        bind: &BindOptions,
    ) -> io::Result<Self> {
        let raw = |proto: i32| {
            Socket::new(
                domain(v6),
                Type::RAW.nonblocking(),
                Some(Protocol::from(proto)),
            )
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("raw Fake-TCP: raw socket (needs CAP_NET_RAW): {e}"),
                )
            })
        };
        let rx = raw(libc::IPPROTO_TCP)?;
        attach_filter(&rx, &port_filter(v6, port, peer))?;
        // Whatever arrived before the filter was in place.
        let mut scratch = [0u8; 1];
        // SAFETY: `scratch` is a live buffer of the given length.
        while unsafe {
            libc::recv(
                rx.as_raw_fd(),
                scratch.as_mut_ptr().cast(),
                1,
                libc::MSG_DONTWAIT,
            )
        } >= 0
        {}
        with_bind(&rx, bind)?;
        if let Some(ip) = local_ip {
            rx.bind(&SocketAddr::new(ip, 0).into())?;
        }
        if v6 {
            setsockopt(
                rx.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                &1i32,
            )?;
        }
        // IPPROTO_RAW receives nothing and implies header-included sending.
        let tx = raw(libc::IPPROTO_RAW)?;
        with_bind(&tx, bind)?;
        for (sock, force) in [(&rx, libc::SO_RCVBUFFORCE), (&tx, libc::SO_SNDBUFFORCE)] {
            let size = SOCKET_BUF_BYTES as libc::c_int;
            if setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, force, &size).is_err() {
                let _ = if force == libc::SO_RCVBUFFORCE {
                    sock.set_recv_buffer_size(SOCKET_BUF_BYTES)
                } else {
                    sock.set_send_buffer_size(SOCKET_BUF_BYTES)
                };
            }
        }
        Ok(Self {
            v6,
            // SAFETY: a Socket owns its descriptor and reports the same one until dropped.
            rx: unsafe { AsyncFd::register_with_interest(rx, Interest::READABLE)? },
            tx: unsafe { AsyncFd::register_with_interest(tx, Interest::WRITABLE)? },
        })
    }

    /// Send up to [`BATCH`] segments without waiting. Returns how many the kernel took; an
    /// error means none.
    fn try_send(&self, src: IpAddr, dst: SocketAddr, segs: &[(&[u8], &[u8])]) -> io::Result<usize> {
        let send = |sock: &Socket| send_batch(sock.as_raw_fd(), src, dst, segs);
        match send(self.tx.get_ref()) {
            // Once more, so that `writable` waits from now on.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.tx.try_io(Interest::WRITABLE, send)
            }
            done => done,
        }
    }

    async fn readable(pair: Option<&Self>) -> io::Result<()> {
        match pair {
            Some(pair) => pair.rx.readable().await.map(drop),
            None => std::future::pending().await,
        }
    }

    /// Fill `batch` with what has arrived; `WouldBlock` if nothing has.
    fn try_recv(&self, batch: &mut RxBatch) -> io::Result<()> {
        self.rx.try_io(Interest::READABLE, |sock| {
            batch.recv(sock.as_raw_fd(), self.v6)
        })
    }
}

/// The raw sockets of one local TCP port.
pub(crate) struct RawSockets {
    v4: Option<RawPair>,
    v6: Option<RawPair>,
    mtu_v4: u16,
    mtu_v6: u16,
    port: u16,
    /// The only one to receive from.
    peer: Option<SocketAddr>,
    batch: Mutex<RxBatch>,
    pub(crate) bad_checksums: AtomicU64,
}

impl RawSockets {
    pub(crate) fn open(
        (v4, v6): (bool, bool),
        local_ip: Option<IpAddr>,
        port: u16,
        peer: Option<SocketAddr>,
        bind: &BindOptions,
    ) -> io::Result<Self> {
        let pair = |v6| RawPair::open(v6, local_ip, port, peer, bind);
        // Without a route yet (a client started offline) the caller's assumption stands.
        let mtu = |on: bool, v6: bool| {
            let dst = peer.unwrap_or_else(|| default_route_probe(v6));
            on.then(|| probe_route(dst, local_ip, bind).ok())
                .flatten()
                .map_or(u16::MAX, |(_, mtu)| mtu)
        };
        Ok(Self {
            v4: v4.then(|| pair(false)).transpose()?,
            v6: v6.then(|| pair(true)).transpose()?,
            mtu_v4: mtu(v4, false),
            mtu_v6: mtu(v6, true),
            port,
            peer,
            batch: Mutex::new(RxBatch::new()),
            bad_checksums: AtomicU64::new(0),
        })
    }

    pub(crate) fn mtu(&self, v6: bool) -> u16 {
        if v6 { self.mtu_v6 } else { self.mtu_v4 }
    }

    fn pair(&self, dst: SocketAddr) -> io::Result<&RawPair> {
        if dst.is_ipv6() { &self.v6 } else { &self.v4 }
            .as_ref()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("raw Fake-TCP port {} cannot reach {dst}", self.port),
                )
            })
    }

    /// See [`super::super::ftcp::device::Device::try_send`].
    pub(crate) fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        let Some(first) = segments.first() else {
            return Ok(0);
        };
        let (src, dst) = (first.header.src.ip(), first.header.dst);
        let pair = self.pair(dst)?;
        if let [segment] = segments {
            return pair.try_send(src, dst, &[(encode(segment).as_slice(), segment.payload)]);
        }
        let heads: Vec<Encoded> = segments.iter().map(encode).collect();
        let parts: Vec<(&[u8], &[u8])> = (heads.iter().zip(segments))
            .map(|(head, segment)| (head.as_slice(), segment.payload))
            .collect();
        in_batches(&parts, BATCH, |batch| pair.try_send(src, dst, batch))
    }

    pub(crate) async fn writable(&self, dst: SocketAddr) -> io::Result<()> {
        self.pair(dst)?.tx.writable().await.map(drop)
    }

    /// See [`super::super::ftcp::device::Device::recv`].
    pub(crate) async fn recv(&self, queue: &mut VecDeque<Inbound>) -> io::Result<()> {
        while !self.try_recv(queue)? {
            tokio::select! {
                r = RawPair::readable(self.v4.as_ref()) => r?,
                r = RawPair::readable(self.v6.as_ref()) => r?,
            }
        }
        Ok(())
    }

    /// Whether anything had arrived.
    fn try_recv(&self, queue: &mut VecDeque<Inbound>) -> io::Result<bool> {
        let mut batch = self.batch.lock().unwrap();
        // The family that was not served last goes first, so neither starves the other.
        let order = if batch.v6 {
            [&self.v4, &self.v6]
        } else {
            [&self.v6, &self.v4]
        };
        for pair in order.into_iter().flatten() {
            match pair.try_recv(&mut batch) {
                Ok(()) => {
                    self.take(&batch, queue);
                    return Ok(true);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    fn take(&self, batch: &RxBatch, queue: &mut VecDeque<Inbound>) {
        let mut bad = 0;
        let segments = (0..batch.count).filter_map(|slot| batch.segment(slot, &mut bad));
        queue.extend(segments.filter(|segment| {
            segment.tcp.is_some_and(|tcp| tcp.dst_port == self.port)
                && self.peer.is_none_or(|peer| peer == segment.src)
        }));
        if bad != 0 {
            let total = self.bad_checksums.fetch_add(bad, Ordering::Relaxed) + bad;
            if total.is_power_of_two() {
                tracing::warn!(total, "raw Fake-TCP dropped segments with a bad checksum");
            }
        }
    }
}

/// `IP_PKTINFO` / `IPV6_PKTINFO` with the source address, so that policy routing sees it.
fn source_control(src: IpAddr, dst: SocketAddr) -> (Control, usize) {
    fn write<T>(level: libc::c_int, kind: libc::c_int, info: T) -> (Control, usize) {
        let mut control = Control([0; CONTROL]);
        // SAFETY: Control is aligned for cmsghdr and larger than CMSG_SPACE of either type.
        unsafe {
            let space = libc::CMSG_SPACE(size_of::<T>() as u32) as usize;
            assert!(space <= CONTROL);
            let head = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
            (*head).cmsg_level = level;
            (*head).cmsg_type = kind;
            (*head).cmsg_len = libc::CMSG_LEN(size_of::<T>() as u32) as _;
            libc::CMSG_DATA(head).cast::<T>().write_unaligned(info);
            (control, space)
        }
    }
    match src {
        IpAddr::V4(ip) => write(
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
            libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            },
        ),
        IpAddr::V6(ip) => write(
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
                ipi6_ifindex: match dst {
                    SocketAddr::V6(d) => d.scope_id() as _,
                    SocketAddr::V4(_) => 0,
                },
            },
        ),
    }
}

fn send_batch(
    fd: RawFd,
    src: IpAddr,
    dst: SocketAddr,
    segs: &[(&[u8], &[u8])],
) -> io::Result<usize> {
    let segs = &segs[..segs.len().min(BATCH)];
    let name = sockaddr_ip(dst);
    let (mut control, control_len) = source_control(src, dst);
    // SAFETY: all-zero iovec and mmsghdr values are valid.
    let mut iov: [[libc::iovec; 2]; BATCH] = unsafe { zeroed() };
    let mut msgs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
    for (((head, inner), iov), msg) in segs.iter().zip(&mut iov).zip(&mut msgs) {
        for (part, io) in [head, inner].into_iter().zip(iov.iter_mut()) {
            io.iov_base = part.as_ptr().cast_mut().cast();
            io.iov_len = part.len();
        }
        msg.msg_hdr.msg_name = name.as_ptr().cast_mut().cast();
        msg.msg_hdr.msg_namelen = name.len();
        msg.msg_hdr.msg_iov = iov.as_mut_ptr();
        msg.msg_hdr.msg_iovlen = 2;
        msg.msg_hdr.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_hdr.msg_controllen = control_len as _;
    }
    // SAFETY: every pointer set above refers to data that outlives the call, and the kernel
    // does not write through any of them on send.
    let rc = unsafe {
        if segs.len() == 1 {
            libc::sendmsg(fd, &msgs[0].msg_hdr, libc::MSG_DONTWAIT).min(1)
        } else {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                segs.len() as _,
                libc::MSG_DONTWAIT as _,
            ) as isize
        }
    };
    cvt(rc)
}

/// Received messages.
struct RxBatch {
    /// Zero pages until touched: a slot costs memory only as far as a segment filled it.
    data: Vec<u8>,
    names: [libc::sockaddr_storage; BATCH],
    control: [Control; BATCH],
    controllens: [usize; BATCH],
    lens: [usize; BATCH],
    v6: bool,
    count: usize,
}

impl RxBatch {
    fn new() -> Self {
        Self {
            data: vec![0; SLOT * BATCH],
            // SAFETY: an all-zero sockaddr_storage is valid.
            names: unsafe { zeroed() },
            control: [Control([0; CONTROL]); BATCH],
            controllens: [0; BATCH],
            lens: [0; BATCH],
            v6: false,
            count: 0,
        }
    }

    fn recv(&mut self, fd: RawFd, v6: bool) -> io::Result<()> {
        // SAFETY: all-zero iovec and mmsghdr values are valid.
        let mut iov: [libc::iovec; BATCH] = unsafe { zeroed() };
        let mut msgs: [libc::mmsghdr; BATCH] = unsafe { zeroed() };
        for (i, slot) in self.data.chunks_exact_mut(SLOT).enumerate() {
            iov[i].iov_base = slot.as_mut_ptr().cast();
            iov[i].iov_len = SLOT;
            let h = &mut msgs[i].msg_hdr;
            h.msg_name = std::ptr::from_mut(&mut self.names[i]).cast();
            h.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            h.msg_iov = &mut iov[i];
            h.msg_iovlen = 1;
            h.msg_control = self.control[i].0.as_mut_ptr().cast();
            h.msg_controllen = CONTROL as _;
        }
        // SAFETY: the vectors above describe live, disjoint buffers owned by `self`.
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                BATCH as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        self.count = cvt(rc as isize)?;
        self.v6 = v6;
        for ((len, clen), msg) in self
            .lens
            .iter_mut()
            .zip(&mut self.controllens)
            .zip(&msgs[..self.count])
        {
            let truncated = msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
            *len = if truncated { 0 } else { msg.msg_len as usize };
            *clen = if truncated {
                0
            } else {
                msg.msg_hdr.msg_controllen as usize
            };
        }
        Ok(())
    }

    /// The segment in `slot`, if it is valid.
    fn segment(&self, slot: usize, bad_checksum: &mut u64) -> Option<Inbound> {
        let pkt = &self.data[slot * SLOT..][..self.lens[slot]];
        let (mut src, dst_ip, tcp_at) = self.addresses(slot, pkt)?;
        let tcp = parse_tcp(&pkt[tcp_at..])?;
        if !checksum_ok(src.ip(), dst_ip, &pkt[tcp_at..]) {
            *bad_checksum += 1;
            return None;
        }
        src.set_port(tcp.src_port);
        Some(Inbound {
            src,
            dst_ip,
            payload: Bytes::copy_from_slice(&pkt[tcp_at + tcp.header_len..]),
            tcp: Some(tcp),
        })
    }

    fn addresses(&self, slot: usize, pkt: &[u8]) -> Option<(SocketAddr, IpAddr, usize)> {
        if pkt.is_empty() {
            return None;
        }
        if !self.v6 {
            let (src, dst, at) = parse_ipv4(pkt)?;
            return Some((SocketAddr::new(src, 0), dst, at));
        }
        let min_cmsg = unsafe { libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as usize };
        if self.controllens[slot] < min_cmsg
            || self.names[slot].ss_family != libc::AF_INET6 as libc::sa_family_t
        {
            return None;
        }
        // SAFETY: `controllens[slot] >= CMSG_LEN(in6_pktinfo)` and `ss_family == AF_INET6`
        // confirm the kernel wrote a complete `sockaddr_in6` and `cmsghdr + in6_pktinfo`.
        let (name, head, info) = unsafe {
            let name = std::ptr::from_ref(&self.names[slot])
                .cast::<libc::sockaddr_in6>()
                .read();
            let head = self.control[slot].0.as_ptr().cast::<libc::cmsghdr>();
            let head_val = head.read();
            if (head_val.cmsg_len as usize) < min_cmsg {
                return None;
            }
            let info = libc::CMSG_DATA(head)
                .cast::<libc::in6_pktinfo>()
                .read_unaligned();
            (name, head_val, info)
        };
        if (head.cmsg_level, head.cmsg_type) != (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) {
            return None;
        }
        let src = std::net::SocketAddrV6::new(
            Ipv6Addr::from(name.sin6_addr.s6_addr),
            0,
            0,
            name.sin6_scope_id,
        );
        Some((src.into(), Ipv6Addr::from(info.ipi6_addr.s6_addr).into(), 0))
    }
}

/// Destination used to find the default route's MTU for a server, which has no peer yet.
fn default_route_probe(v6: bool) -> SocketAddr {
    let ip: IpAddr = if v6 {
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into()
    } else {
        Ipv4Addr::new(8, 8, 8, 8).into()
    };
    SocketAddr::new(ip, 9)
}

#[cfg(test)]
mod tests {
    use super::super::super::ftcp::segment::{ACK, Header};
    use super::*;

    /// Interpreter for the few instructions `port_filter` emits.
    fn run(prog: &[libc::sock_filter], data: &[u8], net: &[u8]) -> bool {
        let load = |k: u32, n: usize| -> u32 {
            let k = k as i32;
            let (buf, at) = if k < 0 {
                (net, (k + 0x10_0000) as usize)
            } else {
                (data, k as usize)
            };
            buf[at..at + n]
                .iter()
                .fold(0, |v, b| v << 8 | u32::from(*b))
        };
        let (mut pc, mut a, mut x) = (0usize, 0u32, 0u32);
        loop {
            let op = prog[pc];
            pc += 1;
            match op.code {
                0x01 => x = op.k,
                0xb1 => x = 4 * (load(op.k, 1) & 0xf),
                0x48 => a = load(x + op.k, 2),
                0x20 => a = load(op.k, 4),
                0x15 => pc += usize::from(if a == op.k { op.jt } else { op.jf }),
                0x06 => return op.k != 0,
                c => panic!("unexpected opcode {c:#x}"),
            }
        }
    }

    #[test]
    fn filter_selects_port_and_peer() {
        for (src, dst) in [
            ("198.51.100.7:443", "192.0.2.1:40000"),
            ("[2001:db8::7]:443", "[2001:db8::1]:40000"),
        ] {
            let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
            let v6 = src.is_ipv6();
            let header = Header {
                src,
                dst,
                seq: 1,
                ack: 1,
                flags: ACK,
                ip_id: 0,
                flow_label: 0,
                mss: 0,
                tfo: Default::default(),
                sack: Default::default(),
            };
            let head = encode(&Outbound::packet(header, b""));
            let pkt = head.as_slice();
            let data = if v6 { &pkt[40..] } else { pkt };
            let hit = |port, peer| run(&port_filter(v6, port, peer), data, pkt);
            assert!(hit(40000, None));
            assert!(!hit(40001, None));
            assert!(hit(40000, Some(src)));
            let mut other = src;
            other.set_port(444);
            assert!(!hit(40000, Some(other)));
            assert!(!hit(40000, Some(SocketAddr::new(dst.ip(), 443))));
        }
    }
}
