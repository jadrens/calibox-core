//! Linux/Android TPROXY (IP_TRANSPARENT) TCP and UDP transparent proxy inbound.
use anyhow::Result;
#[cfg(any(target_os = "linux", target_os = "android"))]
use anyhow::ensure;
use calibox_transport::Handler;
use serde::Deserialize;
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    #[serde(rename = "enable-tcp")]
    pub tcp: bool,
    #[serde(rename = "enable-udp")]
    pub udp: bool,
    pub max_udp_sessions: usize,
    #[serde(rename = "enable-endpoint-independent-nat")]
    pub endpoint_independent_nat: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tcp: true,
            udp: true,
            max_udp_sessions: 2048,
            endpoint_independent_nat: false,
        }
    }
}

impl Config {
    pub fn check(&self) -> Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        anyhow::bail!("tproxy inbound is supported only on Linux and Android");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            ensure!(
                self.tcp || self.udp,
                "tproxy requires at least one of tcp or udp"
            );
            ensure!(
                self.max_udp_sessions > 0,
                "tproxy max-udp-sessions must be positive"
            );
            Ok(())
        }
    }
}

pub fn prepare(
    addr: SocketAddr,
    name: String,
    config: Config,
    handler: Arc<dyn Handler>,
) -> Result<Pin<Box<dyn Future<Output = Result<()>> + Send>>> {
    prepare_with_interface(addr, name, config, None, handler)
}

pub fn prepare_with_interface(
    addr: SocketAddr,
    name: String,
    config: Config,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<Pin<Box<dyn Future<Output = Result<()>> + Send>>> {
    config.check()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::prepare(addr, name, config, interface, handler)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (addr, name, config, interface, handler);
        anyhow::bail!("tproxy inbound is supported only on Linux and Android")
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::Config;
    use anyhow::{Context, Result};
    use calibox_transport::{Flow, Handler, Ingress, Tagged};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        collections::HashMap,
        future::Future,
        io,
        mem::MaybeUninit,
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
        os::fd::{AsRawFd, RawFd},
        pin::Pin,
        sync::Arc,
    };
    use tokio::{
        io::Interest,
        net::{TcpListener, TcpStream, UdpSocket},
    };
    use tracing::debug;

    const MAX_DATAGRAM: usize = 65535;
    /// Linux 5.19. Not in the libc crate for all targets.
    const SO_RCVMARK: libc::c_int = 75;
    const MAX_REPLY_SOCKETS: usize = 256;

    #[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
    struct Endpoints {
        source: SocketAddr,
        target: SocketAddr,
    }

    fn setsockopt_int(
        fd: RawFd,
        level: libc::c_int,
        name: libc::c_int,
        val: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: fd is a valid open socket descriptor and val is a valid c_int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_transparent(socket: &Socket, is_v6: bool) -> io::Result<()> {
        let fd = socket.as_raw_fd();
        if is_v6 {
            setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
            // Best-effort IPv4 transparent on dual-stack sockets.
            let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1);
        } else {
            setsockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        }
        Ok(())
    }

    fn set_recv_orig_dst(socket: &Socket, is_v6: bool) -> io::Result<()> {
        let fd = socket.as_raw_fd();
        if is_v6 {
            setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1)?;
            let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1);
        } else {
            setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1)?;
        }
        Ok(())
    }

    /// Only for rules, so an old kernel without some of these is fine.
    fn set_recv_ingress(socket: &Socket, is_v6: bool) {
        let fd = socket.as_raw_fd();
        let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_PKTINFO, 1);
        let _ = setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVTOS, 1);
        let _ = setsockopt_int(fd, libc::SOL_SOCKET, SO_RCVMARK, 1);
        if is_v6 {
            let _ = setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVPKTINFO, 1);
            let _ = setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVTCLASS, 1);
        }
    }

    fn canonical_addr(addr: SocketAddr) -> SocketAddr {
        SocketAddr::new(addr.ip().to_canonical(), addr.port())
    }

    fn is_self_loop(listen: SocketAddr, target: SocketAddr) -> bool {
        let listen = canonical_addr(listen);
        let target = canonical_addr(target);
        if target.port() != listen.port() {
            return false;
        }
        let dst_ip = target.ip();
        dst_ip == listen.ip()
            || dst_ip.is_loopback()
            || dst_ip.is_unspecified()
            || calibox_transport::net::is_local_ip(dst_ip)
    }

    fn bind_tcp(addr: SocketAddr, interface: Option<&str>) -> Result<TcpListener> {
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        set_transparent(&socket, addr.is_ipv6())
            .context("set IP_TRANSPARENT on TPROXY TCP socket (requires CAP_NET_ADMIN)")?;
        if let Some(iface) = interface {
            calibox_transport::net::bind_interface(&socket, iface)?;
        }
        socket
            .bind(&addr.into())
            .with_context(|| format!("bind TPROXY TCP listener on {addr}"))?;
        socket.listen(1024)?;
        Ok(TcpListener::from_std(socket.into())?)
    }

    fn bind_udp(addr: SocketAddr, interface: Option<&str>) -> Result<UdpSocket> {
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        set_transparent(&socket, addr.is_ipv6())
            .context("set IP_TRANSPARENT on TPROXY UDP socket (requires CAP_NET_ADMIN)")?;
        set_recv_orig_dst(&socket, addr.is_ipv6())
            .context("set IP_RECVORIGDSTADDR on TPROXY UDP socket")?;
        set_recv_ingress(&socket, addr.is_ipv6());
        if let Some(iface) = interface {
            calibox_transport::net::bind_interface(&socket, iface)?;
        }
        socket
            .bind(&addr.into())
            .with_context(|| format!("bind TPROXY UDP socket on {addr}"))?;
        Ok(UdpSocket::from_std(socket.into())?)
    }

    fn bind_transparent_reply(
        orig_dst: SocketAddr,
        interface: Option<&str>,
    ) -> io::Result<UdpSocket> {
        let orig_dst = canonical_addr(orig_dst);
        let domain = if orig_dst.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        let _ = socket.set_reuse_port(true);
        socket.set_nonblocking(true)?;
        set_transparent(&socket, orig_dst.is_ipv6())?;
        // Mark reply socket so policy routing does not loop it back into TPROXY/TUN if needed.
        let _ = calibox_transport::net::mark(&socket);
        if let Some(iface) = interface {
            calibox_transport::net::bind_interface(&socket, iface)?;
        }
        socket.bind(&orig_dst.into())?;
        UdpSocket::from_std(socket.into())
    }

    fn parse_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                // SAFETY: ss_family == AF_INET guarantees sockaddr_in layout.
                let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                // SAFETY: ss_family == AF_INET6 guarantees sockaddr_in6 layout.
                let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(canonical_addr(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                ))))
            }
            _ => None,
        }
    }

    fn recv_with_orig_dst(
        fd: RawFd,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr, Ingress)> {
        let mut src_storage: MaybeUninit<libc::sockaddr_storage> = MaybeUninit::zeroed();
        let mut cmsg_buf = [0usize; 256 / size_of::<usize>()];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = src_storage.as_mut_ptr().cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

        // SAFETY: all pointers in msghdr point to valid stack buffers for the duration of recvmsg.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated TPROXY control message",
            ));
        }
        // SAFETY: recvmsg populated src_storage up to msg_namelen.
        let src_storage = unsafe { src_storage.assume_init() };
        let source = parse_sockaddr(&src_storage)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown TPROXY source"))?;

        let (index, tos) = calibox_transport::packet_info(&msg);
        let mut ingress = Ingress {
            interface: index.and_then(calibox_transport::interface_name),
            dscp: tos.map(|tos| tos >> 2),
            ..Ingress::default()
        };
        let mut orig_dst = None;
        // SAFETY: CMSG_FIRSTHDR / CMSG_NXTHDR iterate over kernel-populated cmsg_buf.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let hdr = &*cmsg;
                let data = libc::CMSG_DATA(cmsg);
                if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SO_MARK {
                    let mark = data.cast::<u32>().read_unaligned();
                    ingress.mark = Some(mark).filter(|mark| *mark != 0);
                }
                if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                    let sin = std::ptr::read_unaligned(data.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(ip, port)));
                }
                if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                    let sin6 = std::ptr::read_unaligned(data.cast::<libc::sockaddr_in6>());
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(canonical_addr(SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        port,
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    ))));
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        let orig_dst = orig_dst.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing IP_ORIGDSTADDR ancillary data",
            )
        })?;
        Ok((n as usize, source, orig_dst, ingress))
    }

    async fn handle_tcp(
        stream: TcpStream,
        source: SocketAddr,
        listen: SocketAddr,
        inbound: Arc<str>,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let target = canonical_addr(stream.local_addr()?);
        let source = canonical_addr(source);
        if is_self_loop(listen, target) {
            debug!(%source, %target, "rejecting TPROXY TCP self-loop");
            return Ok(());
        }
        let flow = Flow {
            user: None,
            inbound: inbound.to_string(),
            source,
            host: target.ip().to_string(),
            port: target.port(),
            ingress: Default::default(),
        };
        handler
            .relay_tcp(stream, flow, calibox_transport::TcpReply::default())
            .await
    }

    async fn serve_tcp(
        listener: TcpListener,
        inbound: Arc<str>,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let listen = canonical_addr(listener.local_addr()?);
        loop {
            let (stream, source) = calibox_transport::net::accept(&listener).await?;
            let inbound = inbound.clone();
            let handler = Tagged::accepted(&handler, &stream);
            tokio::spawn(async move {
                if let Err(error) = handle_tcp(stream, source, listen, inbound, handler).await {
                    debug!(%source, %error, "TPROXY TCP connection ended");
                }
            });
        }
    }

    async fn serve_udp(
        socket: UdpSocket,
        inbound: Arc<str>,
        interface: Option<Arc<str>>,
        config: Config,
        handler: Arc<dyn Handler>,
    ) -> Result<()> {
        let listen = canonical_addr(socket.local_addr()?);
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let mut sessions =
            calibox_transport::udp::Sessions::<Endpoints>::new(config.max_udp_sessions);
        if config.endpoint_independent_nat {
            sessions.set_reply_peer(|key, peer| key.target = canonical_addr(peer));
        }
        let mut replies: HashMap<SocketAddr, UdpSocket> = HashMap::new();
        let mut reply_order: std::collections::VecDeque<SocketAddr> =
            std::collections::VecDeque::new();
        loop {
            tokio::select! {
                (pair, reply) = sessions.recv() => {
                    let source = canonical_addr(pair.source);
                    let target = canonical_addr(pair.target);
                    while replies.len() >= MAX_REPLY_SOCKETS && !replies.contains_key(&target) {
                        if let Some(oldest) = reply_order.pop_front() {
                            replies.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                    let sock = match replies.entry(target) {
                        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::hash_map::Entry::Vacant(e) => {
                            match bind_transparent_reply(target, interface.as_deref()) {
                                Ok(s) => {
                                    reply_order.push_back(target);
                                    e.insert(s)
                                }
                                Err(error) => {
                                    debug!(%error, target = %target, "TPROXY UDP reply bind failed");
                                    continue;
                                }
                            }
                        }
                    };
                    if let Err(error) = sock.send_to(&reply, source).await {
                        debug!(%error, source = %source, "TPROXY UDP reply send failed");
                        replies.remove(&target);
                        if let Some(pos) = reply_order.iter().position(|addr| *addr == target) {
                            reply_order.remove(pos);
                        }
                    }
                }
                result = socket.async_io(Interest::READABLE, || {
                    recv_with_orig_dst(socket.as_raw_fd(), &mut buf)
                }) => {
                    let (n, source, target, ingress) = match result {
                        Ok(tuple) => tuple,
                        Err(error) if matches!(
                            error.kind(),
                            io::ErrorKind::InvalidData
                                | io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionReset
                        ) || matches!(
                            error.raw_os_error(),
                            Some(libc::EMSGSIZE | libc::ECONNRESET | libc::ENOBUFS | libc::ENOMEM)
                        ) => {
                            debug!(%error, "ignoring invalid or transient TPROXY UDP datagram");
                            continue;
                        }
                        Err(error) => return Err(error.into()),
                    };
                    let source = canonical_addr(source);
                    let target = canonical_addr(target);
                    if is_self_loop(listen, target) {
                        debug!(%source, %target, "dropping TPROXY UDP self-loop");
                        continue;
                    }
                    let flow = Flow {
                        user: None,
                        inbound: inbound.to_string(),
                        source,
                        host: target.ip().to_string(),
                        port: target.port(),
                        ingress,
                    };
                    sessions.send(Endpoints { source, target }, &handler, flow, buf[..n].to_vec());
                }
            }
        }
    }

    pub fn prepare(
        addr: SocketAddr,
        name: String,
        config: Config,
        interface: Option<&str>,
        handler: Arc<dyn Handler>,
    ) -> Result<Pin<Box<dyn Future<Output = Result<()>> + Send>>> {
        let tcp = if config.tcp {
            Some(bind_tcp(addr, interface)?)
        } else {
            None
        };
        let udp = if config.udp {
            Some(bind_udp(addr, interface)?)
        } else {
            None
        };
        let inbound: Arc<str> = name.into();
        let iface: Option<Arc<str>> = interface.map(Arc::from);
        Ok(Box::pin(async move {
            match (tcp, udp) {
                (Some(tcp), Some(udp)) => {
                    tokio::select! {
                        r = serve_tcp(tcp, inbound.clone(), handler.clone()) => r,
                        r = serve_udp(udp, inbound, iface, config, handler) => r,
                    }
                }
                (Some(tcp), None) => serve_tcp(tcp, inbound, handler).await,
                (None, Some(udp)) => serve_udp(udp, inbound, iface, config, handler).await,
                (None, None) => Ok(()),
            }
        }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn reads_the_origin_of_a_datagram() {
            for (listen, level, option) in [
                ("127.0.0.1:0", libc::SOL_IP, libc::IP_TOS),
                ("[::1]:0", libc::SOL_IPV6, libc::IPV6_TCLASS),
            ] {
                let server = std::net::UdpSocket::bind(listen).unwrap();
                let server = Socket::from(server);
                set_recv_orig_dst(&server, listen.starts_with('[')).unwrap();
                set_recv_ingress(&server, listen.starts_with('['));
                let target = server.local_addr().unwrap().as_socket().unwrap();
                let client = std::net::UdpSocket::bind(listen).unwrap();
                let fd = client.as_raw_fd();
                setsockopt_int(fd, level, option, 46 << 2).unwrap();
                // Needs CAP_NET_ADMIN.
                let marked = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, 7).is_ok();
                client.send_to(b"hello", target).unwrap();
                let mut buffer = [0; 64];
                let (len, source, original, ingress) =
                    recv_with_orig_dst(server.as_raw_fd(), &mut buffer).unwrap();
                assert_eq!(&buffer[..len], b"hello");
                assert_eq!((source, original), (client.local_addr().unwrap(), target));
                assert_eq!(ingress.interface.as_deref(), Some("lo"), "{listen}");
                assert_eq!(ingress.dscp, Some(46), "{listen}");
                assert_eq!(ingress.mark, marked.then_some(7), "{listen}");
            }
        }

        #[test]
        fn self_loop_detection_blocks_listener_and_local_targets() {
            let listen_v4: SocketAddr = "0.0.0.0:7893".parse().unwrap();
            let listen_v6: SocketAddr = "[::]:7893".parse().unwrap();
            let listen_lo: SocketAddr = "127.0.0.1:7893".parse().unwrap();

            assert!(is_self_loop(listen_v4, "127.0.0.1:7893".parse().unwrap()));
            assert!(is_self_loop(listen_v4, "127.0.0.2:7893".parse().unwrap()));
            assert!(is_self_loop(listen_v4, "0.0.0.0:7893".parse().unwrap()));
            assert!(is_self_loop(listen_v6, "[::1]:7893".parse().unwrap()));
            assert!(is_self_loop(
                listen_v6,
                "[::ffff:127.0.0.1]:7893".parse().unwrap()
            ));
            assert!(is_self_loop(listen_lo, "127.0.0.1:7893".parse().unwrap()));

            assert!(!is_self_loop(listen_v4, "127.0.0.1:8080".parse().unwrap()));
            assert!(!is_self_loop(listen_v4, "8.8.8.8:7893".parse().unwrap()));
            assert!(!is_self_loop(
                listen_v6,
                "[2001:4860:4860::8888]:7893".parse().unwrap()
            ));
        }
    }
}
