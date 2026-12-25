//! Where a connection came from, apart from its source address.
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::splice;
use crate::{Flow, Handler, Stream, TcpReply, TcpSession, icmp, udp};
use anyhow::Result;
use std::sync::Arc;
use tokio::net::TcpStream;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ingress {
    /// Port of the inbound that accepted the connection.
    pub port: Option<u16>,
    /// Network interface on which the connection arrived.
    pub interface: Option<Arc<str>>,
    pub dscp: Option<u8>,
    pub mark: Option<u32>,
}

impl Ingress {
    /// Reads what the kernel recorded about the first packet of an accepted connection.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn of(stream: &TcpStream) -> Self {
        let (index, tos) = accepted::packet(stream);
        Self {
            port: None,
            interface: index.and_then(interface_name),
            dscp: tos.map(|tos| tos >> 2),
            mark: accepted::mark(stream),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn of(_: &TcpStream) -> Self {
        Self::default()
    }

    /// Values of `other` fill the gaps.
    fn or(self, other: &Self) -> Self {
        Self {
            port: self.port.or(other.port),
            interface: self.interface.or_else(|| other.interface.clone()),
            dscp: self.dscp.or(other.dscp),
            mark: self.mark.or(other.mark),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn interface_name(index: u32) -> Option<Arc<str>> {
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the buffer has the size that the function requires.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr().cast()) };
    if found.is_null() {
        return None;
    }
    let name = std::ffi::CStr::from_bytes_until_nul(&name).ok()?;
    Some(name.to_str().ok()?.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod accepted {
    use std::{mem::size_of, os::fd::AsRawFd};
    use tokio::net::TcpStream;

    // Not in the libc crate for all targets.
    const IP_PKTOPTIONS: libc::c_int = 9;
    const IPV6_2292PKTOPTIONS: libc::c_int = 6;

    pub(super) fn mark(stream: &TcpStream) -> Option<u32> {
        let mut mark = 0u32;
        let mut len = size_of::<u32>() as libc::socklen_t;
        // SAFETY: `mark` and `len` are valid for writes, and the socket is open.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw mut mark).cast(),
                &mut len,
            )
        };
        (result == 0 && mark != 0).then_some(mark)
    }

    /// The index of the interface and the TOS or traffic class.
    pub(super) fn packet(stream: &TcpStream) -> (Option<u32>, Option<u8>) {
        let Ok(local) = stream.local_addr() else {
            return (None, None);
        };
        let fd = stream.as_raw_fd();
        let (level, options, wanted) = if local.ip().to_canonical().is_ipv4() {
            (
                libc::IPPROTO_IP,
                IP_PKTOPTIONS,
                [libc::IP_PKTINFO, libc::IP_RECVTOS],
            )
        } else {
            (
                libc::IPPROTO_IPV6,
                IPV6_2292PKTOPTIONS,
                [libc::IPV6_RECVPKTINFO, libc::IPV6_RECVTCLASS],
            )
        };
        let set = |value: libc::c_int| {
            for option in wanted {
                // SAFETY: the value is a valid c_int, and the socket is open.
                unsafe {
                    libc::setsockopt(
                        fd,
                        level,
                        option,
                        (&raw const value).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
            }
        };
        set(1);
        let mut buffer = [0usize; 256 / size_of::<usize>()];
        let mut len = size_of::<[usize; 256 / size_of::<usize>()]>() as libc::socklen_t;
        // SAFETY: the buffer is valid for `len` bytes, and the socket is open.
        let result =
            unsafe { libc::getsockopt(fd, level, options, buffer.as_mut_ptr().cast(), &mut len) };
        set(0);
        if result != 0 {
            return (None, None);
        }
        // SAFETY: an all-zero msghdr is valid.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_control = buffer.as_mut_ptr().cast();
        message.msg_controllen = len as _;
        super::packet_info(&message)
    }
}

/// Reads the index of the interface and the TOS or traffic class of a received packet.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn packet_info(message: &libc::msghdr) -> (Option<u32>, Option<u8>) {
    let (mut index, mut tos) = (None, None);
    // SAFETY: the kernel filled the control buffer of `message` and its length.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while !header.is_null() {
            let data = libc::CMSG_DATA(header);
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                    index = u32::try_from(info.ipi_ifindex).ok().filter(|i| *i != 0);
                }
                // 2 is IPV6_2292PKTINFO, which accepted connections use.
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO | 2) => {
                    let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                    index = Some(info.ipi6_ifindex as u32).filter(|i| *i != 0);
                }
                (libc::IPPROTO_IP, libc::IP_TOS) => tos = Some(data.read()),
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                    tos = Some(data.cast::<libc::c_int>().read_unaligned() as u8);
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
    }
    (index, tos)
}

/// Adds an origin to every flow. Values that a flow already has are kept.
pub struct Tagged {
    handler: Arc<dyn Handler>,
    ingress: Ingress,
}

impl Tagged {
    pub fn wrap(handler: Arc<dyn Handler>, ingress: Ingress) -> Arc<dyn Handler> {
        Arc::new(Self { handler, ingress })
    }

    /// For one accepted connection.
    pub fn accepted(handler: &Arc<dyn Handler>, stream: &TcpStream) -> Arc<dyn Handler> {
        if handler.wants_ingress() {
            Self::wrap(handler.clone(), Ingress::of(stream))
        } else {
            handler.clone()
        }
    }

    fn tag(&self, mut flow: Flow) -> Flow {
        flow.origin.ingress = flow.origin.ingress.or(&self.ingress);
        flow
    }
}

#[async_trait::async_trait]
impl Handler for Tagged {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.handler.connect(self.tag(flow)).await
    }
    async fn open_tcp(&self, flow: Flow) -> Result<TcpSession> {
        self.handler.open_tcp(self.tag(flow)).await
    }
    async fn relay_tcp(&self, client: TcpStream, flow: Flow, reply: TcpReply<'_>) -> Result<()> {
        self.handler.relay_tcp(client, self.tag(flow), reply).await
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(&self, stream: &'a mut Stream) -> Option<splice::Direct<'a>> {
        self.handler.direct_tcp(stream)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: TcpReply<'_>,
        meter: Option<&dyn splice::Meter>,
    ) -> Result<Option<TcpStream>> {
        self.handler
            .relay_direct_tcp(client, self.tag(flow), prefix, reply, meter)
            .await
    }
    fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
        let handler = self.handler.clone().udp_endpoint(id)?;
        Some(Self::wrap(handler, self.ingress.clone()))
    }
    async fn associate(&self, flow: Flow) -> Result<Option<udp::Association>> {
        self.handler.associate(self.tag(flow)).await
    }
    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        self.handler.exchange(self.tag(flow), payload).await
    }
    async fn ping_icmp(&self, request: icmp::IcmpEchoRequest) -> Result<icmp::IcmpEchoReply> {
        self.handler.ping_icmp(request).await
    }
    fn wants_ingress(&self) -> bool {
        self.handler.wants_ingress()
    }
    fn on_network_changed(&self) {
        self.handler.on_network_changed();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use tokio::net::{TcpListener, TcpSocket};

    #[tokio::test]
    async fn reads_the_interface_and_the_dscp_of_accepted_connections() {
        for (listen, connect, level, option) in [
            ("127.0.0.1:0", "127.0.0.1", libc::IPPROTO_IP, libc::IP_TOS),
            ("[::1]:0", "::1", libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
            ("[::]:0", "127.0.0.1", libc::IPPROTO_IP, libc::IP_TOS),
        ] {
            let listener = TcpListener::bind(listen).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let target = std::net::SocketAddr::new(connect.parse().unwrap(), port);
            let socket = if target.is_ipv4() {
                TcpSocket::new_v4().unwrap()
            } else {
                TcpSocket::new_v6().unwrap()
            };
            let tos: libc::c_int = 46 << 2;
            // SAFETY: the value is a valid c_int, and the socket is open.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    (&raw const tos).cast(),
                    4,
                )
            };
            assert_eq!(result, 0);
            let (_client, server) = tokio::join!(socket.connect(target), listener.accept());
            let ingress = Ingress::of(&server.unwrap().0);
            assert_eq!(ingress.interface.as_deref(), Some("lo"), "{listen}");
            assert_eq!(ingress.dscp, Some(46), "{listen}");
            assert_eq!(ingress.mark, None);
        }
    }
}
