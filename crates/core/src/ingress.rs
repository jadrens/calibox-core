//! Where a connection came from, apart from its source address.
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::splice;
use crate::{
    Deliver, Flow, Handler, PacketCount, PacketFlow, Path, Stream, TcpReply, TcpSession, icmp, udp,
};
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
    /// What the client wrote in `X-Calibox-Mark`. Only says what it wants, not who it is.
    pub label: Option<Arc<str>>,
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
            label: None,
        }
    }

    #[cfg(windows)]
    pub fn of(stream: &TcpStream) -> Self {
        let interface = stream
            .local_addr()
            .ok()
            .and_then(|local| windows_ingress::interface_for_local_ip(local.ip()));
        Self {
            interface,
            ..Self::default()
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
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
            label: self.label.or_else(|| other.label.clone()),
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
    async fn relay_tcp_with_prefix(
        &self,
        client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: TcpReply<'_>,
    ) -> Result<()> {
        self.handler
            .relay_tcp_with_prefix(client, self.tag(flow), prefix, reply)
            .await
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp_observed(
        &self,
        client: TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: TcpReply<'_>,
        meter: Option<&dyn splice::Meter>,
        on_dial: &(dyn Fn(bool) + Sync),
    ) -> Result<Option<TcpStream>> {
        self.handler
            .relay_direct_tcp_observed(client, self.tag(flow), prefix, reply, meter, on_dial)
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
    async fn path(&self, flow: &Flow, network: &'static str) -> Path {
        self.handler.path(&self.tag(flow.clone()), network).await
    }
    async fn count_packets(
        &self,
        flow: Flow,
        network: &'static str,
    ) -> Result<Option<Box<dyn PacketCount>>> {
        self.handler.count_packets(self.tag(flow), network).await
    }
    async fn open_packets(
        &self,
        flow: Flow,
        deliver: Deliver,
    ) -> Result<Option<Box<dyn PacketFlow>>> {
        self.handler.open_packets(self.tag(flow), deliver).await
    }
    async fn ping_icmp(
        &self,
        flow: Flow,
        echo: icmp::IcmpEchoRequest,
    ) -> Result<icmp::IcmpEchoReply> {
        self.handler.ping_icmp(self.tag(flow), echo).await
    }
    fn has_tunnels(&self) -> bool {
        self.handler.has_tunnels()
    }
    fn wants_ingress(&self) -> bool {
        self.handler.wants_ingress()
    }
    fn on_network_changed(&self) {
        invalidate_ingress_cache();
        self.handler.on_network_changed();
    }
}

/// Invalidates any cached local-address-to-interface mapping (Windows `IN-INTERFACE`).
pub fn invalidate_ingress_cache() {
    #[cfg(windows)]
    windows_ingress::invalidate();
}

#[cfg(any(windows, test))]
#[derive(Clone, Debug, Default)]
struct LocalInterfaceMap {
    by_ip: std::collections::HashMap<std::net::IpAddr, (Arc<str>, u8)>,
    loopback_alias: Option<(Arc<str>, bool)>,
}

#[cfg(any(windows, test))]
impl LocalInterfaceMap {
    fn insert_adapter(
        &mut self,
        alias: &str,
        is_up: bool,
        is_loopback: bool,
        ips: impl IntoIterator<Item = (std::net::IpAddr, bool)>,
    ) {
        if alias.is_empty() {
            return;
        }
        let alias: Arc<str> = Arc::from(alias);
        if is_loopback
            && self
                .loopback_alias
                .as_ref()
                .is_none_or(|(_, prev_up)| is_up && !*prev_up)
        {
            self.loopback_alias = Some((alias.clone(), is_up));
        }
        for (ip, preferred) in ips {
            let ip = ip.to_canonical();
            if ip.is_unspecified() {
                continue;
            }
            let rank = (u8::from(is_up) << 1) | u8::from(preferred);
            match self.by_ip.entry(ip) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert((alias.clone(), rank));
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if rank > slot.get().1 {
                        slot.insert((alias.clone(), rank));
                    }
                }
            }
        }
    }

    fn lookup(&self, ip: std::net::IpAddr) -> Option<Arc<str>> {
        let ip = ip.to_canonical();
        if let Some((alias, _)) = self.by_ip.get(&ip) {
            return Some(alias.clone());
        }
        if ip.is_loopback() {
            return self.loopback_alias.as_ref().map(|(alias, _)| alias.clone());
        }
        None
    }
}

#[cfg(windows)]
mod windows_ingress {
    use super::LocalInterfaceMap;
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::{
            Arc, RwLock,
            atomic::{AtomicU64, Ordering},
        },
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
                GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
                IP_ADAPTER_UNICAST_ADDRESS_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStatePreferred, SOCKADDR_IN,
            SOCKADDR_IN6,
        },
    };

    struct CachedInterfaces {
        key: (u64, u64),
        map: LocalInterfaceMap,
    }

    static MANUAL_EPOCH: AtomicU64 = AtomicU64::new(1);
    static CACHE: RwLock<Option<CachedInterfaces>> = RwLock::new(None);

    pub(super) fn invalidate() {
        MANUAL_EPOCH.fetch_add(1, Ordering::AcqRel);
    }

    fn current_key() -> (u64, u64) {
        (
            crate::net::address_generation(),
            MANUAL_EPOCH.load(Ordering::Acquire),
        )
    }

    #[cfg(test)]
    pub(super) fn cached_key() -> Option<(u64, u64)> {
        CACHE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.key)
    }

    #[cfg(test)]
    pub(super) fn clear_for_test() {
        *CACHE.write().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        // SAFETY: Windows guarantees NUL-terminated UTF-16 strings in IP_ADAPTER_ADDRESSES_LH.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    fn snapshot_interfaces() -> LocalInterfaceMap {
        let mut map = LocalInterfaceMap::default();
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut aligned = vec![0u64; (size as usize).div_ceil(8)];
            let ptr = aligned.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: `aligned` is 8-byte aligned and holds at least `size` writable bytes.
            let status = unsafe {
                GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), ptr, &mut size)
            };
            if status == NO_ERROR {
                let mut cur = ptr as *const IP_ADAPTER_ADDRESSES_LH;
                while !cur.is_null() {
                    // SAFETY: `cur` points into `aligned`.
                    let adapter = unsafe { &*cur };
                    let alias = wide_ptr_to_string(adapter.FriendlyName);
                    let is_up = adapter.OperStatus == IfOperStatusUp;
                    let is_loopback = adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
                    let mut ips = Vec::new();
                    let mut ua: *const IP_ADAPTER_UNICAST_ADDRESS_LH = adapter.FirstUnicastAddress;
                    while !ua.is_null() {
                        // SAFETY: valid node in FirstUnicastAddress list.
                        let node = unsafe { &*ua };
                        let usable = node.DadState == IpDadStatePreferred
                            || node.DadState == IpDadStateDeprecated;
                        let preferred = node.DadState == IpDadStatePreferred;
                        let sa = node.Address.lpSockaddr;
                        if usable && !sa.is_null() {
                            // SAFETY: `sa` points to a live SOCKADDR.
                            let ip = match unsafe { (*sa).sa_family } {
                                AF_INET => {
                                    let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                                        sin.sin_addr.S_un.S_addr
                                    }))))
                                }
                                AF_INET6 => {
                                    let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                                    Some(
                                        IpAddr::V6(Ipv6Addr::from(unsafe {
                                            sin6.sin6_addr.u.Byte
                                        }))
                                        .to_canonical(),
                                    )
                                }
                                _ => None,
                            };
                            if let Some(ip) = ip {
                                ips.push((ip, preferred));
                            }
                        }
                        ua = node.Next;
                    }
                    map.insert_adapter(&alias, is_up, is_loopback, ips);
                    cur = adapter.Next as *const _;
                }
                return map;
            }
            if status != ERROR_BUFFER_OVERFLOW {
                break;
            }
        }
        map
    }

    pub(super) fn interface_for_local_ip(ip: IpAddr) -> Option<Arc<str>> {
        let key = current_key();
        if let Some(cached) = CACHE.read().unwrap_or_else(|e| e.into_inner()).as_ref()
            && cached.key == key
        {
            return cached.map.lookup(ip);
        }
        let mut guard = CACHE.write().unwrap_or_else(|e| e.into_inner());
        let key = current_key();
        if let Some(cached) = guard.as_ref()
            && cached.key == key
        {
            return cached.map.lookup(ip);
        }
        let map = snapshot_interfaces();
        let found = map.lookup(ip);
        *guard = Some(CachedInterfaces { key, map });
        found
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

#[cfg(test)]
mod map_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn local_interface_map_resolves_canonical_ips_loopback_and_prefers_up_adapter() {
        let mut map = LocalInterfaceMap::default();
        map.insert_adapter(
            "DownNic",
            false,
            false,
            [(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), true)],
        );
        map.insert_adapter(
            "以太网",
            true,
            false,
            [
                (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), true),
                ("2001:db8::10".parse::<IpAddr>().unwrap(), true),
            ],
        );
        map.insert_adapter(
            "Loopback Pseudo-Interface 1",
            true,
            true,
            [
                (IpAddr::V4(Ipv4Addr::LOCALHOST), true),
                (IpAddr::V6(Ipv6Addr::LOCALHOST), true),
            ],
        );

        assert_eq!(
            map.lookup("192.168.1.10".parse().unwrap()).as_deref(),
            Some("以太网")
        );
        // IPv4-mapped IPv6 local_addr from a dual-stack `[::]` listener resolves to the IPv4 NIC.
        assert_eq!(
            map.lookup("::ffff:192.168.1.10".parse().unwrap())
                .as_deref(),
            Some("以太网")
        );
        assert_eq!(
            map.lookup("2001:db8::10".parse().unwrap()).as_deref(),
            Some("以太网")
        );
        // Loopback fallback covers the whole 127.0.0.0/8 block.
        assert_eq!(
            map.lookup("127.0.0.2".parse().unwrap()).as_deref(),
            Some("Loopback Pseudo-Interface 1")
        );
        assert_eq!(map.lookup("198.51.100.9".parse().unwrap()), None);
        assert_eq!(map.lookup(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), None);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_reads_accepted_interface_lazily_and_invalidates_on_network_change() {
        use crate::{Origin, Target};
        use std::sync::Mutex;
        use tokio::net::{TcpListener, TcpStream};
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::{ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias},
            Ndis::NET_LUID_LH,
        };

        struct ProbeHandler {
            want: bool,
            seen: Mutex<Option<Option<Arc<str>>>>,
        }

        #[async_trait::async_trait]
        impl Handler for ProbeHandler {
            async fn connect(&self, flow: Flow) -> Result<Stream> {
                *self.seen.lock().unwrap() = Some(flow.origin.ingress.interface.clone());
                anyhow::bail!("probe done")
            }
            fn wants_ingress(&self) -> bool {
                self.want
            }
        }

        let mut luid = NET_LUID_LH { Value: 0 };
        let mut alias_buf = [0u16; 257];
        assert_eq!(unsafe { ConvertInterfaceIndexToLuid(1, &mut luid) }, 0);
        assert_eq!(
            unsafe { ConvertInterfaceLuidToAlias(&luid, alias_buf.as_mut_ptr(), alias_buf.len()) },
            0
        );
        let len = alias_buf.iter().position(|&c| c == 0).unwrap_or(0);
        let loop_alias = String::from_utf16_lossy(&alias_buf[..len]);
        assert!(!loop_alias.is_empty());

        // 1. `wants_ingress() == false`: cache is not populated and interface is not looked up.
        windows_ingress::clear_for_test();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let server_sock = accepted.unwrap().0;
        let lazy_handler: Arc<dyn Handler> = Arc::new(ProbeHandler {
            want: false,
            seen: Mutex::new(None),
        });
        let wrapped_lazy = Tagged::accepted(&lazy_handler, &server_sock);
        assert_eq!(windows_ingress::cached_key(), None);
        let _ = wrapped_lazy
            .connect(Flow::new(
                Target::new("example.com", 80),
                Origin::new("in", addr),
            ))
            .await;

        // 2. `wants_ingress() == true`: populates cache and tags IPv4, IPv6, and dual-stack sockets.
        let eager_probe = Arc::new(ProbeHandler {
            want: true,
            seen: Mutex::new(None),
        });
        let eager_handler: Arc<dyn Handler> = eager_probe.clone();
        let wrapped_eager = Tagged::accepted(&eager_handler, &server_sock);
        let key1 = windows_ingress::cached_key().expect("cache populated");
        let _ = wrapped_eager
            .connect(Flow::new(
                Target::new("example.com", 80),
                Origin::new("in", addr),
            ))
            .await;
        assert_eq!(
            eager_probe
                .seen
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|o| o.as_deref()),
            Some(loop_alias.as_str())
        );

        let v6_listener = TcpListener::bind("[::1]:0").await.unwrap();
        let v6_addr = v6_listener.local_addr().unwrap();
        let (_c6, s6) = tokio::join!(TcpStream::connect(v6_addr), v6_listener.accept());
        assert_eq!(
            Ingress::of(&s6.unwrap().0).interface.as_deref(),
            Some(loop_alias.as_str())
        );

        // Dual-stack `[::]:0` listener accepting an IPv4 connection (`::ffff:127.0.0.1`).
        let dual_sock =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        dual_sock.set_only_v6(false).unwrap();
        dual_sock.set_nonblocking(true).unwrap();
        dual_sock
            .bind(&"[::]:0".parse::<std::net::SocketAddr>().unwrap().into())
            .unwrap();
        dual_sock.listen(16).unwrap();
        let dual_listener = TcpListener::from_std(dual_sock.into()).unwrap();
        let dual_port = dual_listener.local_addr().unwrap().port();
        let (_cd, sd) = tokio::join!(
            TcpStream::connect(("127.0.0.1", dual_port)),
            dual_listener.accept()
        );
        assert_eq!(
            Ingress::of(&sd.unwrap().0).interface.as_deref(),
            Some(loop_alias.as_str())
        );

        // 3. Cache invalidates on `on_network_changed` and `notify_network_changed`.
        wrapped_eager.on_network_changed();
        let _ = Ingress::of(&server_sock);
        let key2 = windows_ingress::cached_key().expect("cache repopulated");
        assert_ne!(key1, key2);

        crate::net::notify_network_changed();
        let _ = Ingress::of(&server_sock);
        let key3 = windows_ingress::cached_key().expect("cache repopulated after net change");
        assert_ne!(key2, key3);
    }
}
