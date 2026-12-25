//! Since Windows 10 2004 the system can cut one large buffer into datagrams (USO) and join
//! received datagrams of equal size into one buffer (URO).

use std::io;
use std::mem::{offset_of, size_of, size_of_val};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::io::AsRawSocket;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use socket2::SockAddr;
use tokio::net::UdpSocket;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, CMSGHDR, IPPROTO_UDP, LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER,
    SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_STORAGE, UDP_COALESCED_INFO, UDP_RECV_MAX_COALESCED_SIZE,
    UDP_SEND_MSG_SIZE, WSABUF, WSAID_WSARECVMSG, WSAIoctl, WSAMSG, WSASendMsg, setsockopt,
};

/// The largest payload of one send, however many datagrams it becomes.
const MAX_SEND: usize = 65_507;
/// No datagram on a link with a common MTU is longer.
const MAX_ETHERNET_PAYLOAD: usize = 1472;

static SEGMENTATION: AtomicBool = AtomicBool::new(true);
static COALESCING: AtomicBool = AtomicBool::new(false);

/// Applies to sockets that are opened from now on.
pub(super) fn configure(segmentation: bool, coalescing: bool) {
    SEGMENTATION.store(segmentation, Ordering::Relaxed);
    COALESCING.store(coalescing, Ordering::Relaxed);
}

fn set_udp_option(socket: &impl AsRawSocket, option: i32, value: u32) -> io::Result<()> {
    // SAFETY: the socket is open and `value` holds the four bytes that both options take.
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_UDP,
            option,
            std::ptr::from_ref(&value).cast(),
            size_of_val(&value) as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether this Windows knows USO.
fn segmentation_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|probe| set_udp_option(&probe, UDP_SEND_MSG_SIZE as i32, 1200))
            .is_ok()
    })
}

/// A control message with a number.
#[repr(C)]
struct Control {
    header: CMSGHDR,
    value: u32,
}

pub(super) struct Sender {
    supported: bool,
}

impl Sender {
    pub(super) fn new() -> Self {
        Self {
            supported: SEGMENTATION.load(Ordering::Relaxed) && segmentation_available(),
        }
    }

    pub(super) fn supported(&self) -> bool {
        self.supported
    }

    pub(super) fn send(
        &self,
        socket: &UdpSocket,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        if !self.supported {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let size = usize::from(segment);
        let data = &data[..data.len().min(MAX_SEND / size * size)];
        let mut control = Control {
            header: CMSGHDR {
                cmsg_len: offset_of!(Control, value) + size_of::<u32>(),
                cmsg_level: IPPROTO_UDP,
                cmsg_type: UDP_SEND_MSG_SIZE as i32,
            },
            value: u32::from(segment),
        };
        let dst = SockAddr::from(dst);
        let mut buffer = WSABUF {
            len: data.len() as u32,
            buf: data.as_ptr().cast_mut(),
        };
        let message = WSAMSG {
            name: dst.as_ptr().cast_mut().cast(),
            namelen: dst.len(),
            lpBuffers: &mut buffer,
            dwBufferCount: 1,
            Control: WSABUF {
                len: size_of::<Control>() as u32,
                buf: std::ptr::from_mut(&mut control).cast(),
            },
            dwFlags: 0,
        };
        socket.try_io(tokio::io::Interest::WRITABLE, || {
            let mut sent = 0;
            // SAFETY: `message` only points to locals that outlive this synchronous call.
            let rc = unsafe {
                WSASendMsg(
                    socket.as_raw_socket() as usize,
                    &message,
                    0,
                    &mut sent,
                    null_mut(),
                    None,
                )
            };
            if rc == 0 {
                Ok(data.len().div_ceil(size))
            } else {
                Err(io::Error::last_os_error())
            }
        })
    }
}

/// `WSARecvMsg` is not exported, the system has to be asked for it.
fn recv_msg(socket: &UdpSocket) -> LPFN_WSARECVMSG {
    let mut function: LPFN_WSARECVMSG = None;
    let mut len = 0;
    // SAFETY: the buffers have the sizes that this request asks for. On an error `function` is
    // left alone.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            std::ptr::from_ref(&WSAID_WSARECVMSG).cast(),
            size_of_val(&WSAID_WSARECVMSG) as u32,
            std::ptr::from_mut(&mut function).cast(),
            size_of_val(&function) as u32,
            &mut len,
            null_mut(),
            None,
        );
    }
    function
}

pub(super) struct Receiver {
    data: Vec<u8>,
    slab: BytesMut,
    recv_msg: LPFN_WSARECVMSG,
    coalescing: bool,
}

impl Receiver {
    pub(super) fn new(socket: &UdpSocket) -> Self {
        Self {
            data: vec![0; 65_535],
            slab: BytesMut::with_capacity(65_536),
            recv_msg: recv_msg(socket),
            coalescing: COALESCING.load(Ordering::Relaxed)
                && set_udp_option(socket, UDP_RECV_MAX_COALESCED_SIZE as i32, 65_535).is_ok(),
        }
    }

    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        take: impl Fn(&[u8], SocketAddr, &mut BytesMut) -> Option<Bytes>,
    ) -> io::Result<Vec<(Bytes, SocketAddr)>> {
        let recv_msg = self.recv_msg.ok_or(io::ErrorKind::Unsupported)?;
        // SAFETY: all-zero is a valid address.
        let mut name: SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
        // `u64` for the alignment of `CMSGHDR`.
        let mut control = [0u64; 8];
        let mut buffer = WSABUF {
            len: self.data.len() as u32,
            buf: self.data.as_mut_ptr(),
        };
        let mut message = WSAMSG {
            name: std::ptr::from_mut(&mut name).cast(),
            namelen: size_of_val(&name) as i32,
            lpBuffers: &mut buffer,
            dwBufferCount: 1,
            Control: WSABUF {
                len: size_of_val(&control) as u32,
                buf: control.as_mut_ptr().cast(),
            },
            dwFlags: 0,
        };
        let mut len = 0;
        // SAFETY: `message` only points to buffers that outlive this synchronous call.
        let rc = unsafe {
            recv_msg(
                socket.as_raw_socket() as usize,
                &mut message,
                &mut len,
                null_mut(),
                None,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let Some(from) = address(&name) else {
            return Ok(Vec::new());
        };
        let data = &self.data[..len as usize];
        let control_len = (message.Control.len as usize).min(size_of_val(&control));
        // SAFETY: `control_len` is within the initialized array.
        let control =
            unsafe { std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), control_len) };
        let size = coalesced_size(control);
        if size.is_none() && data.len() > MAX_ETHERNET_PAYLOAD && self.coalescing {
            // Some systems join datagrams without telling their size, and then every such batch
            // would be lost: https://github.com/quinn-rs/quinn/issues/2041
            tracing::debug!(len, "received an oversized datagram, URO turned off");
            let _ = set_udp_option(socket, UDP_RECV_MAX_COALESCED_SIZE as i32, 0);
            self.coalescing = false;
        }
        let slab = &mut self.slab;
        let packets = data.chunks(size.unwrap_or(data.len()).max(1));
        Ok(packets
            .filter_map(|packet| {
                super::reserve(slab, packet.len());
                Some((take(packet, from, slab)?, from))
            })
            .collect())
    }
}

fn address(name: &SOCKADDR_STORAGE) -> Option<SocketAddr> {
    // SAFETY: the storage is large and aligned enough for both, and any bytes are valid.
    unsafe {
        match name.ss_family {
            AF_INET => {
                let v4 = &*std::ptr::from_ref(name).cast::<SOCKADDR_IN>();
                let ip = Ipv4Addr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes());
                Some(SocketAddrV4::new(ip, u16::from_be(v4.sin_port)).into())
            }
            AF_INET6 => {
                let v6 = &*std::ptr::from_ref(name).cast::<SOCKADDR_IN6>();
                let ip = Ipv6Addr::from(v6.sin6_addr.u.Byte);
                let port = u16::from_be(v6.sin6_port);
                let scope = v6.Anonymous.sin6_scope_id;
                Some(SocketAddrV6::new(ip, port, v6.sin6_flowinfo, scope).into())
            }
            _ => None,
        }
    }
}

/// The size of the datagrams that were joined, if the system did so.
fn coalesced_size(mut control: &[u8]) -> Option<usize> {
    const VALUE: usize = offset_of!(Control, value);
    while let Some(header) = control.get(..size_of::<CMSGHDR>()) {
        // SAFETY: the slice has the size of the header, and any bytes are valid.
        let header = unsafe { header.as_ptr().cast::<CMSGHDR>().read_unaligned() };
        if header.cmsg_level == IPPROTO_UDP && header.cmsg_type == UDP_COALESCED_INFO as i32 {
            let value = control.get(VALUE..VALUE + size_of::<u32>())?;
            let size = u32::from_ne_bytes(value.try_into().ok()?) as usize;
            return (size > 0).then_some(size);
        }
        let next = header.cmsg_len.next_multiple_of(align_of::<CMSGHDR>());
        control = control.get(next.max(1)..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::UdpBatch;
    use std::time::Duration;

    fn message(level: i32, kind: i32, value: u32) -> Vec<u8> {
        let mut bytes = vec![0; size_of::<Control>()];
        let len = offset_of!(Control, value) + 4;
        bytes[..size_of::<usize>()].copy_from_slice(&len.to_ne_bytes());
        let at = offset_of!(CMSGHDR, cmsg_level);
        bytes[at..at + 4].copy_from_slice(&level.to_ne_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_ne_bytes());
        bytes[len - 4..len].copy_from_slice(&value.to_ne_bytes());
        bytes
    }

    #[test]
    fn coalesced_size_is_found_behind_other_messages() {
        let info = message(IPPROTO_UDP, UDP_COALESCED_INFO as i32, 1200);
        let other = message(0, 19, 7);
        assert_eq!(coalesced_size(&info), Some(1200));
        assert_eq!(
            coalesced_size(&[other.clone(), info.clone()].concat()),
            Some(1200)
        );
        assert_eq!(coalesced_size(&other), None);
        assert_eq!(coalesced_size(&[]), None);
        assert_eq!(coalesced_size(&info[..info.len() - 6]), None);
        assert_eq!(coalesced_size(&[0; 64]), None);
    }

    /// Whatever the system joins on the way, every datagram arrives as it was sent, with the
    /// address of its sender.
    #[tokio::test]
    async fn batches_arrive_as_the_datagrams_that_were_sent() {
        crate::net::configure_udp_batch(true, true);
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        let batch = UdpBatch::new();
        let senders = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let copy = |datagram: &[u8], _: SocketAddr, slab: &mut BytesMut| {
            slab.extend_from_slice(datagram);
            Some(slab.split().freeze())
        };
        let mut expected = Vec::new();
        for round in 0..8u8 {
            for (index, tx) in senders.iter().enumerate() {
                let data: Vec<u8> = (0..5 * 1200 + 77).map(|i| (i / 7) as u8 ^ round).collect();
                tx.writable().await.unwrap();
                if batch.supports_segments() {
                    assert_eq!(batch.try_send(tx, to, &data, 1200).unwrap(), 6);
                } else {
                    for datagram in data.chunks(1200) {
                        tx.send_to(datagram, to).await.unwrap();
                    }
                }
                expected.extend(data.chunks(1200).map(|d| (index, d.to_vec())));
            }
        }
        let addresses = senders.each_ref().map(|s| s.local_addr().unwrap());
        for (index, datagram) in expected {
            let received = tokio::time::timeout(Duration::from_secs(5), batch.recv(&rx, copy));
            let (packet, from) = received.await.unwrap().unwrap();
            assert_eq!(packet, datagram);
            assert_eq!(from, addresses[index]);
        }
    }

    #[tokio::test]
    async fn a_batch_beyond_the_largest_send_is_cut_at_a_whole_datagram() {
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let batch = UdpBatch::new();
        if batch.supports_segments() {
            tx.writable().await.unwrap();
            let to = rx.local_addr().unwrap();
            assert_eq!(batch.try_send(&tx, to, &vec![1; 90_000], 9000).unwrap(), 7);
        }
    }
}
