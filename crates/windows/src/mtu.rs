//! Path MTU of UDP sockets.

use std::os::windows::io::AsRawSocket;

use windows_sys::Win32::Networking::WinSock::{
    IP_DONTFRAGMENT, IP_MTU, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, IPV6_MTU, SOCKET, getsockopt,
    setsockopt,
};

/// What the route of a connected socket can carry, headers included.
pub fn path_mtu(socket: &impl AsRawSocket, v6: bool) -> Option<u32> {
    let (level, option) = if v6 {
        (IPPROTO_IPV6, IPV6_MTU)
    } else {
        (IPPROTO_IP, IP_MTU)
    };
    let mut mtu = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: the socket is open, and `mtu` has room for `len` bytes.
    let failed = unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            (&raw mut mtu).cast(),
            &mut len,
        )
    };
    (failed == 0 && mtu != 0).then_some(mtu)
}

/// Have the system refuse packets that are too large, instead of splitting them.
pub fn never_fragment(socket: &impl AsRawSocket, v6: bool) {
    let on = 1u32;
    let set = |level, option| {
        // SAFETY: the socket is open, and `on` is as long as stated.
        unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                (&raw const on).cast(),
                size_of::<u32>() as i32,
            )
        }
    };
    set(IPPROTO_IP, IP_DONTFRAGMENT);
    if v6 {
        set(IPPROTO_IPV6, IPV6_DONTFRAG);
    }
}
