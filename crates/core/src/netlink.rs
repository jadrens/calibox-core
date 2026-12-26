//! Shared Linux/Android Netlink socket setup, attribute iteration, and request/response framing.

use std::{
    io,
    ops::ControlFlow,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub const NLMSG_NOOP: u16 = 0x1;
pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;

pub const NLM_F_REQUEST: u16 = 0x001;
pub const NLM_F_ACK: u16 = 0x004;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

pub struct AttrIter<'a> {
    rem: &'a [u8],
}

impl<'a> AttrIter<'a> {
    pub const fn new(rem: &'a [u8]) -> Self {
        Self { rem }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < 4 {
            return None;
        }
        let rta_len = u16::from_ne_bytes([self.rem[0], self.rem[1]]) as usize;
        let rta_type = u16::from_ne_bytes([self.rem[2], self.rem[3]]) & 0x3fff;
        if rta_len < 4 || rta_len > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let payload = &self.rem[4..rta_len];
        let step = nlmsg_align(rta_len).min(self.rem.len());
        self.rem = &self.rem[step..];
        Some((rta_type, payload))
    }
}

pub fn open_socket(protocol: libc::c_int, timeout: libc::timeval) -> io::Result<OwnedFd> {
    // SAFETY: standard AF_NETLINK raw socket creation.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is newly opened and uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: valid timeval on live socket.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    // SAFETY: sockaddr_nl is plain C data safe to zero-init.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: binding kernel-assigned nl_pid.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[inline]
pub fn transact(
    fd: &OwnedFd,
    req: &[u8],
    seq: u32,
    rx: &mut [u8],
    truncated_err: &'static str,
    mut on_msg: impl FnMut(u16, &[u8]) -> ControlFlow<()>,
) -> io::Result<()> {
    // SAFETY: sockaddr_nl targeting kernel (nl_pid = 0).
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    // SAFETY: fd is live and req/kernel are valid.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    loop {
        // SAFETY: fd is live and rx is valid writable storage.
        let n = unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > n {
                break;
            }
            let msg_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
            let msg_seq = u32::from_ne_bytes(rx[off + 8..off + 12].try_into().unwrap());
            if msg_seq == seq {
                if msg_type == NLMSG_DONE {
                    return Ok(());
                }
                if msg_type == NLMSG_ERROR {
                    if len < 20 {
                        return Err(io::Error::other(truncated_err));
                    }
                    let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                    if code == 0 {
                        return Ok(());
                    }
                    return Err(io::Error::from_raw_os_error(-code));
                }
                if msg_type != NLMSG_NOOP && on_msg(msg_type, &rx[off + 16..off + len]).is_break() {
                    return Ok(());
                }
            }
            off += nlmsg_align(len);
        }
    }
    Ok(())
}

pub fn dump(
    fd: &OwnedFd,
    seq: u32,
    nl_type: u16,
    family: u8,
    hdr_len: usize,
    rx_len: usize,
    truncated_err: &'static str,
) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let mut req = vec![0u8; 16 + hdr_len];
    let total = req.len() as u32;
    req[0..4].copy_from_slice(&total.to_ne_bytes());
    req[4..6].copy_from_slice(&nl_type.to_ne_bytes());
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    req[16] = family;

    let mut out = Vec::new();
    let mut rx = vec![0u8; rx_len];
    transact(
        fd,
        &req,
        seq,
        &mut rx,
        truncated_err,
        |msg_type, payload| {
            out.push((msg_type, payload.to_vec()));
            ControlFlow::Continue(())
        },
    )?;
    Ok(out)
}
