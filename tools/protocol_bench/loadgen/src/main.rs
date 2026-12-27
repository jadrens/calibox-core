use std::{
    env,
    ffi::c_void,
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    process,
    time::{Duration, Instant},
};

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOCK_NONBLOCK: i32 = 0o4000;
const SOCK_CLOEXEC: i32 = 0o2000000;
const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_ERROR: i32 = 4;
const SO_LINGER: i32 = 13;
const IPPROTO_TCP: i32 = 6;
const TCP_NODELAY: i32 = 1;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_MOD: i32 = 3;
const EPOLL_CLOEXEC: i32 = 0o2000000;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const SC_CLK_TCK: i32 = 2;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const EINPROGRESS: i32 = 115;

const BUF_LEN: usize = 262_144;
static ZERO_BUF: [u8; BUF_LEN] = [0u8; BUF_LEN];

#[cfg_attr(target_arch = "x86_64", repr(C, packed))]
#[cfg_attr(not(target_arch = "x86_64"), repr(C))]
#[derive(Clone, Copy, Default)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
struct Linger {
    l_onoff: i32,
    l_linger: i32,
}

#[repr(C)]
#[derive(Default)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
    fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn listen(sockfd: i32, backlog: i32) -> i32;
    fn accept4(sockfd: i32, addr: *mut SockAddrIn, addrlen: *mut u32, flags: i32) -> i32;
    fn connect(sockfd: i32, addr: *const SockAddrIn, addrlen: u32) -> i32;
    fn getsockname(sockfd: i32, addr: *mut SockAddrIn, addrlen: *mut u32) -> i32;
    fn setsockopt(sockfd: i32, level: i32, optname: i32, optval: *const c_void, optlen: u32)
    -> i32;
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> i32;
    fn recv(sockfd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    fn send(sockfd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    fn sysconf(name: i32) -> i64;
}

fn to_sockaddr(addr: SocketAddrV4) -> SockAddrIn {
    SockAddrIn {
        sin_family: AF_INET as u16,
        sin_port: addr.port().to_be(),
        sin_addr: u32::from_ne_bytes(addr.ip().octets()),
        sin_zero: [0; 8],
    }
}

fn set_nodelay(fd: RawFd) {
    let one: i32 = 1;
    unsafe {
        let _ = setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_NODELAY,
            (&raw const one).cast(),
            size_of::<i32>() as u32,
        );
    }
}

fn set_abort_close(fd: RawFd) {
    let linger = Linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_LINGER,
            (&raw const linger).cast(),
            size_of::<Linger>() as u32,
        );
    }
}

fn sock_error(fd: RawFd) -> i32 {
    let mut err: i32 = 0;
    let mut len = size_of::<i32>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_ERROR,
            (&raw mut err).cast(),
            &raw mut len,
        )
    };
    if rc < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(1)
    } else {
        err
    }
}

struct Epoll(OwnedFd);

impl Epoll {
    fn new() -> io::Result<Self> {
        let fd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn add(&self, fd: RawFd, events: u32, data: u64) -> io::Result<()> {
        let mut ev = EpollEvent { events, data };
        if unsafe { epoll_ctl(self.0.as_raw_fd(), EPOLL_CTL_ADD, fd, &raw mut ev) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn modify(&self, fd: RawFd, events: u32, data: u64) -> io::Result<()> {
        let mut ev = EpollEvent { events, data };
        if unsafe { epoll_ctl(self.0.as_raw_fd(), EPOLL_CTL_MOD, fd, &raw mut ev) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn wait(&self, events: &mut [EpollEvent], timeout_ms: i32) -> io::Result<usize> {
        loop {
            let n = unsafe {
                epoll_wait(
                    self.0.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    timeout_ms,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(EINTR) {
                return Err(err);
            }
        }
    }
}

fn bind_nonblocking(ip: Ipv4Addr) -> io::Result<(OwnedFd, u16)> {
    let fd = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: i32 = 1;
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&raw const one).cast(),
            size_of::<i32>() as u32,
        );
    }
    let sin = to_sockaddr(SocketAddrV4::new(ip, 0));
    if unsafe { bind(fd, &raw const sin, size_of::<SockAddrIn>() as u32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { listen(fd, 4096) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut bound = SockAddrIn::default();
    let mut len = size_of::<SockAddrIn>() as u32;
    if unsafe { getsockname(fd, &raw mut bound, &raw mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((owned, u16::from_be(bound.sin_port)))
}

fn try_send(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        let n = unsafe {
            send(
                fd,
                buf.as_ptr().cast(),
                buf.len(),
                MSG_DONTWAIT | MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(EINTR) => continue,
            Some(EAGAIN) => return Err(io::Error::from(io::ErrorKind::WouldBlock)),
            _ => return Err(err),
        }
    }
}

fn try_recv(fd: RawFd, buf: &mut [u8], extra_flags: i32) -> io::Result<usize> {
    loop {
        let n = unsafe {
            recv(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                MSG_DONTWAIT | extra_flags,
            )
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(EINTR) => continue,
            Some(EAGAIN) => return Err(io::Error::from(io::ErrorKind::WouldBlock)),
            _ => return Err(err),
        }
    }
}

enum OriginState {
    Down,
    Up {
        started: Option<Instant>,
        last_report: Instant,
        total: u64,
        out: [u8; 16],
        out_pos: usize,
        out_len: usize,
        want_out: bool,
        eof: bool,
        final_queued: bool,
    },
    Rr {
        buf: Box<[u8; 16_384]>,
        pos: usize,
        len: usize,
        want_out: bool,
    },
    Crr {
        reply: Option<u8>,
    },
}

struct OriginConn {
    fd: OwnedFd,
    state: OriginState,
}

fn queue_up_report(out: &mut [u8; 16], out_pos: &mut usize, out_len: &mut usize, ns: u64, b: u64) {
    out[..8].copy_from_slice(&ns.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    *out_pos = 0;
    *out_len = 16;
}

fn run_origin(watch_stdin: bool) -> io::Result<()> {
    let ep = Epoll::new()?;
    let (down_l, down_port) = bind_nonblocking(Ipv4Addr::LOCALHOST)?;
    let (up_l, up_port) = bind_nonblocking(Ipv4Addr::LOCALHOST)?;
    let (rr_l, rr_port) = bind_nonblocking(Ipv4Addr::LOCALHOST)?;
    let (crr_l, crr_port) = bind_nonblocking(Ipv4Addr::LOCALHOST)?;

    const TOK_STDIN: u64 = 0;
    const TOK_DOWN: u64 = 1;
    const TOK_UP: u64 = 2;
    const TOK_RR: u64 = 3;
    const TOK_CRR: u64 = 4;
    const TOK_BASE: u64 = 16;

    if watch_stdin {
        let _ = ep.add(0, EPOLLIN | EPOLLHUP, TOK_STDIN);
    }
    ep.add(down_l.as_raw_fd(), EPOLLIN, TOK_DOWN)?;
    ep.add(up_l.as_raw_fd(), EPOLLIN, TOK_UP)?;
    ep.add(rr_l.as_raw_fd(), EPOLLIN, TOK_RR)?;
    ep.add(crr_l.as_raw_fd(), EPOLLIN, TOK_CRR)?;

    println!(
        "{{\"down\":{down_port},\"up\":{up_port},\"rr\":{rr_port},\"crr\":{crr_port},\"pid\":{}}}",
        process::id()
    );
    io::stdout().flush()?;

    let mut conns: Vec<Option<OriginConn>> = Vec::with_capacity(256);
    let mut free: Vec<usize> = Vec::with_capacity(256);
    let mut events = vec![EpollEvent::default(); 128];
    let mut scratch = vec![0u8; BUF_LEN];

    loop {
        let n = ep.wait(&mut events, -1)?;
        for ev in &events[..n] {
            let mask = ev.events;
            let tok = ev.data;
            if tok == TOK_STDIN {
                let mut tmp = [0u8; 64];
                if (mask & (EPOLLHUP | EPOLLERR)) != 0
                    || matches!(try_recv(0, &mut tmp, 0), Ok(0))
                    || matches!(io::stdin().read(&mut tmp), Ok(0))
                {
                    return Ok(());
                }
                continue;
            }
            if (TOK_DOWN..=TOK_CRR).contains(&tok) {
                let lfd = match tok {
                    TOK_DOWN => down_l.as_raw_fd(),
                    TOK_UP => up_l.as_raw_fd(),
                    TOK_RR => rr_l.as_raw_fd(),
                    _ => crr_l.as_raw_fd(),
                };
                loop {
                    let cfd = unsafe {
                        accept4(
                            lfd,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            SOCK_NONBLOCK | SOCK_CLOEXEC,
                        )
                    };
                    if cfd < 0 {
                        break;
                    }
                    set_nodelay(cfd);
                    let owned = unsafe { OwnedFd::from_raw_fd(cfd) };
                    let idx = if let Some(i) = free.pop() {
                        i
                    } else {
                        conns.push(None);
                        conns.len() - 1
                    };
                    let ctok = TOK_BASE + idx as u64;
                    let (interest, state) = match tok {
                        TOK_DOWN => (EPOLLOUT | EPOLLRDHUP, OriginState::Down),
                        TOK_UP => (
                            EPOLLIN,
                            OriginState::Up {
                                started: None,
                                last_report: Instant::now(),
                                total: 0,
                                out: [0; 16],
                                out_pos: 0,
                                out_len: 0,
                                want_out: false,
                                eof: false,
                                final_queued: false,
                            },
                        ),
                        TOK_RR => (
                            EPOLLIN,
                            OriginState::Rr {
                                buf: Box::new([0u8; 16_384]),
                                pos: 0,
                                len: 0,
                                want_out: false,
                            },
                        ),
                        _ => (EPOLLIN, OriginState::Crr { reply: None }),
                    };
                    if ep.add(owned.as_raw_fd(), interest, ctok).is_ok() {
                        conns[idx] = Some(OriginConn { fd: owned, state });
                    }
                }
                continue;
            }

            let idx = (tok - TOK_BASE) as usize;
            let Some(conn) = conns.get_mut(idx).and_then(Option::as_mut) else {
                continue;
            };
            let fd = conn.fd.as_raw_fd();
            let mut drop_conn = false;
            let mut abort_on_drop = false;

            match &mut conn.state {
                OriginState::Down => {
                    if (mask & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0 {
                        drop_conn = true;
                        abort_on_drop = true;
                    } else if (mask & EPOLLOUT) != 0 {
                        for _ in 0..16 {
                            match try_send(fd, &ZERO_BUF) {
                                Ok(0) => {
                                    drop_conn = true;
                                    break;
                                }
                                Ok(_) => {}
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    drop_conn = true;
                                    abort_on_drop = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                OriginState::Up {
                    started,
                    last_report,
                    total,
                    out,
                    out_pos,
                    out_len,
                    want_out,
                    eof,
                    final_queued,
                } => {
                    if (mask & EPOLLERR) != 0 {
                        drop_conn = true;
                    } else {
                        if (mask & EPOLLIN) != 0 && !*eof {
                            for _ in 0..16 {
                                match try_recv(fd, &mut scratch, MSG_TRUNC) {
                                    Ok(0) => {
                                        *eof = true;
                                        break;
                                    }
                                    Ok(got) => {
                                        *total += got as u64;
                                        let now = Instant::now();
                                        if started.is_none() {
                                            *started = Some(now);
                                            *last_report = now;
                                            queue_up_report(out, out_pos, out_len, 0, *total);
                                        } else if *out_len == 0
                                            && now.duration_since(*last_report)
                                                >= Duration::from_millis(10)
                                        {
                                            *last_report = now;
                                            let ns = now.duration_since(started.unwrap()).as_nanos()
                                                as u64;
                                            queue_up_report(out, out_pos, out_len, ns, *total);
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(_) => {
                                        drop_conn = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if *eof && !*final_queued && *out_pos == 0 {
                            let ns = started.map(|s| s.elapsed().as_nanos() as u64).unwrap_or(0);
                            queue_up_report(out, out_pos, out_len, ns, *total);
                            *final_queued = true;
                        }
                        if !drop_conn && *out_pos < *out_len {
                            match try_send(fd, &out[*out_pos..*out_len]) {
                                Ok(sent) => {
                                    *out_pos += sent;
                                    if *out_pos == *out_len {
                                        *out_pos = 0;
                                        *out_len = 0;
                                        if *eof && !*final_queued {
                                            let ns = started
                                                .map(|s| s.elapsed().as_nanos() as u64)
                                                .unwrap_or(0);
                                            queue_up_report(out, out_pos, out_len, ns, *total);
                                            *final_queued = true;
                                        } else if *want_out {
                                            *want_out = false;
                                            let _ = ep.modify(fd, EPOLLIN, tok);
                                        }
                                    } else if !*want_out {
                                        *want_out = true;
                                        let _ = ep.modify(fd, EPOLLIN | EPOLLOUT, tok);
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    if !*want_out {
                                        *want_out = true;
                                        let _ = ep.modify(fd, EPOLLIN | EPOLLOUT, tok);
                                    }
                                }
                                Err(_) => drop_conn = true,
                            }
                        }
                        if *eof && *final_queued && *out_len == 0 {
                            drop_conn = true;
                        }
                    }
                }
                OriginState::Rr {
                    buf,
                    pos,
                    len,
                    want_out,
                } => {
                    if (mask & EPOLLERR) != 0 {
                        drop_conn = true;
                    } else {
                        loop {
                            if *pos < *len {
                                match try_send(fd, &buf[*pos..*len]) {
                                    Ok(sent) => {
                                        *pos += sent;
                                        if *pos < *len {
                                            if !*want_out {
                                                *want_out = true;
                                                let _ = ep.modify(fd, EPOLLOUT, tok);
                                            }
                                            break;
                                        }
                                        *pos = 0;
                                        *len = 0;
                                        if *want_out {
                                            *want_out = false;
                                            let _ = ep.modify(fd, EPOLLIN, tok);
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        if !*want_out {
                                            *want_out = true;
                                            let _ = ep.modify(fd, EPOLLOUT, tok);
                                        }
                                        break;
                                    }
                                    Err(_) => {
                                        drop_conn = true;
                                        break;
                                    }
                                }
                            }
                            match try_recv(fd, &mut buf[..], 0) {
                                Ok(0) => {
                                    drop_conn = true;
                                    break;
                                }
                                Ok(got) => {
                                    *pos = 0;
                                    *len = got;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    drop_conn = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                OriginState::Crr { reply } => {
                    if (mask & EPOLLERR) != 0 {
                        drop_conn = true;
                    } else {
                        if reply.is_none() && (mask & EPOLLIN) != 0 {
                            let mut b = [0u8; 1];
                            match try_recv(fd, &mut b, 0) {
                                Ok(1) => *reply = Some(b[0]),
                                Ok(_) => drop_conn = true,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => drop_conn = true,
                            }
                        }
                        if !drop_conn && let Some(byte) = *reply {
                            match try_send(fd, &[byte]) {
                                Ok(1) => drop_conn = true,
                                Ok(_) => {}
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                    let _ = ep.modify(fd, EPOLLOUT, tok);
                                }
                                Err(_) => drop_conn = true,
                            }
                        }
                    }
                }
            }

            if drop_conn {
                if abort_on_drop {
                    set_abort_close(fd);
                }
                conns[idx] = None;
                free.push(idx);
            }
        }
    }
}

fn clk_tck() -> f64 {
    let v = unsafe { sysconf(SC_CLK_TCK) };
    if v > 0 { v as f64 } else { 100.0 }
}

fn self_cpu_s() -> f64 {
    let mut ts = Timespec::default();
    if unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &raw mut ts) } == 0 {
        ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
    } else {
        0.0
    }
}

fn proc_cpu_s(pid: u32, tick: f64) -> io::Result<f64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, rest) = text
        .rsplit_once(')')
        .ok_or_else(|| io::Error::other("malformed /proc/stat"))?;
    let mut it = rest.split_whitespace();
    let utime: u64 = it
        .nth(11)
        .ok_or_else(|| io::Error::other("missing utime"))?
        .parse()
        .map_err(io::Error::other)?;
    let stime: u64 = it
        .next()
        .ok_or_else(|| io::Error::other("missing stime"))?
        .parse()
        .map_err(io::Error::other)?;
    Ok((utime + stime) as f64 / tick)
}

fn proc_mem_mib(pid: u32) -> (f64, f64) {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return (0.0, 0.0);
    };
    let mut rss_kib = 0u64;
    let mut hwm_kib = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm_kib = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    (rss_kib as f64 / 1024.0, hwm_kib as f64 / 1024.0)
}

#[derive(Clone, Copy)]
struct Pids {
    core: Option<u32>,
    server: Option<u32>,
    origin: Option<u32>,
}

struct Snap {
    wall: Instant,
    tick: f64,
    core: f64,
    server: f64,
    origin: f64,
    client: f64,
}

#[derive(Default)]
struct CpuDelta {
    wall_s: f64,
    core_cpu_s: f64,
    server_cpu_s: f64,
    origin_cpu_s: f64,
    client_cpu_s: f64,
    core_cores: f64,
    server_cores: f64,
    origin_cores: f64,
    client_cores: f64,
}

impl Snap {
    fn now(pids: Pids) -> Self {
        let tick = clk_tck();
        Self {
            wall: Instant::now(),
            tick,
            core: pids
                .core
                .and_then(|p| proc_cpu_s(p, tick).ok())
                .unwrap_or(0.0),
            server: pids
                .server
                .and_then(|p| proc_cpu_s(p, tick).ok())
                .unwrap_or(0.0),
            origin: pids
                .origin
                .and_then(|p| proc_cpu_s(p, tick).ok())
                .unwrap_or(0.0),
            client: self_cpu_s(),
        }
    }

    fn close(&self, pids: Pids) -> CpuDelta {
        let wall_s = self.wall.elapsed().as_secs_f64().max(1e-9);
        let core_now = pids
            .core
            .and_then(|p| proc_cpu_s(p, self.tick).ok())
            .unwrap_or(self.core);
        let server_now = pids
            .server
            .and_then(|p| proc_cpu_s(p, self.tick).ok())
            .unwrap_or(self.server);
        let origin_now = pids
            .origin
            .and_then(|p| proc_cpu_s(p, self.tick).ok())
            .unwrap_or(self.origin);
        let client_now = self_cpu_s();
        let core_cpu_s = (core_now - self.core).max(0.0);
        let server_cpu_s = (server_now - self.server).max(0.0);
        let origin_cpu_s = (origin_now - self.origin).max(0.0);
        let client_cpu_s = (client_now - self.client).max(0.0);
        CpuDelta {
            wall_s,
            core_cpu_s,
            server_cpu_s,
            origin_cpu_s,
            client_cpu_s,
            core_cores: core_cpu_s / wall_s,
            server_cores: server_cpu_s / wall_s,
            origin_cores: origin_cpu_s / wall_s,
            client_cores: client_cpu_s / wall_s,
        }
    }
}

fn socks5_req(target: SocketAddrV4) -> [u8; 10] {
    let ip = target.ip().octets();
    let port = target.port().to_be_bytes();
    [5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], port[0], port[1]]
}

fn socks5_connect_blocking(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect_timeout(&proxy.into(), timeout)?;
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&[5, 1, 0])?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)?;
    if greet != [5, 0] {
        return Err(io::Error::other("SOCKS5 greeting rejected"));
    }
    s.write_all(&socks5_req(target))?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    if reply[0] != 5 || reply[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 connect failed: {:02x}",
            reply[1]
        )));
    }
    Ok(s)
}

fn run_probe(proxy: SocketAddrV4, target: SocketAddrV4, timeout_ms: u64) -> io::Result<()> {
    let mut s = socks5_connect_blocking(proxy, target, Duration::from_millis(timeout_ms))?;
    s.write_all(b"p")?;
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    set_abort_close(s.as_raw_fd());
    Ok(())
}

fn cpu_json_fields(c: &CpuDelta) -> String {
    format!(
        "\"core_cpu_s\":{:.6},\"server_cpu_s\":{:.6},\"client_cpu_s\":{:.6},\"origin_cpu_s\":{:.6},\
         \"core_cores\":{:.4},\"server_cores\":{:.4},\"client_cores\":{:.4},\"origin_cores\":{:.4}",
        c.core_cpu_s,
        c.server_cpu_s,
        c.client_cpu_s,
        c.origin_cpu_s,
        c.core_cores,
        c.server_cores,
        c.client_cores,
        c.origin_cores
    )
}

fn run_down(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    flows: usize,
    warmup_ms: u64,
    duration_ms: u64,
    pids: Pids,
) -> io::Result<()> {
    let ep = Epoll::new()?;
    let mut streams = Vec::with_capacity(flows);
    for i in 0..flows {
        let s = socks5_connect_blocking(proxy, target, Duration::from_secs(10))?;
        s.set_nonblocking(true)?;
        ep.add(s.as_raw_fd(), EPOLLIN | EPOLLRDHUP, i as u64)?;
        streams.push(s);
    }

    let mut seen_first = vec![false; flows];
    let mut ready_count = 0usize;
    let mut scratch = vec![0u8; BUF_LEN];
    let mut events = vec![EpollEvent::default(); 64];
    let open_deadline = Instant::now() + Duration::from_secs(10);

    let mut total_bytes = 0u64;
    let mut window_bytes = 0u64;
    let mut warmup_end: Option<Instant> = None;
    let mut measure_end: Option<Instant> = None;
    let mut snap: Option<Snap> = None;

    let (mut max_rss_mib, mut max_hwm_mib) = pids.core.map(proc_mem_mib).unwrap_or((0.0, 0.0));
    let mut last_mem_check = Instant::now();

    if warmup_ms == 0 {
        snap = Some(Snap::now(pids));
    }

    loop {
        let now = Instant::now();
        if ready_count < flows && now > open_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for first download byte",
            ));
        }
        if let Some(end) = warmup_end
            && snap.is_none()
            && now >= end
        {
            snap = Some(Snap::now(pids));
            window_bytes = 0;
            measure_end = Some(Instant::now() + Duration::from_millis(duration_ms));
        }
        if let Some(end) = measure_end
            && now >= end
        {
            break;
        }
        if let Some(core_pid) = pids.core
            && now.duration_since(last_mem_check) >= Duration::from_millis(25)
        {
            let (rss, hwm) = proc_mem_mib(core_pid);
            max_rss_mib = max_rss_mib.max(rss);
            max_hwm_mib = max_hwm_mib.max(hwm);
            last_mem_check = now;
        }

        let n = ep.wait(&mut events, 5)?;
        for ev in &events[..n] {
            let idx = ev.data as usize;
            let fd = streams[idx].as_raw_fd();
            for _ in 0..16 {
                match try_recv(fd, &mut scratch, MSG_TRUNC) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "download flow closed early",
                        ));
                    }
                    Ok(got) => {
                        if !seen_first[idx] {
                            seen_first[idx] = true;
                            ready_count += 1;
                            if ready_count == flows {
                                if warmup_ms == 0 {
                                    measure_end =
                                        Some(Instant::now() + Duration::from_millis(duration_ms));
                                } else {
                                    warmup_end =
                                        Some(Instant::now() + Duration::from_millis(warmup_ms));
                                }
                            }
                        }
                        total_bytes += got as u64;
                        if snap.is_some() {
                            window_bytes += got as u64;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    let cpu = snap.expect("measurement started").close(pids);
    if let Some(core_pid) = pids.core {
        let (rss, hwm) = proc_mem_mib(core_pid);
        max_rss_mib = max_rss_mib.max(rss);
        max_hwm_mib = max_hwm_mib.max(hwm);
    }
    for s in &streams {
        set_abort_close(s.as_raw_fd());
    }
    drop(streams);

    let measured = if warmup_ms == 0 {
        total_bytes
    } else {
        window_bytes
    };
    if measured == 0 {
        return Err(io::Error::other("download measured 0 bytes"));
    }
    let gbps = measured as f64 * 8.0 / cpu.wall_s / 1e9;
    let cpu_s_per_gb = cpu.core_cpu_s / (measured as f64 / 1e9);
    let peak_mib = max_hwm_mib.max(max_rss_mib);
    println!(
        "{{\"bytes\":{measured},\"total_bytes\":{total_bytes},\"elapsed_s\":{:.6},\
         \"gbps\":{gbps:.4},\"cpu_s_per_gb\":{cpu_s_per_gb:.4},\
         \"peak_mib\":{peak_mib:.2},\"rss_peak_mib\":{max_rss_mib:.2},{}}}",
        cpu.wall_s,
        cpu_json_fields(&cpu)
    );
    Ok(())
}

struct UpFlow {
    stream: TcpStream,
    in_buf: [u8; 16],
    in_got: usize,
    has_first: bool,
    start_report: Option<(u64, u64)>,
    latest_report: Option<(u64, u64)>,
}

fn run_up(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    flows: usize,
    warmup_ms: u64,
    duration_ms: u64,
    pids: Pids,
) -> io::Result<()> {
    let ep = Epoll::new()?;
    let mut list = Vec::with_capacity(flows);
    for i in 0..flows {
        let s = socks5_connect_blocking(proxy, target, Duration::from_secs(10))?;
        s.set_nonblocking(true)?;
        ep.add(s.as_raw_fd(), EPOLLIN | EPOLLOUT, i as u64)?;
        list.push(UpFlow {
            stream: s,
            in_buf: [0; 16],
            in_got: 0,
            has_first: false,
            start_report: None,
            latest_report: None,
        });
    }

    let mut events = vec![EpollEvent::default(); 64];
    let open_deadline = Instant::now() + Duration::from_secs(10);
    let mut ready_count = 0usize;
    let mut started_count = 0usize;
    let mut warmup_done_at: Option<Instant> = None;
    let mut snap: Option<Snap> = None;
    let duration_ns = duration_ms.saturating_mul(1_000_000);
    let mut sent_total = 0u64;

    if warmup_ms == 0 {
        snap = Some(Snap::now(pids));
    }

    loop {
        let now = Instant::now();
        if ready_count < flows && now > open_deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for origin upload confirmation",
            ));
        }

        let n = ep.wait(&mut events, 5)?;
        for ev in &events[..n] {
            let idx = ev.data as usize;
            let mask = ev.events;
            let f = &mut list[idx];
            let fd = f.stream.as_raw_fd();

            if (mask & EPOLLERR) != 0 {
                return Err(io::Error::other("upload socket error"));
            }
            if (mask & EPOLLIN) != 0 {
                loop {
                    match try_recv(fd, &mut f.in_buf[f.in_got..], 0) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "origin closed upload socket early",
                            ));
                        }
                        Ok(got) => {
                            f.in_got += got;
                            if f.in_got == 16 {
                                let ns = u64::from_le_bytes(f.in_buf[..8].try_into().unwrap());
                                let bytes = u64::from_le_bytes(f.in_buf[8..].try_into().unwrap());
                                f.in_got = 0;
                                f.latest_report = Some((ns, bytes));
                                if !f.has_first {
                                    f.has_first = true;
                                    ready_count += 1;
                                    if warmup_ms == 0 {
                                        f.start_report = Some((0, 0));
                                    } else if ready_count == flows {
                                        warmup_done_at =
                                            Some(Instant::now() + Duration::from_millis(warmup_ms));
                                    }
                                } else if f.start_report.is_none()
                                    && warmup_done_at.is_some_and(|t| Instant::now() >= t)
                                {
                                    f.start_report = Some((ns, bytes));
                                    started_count += 1;
                                    if snap.is_none() && started_count == flows {
                                        snap = Some(Snap::now(pids));
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
            }
            if (mask & EPOLLOUT) != 0 {
                for _ in 0..16 {
                    match try_send(fd, &ZERO_BUF) {
                        Ok(0) => break,
                        Ok(sent) => sent_total += sent as u64,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        if snap.is_some()
            && list.iter().all(|f| {
                matches!(
                    (f.start_report, f.latest_report),
                    (Some((s_ns, _)), Some((l_ns, _))) if l_ns.saturating_sub(s_ns) >= duration_ns
                )
            })
        {
            break;
        }
    }

    if warmup_ms == 0 {
        for f in &mut list {
            f.stream.set_nonblocking(false)?;
            f.stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let _ = f.stream.shutdown(std::net::Shutdown::Write);
            loop {
                match f.stream.read(&mut f.in_buf[f.in_got..]) {
                    Ok(0) => break,
                    Ok(got) => {
                        f.in_got += got;
                        if f.in_got == 16 {
                            let ns = u64::from_le_bytes(f.in_buf[..8].try_into().unwrap());
                            let bytes = u64::from_le_bytes(f.in_buf[8..].try_into().unwrap());
                            f.in_got = 0;
                            f.latest_report = Some((ns, bytes));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }

    let cpu = snap.expect("upload measurement started").close(pids);
    let mut origin_bytes = 0u64;
    let mut origin_total_bytes = 0u64;
    let mut origin_ns_sum = 0u128;
    for f in &list {
        let (s_ns, s_b) = f.start_report.unwrap();
        let (l_ns, l_b) = f.latest_report.unwrap();
        origin_bytes += l_b.saturating_sub(s_b);
        origin_total_bytes += l_b;
        origin_ns_sum += l_ns.saturating_sub(s_ns) as u128;
        if warmup_ms != 0 {
            set_abort_close(f.stream.as_raw_fd());
        }
    }
    drop(list);

    if origin_bytes == 0 {
        return Err(io::Error::other("upload origin received 0 bytes"));
    }
    let origin_elapsed_s = if warmup_ms == 0 {
        cpu.wall_s
    } else {
        (origin_ns_sum as f64 / flows as f64 / 1e9).max(1e-9)
    };
    let gbps = origin_bytes as f64 * 8.0 / origin_elapsed_s / 1e9;
    let cpu_s_per_gb = cpu.core_cpu_s / (origin_bytes as f64 / 1e9);
    println!(
        "{{\"bytes\":{origin_bytes},\"total_bytes\":{origin_total_bytes},\"client_sent_bytes\":{sent_total},\
         \"elapsed_s\":{origin_elapsed_s:.6},\"wall_s\":{:.6},\
         \"gbps\":{gbps:.4},\"cpu_s_per_gb\":{cpu_s_per_gb:.4},{}}}",
        cpu.wall_s,
        cpu_json_fields(&cpu)
    );
    Ok(())
}

fn percentile_ns(sorted: &[u64], num: usize, den: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) * num) / den;
    sorted[idx] as f64
}

fn run_rr(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    size: usize,
    warmup_ms: u64,
    duration_ms: u64,
    pids: Pids,
) -> io::Result<()> {
    let mut s = socks5_connect_blocking(proxy, target, Duration::from_secs(10))?;
    let tx_buf = vec![0x5au8; size];
    let mut rx_buf = vec![0u8; size];

    let warm_end = Instant::now() + Duration::from_millis(warmup_ms);
    while Instant::now() < warm_end {
        s.write_all(&tx_buf)?;
        s.read_exact(&mut rx_buf)?;
    }

    let mut samples = Vec::with_capacity(65_536);
    let snap = Snap::now(pids);
    let measure_end = Instant::now() + Duration::from_millis(duration_ms);
    while Instant::now() < measure_end {
        let t0 = Instant::now();
        s.write_all(&tx_buf)?;
        s.read_exact(&mut rx_buf)?;
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    let cpu = snap.close(pids);
    set_abort_close(s.as_raw_fd());
    drop(s);

    if samples.is_empty() {
        return Err(io::Error::other("rr completed 0 transactions"));
    }
    samples.sort_unstable();
    let txs = samples.len();
    let tps = txs as f64 / cpu.wall_s;
    let p50_us = percentile_ns(&samples, 50, 100) / 1e3;
    let p99_us = percentile_ns(&samples, 99, 100) / 1e3;
    let cpu_us_per_tx = cpu.core_cpu_s * 1e6 / txs as f64;
    println!(
        "{{\"txs\":{txs},\"elapsed_s\":{:.6},\"tps\":{tps:.2},\
         \"p50_us\":{p50_us:.2},\"p99_us\":{p99_us:.2},\"cpu_us_per_tx\":{cpu_us_per_tx:.3},{}}}",
        cpu.wall_s,
        cpu_json_fields(&cpu)
    );
    Ok(())
}

enum CrrPhase {
    Connecting,
    SendGreet { pos: usize },
    RecvGreet { buf: [u8; 2], got: usize },
    SendReq { req: [u8; 10], pos: usize },
    RecvReply { buf: [u8; 10], got: usize },
    SendByte,
    RecvByte,
}

struct CrrSlot {
    fd: OwnedFd,
    started: Instant,
    phase: CrrPhase,
    want_out: bool,
}

fn open_crr_slot(ep: &Epoll, slot_idx: usize, proxy: SocketAddrV4) -> io::Result<CrrSlot> {
    let raw = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_nodelay(raw);
    let started = Instant::now();
    let sin = to_sockaddr(proxy);
    let rc = unsafe { connect(raw, &raw const sin, size_of::<SockAddrIn>() as u32) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINPROGRESS) {
            return Err(err);
        }
    }
    ep.add(raw, EPOLLIN | EPOLLOUT, slot_idx as u64)?;
    Ok(CrrSlot {
        fd,
        started,
        phase: CrrPhase::Connecting,
        want_out: true,
    })
}

fn drive_crr_batch(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    total_conns: usize,
    concurrency: usize,
) -> io::Result<(Vec<u64>, usize)> {
    if total_conns == 0 {
        return Ok((Vec::new(), 0));
    }
    let ep = Epoll::new()?;
    let active_limit = concurrency.clamp(1, total_conns);
    let req_bytes = socks5_req(target);

    let mut slots: Vec<Option<CrrSlot>> = (0..active_limit).map(|_| None).collect();
    let mut launched = 0usize;
    let mut finished = 0usize;
    let mut errors = 0usize;
    let mut latencies = Vec::with_capacity(total_conns);

    for (i, slot) in slots.iter_mut().enumerate() {
        match open_crr_slot(&ep, i, proxy) {
            Ok(s) => *slot = Some(s),
            Err(_) => {
                errors += 1;
                finished += 1;
            }
        }
        launched += 1;
    }

    let mut events = vec![EpollEvent::default(); active_limit.max(32)];
    let deadline = Instant::now() + Duration::from_secs(60);

    while finished < total_conns {
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "crr batch timed out",
            ));
        }
        let n = ep.wait(&mut events, 100)?;
        for ev in &events[..n] {
            let idx = ev.data as usize;
            let mask = ev.events;
            let Some(slot) = slots[idx].as_mut() else {
                continue;
            };
            let fd = slot.fd.as_raw_fd();
            let mut done_ok = false;
            let mut failed = (mask & EPOLLERR) != 0;

            while !failed && !done_ok {
                match &mut slot.phase {
                    CrrPhase::Connecting => {
                        if (mask & (EPOLLOUT | EPOLLERR | EPOLLHUP)) == 0 {
                            break;
                        }
                        if sock_error(fd) != 0 {
                            failed = true;
                        } else {
                            slot.phase = CrrPhase::SendGreet { pos: 0 };
                        }
                    }
                    CrrPhase::SendGreet { pos } => {
                        const GREET: [u8; 3] = [5, 1, 0];
                        match try_send(fd, &GREET[*pos..]) {
                            Ok(sent) => {
                                *pos += sent;
                                if *pos == GREET.len() {
                                    if slot.want_out {
                                        slot.want_out = false;
                                        let _ = ep.modify(fd, EPOLLIN, idx as u64);
                                    }
                                    slot.phase = CrrPhase::RecvGreet {
                                        buf: [0; 2],
                                        got: 0,
                                    };
                                } else {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                if !slot.want_out {
                                    slot.want_out = true;
                                    let _ = ep.modify(fd, EPOLLIN | EPOLLOUT, idx as u64);
                                }
                                break;
                            }
                            Err(_) => failed = true,
                        }
                    }
                    CrrPhase::RecvGreet { buf, got } => match try_recv(fd, &mut buf[*got..], 0) {
                        Ok(0) => failed = true,
                        Ok(r) => {
                            *got += r;
                            if *got == 2 {
                                if *buf != [5, 0] {
                                    failed = true;
                                } else {
                                    slot.phase = CrrPhase::SendReq {
                                        req: req_bytes,
                                        pos: 0,
                                    };
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => failed = true,
                    },
                    CrrPhase::SendReq { req, pos } => match try_send(fd, &req[*pos..]) {
                        Ok(sent) => {
                            *pos += sent;
                            if *pos == 10 {
                                if slot.want_out {
                                    slot.want_out = false;
                                    let _ = ep.modify(fd, EPOLLIN, idx as u64);
                                }
                                slot.phase = CrrPhase::RecvReply {
                                    buf: [0; 10],
                                    got: 0,
                                };
                            } else {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if !slot.want_out {
                                slot.want_out = true;
                                let _ = ep.modify(fd, EPOLLIN | EPOLLOUT, idx as u64);
                            }
                            break;
                        }
                        Err(_) => failed = true,
                    },
                    CrrPhase::RecvReply { buf, got } => match try_recv(fd, &mut buf[*got..], 0) {
                        Ok(0) => failed = true,
                        Ok(r) => {
                            *got += r;
                            if *got == 10 {
                                if buf[0] != 5 || buf[1] != 0 {
                                    failed = true;
                                } else {
                                    slot.phase = CrrPhase::SendByte;
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => failed = true,
                    },
                    CrrPhase::SendByte => match try_send(fd, b"c") {
                        Ok(1) => {
                            if slot.want_out {
                                slot.want_out = false;
                                let _ = ep.modify(fd, EPOLLIN, idx as u64);
                            }
                            slot.phase = CrrPhase::RecvByte;
                        }
                        Ok(_) => break,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if !slot.want_out {
                                slot.want_out = true;
                                let _ = ep.modify(fd, EPOLLIN | EPOLLOUT, idx as u64);
                            }
                            break;
                        }
                        Err(_) => failed = true,
                    },
                    CrrPhase::RecvByte => {
                        let mut b = [0u8; 1];
                        match try_recv(fd, &mut b, 0) {
                            Ok(1) => done_ok = true,
                            Ok(_) => failed = true,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => failed = true,
                        }
                    }
                }
            }

            if done_ok || failed {
                if done_ok {
                    latencies.push(slot.started.elapsed().as_nanos() as u64);
                } else {
                    errors += 1;
                }
                set_abort_close(fd);
                slots[idx] = None;
                finished += 1;
                while launched < total_conns && slots[idx].is_none() {
                    launched += 1;
                    match open_crr_slot(&ep, idx, proxy) {
                        Ok(next) => slots[idx] = Some(next),
                        Err(_) => {
                            errors += 1;
                            finished += 1;
                        }
                    }
                }
            }
        }
    }

    Ok((latencies, errors))
}

fn run_crr(
    proxy: SocketAddrV4,
    target: SocketAddrV4,
    conns: usize,
    concurrency: usize,
    warmup: usize,
    pids: Pids,
) -> io::Result<()> {
    if warmup > 0 {
        let (_, warm_err) = drive_crr_batch(proxy, target, warmup, concurrency)?;
        if warm_err == warmup {
            return Err(io::Error::other("all warmup crr connections failed"));
        }
    }
    let snap = Snap::now(pids);
    let (mut ok, errors) = drive_crr_batch(proxy, target, conns, concurrency)?;
    let cpu = snap.close(pids);

    if ok.is_empty() {
        return Err(io::Error::other(format!(
            "all {conns} crr connections failed ({errors} errors)"
        )));
    }
    ok.sort_unstable();
    let count = ok.len();
    let conns_per_s = count as f64 / cpu.wall_s;
    let cpu_ms_per_conn = cpu.core_cpu_s * 1e3 / count as f64;
    let p50_ms = percentile_ns(&ok, 50, 100) / 1e6;
    let p99_ms = percentile_ns(&ok, 99, 100) / 1e6;
    println!(
        "{{\"conns\":{count},\"errors\":{errors},\"elapsed_s\":{:.6},\
         \"conns_per_s\":{conns_per_s:.2},\"cpu_ms_per_conn\":{cpu_ms_per_conn:.4},\
         \"p50_ms\":{p50_ms:.3},\"p99_ms\":{p99_ms:.3},{}}}",
        cpu.wall_s,
        cpu_json_fields(&cpu)
    );
    Ok(())
}

fn parse_addr(val: &str) -> SocketAddrV4 {
    val.parse::<SocketAddrV4>()
        .unwrap_or_else(|e| panic!("invalid IPv4 socket address '{val}': {e}"))
}

fn parse_u64(val: &str) -> u64 {
    val.parse::<u64>()
        .unwrap_or_else(|e| panic!("invalid integer '{val}': {e}"))
}

fn main() {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("usage: protocol-bench-loadgen <origin|probe|down|up|rr|crr> [options]");
        process::exit(2);
    };

    if cmd == "origin" {
        let watch_stdin = args.any(|a| a == "--watch-stdin");
        if let Err(e) = run_origin(watch_stdin) {
            eprintln!("origin failed: {e}");
            process::exit(1);
        }
        return;
    }

    let mut proxy: Option<SocketAddrV4> = None;
    let mut target: Option<SocketAddrV4> = None;
    let mut flows = 1usize;
    let mut warmup_ms = 700u64;
    let mut duration_ms = 3000u64;
    let mut timeout_ms = 2000u64;
    let mut size = 64usize;
    let mut conns = 1500usize;
    let mut concurrency = 16usize;
    let mut warmup_conns = 150usize;
    let mut warmup_set = false;
    let mut pids = Pids {
        core: None,
        server: None,
        origin: None,
    };

    while let Some(flag) = args.next() {
        let val = args
            .next()
            .unwrap_or_else(|| panic!("missing value for {flag}"));
        match flag.as_str() {
            "--proxy" => proxy = Some(parse_addr(&val)),
            "--target" => target = Some(parse_addr(&val)),
            "--flows" => flows = parse_u64(&val) as usize,
            "--warmup-ms" => {
                warmup_ms = parse_u64(&val);
                warmup_set = true;
            }
            "--duration-ms" => duration_ms = parse_u64(&val),
            "--timeout-ms" => timeout_ms = parse_u64(&val),
            "--size" => size = parse_u64(&val) as usize,
            "--conns" => conns = parse_u64(&val) as usize,
            "--concurrency" => concurrency = parse_u64(&val) as usize,
            "--warmup" => warmup_conns = parse_u64(&val) as usize,
            "--core-pid" => pids.core = Some(parse_u64(&val) as u32),
            "--server-pid" => {
                let p = parse_u64(&val) as u32;
                if p > 0 {
                    pids.server = Some(p);
                }
            }
            "--origin-pid" => pids.origin = Some(parse_u64(&val) as u32),
            other => panic!("unknown flag: {other}"),
        }
    }

    let proxy = proxy.expect("--proxy required");
    let target = target.expect("--target required");
    let res = match cmd.as_str() {
        "probe" => run_probe(proxy, target, timeout_ms),
        "down" => run_down(proxy, target, flows, warmup_ms, duration_ms, pids),
        "up" => run_up(proxy, target, flows, warmup_ms, duration_ms, pids),
        "rr" => {
            let wm = if warmup_set { warmup_ms } else { 500 };
            run_rr(proxy, target, size, wm, duration_ms, pids)
        }
        "crr" => run_crr(proxy, target, conns, concurrency, warmup_conns, pids),
        other => {
            eprintln!("unknown subcommand: {other}");
            process::exit(2);
        }
    };

    if let Err(e) = res {
        eprintln!("{cmd} failed: {e}");
        process::exit(1);
    }
}
