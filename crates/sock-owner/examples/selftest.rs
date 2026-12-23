//! Checks the lookup against real sockets and measures it. Needs root and changes the network
//! namespace, so run it in a virtual machine:
//! `cargo build -p calibox-sock-owner --example selftest --release --target x86_64-unknown-linux-musl`.
#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(target_os = "linux")]
mod linux {
    use calibox_linux::SocketOwner;
    use calibox_sock_owner::{lookup, start, stop};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const A: &str = "/tmp/program-a";
    const B: &str = "/tmp/program-b";
    static FAILED: AtomicUsize = AtomicUsize::new(0);

    fn check(what: &str, got: Option<&str>, expected: Option<&str>) {
        let ok = got == expected;
        println!(
            "{} {what}: {}",
            if ok { "ok  " } else { "FAIL" },
            got.unwrap_or("-")
        );
        if !ok {
            println!("     expected {}", expected.unwrap_or("-"));
            FAILED.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn owner(source: SocketAddr, target: SocketAddr, network: &str) -> Option<SocketOwner> {
        lookup(source, [target], network, true)
    }

    fn check_owner(
        what: &str,
        (source, target): (SocketAddr, SocketAddr),
        network: &str,
        expected: Option<&str>,
    ) {
        let owner = owner(source, target, network);
        check(what, owner.and_then(|o| o.name).as_deref(), expected);
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A process that follows commands from its standard input.
    struct Program {
        child: Child,
        output: BufReader<std::process::ChildStdout>,
    }

    impl Program {
        fn new(path: &str) -> Self {
            Self::spawn(Command::new(path).arg("program"))
        }

        fn spawn(command: &mut Command) -> Self {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let output = BufReader::new(child.stdout.take().unwrap());
            Self { child, output }
        }

        fn send(&mut self, command: &str) {
            writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
        }

        fn run(&mut self, command: &str) -> String {
            self.send(command);
            let mut line = String::new();
            self.output.read_line(&mut line).unwrap();
            line.trim().to_owned()
        }

        /// Runs a command that returns a source address.
        fn open(&mut self, command: &str) -> SocketAddr {
            let line = self.run(command);
            line.parse()
                .unwrap_or_else(|_| panic!("{command}: {line:?}"))
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn check_call(result: libc::c_int) -> std::io::Result<libc::c_int> {
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn raw_address(address: SocketAddr, v6: bool) -> (libc::sockaddr_in6, libc::socklen_t) {
        // SAFETY: both are plain data, and sockaddr_in6 is the larger one.
        let mut out: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        match address.ip() {
            IpAddr::V4(ip) if !v6 => {
                let v4 = std::ptr::from_mut(&mut out).cast::<libc::sockaddr_in>();
                // SAFETY: the buffer is large enough and aligned.
                unsafe {
                    (*v4).sin_family = libc::AF_INET as _;
                    (*v4).sin_port = address.port().to_be();
                    (*v4).sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
                }
                (out, size_of::<libc::sockaddr_in>() as _)
            }
            ip => {
                out.sin6_family = libc::AF_INET6 as _;
                out.sin6_port = address.port().to_be();
                out.sin6_addr.s6_addr = match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                    IpAddr::V6(ip) => ip.octets(),
                };
                (out, size_of::<libc::sockaddr_in6>() as _)
            }
        }
    }

    fn socket(v6: bool, udp: bool) -> std::io::Result<OwnedFd> {
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let kind = if udp {
            libc::SOCK_DGRAM
        } else {
            libc::SOCK_STREAM
        };
        // SAFETY: a new descriptor.
        unsafe {
            Ok(OwnedFd::from_raw_fd(check_call(libc::socket(
                family,
                kind | libc::SOCK_CLOEXEC,
                0,
            ))?))
        }
    }

    fn set(fd: &OwnedFd, name: libc::c_int, value: libc::c_int) -> std::io::Result<()> {
        // SAFETY: the value is a valid c_int.
        check_call(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                name,
                (&raw const value).cast(),
                4,
            )
        })
        .map(drop)
    }

    /// Reads no further than the line, because another program can take over.
    fn next_line() -> Option<String> {
        let mut line = Vec::new();
        loop {
            let mut byte = 0_u8;
            // SAFETY: the buffer holds one byte.
            if unsafe { libc::read(0, (&raw mut byte).cast(), 1) } != 1 {
                return None;
            }
            if byte == b'\n' {
                return String::from_utf8(line).ok();
            }
            line.push(byte);
        }
    }

    fn program(inherited: Option<&String>) {
        let mut sockets: Vec<(OwnedFd, bool)> = Vec::new();
        if let Some(fd) = inherited {
            step(&["inherit", fd], &mut sockets).unwrap();
        }
        while let Some(line) = next_line() {
            let words: Vec<_> = line.split(' ').collect();
            match step(&words, &mut sockets) {
                Ok(text) => println!("{text}"),
                Err(error) => println!("error {error}"),
            }
        }
    }

    /// Commands work on the socket that was made last.
    fn step(words: &[&str], sockets: &mut Vec<(OwnedFd, bool)>) -> std::io::Result<String> {
        let name = |fd: &OwnedFd| UdpSocket::from(fd.try_clone().unwrap()).local_addr();
        match words[0] {
            "tcp4" | "tcp6" | "udp4" | "udp6" => {
                let v6 = words[0].ends_with('6');
                let fd = socket(v6, words[0].starts_with("udp"))?;
                sockets.push((fd, v6));
                return Ok("made".into());
            }
            "inherit" => {
                // SAFETY: the parent left this descriptor for us.
                let fd = unsafe { OwnedFd::from_raw_fd(words[1].parse().unwrap()) };
                let v6 = matches!(name(&fd)?, SocketAddr::V6(_));
                sockets.push((fd, v6));
                return Ok("made".into());
            }
            "close" => {
                sockets.pop();
                return Ok("closed".into());
            }
            _ => {}
        }
        let (fd, v6) = sockets.last().unwrap();
        // SAFETY: the pointers are valid for the calls.
        unsafe {
            match words[0] {
                "reuse" => set(fd, libc::SO_REUSEADDR, 1)?,
                "reuseport" => set(fd, libc::SO_REUSEPORT, 1)?,
                "mark" => set(fd, libc::SO_MARK, words[1].parse().unwrap())?,
                "bind" => {
                    let (a, len) = raw_address(address(words[1]), *v6);
                    check_call(libc::bind(fd.as_raw_fd(), (&raw const a).cast(), len))?;
                }
                "connect" => {
                    let (a, len) = raw_address(address(words[1]), *v6);
                    check_call(libc::connect(fd.as_raw_fd(), (&raw const a).cast(), len))?;
                }
                "send" | "fastopen" => {
                    let (a, len) = raw_address(address(words[1]), *v6);
                    let flags = if words[0] == "send" {
                        0
                    } else {
                        libc::MSG_FASTOPEN
                    };
                    check_call(libc::sendto(
                        fd.as_raw_fd(),
                        c"x".as_ptr().cast(),
                        1,
                        flags,
                        (&raw const a).cast(),
                        len,
                    ) as _)?;
                }
                // Runs another program with the socket, in this process or in a new one.
                "exec" | "exec-thread" | "child" => {
                    libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0);
                    let mut command = Command::new(words[1]);
                    command.arg("program").arg(fd.as_raw_fd().to_string());
                    match words[0] {
                        "exec" => return Err(command.exec()),
                        "exec-thread" => {
                            let result = std::thread::spawn(move || command.exec()).join();
                            return Err(result.unwrap());
                        }
                        _ => {
                            // The commands that follow are for the child.
                            let status = command.status()?;
                            std::process::exit(status.code().unwrap_or(1));
                        }
                    }
                }
                // Leaves the socket to a process that does nothing, and exits.
                "orphan" => {
                    libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0);
                    Command::new(words[1])
                        .arg("sleep")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .spawn()?;
                    println!("{}", std::process::id());
                    std::process::exit(0);
                }
                _ => {}
            }
        }
        Ok(name(fd)?.to_string())
    }

    fn unshare(flags: libc::c_int) {
        // SAFETY: no memory is involved.
        check_call(unsafe { libc::unshare(flags) }).unwrap();
    }

    fn loopback_up() {
        assert!(
            Command::new("ip")
                .args(["link", "set", "lo", "up"])
                .status()
                .unwrap()
                .success()
        );
    }

    fn canonical(address: SocketAddr) -> SocketAddr {
        SocketAddr::new(address.ip().to_canonical(), address.port())
    }

    fn sockets(listeners: &[TcpListener; 2]) {
        let target = |i: usize| listeners[i].local_addr().unwrap();
        let mut a = Program::new(A);
        let mut b = Program::new(B);

        for (what, kind, to) in [
            ("TCP over IPv4", "tcp4", target(0)),
            ("TCP over IPv6", "tcp6", target(1)),
            ("TCP over IPv4 on a dual-stack socket", "tcp6", target(0)),
        ] {
            a.run(kind);
            let from = a.open(&format!("connect {to}"));
            check_owner(what, (from, to), "tcp", Some("program-a"));
            check_owner(what, (canonical(from), to), "tcp", Some("program-a"));
        }
        let to = target(0);
        a.run("tcp4");
        let from = a.open(&format!("fastopen {to}"));
        check_owner("TCP fast open", (from, to), "tcp", Some("program-a"));
        check_owner("TCP with another target", (from, target(1)), "tcp", None);
        check_owner(
            "the listening side",
            (to, address("127.0.0.1:1")),
            "tcp",
            None,
        );

        a.run("tcp4");
        a.run("mark 7");
        let from = a.open(&format!("connect {to}"));
        let found = lookup(from, [to], "tcp", false).unwrap();
        check(
            "UID, GID and mark",
            Some(&format!("{} {:?} {:?}", found.uid, found.gid, found.mark)),
            Some("0 Some(0) Some(7)"),
        );
        // SAFETY: only async-signal-safe calls between fork and exec.
        let mut command = Command::new(A);
        let mut other = Program::spawn(unsafe {
            command.arg("program").pre_exec(|| {
                libc::setgroups(0, std::ptr::null());
                check_call(libc::setresgid(100, 101, 100))?;
                check_call(libc::setresuid(1000, 1001, 1000)).map(drop)
            })
        });
        other.run("tcp4");
        let from = other.open(&format!("connect {to}"));
        let found = lookup(from, [to], "tcp", true).unwrap();
        check(
            "effective IDs of another user",
            Some(&format!(
                "{} {:?} {:?}",
                found.uid,
                found.gid,
                found.path.unwrap()
            )),
            Some("1001 Some(101) \"/tmp/program-a\""),
        );
        let system = calibox_linux::socket_owner(from, None, "tcp", true).unwrap();
        check(
            "the same from /proc",
            Some(&format!(
                "{} {:?} {:?}",
                system.uid,
                system.gid,
                system.path.unwrap()
            )),
            Some("1001 Some(101) \"/tmp/program-a\""),
        );

        // UDP
        for (what, kind, to) in [
            ("connected UDP over IPv4", "udp4", "127.0.0.1:9"),
            ("connected UDP over IPv6", "udp6", "[::1]:9"),
            (
                "connected UDP on a dual-stack socket",
                "udp6",
                "127.0.0.1:9",
            ),
        ] {
            a.run(kind);
            let from = a.open(&format!("connect {to}"));
            check_owner(
                what,
                (canonical(from), address(to)),
                "udp",
                Some("program-a"),
            );
        }
        for (what, kind, from, targets) in [
            (
                "unconnected UDP over IPv4",
                "udp4",
                "127.0.0.1",
                ["127.0.0.1:9", "127.0.0.1:10"],
            ),
            (
                "unconnected UDP over IPv6",
                "udp6",
                "::1",
                ["[::1]:9", "[::1]:10"],
            ),
            (
                "unconnected UDP on a dual-stack socket",
                "udp6",
                "127.0.0.1",
                ["127.0.0.1:9", "127.0.0.1:10"],
            ),
        ] {
            a.run(kind);
            for to in targets {
                let port = a.open(&format!("send {to}")).port();
                let from = SocketAddr::new(from.parse().unwrap(), port);
                check_owner(what, (from, address(to)), "udp", Some("program-a"));
                let foreign = if from.is_ipv4() {
                    "192.0.2.1"
                } else {
                    "2001:db8::1"
                };
                let foreign = SocketAddr::new(foreign.parse().unwrap(), port);
                check_owner(
                    "the same port on another host",
                    (foreign, address(to)),
                    "udp",
                    None,
                );
            }
        }
        a.run("udp4");
        a.run("bind 127.0.0.1:0");
        let from = a.open("send 127.0.0.1:9");
        check_owner(
            "UDP bound to an address",
            (from, address("127.0.0.1:9")),
            "udp",
            Some("program-a"),
        );
        for option in ["reuse", "reuseport"] {
            a.run("udp4");
            a.run(option);
            let from = a.open("bind 127.0.0.1:0");
            b.run("udp4");
            b.run(option);
            assert_eq!(b.open(&format!("bind {from}")), from);
            check_owner(
                &format!("two UDP sockets with one port ({option})"),
                (from, address("127.0.0.1:9")),
                "udp",
                None,
            );
        }

        // One source port, two targets.
        a.run("tcp4");
        a.run("reuse");
        a.run("bind 127.0.0.1:0");
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let from = a.open(&format!("connect {}", target(0)));
        b.run("tcp4");
        b.run("reuse");
        println!("     {}", b.run(&format!("bind {from}")));
        let reused = b.run(&format!("connect {}", second.local_addr().unwrap()));
        println!("     {reused}");
        check_owner(
            "source port in use twice, first",
            (from, target(0)),
            "tcp",
            Some("program-a"),
        );
        check_owner(
            "source port in use twice, second",
            (from, second.local_addr().unwrap()),
            "tcp",
            Some("program-b"),
        );
    }

    fn processes(listeners: &[TcpListener; 2]) {
        let to = listeners[0].local_addr().unwrap();
        for thread in ["exec", "exec-thread"] {
            let mut a = Program::new(A);
            a.run("tcp4");
            let first = a.open(&format!("connect {to}"));
            a.run("tcp4");
            let second = a.open(&format!("connect {to}"));
            // Not seen before the exec, so only /proc of the new program could be read.
            a.send(&format!("{thread} {B}"));
            std::thread::sleep(Duration::from_millis(300));
            check_owner(
                &format!("connected before {thread}"),
                (second, to),
                "tcp",
                None,
            );
            a.run("tcp4");
            let third = a.open(&format!("connect {to}"));
            check_owner(
                &format!("connected after {thread}"),
                (third, to),
                "tcp",
                Some("program-b"),
            );
            let _ = first;
        }
        let mut a = Program::new(A);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        check_owner("before exec, cached", (from, to), "tcp", Some("program-a"));
        a.send(&format!("exec {B}"));
        std::thread::sleep(Duration::from_millis(300));
        check_owner("before exec, cached, after it", (from, to), "tcp", None);

        for (kind, network) in [("tcp4", "tcp"), ("udp4", "udp")] {
            let mut a = Program::new(A);
            a.run(kind);
            a.send(&format!("child {B}"));
            let verb = if kind == "tcp4" { "connect" } else { "send" };
            let from = a.open(&format!("{verb} {to}"));
            let from = SocketAddr::new("127.0.0.1".parse().unwrap(), from.port());
            check_owner(
                &format!("{kind} socket made by the parent, used by the child"),
                (from, to),
                network,
                Some("program-b"),
            );
        }
        let mut a = Program::new(A);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        a.send(&format!("child {B}"));
        a.run("tcp4");
        check_owner(
            "connected by the parent, kept by the child",
            (from, to),
            "tcp",
            Some("program-a"),
        );

        let mut a = Program::new(A);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        check_owner("before exit", (from, to), "tcp", Some("program-a"));
        a.run(&format!("orphan {B}"));
        a.child.wait().unwrap();
        check_owner("exited, seen before", (from, to), "tcp", Some("program-a"));

        // The process exits, a child keeps the socket, and another process gets the PID.
        let mut a = Program::new(A);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        let pid: i32 = a.run(&format!("orphan {A}")).parse().unwrap();
        a.child.wait().unwrap();
        check_owner("exited, not seen before", (from, to), "tcp", None);
        let mut taken = None;
        for _ in 0..50 {
            std::fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
            let b = Program::new(B);
            if b.child.id() as i32 == pid {
                taken = Some(b);
                break;
            }
        }
        check("PID used again", taken.as_ref().map(|_| "yes"), Some("yes"));
        check_owner("exited, PID used again", (from, to), "tcp", None);

        let mut wrong = 0;
        for i in 0..200 {
            let program = if i % 2 == 0 { "program-a" } else { "program-b" };
            let mut child = Program::new(&format!("/tmp/{program}"));
            child.run("tcp4");
            let from = child.open(&format!("connect {to}"));
            if i % 4 < 2 {
                child.run("close");
            }
            drop(child);
            let name = owner(from, to, "tcp").and_then(|o| o.name);
            wrong += usize::from(name.is_some_and(|name| name != program));
        }
        check(
            "wrong names for 200 short-lived processes",
            Some(&wrong.to_string()),
            Some("0"),
        );
    }

    fn namespaces() {
        // Both sides use the same addresses and ports.
        let listener = TcpListener::bind("127.0.0.1:7001").unwrap();
        let to = listener.local_addr().unwrap();
        // SAFETY: only system calls before exec.
        let mut command = Command::new("/tmp/selftest");
        let mut other = Program::spawn(unsafe {
            command
                .arg("namespace")
                .pre_exec(|| check_call(libc::unshare(libc::CLONE_NEWNET)).map(drop))
        });
        other.run("tcp4");
        other.run("bind 127.0.0.1:7002");
        let from = other.open(&format!("connect {to}"));
        check_owner("only in another network namespace", (from, to), "tcp", None);
        let mut a = Program::new(A);
        a.run("tcp4");
        a.run("bind 127.0.0.1:7002");
        assert_eq!(a.open(&format!("connect {to}")), from);
        check_owner(
            "in two network namespaces",
            (from, to),
            "tcp",
            Some("program-a"),
        );
        a.run("udp4");
        other.run("udp4");
        a.run("bind 0.0.0.0:7003");
        other.run("bind 0.0.0.0:7003");
        check_owner(
            "UDP in two network namespaces",
            (address("127.0.0.1:7003"), to),
            "udp",
            Some("program-a"),
        );
    }

    fn loaded_programs() -> usize {
        let output = Command::new("bpftool")
            .args(["prog", "show"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.contains(" name owner_"))
            .count()
    }

    fn wait_for_programs(count: usize) -> String {
        for _ in 0..50 {
            if loaded_programs() == count {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        loaded_programs().to_string()
    }

    fn instances(listeners: &[TcpListener; 2]) {
        let to = listeners[0].local_addr().unwrap();
        let mut second = Program::spawn(Command::new("/tmp/selftest").arg("instance"));
        second.run("ready");
        check(
            "programs of two instances",
            Some(&wait_for_programs(12)),
            Some("12"),
        );
        let mut a = Program::new(A);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        check_owner("this instance", (from, to), "tcp", Some("program-a"));
        check(
            "the other instance",
            Some(&second.run(&format!("{from} {to}"))),
            Some("program-a"),
        );
        // `kill` is SIGKILL.
        second.child.kill().unwrap();
        second.child.wait().unwrap();
        check(
            "after SIGKILL of one",
            Some(&wait_for_programs(6)),
            Some("6"),
        );
        check_owner("this instance still", (from, to), "tcp", Some("program-a"));
        start();
        check("start again", Some(&wait_for_programs(6)), Some("6"));
        check_owner(
            "a socket from before that",
            (from, to),
            "tcp",
            Some("program-a"),
        );
        stop();
        check("after stop", Some(&wait_for_programs(0)), Some("0"));
        assert!(owner(from, to, "tcp").is_none());
        std::thread::sleep(Duration::from_millis(1500));
        check(
            "loaded again by a lookup",
            Some(&wait_for_programs(6)),
            Some("6"),
        );
        check_owner("a socket from before stop", (from, to), "tcp", None);
        a.run("tcp4");
        let from = a.open(&format!("connect {to}"));
        check_owner("a new one", (from, to), "tcp", Some("program-a"));
    }

    fn percentiles(mut times: Vec<Duration>) -> String {
        times.sort();
        let at = |p: usize| times[(times.len() - 1) * p / 100].as_nanos() as f64 / 1000.0;
        format!("median {:.1} us, p95 {:.1} us", at(50), at(95))
    }

    fn bench(listeners: &[TcpListener; 2]) {
        let to = listeners[0].local_addr().unwrap();
        // Something for the other lookup to search through.
        let mut programs: Vec<_> = (0..100)
            .map(|i| Program::new(if i % 2 == 0 { A } else { B }))
            .collect();
        let mut connections = Vec::new();
        for program in &mut programs {
            for _ in 0..10 {
                program.run("tcp4");
                connections.push(program.open(&format!("connect {to}")));
            }
        }
        let time = |f: &dyn Fn(SocketAddr) -> bool| {
            let times = connections
                .iter()
                .map(|from| {
                    let start = Instant::now();
                    assert!(f(*from));
                    start.elapsed()
                })
                .collect();
            percentiles(times)
        };
        let ebpf = |from: SocketAddr| owner(from, to, "tcp").is_some_and(|o| o.path.is_some());
        println!(
            "BENCH eBPF, 100 processes, 1000 connections: {}",
            time(&ebpf)
        );
        println!("BENCH eBPF, processes known: {}", time(&ebpf));
        println!(
            "BENCH eBPF, UID only: {}",
            time(&|from| lookup(from, [to], "tcp", false).is_some())
        );
        println!(
            "BENCH /proc: {}",
            time(&|from| calibox_linux::socket_owner(from, None, "tcp", true)
                .is_some_and(|o| o.path.is_some()))
        );
        drop(programs);

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink = sink.local_addr().unwrap();
        // Median of the per-call time of many short rounds, switching every time.
        let mut results = [const { Vec::new() }; 6];
        for round in 0..60 {
            let on = round % 2 == 1;
            if on {
                start()
            } else {
                stop()
            }
            std::thread::sleep(Duration::from_millis(20));
            let calls = 2000;
            let begin = Instant::now();
            for _ in 0..calls {
                drop(socket(false, true).unwrap());
            }
            let made = begin.elapsed() / calls;
            let (mut connecting, count) = (Duration::ZERO, 300);
            for _ in 0..count {
                let fd = socket(false, false).unwrap();
                let (a, len) = raw_address(to, false);
                let begin = Instant::now();
                // SAFETY: the address is valid.
                check_call(unsafe { libc::connect(fd.as_raw_fd(), (&raw const a).cast(), len) })
                    .unwrap();
                connecting += begin.elapsed();
                set(&fd, libc::SO_LINGER, 0).ok();
            }
            let begin = Instant::now();
            for _ in 0..calls * 5 {
                udp.send_to(b"x", sink).unwrap();
            }
            let sent = begin.elapsed() / (calls * 5);
            for (i, time) in [made, connecting / count, sent].into_iter().enumerate() {
                results[i * 2 + usize::from(on)].push(time.as_nanos());
            }
        }
        for (i, name) in ["socket()+close()", "connect()", "unconnected sendto()"]
            .iter()
            .enumerate()
        {
            let median = |values: &mut Vec<u128>| {
                values.sort();
                values[values.len() / 2]
            };
            let [off, on] = [0, 1].map(|n| median(&mut results[i * 2 + n]));
            println!("BENCH {name}: {off} ns without, {on} ns with");
        }
        start();
    }

    fn accept_forever(listener: &TcpListener) {
        let listener = listener.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut open: std::collections::VecDeque<TcpStream> = Default::default();
            for stream in listener.incoming() {
                open.extend(stream);
                if open.len() > 3000 {
                    open.pop_front();
                }
            }
        });
    }

    pub fn main() {
        let args: Vec<_> = std::env::args().collect();
        match args.get(1).map(String::as_str) {
            Some("program") => return program(args.get(2)),
            Some("sleep") => return std::thread::sleep(Duration::from_secs(600)),
            Some("namespace") => {
                loopback_up();
                let listener = TcpListener::bind("127.0.0.1:7001").unwrap();
                accept_forever(&listener);
                return program(None);
            }
            _ => {}
        }
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_max_level(tracing::Level::INFO)
            .init();
        let begin = Instant::now();
        match args.get(1).map(String::as_str) {
            // Only tells whether it loads.
            Some("load") => {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                start();
                let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                let owner = owner(
                    stream.local_addr().unwrap(),
                    stream.peer_addr().unwrap(),
                    "tcp",
                );
                println!("LOAD {:?}", owner.and_then(|o| o.name));
                return;
            }
            Some("instance") => {
                start();
                for line in std::io::stdin().lines() {
                    let line = line.unwrap();
                    let name = line
                        .split_once(' ')
                        .and_then(|(from, to)| owner(address(from), address(to), "tcp")?.name);
                    println!("{}", name.as_deref().unwrap_or("-"));
                }
                return;
            }
            Some("pid-namespace") => {
                unshare(libc::CLONE_NEWPID);
                let status = Command::new("/proc/self/exe").arg("load").status().unwrap();
                assert!(status.success());
                return;
            }
            _ => {}
        }
        for path in [A, B, "/tmp/selftest"] {
            std::fs::copy("/proc/self/exe", path).unwrap();
        }
        let listeners = ["127.0.0.1:0", "[::1]:0"].map(|a| TcpListener::bind(a).unwrap());
        listeners.iter().for_each(accept_forever);
        let to = listeners[0].local_addr().unwrap();

        let mut old = Program::new(A);
        old.run("udp4");
        let udp = old.open("send 127.0.0.1:9");
        old.run("tcp4");
        let tcp = old.open(&format!("connect {to}"));
        old.run("tcp4");
        start();
        println!("BENCH loading: {} ms", begin.elapsed().as_millis());
        check_owner("TCP from before loading", (tcp, to), "tcp", None);
        check_owner(
            "UDP from before loading",
            (SocketAddr::new(to.ip(), udp.port()), to),
            "udp",
            None,
        );
        let late = old.open(&format!("connect {to}"));
        check_owner(
            "made before loading, connected after",
            (late, to),
            "tcp",
            None,
        );

        sockets(&listeners);
        processes(&listeners);
        namespaces();
        instances(&listeners);
        bench(&listeners);
        println!("FAILED {}", FAILED.load(Ordering::Relaxed));
    }
}
