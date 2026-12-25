//! Pure-Rust D-Bus Unix-domain-socket client for `systemd-resolved` (`org.freedesktop.resolve1`).
//! Configures per-link DNS servers, routing domain `~.`, default-route, cache flush, and automatic
//! self-healing re-registration if `systemd-resolved` restarts while TUN is active.
//! Zero reliance on `resolvectl` or external D-Bus libraries.

use std::{
    fs,
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;

const SYSTEM_BUS_PATH: &str = "/run/dbus/system_bus_socket";
const RESOLVED_SOCKET_PATH: &str = "/run/systemd/resolve/io.systemd.Resolve";
const RESOLVED_SERVICE: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVED_MANAGER_IFACE: &str = "org.freedesktop.resolve1.Manager";

const DBUS_SERVICE: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";

const MSG_METHOD_CALL: u8 = 1;
const MSG_METHOD_RETURN: u8 = 2;
const MSG_ERROR: u8 = 3;
const MSG_SIGNAL: u8 = 4;

#[inline]
fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn push_dbus_str(buf: &mut Vec<u8>, s: &str) {
    pad_to(buf, 4);
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn push_dbus_sig(buf: &mut Vec<u8>, sig: &str) {
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
}

fn push_header_field_str(fields: &mut Vec<u8>, code: u8, sig_char: u8, val: &str) {
    pad_to(fields, 8);
    fields.push(code);
    fields.push(1);
    fields.push(sig_char);
    fields.push(0);
    if sig_char == b'g' {
        push_dbus_sig(fields, val);
    } else {
        push_dbus_str(fields, val);
    }
}

fn build_method_call(
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    signature: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::with_capacity(128);
    push_header_field_str(&mut fields, 1, b'o', path);
    push_header_field_str(&mut fields, 2, b's', iface);
    push_header_field_str(&mut fields, 3, b's', member);
    push_header_field_str(&mut fields, 6, b's', dest);
    if !signature.is_empty() {
        push_header_field_str(&mut fields, 8, b'g', signature);
    }

    let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    msg.push(b'l'); // little-endian
    msg.push(MSG_METHOD_CALL);
    msg.push(0); // flags
    msg.push(1); // D-Bus protocol v1
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad_to(&mut msg, 8);
    msg.extend_from_slice(body);
    msg
}

struct DbusMessage {
    msg_type: u8,
    reply_serial: Option<u32>,
    member: Option<String>,
    body: Vec<u8>,
}

struct SystemBus {
    stream: UnixStream,
    next_serial: u32,
}

impl SystemBus {
    fn connect(timeout: Duration) -> io::Result<Self> {
        let mut stream = UnixStream::connect(SYSTEM_BUS_PATH)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;

        // SASL EXTERNAL authentication using effective UID encoded as lowercase ASCII hex.
        // SAFETY: geteuid is always safe.
        let uid = unsafe { libc::geteuid() };
        let uid_str = uid.to_string();
        let mut uid_hex = String::with_capacity(uid_str.len() * 2);
        for b in uid_str.bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut uid_hex, "{b:02x}");
        }
        let auth_cmd = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
        stream.write_all(auth_cmd.as_bytes())?;

        let mut line = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            if stream.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "D-Bus closed during SASL auth",
                ));
            }
            line.push(byte[0]);
            if line.len() > 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversized D-Bus SASL response",
                ));
            }
        }
        if !line.starts_with(b"OK ") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "D-Bus SASL auth rejected: {}",
                    String::from_utf8_lossy(&line).trim()
                ),
            ));
        }
        stream.write_all(b"BEGIN\r\n")?;

        let mut bus = Self {
            stream,
            next_serial: 1,
        };
        bus.call(DBUS_SERVICE, DBUS_PATH, DBUS_IFACE, "Hello", "", &[])?;
        Ok(bus)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn read_message(&mut self) -> io::Result<DbusMessage> {
        let mut fixed = [0u8; 16];
        self.stream.read_exact(&mut fixed)?;
        let le = match fixed[0] {
            b'l' => true,
            b'B' => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid D-Bus endian flag {other:#x}"),
                ));
            }
        };
        let u32_from = |b: &[u8]| -> u32 {
            let arr: [u8; 4] = b.try_into().unwrap();
            if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let msg_type = fixed[1];
        let body_len = u32_from(&fixed[4..8]) as usize;
        let fields_len = u32_from(&fixed[12..16]) as usize;
        if body_len > (1 << 20) || fields_len > (1 << 16) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message exceeds safety limit",
            ));
        }
        let fields_padded = (fields_len + 7) & !7;
        let mut fields_buf = vec![0u8; fields_padded];
        self.stream.read_exact(&mut fields_buf)?;
        let mut body = vec![0u8; body_len];
        self.stream.read_exact(&mut body)?;

        let (reply_serial, member) = parse_header_fields(&fields_buf[..fields_len], le);
        Ok(DbusMessage {
            msg_type,
            reply_serial,
            member,
            body,
        })
    }

    fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> io::Result<Vec<u8>> {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        let wire = build_method_call(serial, dest, path, iface, member, signature, body);
        self.stream.write_all(&wire)?;
        loop {
            let msg = self.read_message()?;
            if msg.reply_serial != Some(serial) {
                continue;
            }
            match msg.msg_type {
                MSG_METHOD_RETURN => return Ok(msg.body),
                MSG_ERROR => {
                    let detail = extract_first_string(&msg.body, true)
                        .unwrap_or_else(|| format!("{iface}.{member} failed"));
                    return Err(io::Error::other(detail));
                }
                _ => {}
            }
        }
    }
}

fn parse_header_fields(fields: &[u8], le: bool) -> (Option<u32>, Option<String>) {
    let u32_at = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b.try_into().unwrap();
        if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let mut off = 0usize;
    let mut reply_serial = None;
    let mut member = None;
    while off < fields.len() {
        off = (off + 7) & !7;
        if off + 4 > fields.len() {
            break;
        }
        let code = fields[off];
        let sig_len = fields[off + 1] as usize;
        off += 2;
        if off + sig_len + 1 > fields.len() {
            break;
        }
        let sig = &fields[off..off + sig_len];
        off += sig_len + 1;
        match sig {
            b"u" => {
                off = (off + 3) & !3;
                if off + 4 > fields.len() {
                    break;
                }
                let val = u32_at(&fields[off..off + 4]);
                off += 4;
                if code == 5 {
                    reply_serial = Some(val);
                }
            }
            b"s" | b"o" => {
                off = (off + 3) & !3;
                if off + 4 > fields.len() {
                    break;
                }
                let slen = u32_at(&fields[off..off + 4]) as usize;
                off += 4;
                if off + slen + 1 > fields.len() {
                    break;
                }
                if code == 3 {
                    member = String::from_utf8(fields[off..off + slen].to_vec()).ok();
                }
                off += slen + 1;
            }
            b"g" => {
                if off >= fields.len() {
                    break;
                }
                let glen = fields[off] as usize;
                off += 1 + glen + 1;
            }
            _ => break,
        }
    }
    (reply_serial, member)
}

fn extract_first_string(body: &[u8], le: bool) -> Option<String> {
    if body.len() < 4 {
        return None;
    }
    let len = if le {
        u32::from_le_bytes(body[0..4].try_into().ok()?) as usize
    } else {
        u32::from_be_bytes(body[0..4].try_into().ok()?) as usize
    };
    if 4 + len > body.len() {
        return None;
    }
    String::from_utf8(body[4..4 + len].to_vec()).ok()
}

fn parse_three_strings(body: &[u8]) -> Option<(String, String, String)> {
    let mut off = 0usize;
    let mut out = Vec::with_capacity(3);
    for _ in 0..3 {
        off = (off + 3) & !3;
        if off + 4 > body.len() {
            return None;
        }
        let len = u32::from_le_bytes(body[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + len + 1 > body.len() {
            return None;
        }
        out.push(String::from_utf8(body[off..off + len].to_vec()).ok()?);
        off += len + 1;
    }
    let mut it = out.into_iter();
    Some((it.next()?, it.next()?, it.next()?))
}

fn encode_set_link_dns(ifindex: i32, ips: &[IpAddr]) -> Vec<u8> {
    // Signature: ia(iay)
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&ifindex.to_le_bytes());
    let arr_len_pos = body.len();
    body.extend_from_slice(&0u32.to_le_bytes());
    pad_to(&mut body, 8); // struct alignment inside array
    let arr_start = body.len();
    for ip in ips {
        pad_to(&mut body, 8);
        match ip {
            IpAddr::V4(v4) => {
                body.extend_from_slice(&(libc::AF_INET).to_le_bytes());
                body.extend_from_slice(&4u32.to_le_bytes());
                body.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                body.extend_from_slice(&(libc::AF_INET6).to_le_bytes());
                body.extend_from_slice(&16u32.to_le_bytes());
                body.extend_from_slice(&v6.octets());
            }
        }
    }
    let arr_len = (body.len() - arr_start) as u32;
    body[arr_len_pos..arr_len_pos + 4].copy_from_slice(&arr_len.to_le_bytes());
    body
}

fn encode_set_link_domains(ifindex: i32, domains: &[(&str, bool)]) -> Vec<u8> {
    // Signature: ia(sb)
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&ifindex.to_le_bytes());
    let arr_len_pos = body.len();
    body.extend_from_slice(&0u32.to_le_bytes());
    pad_to(&mut body, 8);
    let arr_start = body.len();
    for &(dom, routing_only) in domains {
        pad_to(&mut body, 8);
        push_dbus_str(&mut body, dom);
        pad_to(&mut body, 4);
        body.extend_from_slice(&u32::from(routing_only).to_le_bytes());
    }
    let arr_len = (body.len() - arr_start) as u32;
    body[arr_len_pos..arr_len_pos + 4].copy_from_slice(&arr_len.to_le_bytes());
    body
}

fn encode_set_link_default_route(ifindex: i32, enable: bool) -> Vec<u8> {
    // Signature: ib
    let mut body = Vec::with_capacity(8);
    body.extend_from_slice(&ifindex.to_le_bytes());
    body.extend_from_slice(&u32::from(enable).to_le_bytes());
    body
}

fn apply_resolved_link(ifindex: i32, dns_ips: &[IpAddr]) -> io::Result<()> {
    let mut bus = SystemBus::connect(Duration::from_secs(2))?;
    let dns_body = encode_set_link_dns(ifindex, dns_ips);
    let mut last_err = None;
    for attempt in 0..6 {
        match bus.call(
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            RESOLVED_MANAGER_IFACE,
            "SetLinkDNS",
            "ia(iay)",
            &dns_body,
        ) {
            Ok(_) => {
                last_err = None;
                break;
            }
            Err(err) => {
                last_err = Some(err);
                if attempt < 5 {
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        }
    }
    if let Some(err) = last_err {
        return Err(err);
    }

    let dom_body = encode_set_link_domains(ifindex, &[(".", true)]);
    if let Err(err) = bus.call(
        RESOLVED_SERVICE,
        RESOLVED_PATH,
        RESOLVED_MANAGER_IFACE,
        "SetLinkDomains",
        "ia(sb)",
        &dom_body,
    ) {
        let _ = bus.call(
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            RESOLVED_MANAGER_IFACE,
            "RevertLink",
            "i",
            &ifindex.to_le_bytes(),
        );
        return Err(err);
    }

    let def_body = encode_set_link_default_route(ifindex, true);
    if let Err(err) = bus.call(
        RESOLVED_SERVICE,
        RESOLVED_PATH,
        RESOLVED_MANAGER_IFACE,
        "SetLinkDefaultRoute",
        "ib",
        &def_body,
    ) {
        let _ = bus.call(
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            RESOLVED_MANAGER_IFACE,
            "RevertLink",
            "i",
            &ifindex.to_le_bytes(),
        );
        return Err(err);
    }

    let _ = bus.call(
        RESOLVED_SERVICE,
        RESOLVED_PATH,
        RESOLVED_MANAGER_IFACE,
        "FlushCaches",
        "",
        &[],
    );
    Ok(())
}

fn revert_resolved_link(ifindex: i32) {
    if let Ok(mut bus) = SystemBus::connect(Duration::from_millis(1200)) {
        let _ = bus.call(
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            RESOLVED_MANAGER_IFACE,
            "RevertLink",
            "i",
            &ifindex.to_le_bytes(),
        );
        let _ = bus.call(
            RESOLVED_SERVICE,
            RESOLVED_PATH,
            RESOLVED_MANAGER_IFACE,
            "FlushCaches",
            "",
            &[],
        );
    }
}

pub(crate) struct ResolvedGuard {
    device: String,
    ifindex: i32,
    stop: Arc<AtomicBool>,
    watcher: Option<std::thread::JoinHandle<()>>,
}

impl ResolvedGuard {
    pub(crate) fn install(
        device: &str,
        auto_route: bool,
        dns_enabled: bool,
        address_nets: &[IpNet],
        excluded: &[IpNet],
        tun_dns_peers_fn: fn(&[IpNet], &[IpNet]) -> Vec<IpAddr>,
        stub_detect_fn: fn(&str) -> bool,
    ) -> Option<Self> {
        if !auto_route || !dns_enabled {
            return None;
        }
        if !Path::new(SYSTEM_BUS_PATH).exists() || !Path::new(RESOLVED_SOCKET_PATH).exists() {
            return None;
        }
        let resolv = fs::read_to_string("/etc/resolv.conf").ok()?;
        if !stub_detect_fn(&resolv) {
            return None;
        }
        let ifindex = match crate::netlink::if_index(device) {
            Ok(idx) => idx as i32,
            Err(err) => {
                tracing::warn!(device, %err, "cannot resolve TUN ifindex for systemd-resolved");
                return None;
            }
        };
        let dns_ips = tun_dns_peers_fn(address_nets, excluded);
        if dns_ips.is_empty() {
            tracing::warn!(
                device,
                "systemd-resolved active but no non-excluded TUN peer DNS address available"
            );
            return None;
        }
        if let Err(err) = apply_resolved_link(ifindex, &dns_ips) {
            tracing::warn!(
                device,
                ifindex,
                %err,
                "failed to configure systemd-resolved DNS on TUN over D-Bus"
            );
            return None;
        }
        tracing::info!(
            device,
            ifindex,
            ?dns_ips,
            "systemd-resolved DNS configured on TUN natively over D-Bus"
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let dev_name = device.to_owned();
        let ips_bg = dns_ips;
        let watcher = std::thread::Builder::new()
            .name("calibox-resolved-watch".into())
            .spawn(move || watch_resolved_restarts(dev_name, ifindex, ips_bg, stop_bg))
            .ok();

        Some(Self {
            device: device.to_owned(),
            ifindex,
            stop,
            watcher,
        })
    }
}

fn reapply_for_reason(
    device: &str,
    fallback_ifindex: i32,
    dns_ips: &[IpAddr],
    reason: &'static str,
) {
    let current_idx = match crate::netlink::if_index(device) {
        Ok(u) => u as i32,
        Err(_) if fallback_ifindex > 0 => fallback_ifindex,
        Err(_) => return,
    };
    if let Err(err) = apply_resolved_link(current_idx, dns_ips) {
        tracing::warn!(
            device = %device,
            ifindex = current_idx,
            reason,
            %err,
            "failed to re-apply systemd-resolved DNS on TUN"
        );
    } else {
        tracing::info!(
            device = %device,
            ifindex = current_idx,
            reason,
            "re-applied systemd-resolved DNS and flushed cache on TUN"
        );
    }
}

fn connect_watch_bus() -> Option<SystemBus> {
    let mut bus = SystemBus::connect(Duration::from_secs(2)).ok()?;
    let rule = "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.resolve1'";
    let mut match_body = Vec::new();
    push_dbus_str(&mut match_body, rule);
    bus.call(
        DBUS_SERVICE,
        DBUS_PATH,
        DBUS_IFACE,
        "AddMatch",
        "s",
        &match_body,
    )
    .ok()?;
    let _ = bus.set_read_timeout(Some(Duration::from_millis(200)));
    Some(bus)
}

fn watch_resolved_restarts(
    device: String,
    ifindex: i32,
    dns_ips: Vec<IpAddr>,
    stop: Arc<AtomicBool>,
) {
    let mut last_net_gen = calibox_transport::net::network_generation();
    let mut bus = connect_watch_bus();

    while !stop.load(Ordering::Relaxed) {
        let cur_gen = calibox_transport::net::network_generation();
        if cur_gen != last_net_gen {
            last_net_gen = cur_gen;
            reapply_for_reason(&device, ifindex, &dns_ips, "physical-network-change");
        }

        let Some(active_bus) = bus.as_mut() else {
            for _ in 0..5 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            bus = connect_watch_bus();
            continue;
        };

        match active_bus.read_message() {
            Ok(msg)
                if msg.msg_type == MSG_SIGNAL
                    && msg.member.as_deref() == Some("NameOwnerChanged") =>
            {
                if let Some((name, _old_owner, new_owner)) = parse_three_strings(&msg.body)
                    && name == RESOLVED_SERVICE
                    && !new_owner.is_empty()
                    && !stop.load(Ordering::Relaxed)
                {
                    reapply_for_reason(&device, ifindex, &dns_ips, "resolved-restart");
                }
            }
            Ok(_) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                bus = None;
            }
        }
    }
}

impl Drop for ResolvedGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.watcher.take() {
            let _ = handle.join();
        }
        let idx = crate::netlink::if_index(&self.device)
            .map(|u| u as i32)
            .unwrap_or(self.ifindex);
        revert_resolved_link(idx);
    }
}
