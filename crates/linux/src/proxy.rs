//! Pure-Rust GNOME desktop system proxy integration via native `dconf` GVDB binary database
//! reads + D-Bus session bus `ca.desrt.dconf.Writer.Change` GVariant changeset writes
//! (plus native `glib-2.0/settings/keyfile` INI support when `GSETTINGS_BACKEND=keyfile`).
//! Zero reliance on `gsettings` / `dconf` CLI binaries or `std::process::Command`.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixSocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

const ROOT: &str = "org.gnome.system.proxy";
const HTTP: &str = "org.gnome.system.proxy.http";
const HTTPS: &str = "org.gnome.system.proxy.https";
const FTP: &str = "org.gnome.system.proxy.ftp";
const SOCKS: &str = "org.gnome.system.proxy.socks";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Key(&'static str, &'static str);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ValueKind {
    Str,
    Bool,
    Int32,
}

struct KeySpec {
    dconf_path: &'static str,
    ini_group: &'static str,
    key_name: &'static str,
    kind: ValueKind,
    default_val: &'static str,
}

fn lookup_key_spec(schema: &str, key: &str) -> Result<KeySpec> {
    let spec = match (schema, key) {
        (ROOT, "mode") => KeySpec {
            dconf_path: "/system/proxy/mode",
            ini_group: "system/proxy",
            key_name: "mode",
            kind: ValueKind::Str,
            default_val: "'none'",
        },
        (HTTP, "use-authentication") => KeySpec {
            dconf_path: "/system/proxy/http/use-authentication",
            ini_group: "system/proxy/http",
            key_name: "use-authentication",
            kind: ValueKind::Bool,
            default_val: "false",
        },
        (HTTP, "host") => KeySpec {
            dconf_path: "/system/proxy/http/host",
            ini_group: "system/proxy/http",
            key_name: "host",
            kind: ValueKind::Str,
            default_val: "''",
        },
        (HTTP, "port") => KeySpec {
            dconf_path: "/system/proxy/http/port",
            ini_group: "system/proxy/http",
            key_name: "port",
            kind: ValueKind::Int32,
            default_val: "8080",
        },
        (HTTPS, "host") => KeySpec {
            dconf_path: "/system/proxy/https/host",
            ini_group: "system/proxy/https",
            key_name: "host",
            kind: ValueKind::Str,
            default_val: "''",
        },
        (HTTPS, "port") => KeySpec {
            dconf_path: "/system/proxy/https/port",
            ini_group: "system/proxy/https",
            key_name: "port",
            kind: ValueKind::Int32,
            default_val: "0",
        },
        (FTP, "host") => KeySpec {
            dconf_path: "/system/proxy/ftp/host",
            ini_group: "system/proxy/ftp",
            key_name: "host",
            kind: ValueKind::Str,
            default_val: "''",
        },
        (SOCKS, "host") => KeySpec {
            dconf_path: "/system/proxy/socks/host",
            ini_group: "system/proxy/socks",
            key_name: "host",
            kind: ValueKind::Str,
            default_val: "''",
        },
        (SOCKS, "port") => KeySpec {
            dconf_path: "/system/proxy/socks/port",
            ini_group: "system/proxy/socks",
            key_name: "port",
            kind: ValueKind::Int32,
            default_val: "0",
        },
        _ => bail!("unsupported proxy setting {schema} {key}"),
    };
    Ok(spec)
}

trait Runner: Send + Sync {
    fn run(&self, args: &[&str]) -> Result<String>;
}

// Avoid two guards in this process restoring each other's snapshots.
static ACTIVE: AtomicBool = AtomicBool::new(false);

struct NativeDesktopProxy;

impl Runner for NativeDesktopProxy {
    fn run(&self, args: &[&str]) -> Result<String> {
        match args {
            ["get", schema, key] => {
                let spec = lookup_key_spec(schema, key)?;
                if uses_keyfile_backend() {
                    keyfile_get(&spec)
                } else {
                    dconf_get(&spec)
                }
            }
            ["set", schema, key, value] => {
                let spec = lookup_key_spec(schema, key)?;
                if uses_keyfile_backend() {
                    keyfile_set(&spec, value)?;
                } else {
                    dconf_set(&spec, value)?;
                }
                Ok(String::new())
            }
            _ => bail!("unexpected system proxy operation"),
        }
    }
}

impl Drop for NativeDesktopProxy {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

fn uses_keyfile_backend() -> bool {
    env::var_os("GSETTINGS_BACKEND").is_some_and(|v| v == "keyfile")
}

fn xdg_config_home() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("XDG_CONFIG_HOME")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    if let Some(home) = env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".config"));
    }
    bail!("neither XDG_CONFIG_HOME nor HOME is set")
}

fn dconf_db_name() -> String {
    if let Ok(profile) = env::var("DCONF_PROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            let prof_path = if trimmed.starts_with('/') {
                PathBuf::from(trimmed)
            } else {
                PathBuf::from("/etc/dconf/profile").join(trimmed)
            };
            if let Ok(text) = fs::read_to_string(prof_path) {
                for line in text.lines() {
                    let line = line.trim();
                    if let Some(rest) = line.strip_prefix("user-db:") {
                        let name = rest.trim();
                        if !name.is_empty() && !name.contains('/') {
                            return name.to_owned();
                        }
                    }
                }
            }
        }
    }
    "user".to_owned()
}

// ---------------- GVariant Value Formatting & Encoding ----------------

fn parse_gvariant_string(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    ensure!(
        bytes.len() >= 2
            && (bytes[0] == b'\'' || bytes[0] == b'"')
            && bytes[bytes.len() - 1] == bytes[0],
        "invalid GVariant string literal {raw:?}"
    );
    let quote = bytes[0] as char;
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let Some(esc) = chars.next() else {
                bail!("unterminated escape in GVariant string {raw:?}");
            };
            match esc {
                '\\' => out.push('\\'),
                '\'' => out.push('\''),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else if c == quote {
            bail!("unescaped quote in GVariant string {raw:?}");
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn format_gvariant_string(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                other => out.push(other),
            }
        }
        out.push('"');
        out
    } else {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('\'');
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\'' => out.push_str("\\'"),
                other => out.push(other),
            }
        }
        out.push('\'');
        out
    }
}

fn encode_gvariant_v(kind: ValueKind, text: &str) -> Result<Vec<u8>> {
    match kind {
        ValueKind::Str => {
            let s = parse_gvariant_string(text)?;
            ensure!(
                !s.contains('\0'),
                "NUL byte not permitted in GVariant string"
            );
            let mut out = Vec::with_capacity(s.len() + 3);
            out.extend_from_slice(s.as_bytes());
            out.push(0); // string NUL terminator
            out.push(0); // GVariant variant separator
            out.push(b's');
            Ok(out)
        }
        ValueKind::Bool => {
            let b = match text {
                "true" => 1u8,
                "false" => 0u8,
                _ => bail!("invalid GVariant boolean {text:?}"),
            };
            Ok(vec![b, 0, b'b'])
        }
        ValueKind::Int32 => {
            let n: i32 = text
                .parse()
                .with_context(|| format!("invalid GVariant int32 {text:?}"))?;
            let mut out = Vec::with_capacity(6);
            out.extend_from_slice(&n.to_le_bytes());
            out.push(0);
            out.push(b'i');
            Ok(out)
        }
    }
}

fn decode_gvariant_v(raw: &[u8]) -> Result<String> {
    let Some(sep) = raw.iter().rposition(|&b| b == 0) else {
        bail!("malformed GVariant variant (missing type separator)");
    };
    let payload = &raw[..sep];
    let sig = &raw[sep + 1..];
    match sig {
        b"s" => {
            ensure!(
                payload.last() == Some(&0),
                "malformed GVariant string payload"
            );
            let s = std::str::from_utf8(&payload[..payload.len() - 1])
                .context("invalid UTF-8 in GVariant string")?;
            Ok(format_gvariant_string(s))
        }
        b"b" => {
            ensure!(payload.len() == 1, "malformed GVariant boolean payload");
            Ok(if payload[0] != 0 {
                "true".to_owned()
            } else {
                "false".to_owned()
            })
        }
        b"i" => {
            ensure!(payload.len() == 4, "malformed GVariant int32 payload");
            let val = i32::from_le_bytes(payload.try_into().unwrap());
            Ok(val.to_string())
        }
        b"u" => {
            ensure!(payload.len() == 4, "malformed GVariant uint32 payload");
            let val = u32::from_le_bytes(payload.try_into().unwrap());
            Ok(val.to_string())
        }
        other => bail!(
            "unsupported GVariant type signature {:?}",
            String::from_utf8_lossy(other)
        ),
    }
}

fn append_gvariant_framing_offset(buf: &mut Vec<u8>, offset: usize) -> Result<()> {
    // Choose smallest offset width W (1, 2, or 4) such that buf.len() + W fits in W bytes.
    if buf.len() < u8::MAX as usize && offset <= u8::MAX as usize {
        buf.push(offset as u8);
    } else if buf.len() <= (u16::MAX as usize - 2) && offset <= u16::MAX as usize {
        buf.extend_from_slice(&(offset as u16).to_le_bytes());
    } else if buf.len() <= (u32::MAX as usize - 4) && offset <= u32::MAX as usize {
        buf.extend_from_slice(&(offset as u32).to_le_bytes());
    } else {
        bail!("GVariant container too large");
    }
    Ok(())
}

/// Encode a single-entry `a{smv}` GVariant changeset for `ca.desrt.dconf.Writer.Change(ay)`.
fn encode_dconf_changeset(dconf_path: &str, gv_v: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut entry = Vec::with_capacity(dconf_path.len() + 32);
    entry.extend_from_slice(dconf_path.as_bytes());
    entry.push(0);
    let key_end = entry.len();
    while !entry.len().is_multiple_of(8) {
        entry.push(0);
    }
    if let Some(v) = gv_v {
        entry.extend_from_slice(v);
        entry.push(0); // Maybe<v> Just(...) marker byte
    }
    append_gvariant_framing_offset(&mut entry, key_end)?;

    let entry_end = entry.len();
    let mut array = entry;
    append_gvariant_framing_offset(&mut array, entry_end)?;
    Ok(array)
}

// ---------------- Native dconf GVDB Binary Reader ----------------

fn gvdb_djb_hash(key: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in key {
        let signed = (b as i8) as i32;
        h = h.wrapping_mul(33).wrapping_add(signed as u32);
    }
    h
}

fn gvdb_item_path(
    data: &[u8],
    ht: &[u8],
    items_off: usize,
    n_items: usize,
    mut idx: usize,
) -> Option<Vec<u8>> {
    let mut segments: Vec<&[u8]> = Vec::new();
    for _ in 0..32 {
        if idx >= n_items {
            return None;
        }
        let ioff = items_off + idx * 24;
        let parent = i32::from_le_bytes(ht[ioff + 4..ioff + 8].try_into().ok()?);
        let k_off = u32::from_le_bytes(ht[ioff + 8..ioff + 12].try_into().ok()?) as usize;
        let k_size = u16::from_le_bytes(ht[ioff + 12..ioff + 14].try_into().ok()?) as usize;
        let seg = data.get(k_off..k_off.checked_add(k_size)?)?;
        segments.push(seg);
        if parent < 0 {
            let total: usize = segments.iter().map(|s| s.len()).sum();
            let mut full = Vec::with_capacity(total);
            for s in segments.into_iter().rev() {
                full.extend_from_slice(s);
            }
            return Some(full);
        }
        idx = parent as usize;
    }
    None
}

fn gvdb_lookup_gvariant<'a>(data: &'a [u8], dconf_path: &str) -> Result<Option<&'a [u8]>> {
    ensure!(
        data.len() >= 24 && &data[0..8] == b"GVariant",
        "unsupported or big-endian dconf GVDB header"
    );
    let v0 = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let v1 = u32::from_le_bytes(data[12..16].try_into().unwrap());
    ensure!(v0 == 0 && v1 == 0, "unsupported GVDB version ({v0}, {v1})");

    let root_start = u32::from_le_bytes(data[16..20].try_into().unwrap()) as usize;
    let root_end = u32::from_le_bytes(data[20..24].try_into().unwrap()) as usize;
    if root_start == 0 && root_end == 0 {
        return Ok(None);
    }
    ensure!(
        root_start <= root_end && root_end <= data.len() && root_end - root_start >= 8,
        "corrupt GVDB root table pointer"
    );
    let ht = &data[root_start..root_end];
    let bloom_words = (u32::from_le_bytes(ht[0..4].try_into().unwrap()) & ((1 << 27) - 1)) as usize;
    let n_buckets = u32::from_le_bytes(ht[4..8].try_into().unwrap()) as usize;
    if n_buckets == 0 {
        return Ok(None);
    }
    let buckets_off = 8usize
        .checked_add(bloom_words.checked_mul(4).context("GVDB bloom overflow")?)
        .context("GVDB offset overflow")?;
    let items_off = buckets_off
        .checked_add(n_buckets.checked_mul(4).context("GVDB buckets overflow")?)
        .context("GVDB items offset overflow")?;
    ensure!(items_off <= ht.len(), "truncated GVDB hash table");
    let n_items = (ht.len() - items_off) / 24;
    if n_items == 0 {
        return Ok(None);
    }

    let target = dconf_path.as_bytes();
    let target_hash = gvdb_djb_hash(target);
    let bucket = (target_hash as usize) % n_buckets;
    let boff = buckets_off + bucket * 4;
    let start_item = u32::from_le_bytes(ht[boff..boff + 4].try_into().unwrap()) as usize;

    let check_item = |idx: usize| -> Option<&'a [u8]> {
        let ioff = items_off + idx * 24;
        let hv = u32::from_le_bytes(ht[ioff..ioff + 4].try_into().ok()?);
        let typ = ht[ioff + 14];
        if hv != target_hash || typ != b'v' {
            return None;
        }
        let path = gvdb_item_path(data, ht, items_off, n_items, idx)?;
        if path != target {
            return None;
        }
        let v_start = u32::from_le_bytes(ht[ioff + 16..ioff + 20].try_into().ok()?) as usize;
        let v_end = u32::from_le_bytes(ht[ioff + 20..ioff + 24].try_into().ok()?) as usize;
        if v_start > v_end || v_end > data.len() {
            return None;
        }
        Some(&data[v_start..v_end])
    };

    if start_item < n_items {
        for idx in start_item..n_items {
            let ioff = items_off + idx * 24;
            let hv = u32::from_le_bytes(ht[ioff..ioff + 4].try_into().unwrap());
            if (hv as usize) % n_buckets != bucket {
                break;
            }
            if let Some(found) = check_item(idx) {
                return Ok(Some(found));
            }
        }
    }
    Ok(None)
}

fn dconf_get(spec: &KeySpec) -> Result<String> {
    let db_path = xdg_config_home()?.join("dconf").join(dconf_db_name());
    let data = match fs::read(&db_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(spec.default_val.to_owned());
        }
        Err(err) => {
            return Err(err).with_context(|| format!("read dconf database {}", db_path.display()));
        }
    };
    match gvdb_lookup_gvariant(&data, spec.dconf_path)? {
        Some(raw_v) => decode_gvariant_v(raw_v),
        None => Ok(spec.default_val.to_owned()),
    }
}

// ---------------- Native D-Bus Session Bus Client for ca.desrt.dconf.Writer ----------------

const MSG_METHOD_CALL: u8 = 1;
const MSG_METHOD_RETURN: u8 = 2;
const MSG_ERROR: u8 = 3;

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

fn push_header_field(fields: &mut Vec<u8>, code: u8, sig_char: u8, val: &str) {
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

fn percent_unescape(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn connect_session_bus(timeout: Duration) -> Result<UnixStream> {
    let mut last_err: Option<io::Error> = None;

    if let Ok(raw_addr) = env::var("DBUS_SESSION_BUS_ADDRESS") {
        for entry in raw_addr.split(';') {
            let entry = entry.trim();
            let Some(params) = entry.strip_prefix("unix:") else {
                continue;
            };
            let mut path_val: Option<Vec<u8>> = None;
            let mut abstract_val: Option<Vec<u8>> = None;
            for kv in params.split(',') {
                if let Some((k, v)) = kv.split_once('=') {
                    match k.trim() {
                        "path" => path_val = Some(percent_unescape(v)),
                        "abstract" => abstract_val = Some(percent_unescape(v)),
                        _ => {}
                    }
                }
            }
            let attempt = if let Some(abs) = abstract_val {
                UnixSocketAddr::from_abstract_name(&abs)
                    .and_then(|addr| UnixStream::connect_addr(&addr))
            } else if let Some(p) = path_val {
                use std::os::unix::ffi::OsStrExt;
                UnixStream::connect(std::ffi::OsStr::from_bytes(&p))
            } else {
                continue;
            };
            match attempt {
                Ok(stream) => {
                    stream.set_read_timeout(Some(timeout))?;
                    stream.set_write_timeout(Some(timeout))?;
                    return Ok(stream);
                }
                Err(err) => last_err = Some(err),
            }
        }
    }

    let mut fallback_paths = Vec::new();
    if let Some(xdg_rt) = env::var_os("XDG_RUNTIME_DIR")
        && !xdg_rt.is_empty()
    {
        fallback_paths.push(PathBuf::from(xdg_rt).join("bus"));
    }
    // SAFETY: geteuid is thread-safe and infallible.
    let euid = unsafe { libc::geteuid() };
    fallback_paths.push(PathBuf::from(format!("/run/user/{euid}/bus")));

    for p in fallback_paths {
        match UnixStream::connect(&p) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "D-Bus session bus socket not found",
        )
    }))
    .context("connect to D-Bus session bus")
}

#[allow(clippy::too_many_arguments)]
fn dbus_session_call(
    stream: &mut UnixStream,
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    signature: &str,
    body: &[u8],
) -> Result<()> {
    let mut fields = Vec::with_capacity(128);
    push_header_field(&mut fields, 1, b'o', path);
    push_header_field(&mut fields, 2, b's', iface);
    push_header_field(&mut fields, 3, b's', member);
    push_header_field(&mut fields, 6, b's', dest);
    if !signature.is_empty() {
        push_header_field(&mut fields, 8, b'g', signature);
    }

    let mut msg = Vec::with_capacity(16 + fields.len() + 8 + body.len());
    msg.push(b'l');
    msg.push(MSG_METHOD_CALL);
    msg.push(0);
    msg.push(1);
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&serial.to_le_bytes());
    msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    msg.extend_from_slice(&fields);
    pad_to(&mut msg, 8);
    msg.extend_from_slice(body);

    stream.write_all(&msg)?;

    loop {
        let mut hdr = [0u8; 16];
        stream.read_exact(&mut hdr)?;
        let le = match hdr[0] {
            b'l' => true,
            b'B' => false,
            _ => bail!("invalid D-Bus message endianness"),
        };
        let rd_u32 = |b: &[u8]| -> u32 {
            let arr: [u8; 4] = b.try_into().unwrap();
            if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let msg_type = hdr[1];
        let body_len = rd_u32(&hdr[4..8]) as usize;
        let fields_len = rd_u32(&hdr[12..16]) as usize;
        ensure!(
            fields_len <= 64 * 1024 && body_len <= 256 * 1024,
            "oversized D-Bus reply"
        );
        let fields_padded = (fields_len + 7) & !7;
        let mut fbuf = vec![0u8; fields_padded];
        if fields_padded > 0 {
            stream.read_exact(&mut fbuf)?;
        }
        let mut bbuf = vec![0u8; body_len];
        if body_len > 0 {
            stream.read_exact(&mut bbuf)?;
        }

        // Parse reply_serial (header field code 5, signature 'u').
        let mut reply_serial = None;
        let mut pos = 0usize;
        while pos < fields_len {
            let rem = pos % 8;
            if rem != 0 {
                pos += 8 - rem;
            }
            if pos + 4 > fields_len {
                break;
            }
            let code = fbuf[pos];
            let sig_len = fbuf[pos + 1] as usize;
            if pos + 2 + sig_len + 1 > fields_len {
                break;
            }
            let sig_byte = fbuf[pos + 2];
            pos += 2 + sig_len + 1;
            match sig_byte {
                b'u' => {
                    let r = pos % 4;
                    if r != 0 {
                        pos += 4 - r;
                    }
                    if pos + 4 > fields_len {
                        break;
                    }
                    let v = rd_u32(&fbuf[pos..pos + 4]);
                    pos += 4;
                    if code == 5 {
                        reply_serial = Some(v);
                    }
                }
                b's' | b'o' => {
                    let r = pos % 4;
                    if r != 0 {
                        pos += 4 - r;
                    }
                    if pos + 4 > fields_len {
                        break;
                    }
                    let slen = rd_u32(&fbuf[pos..pos + 4]) as usize;
                    pos += 4 + slen + 1;
                }
                b'g' => {
                    if pos >= fields_len {
                        break;
                    }
                    let glen = fbuf[pos] as usize;
                    pos += 1 + glen + 1;
                }
                _ => break,
            }
        }

        if reply_serial == Some(serial) {
            if msg_type == MSG_METHOD_RETURN {
                return Ok(());
            }
            if msg_type == MSG_ERROR {
                bail!("D-Bus ca.desrt.dconf.Writer.Change returned an error");
            }
        }
    }
}

fn dconf_set(spec: &KeySpec, value: &str) -> Result<()> {
    let gv = encode_gvariant_v(spec.kind, value)?;
    let changeset = encode_dconf_changeset(spec.dconf_path, Some(&gv))?;

    let mut stream = connect_session_bus(Duration::from_secs(3))?;
    // SAFETY: geteuid is thread-safe and infallible.
    let uid_str = unsafe { libc::geteuid() }.to_string();
    let mut uid_hex = String::with_capacity(uid_str.len() * 2);
    for &b in uid_str.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut uid_hex, "{b:02x}");
    }
    let auth = format!("\0AUTH EXTERNAL {uid_hex}\r\n");
    stream.write_all(auth.as_bytes())?;

    let mut line = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        line.push(byte[0]);
        ensure!(line.len() <= 1024, "D-Bus SASL handshake line too long");
        if line.ends_with(b"\r\n") {
            break;
        }
    }
    ensure!(
        line.starts_with(b"OK "),
        "D-Bus session SASL EXTERNAL rejected"
    );
    stream.write_all(b"BEGIN\r\n")?;

    dbus_session_call(
        &mut stream,
        1,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        "",
        &[],
    )
    .context("D-Bus Hello failed")?;

    let writer_path = format!("/ca/desrt/dconf/Writer/{}", dconf_db_name());
    let mut body = Vec::with_capacity(4 + changeset.len());
    body.extend_from_slice(&(changeset.len() as u32).to_le_bytes());
    body.extend_from_slice(&changeset);
    dbus_session_call(
        &mut stream,
        2,
        "ca.desrt.dconf",
        &writer_path,
        "ca.desrt.dconf.Writer",
        "Change",
        "ay",
        &body,
    )
    .with_context(|| format!("dconf Change failed for {}", spec.dconf_path))?;
    Ok(())
}

// ---------------- Native glib-2.0/settings/keyfile INI Reader/Writer ----------------

fn keyfile_path() -> Result<PathBuf> {
    Ok(xdg_config_home()?.join("glib-2.0/settings/keyfile"))
}

fn keyfile_get_from_str(contents: &str, spec: &KeySpec) -> String {
    let mut current_group: Option<&str> = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(grp) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_group = Some(grp.trim());
            continue;
        }
        if current_group == Some(spec.ini_group)
            && let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == spec.key_name
        {
            return v.trim().to_owned();
        }
    }
    spec.default_val.to_owned()
}

fn keyfile_get(spec: &KeySpec) -> Result<String> {
    let path = keyfile_path()?;
    match fs::read_to_string(&path) {
        Ok(contents) => Ok(keyfile_get_from_str(&contents, spec)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(spec.default_val.to_owned()),
        Err(err) => Err(err).with_context(|| format!("read GSettings keyfile {}", path.display())),
    }
}

fn keyfile_update_str(existing: &str, spec: &KeySpec, value: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut in_target_group = false;
    let mut saw_target_group = false;
    let mut updated = false;

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if let Some(grp) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if in_target_group && !updated {
                lines.push(format!("{}={value}", spec.key_name));
                updated = true;
            }
            in_target_group = grp.trim() == spec.ini_group;
            if in_target_group {
                saw_target_group = true;
            }
            lines.push(raw_line.to_owned());
            continue;
        }
        if in_target_group
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((k, _)) = trimmed.split_once('=')
            && k.trim() == spec.key_name
        {
            if !updated {
                lines.push(format!("{}={value}", spec.key_name));
                updated = true;
            }
            continue;
        }
        lines.push(raw_line.to_owned());
    }

    if in_target_group && !updated {
        lines.push(format!("{}={value}", spec.key_name));
    } else if !saw_target_group {
        if !lines.is_empty() && !lines.last().is_some_and(String::is_empty) {
            lines.push(String::new());
        }
        lines.push(format!("[{}]", spec.ini_group));
        lines.push(format!("{}={value}", spec.key_name));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn keyfile_set(spec: &KeySpec, value: &str) -> Result<()> {
    // Validate GVariant literal before writing.
    let _ = encode_gvariant_v(spec.kind, value)?;

    let path = keyfile_path()?;
    let parent = path
        .parent()
        .context("invalid GSettings keyfile parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create keyfile directory {}", parent.display()))?;
    let existing = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err).with_context(|| format!("read {}", path.display())),
    };
    let next = keyfile_update_str(&existing, spec, value);
    write_atomic(&path, next.as_bytes())
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().context("missing parent dir")?;
    let pid = std::process::id();
    let tmp = parent.join(format!(
        ".{}.calibox.{pid}.tmp",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("keyfile")
    ));
    fs::write(&tmp, bytes).with_context(|| format!("write temporary file {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("rename {} to {}", tmp.display(), target.display()));
    }
    Ok(())
}

/// Temporarily point GNOME's manual proxy at an HTTP or SOCKS5 listener.
/// Keep the returned guard alive until shutdown.
pub fn system_proxy(kind: &str, listen: SocketAddr) -> Result<Guard> {
    ensure!(
        !ACTIVE.swap(true, Ordering::Acquire),
        "system proxy is already active"
    );
    Guard::apply(kind, listen, Box::new(NativeDesktopProxy))
}

fn settings(kind: &str, listen: SocketAddr) -> Result<Vec<(Key, String)>> {
    ensure!(listen.port() != 0, "system proxy needs a bound port");
    let ip = match listen.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let host = format!("'{ip}'");
    let port = listen.port().to_string();
    // In GNOME, per-protocol hosts override the SOCKS fallback.
    let mut changes = match kind {
        "http" => vec![
            (Key(HTTP, "use-authentication"), "false".into()),
            (Key(HTTP, "host"), host.clone()),
            (Key(HTTP, "port"), port.clone()),
            (Key(HTTPS, "host"), host),
            (Key(HTTPS, "port"), port),
            (Key(SOCKS, "host"), "''".into()),
        ],
        "socks5" | "mixed" => vec![
            (Key(SOCKS, "host"), host),
            (Key(SOCKS, "port"), port),
            (Key(HTTP, "host"), "''".into()),
            (Key(HTTPS, "host"), "''".into()),
        ],
        _ => bail!("unsupported proxy kind, expected http, socks5 or mixed"),
    };
    changes.push((Key(FTP, "host"), "''".into()));
    changes.push((Key(ROOT, "mode"), "'manual'".into()));
    Ok(changes)
}

/// Restores the prior GVariant values on drop, including during error unwinding.
#[must_use = "dropping the guard restores the previous system proxy"]
pub struct Guard {
    runner: Box<dyn Runner>,
    undo: Vec<(Key, String)>,
}

impl Guard {
    fn apply(kind: &str, listen: SocketAddr, runner: Box<dyn Runner>) -> Result<Self> {
        let mut guard = Self {
            runner,
            undo: Vec::new(),
        };
        let mut changes = Vec::new();
        for (key, next) in settings(kind, listen)? {
            let previous = guard.get(key)?;
            if next != previous {
                changes.push((key, previous, next));
            }
        }

        for (key, previous, next) in changes {
            // A failed write may already have changed the backend.
            guard.undo.push((key, previous));
            guard.set(key, &next)?;
        }
        Ok(guard)
    }

    fn get(&self, Key(schema, key): Key) -> Result<String> {
        let value = self
            .runner
            .run(&["get", schema, key])
            .with_context(|| format!("system proxy get {schema} {key}"))?;
        ensure!(
            !value.is_empty(),
            "missing system proxy value for {schema} {key}"
        );
        Ok(value)
    }

    fn set(&self, setting @ Key(schema, key): Key, value: &str) -> Result<()> {
        self.runner
            .run(&["set", schema, key, value])
            .with_context(|| format!("system proxy set {schema} {key}"))?;
        // A broken dconf session can report success without persisting a write.
        ensure!(
            self.get(setting)? == value,
            "system proxy did not persist {schema} {key}"
        );
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        while let Some((key, previous)) = self.undo.pop() {
            if let Err(error) = self.set(key, &previous) {
                let _ = writeln!(
                    std::io::stderr(),
                    "calibox-core: proxy restore failed: {error:#}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;
