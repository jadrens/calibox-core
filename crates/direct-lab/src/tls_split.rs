use crate::config::{
    ClientHelloSplitPosition, MAX_TLS_RECORD_LEN, SplitPoint, TlsRecordClientHelloSplitOptions,
    TlsServerNameType,
};
use rand::Rng;
use std::{
    collections::VecDeque,
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 0x16;
const TLS_CLIENT_HELLO_TYPE: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;

/// Parsed byte offsets inside a TLS ClientHello handshake payload (starting at `0x01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHelloLayout {
    pub extensions_len_offset: Option<usize>,
    pub sni_ext_range: Option<Range<usize>>,
    pub sni_list_len_offset: Option<usize>,
    pub sni_host_len_offset: Option<usize>,
    pub sni_range: Option<Range<usize>>,
}

impl ClientHelloLayout {
    /// Permissively locates `extensions_length` and the first `server_name` host_name entry.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 4 || payload[0] != TLS_CLIENT_HELLO_TYPE {
            return None;
        }
        let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
        let body_end = payload.len().min(4usize.saturating_add(hs_len));
        // legacy_version (2) + random (32)
        let mut cursor = 4 + 2 + 32;
        if cursor >= body_end {
            return Some(Self::default());
        }
        // session_id
        let sid_len = payload[cursor] as usize;
        cursor = cursor.checked_add(1 + sid_len)?;
        // cipher_suites
        if cursor + 2 > body_end {
            return Some(Self::default());
        }
        let cs_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
        cursor = cursor.checked_add(2 + cs_len)?;
        // compression_methods
        if cursor + 1 > body_end {
            return Some(Self::default());
        }
        let comp_len = payload[cursor] as usize;
        cursor = cursor.checked_add(1 + comp_len)?;
        // extensions
        if cursor + 2 > body_end {
            return Some(Self::default());
        }
        let mut layout = Self {
            extensions_len_offset: Some(cursor),
            ..Self::default()
        };
        let exts_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
        cursor += 2;
        let exts_end = cursor.saturating_add(exts_len).min(body_end);
        while cursor + 4 <= exts_end {
            let ext_start = cursor;
            let ext_type = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
            let ext_len = u16::from_be_bytes([payload[cursor + 2], payload[cursor + 3]]) as usize;
            let data_start = cursor + 4;
            let Some(data_end) = data_start.checked_add(ext_len) else {
                break;
            };
            if data_end > exts_end {
                break;
            }
            if ext_type == TLS_EXT_SERVER_NAME {
                layout.sni_ext_range = Some(ext_start..data_end);
                if data_end - data_start >= 2 {
                    layout.sni_list_len_offset = Some(data_start);
                    let list_len =
                        u16::from_be_bytes([payload[data_start], payload[data_start + 1]]) as usize;
                    let mut p = data_start + 2;
                    let list_end = p.saturating_add(list_len).min(data_end);
                    while p + 3 <= list_end {
                        let name_type = payload[p];
                        let name_len =
                            u16::from_be_bytes([payload[p + 1], payload[p + 2]]) as usize;
                        let name_start = p + 3;
                        let Some(name_end) = name_start.checked_add(name_len) else {
                            break;
                        };
                        if name_end > list_end {
                            break;
                        }
                        if name_type == TLS_SNI_HOST_NAME && name_len > 0 {
                            layout.sni_host_len_offset = Some(p + 1);
                            layout.sni_range = Some(name_start..name_end);
                            return Some(layout);
                        }
                        p = name_end;
                    }
                }
                return Some(layout);
            }
            cursor = data_end;
        }
        Some(layout)
    }
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn write_u16_be(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn write_u24_be(bytes: &mut [u8], offset: usize, value: u32) {
    let be = value.to_be_bytes();
    bytes[offset..offset + 3].copy_from_slice(&be[1..4]);
}

/// Rewrites the `server_name` (SNI) extension inside one complete TLS ClientHello record.
///
/// Returns `record` unchanged if it is not a single complete ClientHello record or if the
/// requested mutation cannot be applied safely.
pub fn rewrite_client_hello_sni(record: &[u8], kind: TlsServerNameType) -> Vec<u8> {
    if record.len() < 9 || record[0] != TLS_HANDSHAKE_CONTENT_TYPE {
        return record.to_vec();
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + rec_len {
        return record.to_vec();
    }
    let payload = &record[5..];
    if payload[0] != TLS_CLIENT_HELLO_TYPE {
        return record.to_vec();
    }
    let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    if 4usize.saturating_add(hs_len) != payload.len() {
        return record.to_vec();
    }
    let Some(layout) = ClientHelloLayout::parse(payload) else {
        return record.to_vec();
    };
    let Some(ext_len_off) = layout.extensions_len_offset else {
        return record.to_vec();
    };
    let Some(sni_ext_range) = layout.sni_ext_range else {
        return record.to_vec();
    };

    match kind {
        TlsServerNameType::AppendPoint => {
            let (Some(sni_list_len_off), Some(sni_host_len_off), Some(sni_range)) = (
                layout.sni_list_len_offset,
                layout.sni_host_len_offset,
                layout.sni_range,
            ) else {
                return record.to_vec();
            };
            if sni_range.is_empty() || payload[sni_range.end - 1] == b'.' {
                return record.to_vec();
            }
            if rec_len + 1 > MAX_TLS_RECORD_LEN {
                return record.to_vec();
            }
            let (Some(new_rec_len), Some(new_hs_len), Some(new_exts_len), Some(new_sni_ext_len), Some(new_list_len), Some(new_host_len)) = (
                u16::try_from(rec_len).ok().and_then(|v| v.checked_add(1)),
                u32::try_from(hs_len).ok().and_then(|v| v.checked_add(1)).filter(|&v| v <= 0x00ff_ffff),
                read_u16_be(payload, ext_len_off).and_then(|v| v.checked_add(1)),
                read_u16_be(payload, sni_ext_range.start + 2).and_then(|v| v.checked_add(1)),
                read_u16_be(payload, sni_list_len_off).and_then(|v| v.checked_add(1)),
                read_u16_be(payload, sni_host_len_off).and_then(|v| v.checked_add(1)),
            ) else {
                return record.to_vec();
            };

            let insert_at = 5 + sni_range.end;
            let mut out = Vec::with_capacity(record.len() + 1);
            out.extend_from_slice(&record[..insert_at]);
            out.push(b'.');
            out.extend_from_slice(&record[insert_at..]);

            write_u16_be(&mut out, 3, new_rec_len);
            write_u24_be(&mut out, 6, new_hs_len);
            write_u16_be(&mut out, 5 + ext_len_off, new_exts_len);
            write_u16_be(&mut out, 5 + sni_ext_range.start + 2, new_sni_ext_len);
            write_u16_be(&mut out, 5 + sni_list_len_off, new_list_len);
            write_u16_be(&mut out, 5 + sni_host_len_off, new_host_len);
            out
        }
        TlsServerNameType::Remove => {
            let removed = sni_ext_range.len();
            if removed == 0 || rec_len <= removed || hs_len < removed {
                return record.to_vec();
            }
            let Some(exts_len) = read_u16_be(payload, ext_len_off) else {
                return record.to_vec();
            };
            let Some(new_exts_len) = usize::from(exts_len)
                .checked_sub(removed)
                .and_then(|v| u16::try_from(v).ok())
            else {
                return record.to_vec();
            };
            let Some(new_rec_len) = rec_len
                .checked_sub(removed)
                .and_then(|v| u16::try_from(v).ok())
            else {
                return record.to_vec();
            };
            let Some(new_hs_len) = hs_len
                .checked_sub(removed)
                .and_then(|v| u32::try_from(v).ok())
            else {
                return record.to_vec();
            };

            let mut out = Vec::with_capacity(record.len() - removed);
            out.extend_from_slice(&record[..5 + sni_ext_range.start]);
            out.extend_from_slice(&record[5 + sni_ext_range.end..]);

            write_u16_be(&mut out, 3, new_rec_len);
            write_u24_be(&mut out, 6, new_hs_len);
            write_u16_be(&mut out, 5 + ext_len_off, new_exts_len);
            out
        }
    }
}

/// Encodes a domain name into CCS26 Punycode-Hex SNI form (`xn--<lowercase ASCII hex>`).
/// Names that already begin with `xn--` (case-insensitive) are returned unchanged.
pub fn encode_punycode_hex_sni(hostname: &str) -> String {
    if hostname.len() >= 4 && hostname[..4].eq_ignore_ascii_case("xn--") {
        return hostname.to_owned();
    }
    let mut out = String::with_capacity(4 + hostname.len() * 2);
    out.push_str("xn--");
    for b in hostname.as_bytes() {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Removes the entire `server_name` (`0x0000`) extension from a complete TLS ClientHello
/// handshake payload (no TLS record header) and returns `(stripped_handshake, original_sni)`.
pub(crate) fn remove_sni_from_handshake(payload: &[u8]) -> Option<(Vec<u8>, String)> {
    if payload.len() < 4 || payload[0] != TLS_CLIENT_HELLO_TYPE {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    if 4usize.saturating_add(hs_len) != payload.len() {
        return None;
    }
    let layout = ClientHelloLayout::parse(payload)?;
    let ext_len_off = layout.extensions_len_offset?;
    let sni_ext_range = layout.sni_ext_range?;
    let sni_range = layout.sni_range?;
    let orig_sni = std::str::from_utf8(payload.get(sni_range)?).ok()?.to_owned();

    let removed = sni_ext_range.len();
    if removed == 0 || hs_len < removed {
        return None;
    }
    let exts_len = read_u16_be(payload, ext_len_off)?;
    let new_exts_len = u16::try_from(usize::from(exts_len).checked_sub(removed)?).ok()?;
    let new_hs_len = u32::try_from(hs_len.checked_sub(removed)?).ok()?;

    let mut out = Vec::with_capacity(payload.len() - removed);
    out.extend_from_slice(&payload[..sni_ext_range.start]);
    out.extend_from_slice(&payload[sni_ext_range.end..]);
    write_u24_be(&mut out, 1, new_hs_len);
    write_u16_be(&mut out, ext_len_off, new_exts_len);
    Some((out, orig_sni))
}

/// Replaces the first SNI `host_name` value inside a complete TLS ClientHello handshake payload
/// (no TLS record header) and updates all 5 enclosing length fields.
pub(crate) fn rewrite_sni_hostname_in_handshake(payload: &[u8], new_host: &str) -> Option<Vec<u8>> {
    if payload.len() < 4 || payload[0] != TLS_CLIENT_HELLO_TYPE {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    if 4usize.saturating_add(hs_len) != payload.len() {
        return None;
    }
    let layout = ClientHelloLayout::parse(payload)?;
    let ext_len_off = layout.extensions_len_offset?;
    let sni_ext_range = layout.sni_ext_range?;
    let sni_list_len_off = layout.sni_list_len_offset?;
    let sni_host_len_off = layout.sni_host_len_offset?;
    let sni_range = layout.sni_range?;

    let new_bytes = new_host.as_bytes();
    let old_len = sni_range.len();
    let new_len = new_bytes.len();
    if new_len == 0 || new_len > u16::MAX as usize {
        return None;
    }
    let delta = (new_len as isize).checked_sub(old_len as isize)?;
    let add_u16 = |val: u16| -> Option<u16> {
        let next = (val as isize).checked_add(delta)?;
        u16::try_from(next).ok()
    };
    let new_hs_len = u32::try_from((hs_len as isize).checked_add(delta)?)
        .ok()
        .filter(|&v| v <= 0x00ff_ffff)?;
    let new_exts_len = add_u16(read_u16_be(payload, ext_len_off)?)?;
    let new_sni_ext_len = add_u16(read_u16_be(payload, sni_ext_range.start + 2)?)?;
    let new_list_len = add_u16(read_u16_be(payload, sni_list_len_off)?)?;
    let new_host_len = u16::try_from(new_len).ok()?;

    let mut out = Vec::with_capacity((payload.len() as isize + delta) as usize);
    out.extend_from_slice(&payload[..sni_range.start]);
    out.extend_from_slice(new_bytes);
    out.extend_from_slice(&payload[sni_range.end..]);

    write_u24_be(&mut out, 1, new_hs_len);
    write_u16_be(&mut out, ext_len_off, new_exts_len);
    write_u16_be(&mut out, sni_ext_range.start + 2, new_sni_ext_len);
    write_u16_be(&mut out, sni_list_len_off, new_list_len);
    write_u16_be(&mut out, sni_host_len_off, new_host_len);
    Some(out)
}

/// Builds a compact TLS 1.3 ClientHello handshake message carrying only the `server_name`
/// extension (used as the second ClientHello in CCS26 Dual ClientHellos).
pub(crate) fn build_sni_only_client_hello(hostname: &str) -> Vec<u8> {
    let name = hostname.as_bytes();
    let entry_len = 1 + 2 + name.len();
    let ext_len = 2 + entry_len;
    let total_exts_len = 4 + ext_len;

    let mut body = Vec::with_capacity(2 + 32 + 1 + 4 + 2 + 2 + total_exts_len);
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0); // session_id_len
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods
    body.extend_from_slice(&(total_exts_len as u16).to_be_bytes());
    body.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
    body.extend_from_slice(&(ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(entry_len as u16).to_be_bytes());
    body.push(TLS_SNI_HOST_NAME);
    body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    body.extend_from_slice(name);

    let hs_len = body.len() as u32;
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(TLS_CLIENT_HELLO_TYPE);
    let be = hs_len.to_be_bytes();
    hs.extend_from_slice(&be[1..4]);
    hs.extend_from_slice(&body);
    hs
}

/// Applies `tls-server-name` first, then `tls-record-clienthello-split` on the rewritten record.
pub fn transform_client_hello_record(
    record: &[u8],
    server_name: Option<TlsServerNameType>,
    split: &TlsRecordClientHelloSplitOptions,
) -> Vec<Vec<u8>> {
    let rewritten = match server_name {
        Some(kind) => rewrite_client_hello_sni(record, kind),
        None => record.to_vec(),
    };
    if split.enable {
        split_client_hello_record(&rewritten, split)
    } else {
        vec![rewritten]
    }
}

pub(crate) fn apply_offset(base: usize, delta: i32) -> Option<usize> {
    let val = (base as i64).checked_add(i64::from(delta))?;
    usize::try_from(val).ok()
}

pub(crate) fn midsld_cut(payload: &[u8], sni: &Range<usize>) -> Option<usize> {
    let bytes = payload.get(sni.clone())?;
    let trimmed_len = bytes
        .iter()
        .rposition(|&b| b != b'.')
        .map(|i| i + 1)
        .unwrap_or(bytes.len());
    let host = &bytes[..trimmed_len];
    let mut labels: Vec<Range<usize>> = Vec::new();
    let mut start = 0;
    for (i, &b) in host.iter().enumerate() {
        if b == b'.' {
            if i > start {
                labels.push(start..i);
            }
            start = i + 1;
        }
    }
    if host.len() > start {
        labels.push(start..host.len());
    }
    if labels.is_empty() {
        return Some(sni.start + sni.len() / 2);
    }
    let target = if labels.len() >= 2 {
        &labels[labels.len() - 2]
    } else {
        &labels[0]
    };
    Some(sni.start + target.start + target.len() / 2)
}

pub fn resolve_cut_points(
    payload: &[u8],
    layout: Option<&ClientHelloLayout>,
    position: &ClientHelloSplitPosition,
) -> Vec<usize> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let sni = layout.and_then(|l| l.sni_range.as_ref());
    let ext_off = layout.and_then(|l| l.extensions_len_offset);
    let mut cuts = Vec::with_capacity(position.as_slice().len());
    for point in position.as_slice() {
        let cut = match *point {
            SplitPoint::Offset(n) => Some(n as usize),
            SplitPoint::SubHeader => Some(2),
            SplitPoint::Extensions => ext_off,
            SplitPoint::ExtensionsLen => ext_off.map(|o| o + 1),
            SplitPoint::SniStart | SplitPoint::HostStart => sni.map(|r| r.start),
            SplitPoint::SniMid | SplitPoint::HostMid => Some(match sni {
                Some(r) if r.len() >= 2 => r.start + r.len() / 2,
                Some(r) => r.start,
                None => payload.len() / 2,
            }),
            SplitPoint::MidSld => Some(match sni {
                Some(r) => midsld_cut(payload, r).unwrap_or(r.start + r.len() / 2),
                None => payload.len() / 2,
            }),
            SplitPoint::SniOffset(delta) => sni.and_then(|r| apply_offset(r.start, delta)),
            SplitPoint::ExtensionsOffset(delta) => ext_off.and_then(|o| apply_offset(o, delta)),
            SplitPoint::Mid => Some(payload.len() / 2),
            SplitPoint::Random => {
                let mut rng = rand::thread_rng();
                match sni {
                    Some(r) if r.len() >= 2 => Some(rng.gen_range((r.start + 1)..r.end)),
                    _ => Some(rng.gen_range(1..payload.len())),
                }
            }
        };
        if let Some(c) = cut
            && c >= 1
            && c < payload.len()
        {
            cuts.push(c);
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// Splits one complete TLS ClientHello record (`[0x16, ver_hi, ver_lo, len_hi, len_lo, payload...]`)
/// into multiple valid TLS handshake records according to `opts`.
pub fn split_client_hello_record(
    record: &[u8],
    opts: &TlsRecordClientHelloSplitOptions,
) -> Vec<Vec<u8>> {
    if record.len() < 6 || record[0] != TLS_HANDSHAKE_CONTENT_TYPE {
        return vec![record.to_vec()];
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + rec_len {
        return vec![record.to_vec()];
    }
    let orig_ver = [record[1], record[2]];
    let payload = &record[5..];
    if payload[0] != TLS_CLIENT_HELLO_TYPE {
        return vec![record.to_vec()];
    }
    let layout = ClientHelloLayout::parse(payload);
    let cuts = resolve_cut_points(payload, layout.as_ref(), &opts.position);
    if cuts.is_empty() {
        return vec![record.to_vec()];
    }

    let mut segments = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0;
    for (idx, end) in cuts
        .into_iter()
        .chain(std::iter::once(payload.len()))
        .enumerate()
    {
        let chunk = &payload[start..end];
        let ver = if opts.heterogeneous_version {
            if idx == 0 {
                [0x03, 0x03]
            } else {
                [0x03, 0x01]
            }
        } else {
            orig_ver
        };
        let mut out = Vec::with_capacity(5 + chunk.len());
        out.push(TLS_HANDSHAKE_CONTENT_TYPE);
        out.extend_from_slice(&ver);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
        segments.push(out);
        start = end;
    }

    if opts.split_write {
        segments
    } else {
        let total: usize = segments.iter().map(Vec::len).sum();
        let mut merged = Vec::with_capacity(total);
        for seg in segments {
            merged.extend_from_slice(&seg);
        }
        vec![merged]
    }
}

enum SplitState {
    Buffering {
        in_buf: Vec<u8>,
    },
    Draining {
        segments: VecDeque<Vec<u8>>,
        offset: usize,
        delay: Option<Pin<Box<Sleep>>>,
    },
    Passthrough,
}

/// Wraps an outbound stream and optionally rewrites SNI and/or splits only the initial
/// TLS ClientHello record before entering zero-overhead passthrough mode.
pub struct TlsRecordSplitStream<S> {
    inner: S,
    server_name: Option<TlsServerNameType>,
    opts: TlsRecordClientHelloSplitOptions,
    state: SplitState,
}

impl<S> TlsRecordSplitStream<S> {
    pub fn new(inner: S, opts: TlsRecordClientHelloSplitOptions) -> Self {
        Self::with_transforms(inner, None, opts)
    }

    pub fn with_transforms(
        inner: S,
        server_name: Option<TlsServerNameType>,
        opts: TlsRecordClientHelloSplitOptions,
    ) -> Self {
        Self {
            inner,
            server_name,
            opts,
            state: SplitState::Buffering {
                in_buf: Vec::with_capacity(512),
            },
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub(crate) fn prefix_is_valid_client_hello_so_far(buf: &[u8]) -> bool {
        if !buf.is_empty() && buf[0] != TLS_HANDSHAKE_CONTENT_TYPE {
            return false;
        }
        if buf.len() >= 2 && buf[1] != 0x03 {
            return false;
        }
        if buf.len() >= 3 && buf[2] > 0x04 {
            return false;
        }
        if buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if rec_len == 0 || rec_len > MAX_TLS_RECORD_LEN {
                return false;
            }
        }
        if buf.len() >= 6 && buf[5] != TLS_CLIENT_HELLO_TYPE {
            return false;
        }
        true
    }

    fn enter_draining(&mut self, segments: Vec<Vec<u8>>) {
        let mut queue: VecDeque<Vec<u8>> = segments.into_iter().filter(|s| !s.is_empty()).collect();
        if queue.is_empty() {
            self.state = SplitState::Passthrough;
        } else {
            self.state = SplitState::Draining {
                segments: std::mem::take(&mut queue),
                offset: 0,
                delay: None,
            };
        }
    }
}

impl<S: AsyncWrite + Unpin> TlsRecordSplitStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                SplitState::Draining {
                    segments,
                    offset,
                    delay,
                } => {
                    if let Some(sleep) = delay.as_mut() {
                        ready!(sleep.as_mut().poll(cx));
                        *delay = None;
                    }
                    let Some(front) = segments.front() else {
                        self.state = SplitState::Passthrough;
                        return Poll::Ready(Ok(()));
                    };
                    let remaining = &front[*offset..];
                    let written = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
                    if written == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write split TLS record fragment",
                        )));
                    }
                    *offset += written;
                    if *offset >= front.len() {
                        segments.pop_front();
                        *offset = 0;
                        if segments.is_empty() {
                            self.state = SplitState::Passthrough;
                            return Poll::Ready(Ok(()));
                        }
                        if self.opts.write_delay_ms > 0 {
                            *delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                                self.opts.write_delay_ms,
                            ))));
                        }
                    }
                }
                SplitState::Passthrough => return Poll::Ready(Ok(())),
                SplitState::Buffering { .. } => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsRecordSplitStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Ensure delayed split fragments continue draining even if the caller starts
        // reading without calling flush() first.
        if matches!(self.state, SplitState::Draining { .. }) {
            let _ = self.poll_drain(cx)?;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsRecordSplitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(self.state, SplitState::Passthrough) {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        // Buffering initial bytes to inspect whether this is a TLS ClientHello record.
        let mut consumed = 0usize;
        let ready_to_drain = match &mut self.state {
            SplitState::Buffering { in_buf } => {
                // Consume only up to the 6-byte handshake header probe first so we never
                // swallow trailing bytes of a non-TLS protocol stream.
                let mut flush_raw = false;
                let mut complete_record = false;
                while consumed < buf.len() {
                    let target_len = if in_buf.len() < 6 {
                        6
                    } else {
                        let rec_len = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        5 + rec_len
                    };
                    let need = target_len - in_buf.len();
                    let take = need.min(buf.len() - consumed);
                    in_buf.extend_from_slice(&buf[consumed..consumed + take]);
                    consumed += take;

                    if !Self::prefix_is_valid_client_hello_so_far(in_buf) {
                        flush_raw = true;
                        break;
                    }
                    if in_buf.len() >= 6 {
                        let rec_len = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        if in_buf.len() == 5 + rec_len {
                            complete_record = true;
                            break;
                        }
                    }
                }
                if flush_raw {
                    Some(std::mem::take(in_buf))
                } else if complete_record {
                    let raw = std::mem::take(in_buf);
                    let server_name = self.server_name;
                    let opts = self.opts.clone();
                    let segs = transform_client_hello_record(&raw, server_name, &opts);
                    self.enter_draining(segs);
                    None
                } else {
                    return Poll::Ready(Ok(consumed));
                }
            }
            _ => unreachable!(),
        };

        if let Some(raw) = ready_to_drain {
            self.enter_draining(vec![raw]);
        }

        // Kick off draining immediately so write_delay_ms == 0 completes in one shot
        // when the socket buffer has room. Propagate fatal write errors; Pending simply
        // leaves the remaining fragments queued in Draining.
        match self.poll_drain(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let SplitState::Buffering { in_buf } = &mut self.state {
            if !in_buf.is_empty() {
                let raw = std::mem::take(in_buf);
                self.enter_draining(vec![raw]);
            } else {
                self.state = SplitState::Passthrough;
            }
        }
        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
