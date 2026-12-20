use crate::normalize_domain;

const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const NAME_TYPE_HOST_NAME: u8 = 0x00;
const MAX_RECORD_LEN: usize = 16384 + 2048;
const MAX_CLIENT_HELLO_LEN: usize = 16384;

#[derive(Debug, PartialEq, Eq)]
pub enum TlsParse {
    Domain(String),
    NeedMore,
    NotMatched,
}

/// Parse one or more TLS handshake records from a TCP stream prefix and extract the ClientHello SNI.
pub fn parse_tls_record(buf: &[u8]) -> TlsParse {
    if buf.is_empty() {
        return TlsParse::NeedMore;
    }
    if buf[0] != CONTENT_TYPE_HANDSHAKE {
        return TlsParse::NotMatched;
    }
    if buf.len() < 5 {
        return TlsParse::NeedMore;
    }
    if buf[1] != 0x03 || buf[2] > 0x04 {
        return TlsParse::NotMatched;
    }
    let first_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_len == 0 || first_len > MAX_RECORD_LEN {
        return TlsParse::NotMatched;
    }

    // Fast path: single record contains the full handshake message (or at least the start of it).
    if buf.len() >= 5 + first_len {
        let first_payload = &buf[5..5 + first_len];
        if first_payload.len() >= 4 {
            if first_payload[0] != HANDSHAKE_CLIENT_HELLO {
                return TlsParse::NotMatched;
            }
            let hs_len = u24(&first_payload[1..4]);
            if hs_len > MAX_CLIENT_HELLO_LEN {
                return TlsParse::NotMatched;
            }
            if first_payload.len() >= 4 + hs_len {
                return parse_client_hello_handshake(&first_payload[..4 + hs_len]);
            }
        }
    } else {
        // Still waiting for the first record to finish, but validate handshake type if already present.
        if buf.len() >= 6 && buf[5] != HANDSHAKE_CLIENT_HELLO {
            return TlsParse::NotMatched;
        }
        return TlsParse::NeedMore;
    }

    // Fragmented ClientHello across multiple TLS handshake records.
    let mut handshake = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return TlsParse::NeedMore;
        }
        if buf[offset] != CONTENT_TYPE_HANDSHAKE
            || buf[offset + 1] != 0x03
            || buf[offset + 2] > 0x04
        {
            return TlsParse::NotMatched;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_RECORD_LEN {
            return TlsParse::NotMatched;
        }
        if buf.len() - offset < 5 + rec_len {
            return TlsParse::NeedMore;
        }
        let chunk = &buf[offset + 5..offset + 5 + rec_len];
        if handshake.len() + chunk.len() > MAX_CLIENT_HELLO_LEN + 4 {
            return TlsParse::NotMatched;
        }
        handshake.extend_from_slice(chunk);
        offset += 5 + rec_len;

        if handshake.len() >= 4 {
            if handshake[0] != HANDSHAKE_CLIENT_HELLO {
                return TlsParse::NotMatched;
            }
            let hs_len = u24(&handshake[1..4]);
            if hs_len > MAX_CLIENT_HELLO_LEN {
                return TlsParse::NotMatched;
            }
            if handshake.len() >= 4 + hs_len {
                return parse_client_hello_handshake(&handshake[..4 + hs_len]);
            }
        }
    }

    TlsParse::NeedMore
}

/// Parse a raw TLS Handshake message (starting with 0x01 ClientHello + 3-byte length) for SNI.
/// Supports partial ClientHello buffers by returning `TlsParse::Domain` as soon as the
/// `server_name` extension is complete, or `TlsParse::NeedMore` when truncated before `extensions_end`.
/// Used by both TLS-over-TCP and QUIC Initial CRYPTO frames.
pub fn parse_client_hello_handshake(buf: &[u8]) -> TlsParse {
    if buf.is_empty() {
        return TlsParse::NeedMore;
    }
    if buf[0] != HANDSHAKE_CLIENT_HELLO {
        return TlsParse::NotMatched;
    }
    if buf.len() < 4 {
        return TlsParse::NeedMore;
    }
    let hs_len = u24(&buf[1..4]);
    if hs_len == 0 || hs_len > MAX_CLIENT_HELLO_LEN {
        return TlsParse::NotMatched;
    }
    let complete = buf.len() >= 4 + hs_len;
    let body = &buf[4..buf.len().min(4 + hs_len)];
    extract_sni(body, hs_len, complete)
}

fn extract_sni(body: &[u8], expected_len: usize, complete: bool) -> TlsParse {
    let missing = || {
        if complete {
            TlsParse::NotMatched
        } else {
            TlsParse::NeedMore
        }
    };

    // legacy_version (2) + random (32) = 34 bytes
    let mut pos = 34;
    if body.len() < pos + 1 {
        return missing();
    }
    // legacy_session_id
    let session_id_len = body[pos] as usize;
    pos += 1 + session_id_len;
    if body.len() < pos + 2 {
        return missing();
    }
    // cipher_suites
    let cipher_suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if body.len() < pos + 1 {
        return missing();
    }
    // legacy_compression_methods
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return missing();
    }
    // extensions
    let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let Some(ext_end) = pos.checked_add(ext_total_len) else {
        return TlsParse::NotMatched;
    };
    if ext_end > expected_len {
        return TlsParse::NotMatched;
    }

    while pos < ext_end {
        if pos + 4 > ext_end {
            return TlsParse::NotMatched;
        }
        if pos + 4 > body.len() {
            return missing();
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        let Some(data_end) = pos.checked_add(ext_len) else {
            return TlsParse::NotMatched;
        };
        if data_end > ext_end {
            return TlsParse::NotMatched;
        }
        if data_end > body.len() {
            return missing();
        }
        if ext_type == EXT_SERVER_NAME {
            return match parse_sni_extension(&body[pos..data_end]) {
                Some(domain) => TlsParse::Domain(domain),
                None => TlsParse::NotMatched,
            };
        }
        pos = data_end;
    }
    TlsParse::NotMatched
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = 2usize.checked_add(list_len)?;
    if list_end > data.len() {
        return None;
    }
    let mut pos = 2;
    while pos + 3 <= list_end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        let name_end = pos.checked_add(name_len)?;
        if name_end > list_end {
            return None;
        }
        if name_type == NAME_TYPE_HOST_NAME {
            let raw = std::str::from_utf8(&data[pos..name_end]).ok()?;
            if let Some(domain) = normalize_domain(raw) {
                return Some(domain);
            }
        }
        pos = name_end;
    }
    None
}

fn u24(bytes: &[u8]) -> usize {
    ((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)
}
