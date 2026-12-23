use crate::config::{HttpHostEvasionMode, HttpHostEvasionOptions};
use std::ops::Range;

/// Maximum plaintext HTTP/1.x header block size buffered before falling back to passthrough.
pub const MAX_HTTP_HEADER_LEN: usize = 16 * 1024;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

/// Returns `true` if `buf` could be the beginning of a supported plaintext HTTP/1.x request method.
pub fn is_http_request_prefix(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    HTTP_METHODS.iter().any(|method| {
        if buf.len() < method.len() {
            method.starts_with(buf)
        } else {
            buf.starts_with(method)
        }
    })
}

/// Returns `true` if `buf` begins with a complete supported HTTP/1.x method token + space.
pub(crate) fn has_http_method_prefix(buf: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| buf.starts_with(method))
}

pub(crate) fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub(crate) fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Validates `METHOD SP REQUEST-TARGET SP HTTP/1.x`.
pub(crate) fn is_valid_http1x_request_line(line: &[u8]) -> bool {
    if !has_http_method_prefix(line) {
        return false;
    }
    let Some(sp1) = line.iter().position(|&b| b == b' ') else {
        return false;
    };
    let Some(sp2) = line.iter().rposition(|&b| b == b' ') else {
        return false;
    };
    if sp1 + 1 >= sp2 {
        return false;
    }
    let version = &line[sp2 + 1..];
    version.len() >= 8
        && version.starts_with(b"HTTP/1.")
        && version[7..].iter().all(u8::is_ascii_digit)
}

/// Returns `true` if `buf` starts with a complete plaintext HTTP/1.x request header block
/// terminated by `\r\n\r\n` within `MAX_HTTP_HEADER_LEN`.
pub fn is_http_request(buf: &[u8]) -> bool {
    if !has_http_method_prefix(buf) {
        return false;
    }
    let Some(first_crlf) = find_crlf(buf) else {
        return false;
    };
    if !is_valid_http1x_request_line(&buf[..first_crlf]) {
        return false;
    }
    let Some(end) = find_crlf_crlf(buf) else {
        return false;
    };
    end + 4 <= MAX_HTTP_HEADER_LEN
}

fn trim_ows_range(buf: &[u8], range: Range<usize>) -> Range<usize> {
    let mut start = range.start;
    let mut end = range.end;
    while start < end && matches!(buf[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(buf[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    start..end
}

fn strip_port_range(buf: &[u8], range: Range<usize>) -> Range<usize> {
    let slice = &buf[range.clone()];
    if slice.starts_with(b"[") {
        // IPv6 literal `[::1]:8080` -> keep bracketed host.
        if let Some(close) = slice.iter().position(|&b| b == b']') {
            return range.start..(range.start + close + 1);
        }
        return range;
    }
    if let Some(colon) = slice.iter().rposition(|&b| b == b':')
        && colon > 0
        && slice[colon + 1..].iter().all(u8::is_ascii_digit)
    {
        return range.start..(range.start + colon);
    }
    range
}

/// Locates the hostname byte range inside a plaintext HTTP/1.x request buffer (supporting both
/// `\r\n` and `\n` line endings, optional leading `\r\n`, `Host:\t...\t`, and absolute-URI
/// fallback when the `Host` header is absent or empty).
pub fn find_http_host_range(buf: &[u8]) -> Option<Range<usize>> {
    let start = if buf.starts_with(b"\r\n") { 2 } else { 0 };
    let rest = buf.get(start..)?;
    if !has_http_method_prefix(rest) {
        return None;
    }
    let req_lf = rest.iter().position(|&b| b == b'\n')?;
    let req_end = if req_lf > 0 && rest[req_lf - 1] == b'\r' {
        req_lf - 1
    } else {
        req_lf
    };
    let req_line = &rest[..req_end];
    if !is_valid_http1x_request_line(req_line) {
        return None;
    }

    let mut pos = start + req_lf + 1;
    while pos < buf.len() {
        let line_lf = match buf[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => buf.len(),
        };
        let line_end = if line_lf > pos && buf[line_lf - 1] == b'\r' {
            line_lf - 1
        } else {
            line_lf
        };
        if line_end == pos {
            break;
        }
        if let Some(colon_rel) = buf[pos..line_end].iter().position(|&b| b == b':') {
            let colon = pos + colon_rel;
            if buf[pos..colon].eq_ignore_ascii_case(b"host") {
                let val_range = trim_ows_range(buf, (colon + 1)..line_end);
                if !val_range.is_empty() {
                    return Some(strip_port_range(buf, val_range));
                }
            }
        }
        if line_lf >= buf.len() {
            break;
        }
        pos = line_lf + 1;
    }

    // Fallback: extract authority host from absolute-URI target (`http://<host>/...`).
    let sp1 = req_line.iter().position(|&b| b == b' ')?;
    let sp2 = req_line.iter().rposition(|&b| b == b' ')?;
    let target_start = start + sp1 + 1;
    let target_end = start + sp2;
    let target = &buf[target_start..target_end];
    let scheme_len = if target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://") {
        7
    } else if target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://") {
        8
    } else {
        return None;
    };
    let auth_start = target_start + scheme_len;
    let auth_rel_end = buf[auth_start..target_end]
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(target_end - auth_start);
    let auth_end = auth_start + auth_rel_end;
    if auth_start >= auth_end {
        return None;
    }
    Some(strip_port_range(buf, auth_start..auth_end))
}

struct ParsedHttpHeader {
    header_end: usize,
    req_line_end: usize,
    sp1: usize,
    sp2: usize,
    host_line: Option<HostHeaderSpan>,
}

struct HostHeaderSpan {
    /// Start of the `Host` header line (inclusive).
    line_start: usize,
    /// Index of `:` in `Host:`.
    colon: usize,
    /// End of the line content before `\r\n` (exclusive).
    line_end: usize,
    /// Trimmed Host value range (including optional `:port`).
    value_range: Range<usize>,
}

fn parse_http_header(buf: &[u8]) -> Option<ParsedHttpHeader> {
    if !has_http_method_prefix(buf) {
        return None;
    }
    let req_line_end = find_crlf(buf)?;
    let req_line = &buf[..req_line_end];
    if !is_valid_http1x_request_line(req_line) {
        return None;
    }
    let header_end = find_crlf_crlf(buf)?.checked_add(4)?;
    if header_end > MAX_HTTP_HEADER_LEN {
        return None;
    }
    let sp1 = req_line.iter().position(|&b| b == b' ')?;
    let sp2 = req_line.iter().rposition(|&b| b == b' ')?;

    let mut host_line = None;
    let mut pos = req_line_end + 2;
    let headers_limit = header_end - 2; // stop before final `\r\n`
    while pos < headers_limit {
        let rel_end = find_crlf(&buf[pos..headers_limit])?;
        let line_end = pos + rel_end;
        if let Some(colon_rel) = buf[pos..line_end].iter().position(|&b| b == b':') {
            let colon = pos + colon_rel;
            if buf[pos..colon].eq_ignore_ascii_case(b"host") {
                let value_range = trim_ows_range(buf, (colon + 1)..line_end);
                host_line = Some(HostHeaderSpan {
                    line_start: pos,
                    colon,
                    line_end,
                    value_range,
                });
                break;
            }
        }
        pos = line_end + 2;
    }

    Some(ParsedHttpHeader {
        header_end,
        req_line_end,
        sp1,
        sp2,
        host_line,
    })
}

fn rewrite_absolute_uri(
    buf: &[u8],
    parsed: &ParsedHttpHeader,
    new_version: Option<&[u8]>,
    replacement_host_line: Option<&[u8]>,
) -> Vec<u8> {
    let method = &buf[..parsed.sp1];
    if method.eq_ignore_ascii_case(b"CONNECT") {
        return buf.to_vec();
    }
    let target = &buf[parsed.sp1 + 1..parsed.sp2];
    let version = new_version.unwrap_or(&buf[parsed.sp2 + 1..parsed.req_line_end]);
    let Some(host) = &parsed.host_line else {
        return buf.to_vec();
    };
    let already_absolute = target.len() >= 7 && target[..7].eq_ignore_ascii_case(b"http://")
        || target.len() >= 8 && target[..8].eq_ignore_ascii_case(b"https://");
    if !already_absolute && !target.starts_with(b"/") {
        return buf.to_vec();
    }
    let orig_host = &buf[host.value_range.clone()];
    if !already_absolute && orig_host.is_empty() {
        return buf.to_vec();
    }

    let mut out = Vec::with_capacity(buf.len() + orig_host.len() + 32);
    // Request line
    out.extend_from_slice(method);
    out.push(b' ');
    if already_absolute {
        out.extend_from_slice(target);
    } else {
        out.extend_from_slice(b"http://");
        out.extend_from_slice(orig_host);
        out.extend_from_slice(target);
    }
    out.push(b' ');
    out.extend_from_slice(version);
    out.extend_from_slice(b"\r\n");

    // Headers before Host
    out.extend_from_slice(&buf[parsed.req_line_end + 2..host.line_start]);
    // Replaced or removed Host header
    if let Some(new_line) = replacement_host_line {
        out.extend_from_slice(new_line);
        out.extend_from_slice(b"\r\n");
    }
    // Remaining headers + body
    out.extend_from_slice(&buf[host.line_end + 2..]);
    out
}

/// Applies CCS26 §4.4 HTTP Host evasion to a plaintext HTTP/1.x request.
/// Returns `data` unchanged if it is not a valid plaintext HTTP/1.x request or if the transform
/// cannot be applied safely.
pub fn apply_http_host_evasion(data: &[u8], opts: &HttpHostEvasionOptions) -> Vec<u8> {
    let Some(mode) = opts.active_mode() else {
        return data.to_vec();
    };
    let Some(parsed) = parse_http_header(data) else {
        return data.to_vec();
    };

    match mode {
        HttpHostEvasionMode::AbsoluteUriDecoy => {
            let mut host_line = Vec::with_capacity(6 + opts.decoy_host.len());
            host_line.extend_from_slice(b"Host: ");
            host_line.extend_from_slice(opts.decoy_host.as_bytes());
            rewrite_absolute_uri(data, &parsed, None, Some(&host_line))
        }
        HttpHostEvasionMode::AbsoluteUriEmpty => {
            rewrite_absolute_uri(data, &parsed, None, Some(b"Host:"))
        }
        HttpHostEvasionMode::Http10Absolute => {
            rewrite_absolute_uri(data, &parsed, Some(b"HTTP/1.0"), None)
        }
        HttpHostEvasionMode::HostTab => {
            let Some(host) = &parsed.host_line else {
                return data.to_vec();
            };
            if host.value_range.is_empty() {
                return data.to_vec();
            }
            let mut out = Vec::with_capacity(data.len() + 2);
            out.extend_from_slice(&data[..host.colon + 1]);
            out.push(b'\t');
            out.extend_from_slice(&data[host.value_range.clone()]);
            out.push(b'\t');
            out.extend_from_slice(&data[host.line_end..]);
            out
        }
        HttpHostEvasionMode::LfOnly => {
            let header = &data[..parsed.header_end];
            let tail = &data[parsed.header_end..];
            let mut out = Vec::with_capacity(data.len());
            let mut i = 0;
            while i < header.len() {
                if i + 1 < header.len() && header[i] == b'\r' && header[i + 1] == b'\n' {
                    out.push(b'\n');
                    i += 2;
                } else {
                    out.push(header[i]);
                    i += 1;
                }
            }
            out.extend_from_slice(tail);
            out
        }
    }
}

/// RFC 7230 §3.5: prepends `\r\n` to a plaintext HTTP/1.x request if it does not already begin
/// with `\r\n`.
pub fn apply_http_crlf_prefix(data: &[u8]) -> Vec<u8> {
    if data.is_empty() || data.starts_with(b"\r\n") {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len() + 2);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(data);
    out
}

/// Applies plaintext HTTP evasion in canonical order: `http-host-evasion` -> `http-crlf-prefix`.
/// Non-HTTP inputs are returned unchanged.
pub fn transform_http_request(
    data: &[u8],
    host_evasion: Option<&HttpHostEvasionOptions>,
    crlf_prefix: bool,
) -> Vec<u8> {
    if !is_http_request(data) {
        return data.to_vec();
    }
    let after_host = match host_evasion {
        Some(opts) if opts.active_mode().is_some() => apply_http_host_evasion(data, opts),
        _ => data.to_vec(),
    };
    if crlf_prefix {
        apply_http_crlf_prefix(&after_host)
    } else {
        after_host
    }
}
