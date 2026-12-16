use crate::normalize_domain;

const METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

const MAX_HEADER_BYTES: usize = 8192;

#[derive(Debug, PartialEq, Eq)]
pub enum HttpParse {
    Domain(String),
    NeedMore,
    NotMatched,
}

pub fn parse_http(buf: &[u8]) -> HttpParse {
    if buf.is_empty() {
        return HttpParse::NeedMore;
    }

    // Check if buf starts with (or could still be a prefix of) a valid HTTP method.
    let mut exact_method = false;
    let mut possible_prefix = false;
    for method in METHODS {
        if buf.len() >= method.len() {
            if buf.starts_with(method) {
                exact_method = true;
                break;
            }
        } else if method.starts_with(buf) {
            possible_prefix = true;
        }
    }
    if !exact_method {
        return if possible_prefix {
            HttpParse::NeedMore
        } else {
            HttpParse::NotMatched
        };
    }

    let limit = buf.len().min(MAX_HEADER_BYTES);
    let head = &buf[..limit];

    // Scan lines after the request line.
    let Some(first_nl) = head.iter().position(|&b| b == b'\n') else {
        return if buf.len() >= MAX_HEADER_BYTES {
            HttpParse::NotMatched
        } else {
            HttpParse::NeedMore
        };
    };

    let mut fields = trim_cr(&head[..first_nl]).splitn(3, |&b| b == b' ');
    // The method was checked above. Require a target and a complete HTTP/1.x version.
    fields.next();
    let target = fields.next().unwrap_or_default();
    let minor = fields.next().and_then(|v| v.strip_prefix(b"HTTP/1."));
    if target.is_empty() || !matches!(minor, Some([b'0'..=b'9'])) {
        return HttpParse::NotMatched;
    }

    let mut pos = first_nl + 1;
    while pos < head.len() {
        let Some(rel_nl) = head[pos..].iter().position(|&b| b == b'\n') else {
            return if buf.len() >= MAX_HEADER_BYTES {
                HttpParse::NotMatched
            } else {
                HttpParse::NeedMore
            };
        };
        let line = trim_cr(&head[pos..pos + rel_nl]);
        pos += rel_nl + 1;

        if line.is_empty() {
            // Reached end of HTTP headers without finding a valid Host domain.
            return HttpParse::NotMatched;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"host") {
                let raw_value = match std::str::from_utf8(&line[colon + 1..]) {
                    Ok(s) => s.trim(),
                    Err(_) => return HttpParse::NotMatched,
                };
                if let Some(host) = extract_host_from_header(raw_value)
                    && let Some(domain) = normalize_domain(host)
                {
                    return HttpParse::Domain(domain);
                }
                return HttpParse::NotMatched;
            }
        }
    }

    if buf.len() >= MAX_HEADER_BYTES {
        HttpParse::NotMatched
    } else {
        HttpParse::NeedMore
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn extract_host_from_header(value: &str) -> Option<&str> {
    if value.is_empty() || value.starts_with('[') {
        // Bracketed IPv6 literal (not a domain).
        return None;
    }
    let host = match value.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => value,
    };
    Some(host)
}
