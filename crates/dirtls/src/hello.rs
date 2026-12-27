// From jadrens/Xray-core, transport/internet/reality (MPL-2.0).
use anyhow::{Context, Result, ensure};
use std::io::Read;
pub const ECH: u16 = 0xfe0d;
pub const ALPN: u16 = 16;
pub const SNI: u16 = 0;

pub fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (value, rest) = input.split_at_checked(n).context("truncated TLS field")?;
    *input = rest;
    Ok(value)
}
pub fn byte(input: &mut &[u8]) -> Result<u8> {
    Ok(take(input, 1)?[0])
}
pub fn number(input: &mut &[u8]) -> Result<u16> {
    let mut b = [0; 2];
    input.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}
pub fn block<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = number(input)?;
    take(input, len.into())
}
pub fn append(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
}
pub fn sni(name: &str) -> Vec<u8> {
    let mut field = vec![0];
    append(&mut field, name.as_bytes());
    let mut result = Vec::new();
    append(&mut result, &field);
    result
}

/// Permissively extract the SNI hostname from a TLS ClientHello record
/// (any TLS 1.x version), returning `None` for non-TLS or malformed input.
pub fn extract_sni(raw: &[u8]) -> Option<String> {
    if raw.len() < 45 || raw[0] != 22 || raw[1] != 3 || raw[5] != 1 {
        return None;
    }
    let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    let payload = raw.get(5..5 + rec_len)?;
    if payload.len() < 4 || payload[0] != 1 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    let body = payload.get(4..payload.len().min(4 + hs_len))?;
    if body.len() < 35 {
        return None;
    }
    let mut input = &body[34..];
    let sid = byte(&mut input).ok()? as usize;
    take(&mut input, sid).ok()?;
    block(&mut input).ok()?;
    let comp = byte(&mut input).ok()? as usize;
    take(&mut input, comp).ok()?;
    let mut exts = block(&mut input).ok()?;
    while !exts.is_empty() {
        let ty = number(&mut exts).ok()?;
        let data = block(&mut exts).ok()?;
        if ty == SNI {
            let mut list = data;
            let mut names = block(&mut list).ok()?;
            while !names.is_empty() {
                let kind = byte(&mut names).ok()?;
                let host = block(&mut names).ok()?;
                if kind == 0 {
                    return std::str::from_utf8(host).ok().map(str::to_string);
                }
            }
            return None;
        }
    }
    None
}

/// Permissively extract offered ALPN protocol names from a TLS ClientHello record.
pub fn extract_alpns(raw: &[u8]) -> Vec<String> {
    let mut alpns = Vec::new();
    if raw.len() < 45 || raw[0] != 22 || raw[1] != 3 || raw[5] != 1 {
        return alpns;
    }
    let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
    let Some(payload) = raw.get(5..5 + rec_len) else {
        return alpns;
    };
    if payload.len() < 4 || payload[0] != 1 {
        return alpns;
    }
    let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
    let Some(body) = payload.get(4..payload.len().min(4 + hs_len)) else {
        return alpns;
    };
    if body.len() < 35 {
        return alpns;
    }
    let mut input = &body[34..];
    let Ok(sid) = byte(&mut input) else {
        return alpns;
    };
    if take(&mut input, sid as usize).is_err() || block(&mut input).is_err() {
        return alpns;
    }
    let Ok(comp) = byte(&mut input) else {
        return alpns;
    };
    if take(&mut input, comp as usize).is_err() {
        return alpns;
    }
    let Ok(mut exts) = block(&mut input) else {
        return alpns;
    };
    while !exts.is_empty() {
        let (Ok(ty), Ok(data)) = (number(&mut exts), block(&mut exts)) else {
            break;
        };
        if ty == ALPN {
            let mut list = data;
            let Ok(mut protocols) = block(&mut list) else {
                break;
            };
            while !protocols.is_empty() {
                let Ok(len) = byte(&mut protocols) else {
                    break;
                };
                let Ok(proto) = take(&mut protocols, usize::from(len)) else {
                    break;
                };
                if let Ok(s) = std::str::from_utf8(proto) {
                    alpns.push(s.to_owned());
                }
            }
            break;
        }
    }
    alpns
}
fn grease(t: u16) -> bool {
    t & 0x0f0f == 0x0a0a && t >> 8 == t & 255
}
// RFC 8446 section 4.1.3. A HelloRetryRequest has the same type as ServerHello.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub fn check_server_hello(mut body: &[u8]) -> Result<()> {
    ensure!(number(&mut body)? == 0x0303, "invalid legacy version");
    ensure!(
        take(&mut body, 32)? != RETRY_RANDOM,
        "TLS retry requires REALITY fallback"
    );
    let session_len = byte(&mut body)?;
    ensure!(session_len <= 32, "invalid session ID length");
    take(&mut body, usize::from(session_len) + 2)?;
    ensure!(byte(&mut body)? == 0, "unexpected TLS compression");
    let mut extensions = block(&mut body)?;
    ensure!(body.is_empty(), "trailing ServerHello bytes");
    let mut tls13 = false;
    while !extensions.is_empty() {
        let kind = number(&mut extensions)?;
        let data = block(&mut extensions)?;
        if kind == 43 {
            ensure!(!tls13 && data == [3, 4], "invalid TLS version");
            tls13 = true;
        }
    }
    ensure!(tls13, "upstream did not negotiate TLS 1.3");
    Ok(())
}

#[derive(Clone)]
pub struct Hello {
    prefix: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}
impl Hello {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(
            (45..=16389).contains(&raw.len())
                && raw[0] == 22
                && raw[1] == 3
                && raw[5] == 1
                && raw[6] == 0,
            "expected TLS ClientHello"
        );
        ensure!(
            u16::from_be_bytes([raw[3], raw[4]]) as usize == raw.len() - 5
                && u16::from_be_bytes([raw[7], raw[8]]) as usize == raw.len() - 9,
            "fragmented TLS ClientHello"
        );
        let mut input = &raw[43..];
        let sid = byte(&mut input)?;
        take(&mut input, sid as usize)?;
        block(&mut input)?;
        let comp = byte(&mut input)?;
        take(&mut input, comp as usize)?;
        let prefix = raw[..raw.len() - input.len()].to_vec();
        let mut exts = block(&mut input)?;
        ensure!(input.is_empty(), "trailing ClientHello bytes");
        let mut extensions = Vec::new();
        let mut tls13 = false;
        while !exts.is_empty() {
            let ty = number(&mut exts)?;
            let data = block(&mut exts)?;
            ensure!(
                extensions.len() < 255 && !extensions.iter().any(|(t, _)| *t == ty),
                "invalid extension list"
            );
            if ty == 43 {
                tls13 = data
                    .get(1..)
                    .is_some_and(|v| v.chunks_exact(2).any(|ver| ver == [3, 4]));
            }
            extensions.push((ty, data.to_vec()));
        }
        ensure!(tls13, "TLS 1.3 required");
        Ok(Self { prefix, extensions })
    }
    /// Chrome starts its cipher suites with a GREASE value, Firefox does not.
    pub fn starts_with_grease(&self) -> bool {
        let at = 46 + self.prefix[43] as usize;
        matches!(self.prefix.get(at..at + 2), Some(&[a, b]) if a == b && a & 15 == 10)
    }
    pub fn find(&self, ty: u16) -> Option<usize> {
        self.extensions.iter().position(|(t, _)| *t == ty)
    }
    pub fn replace(&mut self, ty: u16, data: Vec<u8>) {
        if let Some(i) = self.find(ty) {
            self.extensions[i].1 = data;
            return;
        }
        let i = if ty == SNI {
            self.extensions
                .iter()
                .take_while(|(t, _)| grease(*t))
                .count()
        } else {
            self.extensions
                .iter()
                .rposition(|(t, _)| !grease(*t) && !matches!(t, 21 | 41))
                .map_or(0, |i| i + 1)
        };
        self.extensions.insert(i, (ty, data));
    }
    pub fn encode(&self) -> Result<(Vec<u8>, usize)> {
        let mut out = self.prefix.clone();
        let len_index = out.len();
        out.extend([0, 0]);
        let mut offset = 0;
        for (t, data) in &self.extensions {
            out.extend(t.to_be_bytes());
            if *t == ECH {
                offset = out.len() + 2;
            }
            append(&mut out, data);
        }
        let len = out.len();
        ensure!(len <= 16389, "oversized TLS record");
        for (index, size) in [(3, len - 5), (7, len - 9), (len_index, len - len_index - 2)] {
            out[index..index + 2].copy_from_slice(&(size as u16).to_be_bytes());
        }
        Ok((out, offset))
    }
}

#[cfg(test)]
mod tests {
    use super::extract_sni;

    #[test]
    fn extract_sni_rejects_short_first_record_without_panicking() {
        let mut crafted = vec![22, 3, 1, 0, 1, 1];
        crafted.extend_from_slice(&[22, 3, 1, 0, 40]);
        crafted.resize(51, 0);
        assert_eq!(extract_sni(&crafted), None);
    }
}
