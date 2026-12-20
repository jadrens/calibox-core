use std::net::Ipv6Addr;

use anyhow::{Context, Result, ensure};
use bytes::BufMut;
use calibox_transport::Flow;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const TCP_REQUEST: u16 = 0x401;
const MAX_FIELD: usize = 2048;
const MAX_PADDING: usize = 4096;

/// Clean application-level TCP target refusal returned by the HY2 server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RejectedError(pub u8);

impl std::fmt::Display for RejectedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HY2 TCP rejected (status {})", self.0)
    }
}

impl std::error::Error for RejectedError {}

pub fn target(flow: &Flow) -> Result<String> {
    let host = &flow.host;
    let port = flow.port;
    let addr = if host.contains(':') {
        host.parse::<Ipv6Addr>()
            .context("invalid HY2 IPv6 address")?;
        format!("[{host}]:{port}")
    } else {
        validate_host(host)?;
        format!("{host}:{port}")
    };
    ensure!(port != 0 && addr.len() <= MAX_FIELD, "invalid HY2 target");
    Ok(addr)
}

fn validate_host(host: &str) -> Result<()> {
    ensure!(
        !host.is_empty()
            && !host.contains(['[', ']', ':', '/', '\\', '@', '?', '#'])
            && !host.chars().any(|c| c.is_control() || c.is_whitespace()),
        "invalid HY2 host"
    );
    Ok(())
}

pub fn split_target(addr: &str) -> Result<(String, u16)> {
    let (host, port) = addr.rsplit_once(':').context("missing HY2 port")?;
    let port = port.parse::<u16>()?;
    ensure!(port != 0, "zero HY2 port");
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<Ipv6Addr>()?;
        ip
    } else {
        validate_host(host)?;
        host
    };
    Ok((host.to_owned(), port))
}

// All HY2 fields we emit fit in the one- or two-byte QUIC varint forms.
// An oversized field is refused instead of emitting a truncated length prefix (the two-byte
// form only holds 14 bits) that would desynchronise the peer's parser.
pub fn put_field(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    ensure!(data.len() <= MAX_FIELD, "oversized HY2 field");
    if data.len() < 64 {
        out.put_u8(data.len() as u8);
    } else {
        out.put_u16(0x4000 | data.len() as u16);
    }
    out.extend_from_slice(data);
    Ok(())
}

async fn varint(input: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let first = input.read_u8().await?;
    let width = 1 << (first >> 6);
    let mut buf = [0u8; 8];
    buf[8 - width] = first & 0x3f;
    input.read_exact(&mut buf[9 - width..]).await?;
    Ok(u64::from_be_bytes(buf))
}

pub async fn field(input: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    let len = usize::try_from(varint(input).await?)?;
    ensure!(len <= MAX_FIELD, "oversized HY2 field");
    let mut data = vec![0; len];
    input.read_exact(&mut data).await?;
    Ok(String::from_utf8(data)?)
}

async fn skip_padding(input: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    let mut len = usize::try_from(varint(input).await?)?;
    ensure!(len <= MAX_PADDING, "oversized HY2 padding");
    let mut buf = [0u8; 512];
    while len > 0 {
        let step = len.min(buf.len());
        input.read_exact(&mut buf[..step]).await?;
        len -= step;
    }
    Ok(())
}

pub async fn read_request(input: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    ensure!(
        varint(input).await? == u64::from(TCP_REQUEST),
        "unexpected HY2 frame"
    );
    let target = split_target(&field(input).await?)?;
    skip_padding(input).await?;
    Ok(target)
}

/// Random alphanumeric filler of `min..max` bytes, as the reference sends.
pub fn padding(min: usize, max: usize) -> String {
    use rand::{Rng, distributions::Alphanumeric};
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(min..max);
    (0..len)
        .map(|_| char::from(rng.sample(Alphanumeric)))
        .collect()
}

/// Frame type, address and padding of a TCP request.
pub fn request_frame(addr: &str) -> Result<Vec<u8>> {
    let padding = padding(64, 512);
    let mut buf = Vec::with_capacity(addr.len() + padding.len() + 6);
    buf.put_u16(0x4000 | TCP_REQUEST);
    put_field(&mut buf, addr.as_bytes())?;
    put_field(&mut buf, padding.as_bytes())?;
    Ok(buf)
}

pub async fn request(io: &mut (impl AsyncRead + AsyncWrite + Unpin), addr: &str) -> Result<()> {
    io.write_all(&request_frame(addr)?).await?;
    let status = io.read_u8().await?;
    field(io).await?;
    skip_padding(io).await?;
    if status != 0 {
        return Err(RejectedError(status).into());
    }
    Ok(())
}

/// Parses a TCP response from the start of `data`. Returns the header length
/// once it is complete, and an error if the server refused the target.
pub fn response(data: &[u8]) -> Result<Option<usize>> {
    fn varint(data: &[u8], at: usize) -> Option<(usize, usize)> {
        let first = *data.get(at)?;
        let width = 1usize << (first >> 6);
        let bytes = data.get(at..at + width)?;
        let mut value = u64::from(first & 0x3f);
        for byte in &bytes[1..] {
            value = value << 8 | u64::from(*byte);
        }
        Some((usize::try_from(value).unwrap_or(usize::MAX), at + width))
    }
    let Some(status) = data.first() else {
        return Ok(None);
    };
    let Some((message, at)) = varint(data, 1) else {
        return Ok(None);
    };
    ensure!(message <= MAX_FIELD, "oversized HY2 field");
    let Some((padding, at)) = varint(data, at + message) else {
        return Ok(None);
    };
    ensure!(padding <= MAX_PADDING, "oversized HY2 padding");
    if data.len() < at + padding {
        return Ok(None);
    }
    if *status != 0 {
        return Err(RejectedError(*status).into());
    }
    Ok(Some(at + padding))
}

pub async fn respond(output: &mut (impl AsyncWrite + Unpin), ok: bool) -> Result<()> {
    let mut buf = vec![u8::from(!ok)];
    put_field(&mut buf, if ok { b"" } else { b"connect failed" })?;
    put_field(&mut buf, padding(128, 1024).as_bytes())?;
    output.write_all(&buf).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_field_rejects_oversized_fields_instead_of_corrupting_the_length() -> Result<()> {
        let mut out = Vec::new();
        put_field(&mut out, &[b'a'; MAX_FIELD])?;
        assert_eq!(&out[..2], &(0x4000u16 | MAX_FIELD as u16).to_be_bytes());
        assert_eq!(out.len(), 2 + MAX_FIELD);

        // 0x4000 bytes used to be emitted as `0x4000 | 0x4000` = length 0; 70_000 wrapped.
        for len in [MAX_FIELD + 1, 0x4000, 70_000] {
            let mut out = vec![0xEE];
            assert!(put_field(&mut out, &vec![b'a'; len]).is_err());
            assert_eq!(out, [0xEE], "nothing may be written for a rejected field");
        }
        assert!(request_frame(&"a".repeat(MAX_FIELD + 1)).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reads_nonminimal_varints_and_skips_padding() -> Result<()> {
        let mut input = &b"\x44\x01\x80\0\0\x08[::1]:80\x40\x03padbody"[..];
        assert_eq!(read_request(&mut input).await?, ("::1".into(), 80));
        assert_eq!(input, b"body");
        assert!(field(&mut &[0xff; 8][..]).await.is_err());
        assert!(split_target("::1:80").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn padded_frames_round_trip_and_parse_incrementally() -> Result<()> {
        let frame = request_frame("example.invalid:443")?;
        assert!((2 + 20 + 2 + 64..2 + 20 + 2 + 512).contains(&frame.len()));
        let mut input = &frame[..];
        assert_eq!(
            read_request(&mut input).await?,
            ("example.invalid".into(), 443)
        );
        assert!(input.is_empty());

        let mut reply = Vec::new();
        respond(&mut reply, true).await?;
        let header = reply.len();
        reply.extend_from_slice(b"body");
        for cut in 0..header {
            assert_eq!(response(&reply[..cut])?, None, "{cut}");
        }
        assert_eq!(response(&reply)?, Some(header));
        let mut refused = Vec::new();
        respond(&mut refused, false).await?;
        assert!(response(&refused[..refused.len() - 1])?.is_none());
        assert!(response(&refused).is_err());
        assert!(response(&[0, 0x48, 0x01]).is_err());
        assert!(response(&[0, 0, 0x50, 0x01]).is_err());
        Ok(())
    }
}
