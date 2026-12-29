//! HAProxy PROXY protocol v1 and v2 header encoding for cover-site and fallback targets.

use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const V2_VER_CMD_PROXY: u8 = 0x21;
const V2_FAM_TCP4: u8 = 0x11;
const V2_FAM_TCP6: u8 = 0x21;
const V2_IPV4_ADDR_LEN: u16 = 12;
const V2_IPV6_ADDR_LEN: u16 = 36;
const V2_IPV4_HEADER_CAP: usize = 28;
const V2_IPV6_HEADER_CAP: usize = 52;

fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Normalize a source/destination pair to a shared IP family, unmapping
/// IPv4-mapped IPv6 addresses when both endpoints are IPv4.
fn normalize_pair(src: SocketAddr, dst: SocketAddr) -> (SocketAddr, SocketAddr) {
    let src = unmap(src);
    let dst = unmap(dst);
    match (src, dst) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) | (SocketAddr::V6(_), SocketAddr::V6(_)) => {
            (src, dst)
        }
        (SocketAddr::V4(s), SocketAddr::V6(d)) => (
            SocketAddr::new(IpAddr::V6(s.ip().to_ipv6_mapped()), s.port()),
            SocketAddr::V6(d),
        ),
        (SocketAddr::V6(s), SocketAddr::V4(d)) => (
            SocketAddr::V6(s),
            SocketAddr::new(IpAddr::V6(d.ip().to_ipv6_mapped()), d.port()),
        ),
    }
}

/// Encode a PROXY protocol header for TCP connections (`0`: none, `1`: v1 text, `2`: v2 binary).
pub fn encode(xver: u8, src: SocketAddr, dst: SocketAddr) -> Result<Vec<u8>> {
    match xver {
        0 => Ok(Vec::new()),
        1 => {
            let (src, dst) = normalize_pair(src, dst);
            let proto = match src {
                SocketAddr::V4(_) => "TCP4",
                SocketAddr::V6(_) => "TCP6",
            };
            Ok(format!(
                "PROXY {proto} {} {} {} {}\r\n",
                src.ip(),
                dst.ip(),
                src.port(),
                dst.port()
            )
            .into_bytes())
        }
        2 => {
            let (src, dst) = normalize_pair(src, dst);
            match (src, dst) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                    let mut out = Vec::with_capacity(V2_IPV4_HEADER_CAP);
                    out.extend_from_slice(&V2_SIGNATURE);
                    out.push(V2_VER_CMD_PROXY);
                    out.push(V2_FAM_TCP4);
                    out.extend_from_slice(&V2_IPV4_ADDR_LEN.to_be_bytes());
                    out.extend_from_slice(&s.ip().octets());
                    out.extend_from_slice(&d.ip().octets());
                    out.extend_from_slice(&s.port().to_be_bytes());
                    out.extend_from_slice(&d.port().to_be_bytes());
                    Ok(out)
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    let mut out = Vec::with_capacity(V2_IPV6_HEADER_CAP);
                    out.extend_from_slice(&V2_SIGNATURE);
                    out.push(V2_VER_CMD_PROXY);
                    out.push(V2_FAM_TCP6);
                    out.extend_from_slice(&V2_IPV6_ADDR_LEN.to_be_bytes());
                    out.extend_from_slice(&s.ip().octets());
                    out.extend_from_slice(&d.ip().octets());
                    out.extend_from_slice(&s.port().to_be_bytes());
                    out.extend_from_slice(&d.port().to_be_bytes());
                    Ok(out)
                }
                _ => unreachable!("normalize_pair returns matching address families"),
            }
        }
        other => bail!("unsupported PROXY protocol version {other}"),
    }
}
