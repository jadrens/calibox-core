//! HAProxy PROXY protocol v1 and v2 header encoding for REALITY fallback targets.

use anyhow::{Result, bail};
use std::net::{IpAddr, SocketAddr};

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const V2_VER_CMD_PROXY: u8 = 0x21;
const V2_FAM_TCP4: u8 = 0x11;
const V2_FAM_TCP6: u8 = 0x21;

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

/// Encode a PROXY protocol header for TCP connections.
///
/// - `xver == 0`: returns an empty buffer.
/// - `xver == 1`: HAProxy PROXY protocol v1 text header.
/// - `xver == 2`: HAProxy PROXY protocol v2 binary header.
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
                    let mut out = Vec::with_capacity(28);
                    out.extend_from_slice(&V2_SIGNATURE);
                    out.push(V2_VER_CMD_PROXY);
                    out.push(V2_FAM_TCP4);
                    out.extend_from_slice(&12u16.to_be_bytes());
                    out.extend_from_slice(&s.ip().octets());
                    out.extend_from_slice(&d.ip().octets());
                    out.extend_from_slice(&s.port().to_be_bytes());
                    out.extend_from_slice(&d.port().to_be_bytes());
                    Ok(out)
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    let mut out = Vec::with_capacity(52);
                    out.extend_from_slice(&V2_SIGNATURE);
                    out.push(V2_VER_CMD_PROXY);
                    out.push(V2_FAM_TCP6);
                    out.extend_from_slice(&36u16.to_be_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn encodes_v0_v1_and_v2_headers() -> Result<()> {
        let src4: SocketAddr = "203.0.113.10:54321".parse()?;
        let dst4: SocketAddr = "198.51.100.2:443".parse()?;

        assert!(encode(0, src4, dst4)?.is_empty());

        let v1 = encode(1, src4, dst4)?;
        assert_eq!(
            String::from_utf8(v1)?,
            "PROXY TCP4 203.0.113.10 198.51.100.2 54321 443\r\n"
        );

        let v2 = encode(2, src4, dst4)?;
        assert_eq!(v2.len(), 28);
        assert_eq!(&v2[..12], &V2_SIGNATURE);
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(&v2[14..16], &12u16.to_be_bytes());
        assert_eq!(&v2[16..20], &[203, 0, 113, 10]);
        assert_eq!(&v2[20..24], &[198, 51, 100, 2]);
        assert_eq!(&v2[24..26], &54321u16.to_be_bytes());
        assert_eq!(&v2[26..28], &443u16.to_be_bytes());

        let mapped_src = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped()),
            54321,
        );
        let mapped_dst = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(198, 51, 100, 2).to_ipv6_mapped()),
            443,
        );
        assert_eq!(encode(1, mapped_src, mapped_dst)?, encode(1, src4, dst4)?);

        let src6 = SocketAddr::new(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>()?), 12345);
        let dst6 = SocketAddr::new(IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>()?), 443);
        let v1_6 = encode(1, src6, dst6)?;
        assert_eq!(
            String::from_utf8(v1_6)?,
            "PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n"
        );
        let v2_6 = encode(2, src6, dst6)?;
        assert_eq!(v2_6.len(), 52);
        assert_eq!(v2_6[13], 0x21);
        assert_eq!(&v2_6[14..16], &36u16.to_be_bytes());

        assert!(encode(3, src4, dst4).is_err());
        Ok(())
    }
}
