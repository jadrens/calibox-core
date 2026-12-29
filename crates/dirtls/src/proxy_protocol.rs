//! HAProxy PROXY protocol v1 and v2 header encoding for REALITY fallback targets.

#[cfg(test)]
pub(crate) use calibox_cover_site::proxy_protocol::encode;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    const V2_SIGNATURE: [u8; 12] = [
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];

    #[test]
    fn encodes_v0_v1_and_v2_headers() -> anyhow::Result<()> {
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
