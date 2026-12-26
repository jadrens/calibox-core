//! The variable-length integers of QUIC (RFC 9000, section 16).
use bytes::{BufMut, BytesMut};

pub(crate) const MAX: u64 = (1 << 62) - 1;

pub(crate) fn put(buf: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => buf.put_u8(value as u8),
        0x40..=0x3fff => buf.put_u16(value as u16 | 0x4000),
        0x4000..=0x3fff_ffff => buf.put_u32(value as u32 | 0x8000_0000),
        _ => buf.put_u64(value & MAX | 0xc000_0000_0000_0000),
    }
}

/// Removes an integer from the front of `data`.
pub(crate) fn take(data: &mut &[u8]) -> Option<u64> {
    let first = *data.first()?;
    let len = 1 << (first >> 6);
    let (bytes, rest) = data.split_at_checked(len)?;
    *data = rest;
    let first = u64::from(first & 0x3f);
    Some(bytes[1..].iter().fold(first, |n, b| n << 8 | u64::from(*b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_it_writes() {
        for (value, len) in [
            (0, 1),
            (63, 1),
            (64, 2),
            (16383, 2),
            (16384, 4),
            (0x3fff_ffff, 4),
            (0x4000_0000, 8),
            (MAX, 8),
        ] {
            let mut buf = BytesMut::new();
            put(&mut buf, value);
            assert_eq!(buf.len(), len, "{value}");
            for end in 0..len {
                assert_eq!(take(&mut &buf[..end]), None);
            }
            let mut data = &buf[..];
            assert_eq!(take(&mut data), Some(value));
            assert!(data.is_empty());
        }
    }
}
