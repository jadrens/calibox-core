//! LFP carries IP packets over a reliable stream. The server forwards them with the kernel and
//! never ends a TCP connection itself, so the round trip that a website measures with TCP is the
//! same as the one it measures with TLS.
mod config;
#[cfg(target_os = "linux")]
mod flows;
mod frame;
#[cfg(target_os = "linux")]
mod gateway;
#[cfg(target_os = "linux")]
mod inbound;
mod link;
#[cfg(target_os = "linux")]
mod networks;
#[cfg(target_os = "linux")]
mod nft;
mod outbound;
#[cfg(target_os = "linux")]
mod sysctl;
mod varint;

pub use config::{InboundConfig, OutboundConfig};
#[cfg(target_os = "linux")]
pub use flows::Buffers;
#[cfg(target_os = "linux")]
pub use inbound::Server;
pub use outbound::Outbound;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// Every client uses these addresses. The server replaces them with some of its own, so nobody
/// has to be given one. The first is set aside for this purpose by RFC 7335.
const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd6c, 0x6670, 0, 0, 0, 0, 0, 2);
const CLIENT: [IpAddr; 2] = [IpAddr::V4(CLIENT_V4), IpAddr::V6(CLIENT_V6)];
const MTU: u16 = 1500;
const HANDSHAKE: Duration = Duration::from_secs(8);
/// How long a tunnel waits for its client after the connection is lost.
const RESUME: Duration = Duration::from_secs(60);

#[doc(hidden)]
pub mod fuzz {
    use bytes::BytesMut;

    use crate::frame::{Addons, Kind, Reader, parse, put, put_packet};
    use crate::varint;

    pub fn fuzz_wire(data: &[u8]) {
        let mut vslice = data;
        for _ in 0..32 {
            let before = vslice.len();
            let Some(val) = varint::take(&mut vslice) else {
                break;
            };
            let consumed = before - vslice.len();
            assert!((1..=8).contains(&consumed));
            assert!(consumed <= before);
            assert!(val <= varint::MAX);

            let mut re = BytesMut::with_capacity(8);
            varint::put(&mut re, val);
            assert!(re.len() <= consumed);
            let mut re_slice = &re[..];
            assert_eq!(varint::take(&mut re_slice), Some(val));
            assert!(re_slice.is_empty());
        }

        let mut cursor = data;
        let mut reader = Reader::with_data(tokio::io::empty(), BytesMut::from(data));
        for _ in 0..64 {
            match parse(cursor) {
                Ok(Some(head)) => {
                    assert!(head.start() <= head.end());
                    assert!(head.end() <= cursor.len());
                    let expected_content = &cursor[head.start()..head.end()];

                    let (r_head, r_content) = reader
                        .buffered()
                        .expect("Reader::buffered must match parse")
                        .expect("Reader::buffered must yield parsed frame");
                    assert_eq!(r_head, head);
                    assert_eq!(&r_content[..], expected_content);

                    let mut re = BytesMut::new();
                    match head.kind {
                        Kind::Data => {
                            put_packet(&mut re, expected_content);
                            assert_eq!(re.len(), 1 + expected_content.len());
                            let reparsed = parse(&re)
                                .expect("re-encoded data frame must parse")
                                .expect("re-encoded data frame must be complete");
                            assert_eq!(reparsed.kind, Kind::Data);
                            assert_eq!(reparsed.addons, Addons::default());
                            assert_eq!(reparsed.start(), 1);
                            assert_eq!(reparsed.end(), re.len());
                            assert_eq!(&re[reparsed.start()..reparsed.end()], expected_content);
                        }
                        kind => {
                            put(&mut re, kind, &head.addons);
                            let reparsed = parse(&re)
                                .expect("re-encoded control frame must parse")
                                .expect("re-encoded control frame must be complete");
                            assert_eq!(reparsed.kind, kind);
                            assert_eq!(reparsed.addons, head.addons);
                            assert_eq!(reparsed.end(), re.len());
                        }
                    }

                    cursor = &cursor[head.end()..];
                }
                Ok(None) => {
                    assert!(reader.buffered().expect("incomplete frame ok").is_none());
                    break;
                }
                Err(_) => {
                    assert!(reader.buffered().is_err());
                    break;
                }
            }
        }
    }
}
