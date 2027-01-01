#![deny(unsafe_code)]

//! TUIC v5 proxy protocol client (outbound) and server (inbound).
//!
//! Targets wire-level parity with `github.com/sagernet/sing-quic/tuic`:
//! - Commands: `Authenticate (0x00)`, `Connect (0x01)`, `Packet (0x02)`,
//!   `Dissociate (0x03)`, `Heartbeat (0x04)`.
//! - Auth token via TLS 1.3 `export_keying_material` with raw 16-byte UUID label
//!   and password UTF-8 bytes as context (32 bytes).
//! - All three UDP modes: `native` (QUIC datagrams with fragmentation), `quic`
//!   (unidirectional QUIC streams), and `udp-over-stream` (`sing/common/uot` v1/v2).
//! - Congestion control (`cubic`, `bbr`, `new_reno`), `zero-rtt-handshake`,
//!   pre-auth concurrent stream synchronization, and `Upstream.dialer` UDP
//!   proxy chaining.
//! - Not part of TUIC: `ext.send-earlydata`, requests in the first flight.

pub mod client;
pub mod config;
mod early;
pub mod protocol;
pub mod server;
pub mod tunnel;
pub mod uot;

#[cfg(test)]
mod tests;

pub use client::Outbound;
pub use config::{ClientTls, CongestionControl, Ext, Inbound, Proxy, UdpRelayMode, User};
pub use protocol::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, ATYP_NONE, AUTHENTICATE_LEN, CMD_AUTHENTICATE, CMD_CONNECT,
    CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, ERROR_AUTH_FAILED, ERROR_AUTH_TIMEOUT,
    ERROR_BAD_COMMAND, ERROR_PROTOCOL, VERSION,
};
pub use server::{prepare, prepare_with_interface, serve};

#[doc(hidden)]
pub mod fuzz {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use crate::protocol::{
        AUTHENTICATE_LEN, Address, Defragmenter, MAX_UDP_PAYLOAD, PACKET_HEADER_LEN, PacketFrame,
        encode_authenticate, encode_connect, parse_authenticate_body,
    };
    use crate::uot::try_parse_frame;

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let fut = std::pin::pin!(fut);
        match fut.poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let mut async_addr_slice = data;
        let async_addr = poll_once(Address::read_async(&mut async_addr_slice))
            .expect("in-memory Address::read_async must resolve immediately");
        match Address::decode_slice(data) {
            Ok((addr, consumed)) => {
                assert!(consumed <= data.len());
                assert_eq!(consumed, addr.encoded_len());
                let async_decoded =
                    async_addr.expect("Address::read_async must agree with decode_slice");
                assert_eq!(async_decoded, addr);
                assert_eq!(data.len() - async_addr_slice.len(), consumed);

                let mut re = Vec::with_capacity(consumed);
                addr.encode(&mut re)
                    .expect("decoded Address must re-encode");
                assert_eq!(re.len(), consumed);
                assert_eq!(&re[..], &data[..consumed]);

                let (redecoded, re_consumed) =
                    Address::decode_slice(&re).expect("re-encoded Address must decode");
                assert_eq!(redecoded, addr);
                assert_eq!(re_consumed, consumed);

                if !matches!(addr, Address::None) {
                    let conn =
                        encode_connect(&addr).expect("non-empty address must encode_connect");
                    assert_eq!(conn.len(), 2 + consumed);
                    let (conn_addr, conn_used) = Address::decode_slice(&conn[2..]).unwrap();
                    assert_eq!(conn_addr, addr);
                    assert_eq!(conn_used, consumed);
                }
            }
            Err(_) => {
                assert!(async_addr.is_err());
            }
        }

        if let Ok(frame) = PacketFrame::decode_datagram(data) {
            let consumed = PACKET_HEADER_LEN + frame.address.encoded_len() + frame.payload.len();
            assert!(consumed <= data.len());
            assert!(frame.payload.len() < data.len());

            let re = frame.encode().expect("decoded PacketFrame must re-encode");
            assert_eq!(re.len(), consumed);
            assert_eq!(&re[..], &data[..consumed]);
            assert_eq!(PacketFrame::decode_datagram(&re).unwrap(), frame);
            assert_eq!(PacketFrame::decode_body(&re[2..]).unwrap(), frame);
        }

        let mut async_body_slice = data;
        let async_body = poll_once(PacketFrame::read_body_async(&mut async_body_slice))
            .expect("in-memory PacketFrame::read_body_async must resolve immediately");
        match PacketFrame::decode_body(data) {
            Ok(frame) => {
                let consumed = 8 + frame.address.encoded_len() + frame.payload.len();
                assert!(consumed <= data.len());
                let async_frame =
                    async_body.expect("PacketFrame::read_body_async must agree with decode_body");
                assert_eq!(async_frame, frame);
                assert_eq!(data.len() - async_body_slice.len(), consumed);

                let re = frame.encode().expect("decoded body must re-encode");
                assert_eq!(re.len(), 2 + consumed);
                assert_eq!(&re[2..], &data[..consumed]);
                assert_eq!(PacketFrame::decode_body(&re[2..]).unwrap(), frame);
            }
            Err(_) => {
                assert!(async_body.is_err());
            }
        }

        let mut defrag = Defragmenter::new(16, Duration::from_secs(5));
        let mut cursor = data;
        for _ in 0..32 {
            let Ok(frame) = PacketFrame::decode_body(cursor) else {
                break;
            };
            let consumed = 8 + frame.address.encoded_len() + frame.payload.len();
            if let Ok(Some(pkt)) = defrag.push(frame) {
                assert!(pkt.payload.len() <= MAX_UDP_PAYLOAD);
                assert!(!matches!(pkt.address, Address::None));
            }
            assert!(defrag.pending_len() <= 16);
            cursor = &cursor[consumed..];
        }

        if let Some(body) = data.first_chunk::<48>() {
            let (uuid, token) = parse_authenticate_body(body);
            let encoded = encode_authenticate(&uuid, &token);
            assert_eq!(encoded.len(), AUTHENTICATE_LEN);
            let reparsed_body: &[u8; 48] = encoded[2..].try_into().unwrap();
            assert_eq!(parse_authenticate_body(reparsed_body), (uuid, token));
        }

        for with_addr in [false, true] {
            let mut uot_cursor = data;
            for _ in 0..32 {
                match try_parse_frame(uot_cursor, with_addr) {
                    Ok(Some((consumed, _addr, payload))) => {
                        assert!(consumed > 0 && consumed <= uot_cursor.len());
                        assert!(payload.len() < consumed);
                        uot_cursor = &uot_cursor[consumed..];
                    }
                    _ => break,
                }
            }
        }
    }
}
