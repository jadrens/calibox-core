#![deny(unsafe_code)]

//! Clean-room NaiveProxy (`type: naive`) outbound and inbound implementation for `calibox-core`.
//!
//! Features:
//! - HTTP/2 over Chrome-shaped TLS/TCP (`shaped-rustls` + `h2`) and HTTP/3 over Chrome-shaped QUIC
//!   (`h3` + `calibox-chrome-quic`) outbounds with session multiplexing, `insecure-concurrency`
//!   pooling, and session rotation.
//! - HTTP/2, HTTP/1.1 (TLS or cleartext backend), and HTTP/3 inbound servers with constant-time
//!   Basic Auth, active-probing resistant decoy masquerade (`404`, static directory, fixed response,
//!   reverse proxy), and raw TCP/ALPN fallback.
//! - Naive Variant-1 header negotiation (Never-Indexed Non-Huffman `padding` + `padding-type-request`)
//!   and first-8-frames 3-byte stream padding (`[orig_len_hi, orig_len_lo, pad_len]`).
//! - `sing-uot` v1 and v2 UDP-over-TCP tunneling.

pub mod config;
pub mod h2_stream;
pub mod h3_wire;
pub mod inbound;
pub mod masquerade;
pub mod outbound;
pub mod padding;
pub mod tls;
pub mod uot;

pub use config::{
    Auth, ClientTls, FallbackTarget, Inbound, InboundNetwork, InboundUser, Masquerade, Proxy,
    QuicCongestion, UotOption,
};
pub use inbound::{prepare, prepare_with_interface, prepare_with_listener, serve};
pub use outbound::Outbound;
pub use padding::{FIRST_PADDINGS, PaddedStream, PaddingMode};

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub mod fuzz {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use bytes::BytesMut;
    use tokio::io::{AsyncRead, ReadBuf};

    use crate::h3_wire::{
        decode_huffman, decode_qpack_block, decode_varint, parse_h3_request_headers,
        parse_h3_response_headers,
    };
    use crate::inbound::parse_authority_target;
    use crate::padding::{PaddedStream, encode_padded_frame};
    use crate::uot::try_decode_uot_frame;

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        // 1. Fuzz PaddedStream decoder on arbitrary fragmented input.
        let mut reader = PaddedStream::new(data);
        let mut out = [0u8; 512];
        for _ in 0..32 {
            let mut rb = ReadBuf::new(&mut out);
            match Pin::new(&mut reader).poll_read(&mut Context::from_waker(Waker::noop()), &mut rb)
            {
                Poll::Ready(Ok(())) if !rb.filled().is_empty() => {}
                _ => break,
            }
        }

        // 2. Differential round-trip of 9 frames (crossing the 8-frame passthrough boundary).
        if data.len() >= 10 {
            let pad_seed = data[0];
            let payload = &data[1..];
            let mut wire = BytesMut::new();
            let mut expected = Vec::new();
            let chunk_sz = (payload.len() / 9).max(1);
            for (idx, chunk) in payload.chunks(chunk_sz).enumerate() {
                expected.extend_from_slice(chunk);
                if idx < 8 {
                    encode_padded_frame(chunk, pad_seed.wrapping_add(idx as u8), &mut wire);
                } else {
                    wire.extend_from_slice(chunk);
                }
            }
            let slice = wire.freeze();
            let mut cursor: &[u8] = &slice;
            let mut dec = PaddedStream::new(&mut cursor);
            let mut got = Vec::with_capacity(expected.len());
            loop {
                let mut tmp = [0u8; 257];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut dec).poll_read(&mut Context::from_waker(Waker::noop()), &mut rb)
                {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            break;
                        }
                        got.extend_from_slice(rb.filled());
                    }
                    _ => panic!("in-memory PaddedStream round-trip must succeed"),
                }
            }
            assert_eq!(got, expected);
        }

        // 3. Fuzz QPACK, Huffman, varint, authority, and UoT parsers.
        let _ = decode_varint(data);
        let _ = decode_huffman(data);
        let _ = decode_qpack_block(data);
        let _ = parse_h3_request_headers(data);
        let _ = parse_h3_response_headers(data);
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = parse_authority_target(s);
        }
        for with_addr in [false, true] {
            if let Ok(Some((consumed, _, payload))) = try_decode_uot_frame(data, with_addr) {
                assert!(consumed <= data.len());
                assert!(payload.len() <= consumed);
            }
        }
        let _ = poll_once(async {});
    }
}
