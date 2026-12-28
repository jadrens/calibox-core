#![deny(unsafe_code)]

//! AnyTLS proxy protocol implementation (v1 + v2) matching `sagernet/sing-anytls` and `sing-box`.

pub mod config;
pub mod frame;
pub mod inbound;
pub mod outbound;
pub mod padding;
pub mod session;
pub mod tls;
pub mod uot;

pub use config::{FallbackTarget, Inbound, Proxy, User};
pub use inbound::{
    FIRST_READ_TIMEOUT, prepare, prepare_with_interface, prepare_with_listener, serve,
};
pub use outbound::Outbound;
pub use padding::{CHECK_MARK, DEFAULT_PADDING_SCHEME, PaddingFactory, SharedPadding};

#[cfg(test)]
mod tests;

#[doc(hidden)]
pub mod fuzz {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use crate::frame::{
        Frame, HEADER_LEN, MAX_FRAME_PAYLOAD, encode_frame, format_settings, parse_settings,
        read_frame,
    };
    use crate::padding::{
        CHECK_MARK, MAX_PADDING_ENTRIES_PER_RULE, MAX_PADDING_ENTRY_LEN, MAX_PADDING_STOP,
        MAX_PADDING_TOTAL_PER_PKT, PaddingFactory,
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
        let mut cursor = data;
        for _ in 0..64 {
            let before = cursor.len();
            match poll_once(read_frame(&mut cursor)) {
                Some(Ok(Some(frame))) => {
                    let consumed = before - cursor.len();
                    assert_eq!(consumed, HEADER_LEN + frame.data.len());
                    assert!(frame.data.len() <= MAX_FRAME_PAYLOAD);

                    let mut re = Vec::with_capacity(consumed);
                    encode_frame(&mut re, frame.cmd, frame.stream_id, &frame.data);
                    assert_eq!(re.len(), consumed);

                    let mut re_slice = re.as_slice();
                    let decoded = poll_once(read_frame(&mut re_slice))
                        .and_then(|r| r.ok())
                        .flatten()
                        .expect("re-encoded anytls frame must decode");
                    assert_eq!(decoded, frame);
                    assert!(re_slice.is_empty());
                }
                _ => break,
            }
        }

        if data.len() >= 5 {
            let cmd = data[0];
            let stream_id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
            let payload = &data[5..data.len().min(5 + 512)];
            let mut encoded = Vec::with_capacity(HEADER_LEN + payload.len());
            encode_frame(&mut encoded, cmd, stream_id, payload);
            assert_eq!(encoded.len(), HEADER_LEN + payload.len());
            let mut slice = encoded.as_slice();
            let decoded = poll_once(read_frame(&mut slice))
                .and_then(|r| r.ok())
                .flatten()
                .expect("encoded anytls frame must decode");
            assert_eq!(
                decoded,
                Frame {
                    cmd,
                    stream_id,
                    data: payload.to_vec(),
                }
            );
            assert!(slice.is_empty());
        }

        let settings = parse_settings(data);
        let clean: Vec<(&str, &str)> = settings
            .iter()
            .filter(|(k, v)| {
                !k.is_empty()
                    && !k.contains('=')
                    && !k.contains('\n')
                    && !k.contains('\r')
                    && !v.contains('\n')
                    && !v.contains('\r')
                    && k.trim() == k.as_str()
                    && v.trim() == v.as_str()
            })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        if !clean.is_empty() {
            let formatted = format_settings(&clean);
            let reparsed = parse_settings(&formatted);
            assert_eq!(reparsed.len(), clean.len());
            for (k, v) in clean {
                assert_eq!(reparsed.get(k).map(String::as_str), Some(v));
            }
        }

        if let Ok(factory) = PaddingFactory::parse(data) {
            assert!(factory.stop() <= MAX_PADDING_STOP);
            assert_eq!(factory.raw_scheme(), data);
            assert_eq!(factory.md5_hex().len(), 32);

            let reparsed = PaddingFactory::parse(factory.raw_scheme())
                .expect("parsed padding scheme must re-parse");
            assert_eq!(reparsed.stop(), factory.stop());
            assert_eq!(reparsed.md5_hex(), factory.md5_hex());

            assert!(factory.generate_padding0_len() <= MAX_PADDING_ENTRY_LEN as usize);
            for pkt in 0..factory.stop().min(MAX_PADDING_STOP) {
                let sizes = factory.generate_record_payload_sizes(pkt);
                assert!(sizes.len() <= MAX_PADDING_ENTRIES_PER_RULE);
                let mut total: u64 = 0;
                for &sz in &sizes {
                    if sz != CHECK_MARK {
                        assert!((1..=MAX_PADDING_ENTRY_LEN as i32).contains(&sz));
                        total = total.saturating_add(sz as u64);
                    }
                }
                assert!(total <= MAX_PADDING_TOTAL_PER_PKT);
            }
        }

        for with_addr in [false, true] {
            if let Ok(Some((consumed, _addr, payload))) = try_parse_frame(data, with_addr) {
                assert!(consumed <= data.len());
                assert!(payload.len() <= consumed);
            }
        }
    }
}
