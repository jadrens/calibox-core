// Adapted from aimalygin/xray-rust. SPDX-License-Identifier: MPL-2.0
// See THIRD-PARTY.md and LICENSE-MPL-2.0 in the calibox-chrome-quic package.
use std::time::Duration;

use quinn_proto::{EndpointConfig, TransportConfig};
use rand::{RngCore, rngs::OsRng};

/// quic-go's `chromeMaxIdleTimeout`
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `chromeInitialMaxStreamData`, every stream's starting window
pub const INITIAL_STREAM_RECEIVE_WINDOW: u64 = 6_291_456;
/// `chromeInitialMaxData`, the connection's starting window
pub const INITIAL_CONNECTION_RECEIVE_WINDOW: u64 = 15_728_640;
/// `chromeMaxIncomingStreams`
pub const MAX_INCOMING_STREAMS: u64 = 100;
/// `chromeMaxIncomingUniStreams`
pub const MAX_INCOMING_UNI_STREAMS: u64 = 103;
/// `chromeInitialPacketSize`, the size of every Initial datagram
pub const INITIAL_PACKET_SIZE: u16 = 1250;
/// `ChromeConnectionIDLenInitial`, the first destination connection ID's
/// length; quic-go otherwise draws one between 8 and 20
pub const INITIAL_CONNECTION_ID_LEN: usize = 8;

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_CERTIFICATE_COMPRESSION: u16 = 0x001b;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
/// ALPS at the newer codepoint, which uTLS's presets do not use
pub const EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
/// Trust anchors extension observed fixed across Chrome 159 runs and hosts.
pub const EXT_TRUST_ANCHORS: u16 = 0xca34;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// Initial RTT transport parameter (microseconds) sent on resumed sessions.
pub const TP_INITIAL_RTT_US: u64 = 0x3127;

/// Fixed 186-byte trust_anchors body measured on Chrome 159.0.8154.107.
pub const TRUST_ANCHORS_BODY: [u8; 186] = [
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// The spec's extensions in its own order, before the shuffle
pub const EXTENSIONS: [u16; 12] = [
    EXT_SERVER_NAME,
    EXT_SUPPORTED_GROUPS,
    EXT_SIGNATURE_ALGORITHMS,
    EXT_ALPN,
    EXT_CERTIFICATE_COMPRESSION,
    EXT_SUPPORTED_VERSIONS,
    EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_KEY_SHARE,
    EXT_QUIC_TRANSPORT_PARAMETERS,
    EXT_APPLICATION_SETTINGS,
    EXT_TRUST_ANCHORS,
    EXT_ENCRYPTED_CLIENT_HELLO,
];

/// AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305
pub const CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519: u16 = 0x001d;
/// The two above, then secp256r1 and secp384r1
pub const SUPPORTED_GROUPS: [u16; 4] = [GROUP_X25519_MLKEM768, GROUP_X25519, 0x0017, 0x0018];
/// The groups with a key share
pub const KEY_SHARES: [u16; 2] = [GROUP_X25519_MLKEM768, GROUP_X25519];

/// The spec's signature algorithms, in its order
pub const SIGNATURE_ALGORITHMS: [u16; 9] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0804, // rsa_pss_rsae_sha256
    0x0401, // rsa_pkcs1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0805, // rsa_pss_rsae_sha384
    0x0501, // rsa_pkcs1_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0601, // rsa_pkcs1_sha512
    0x0201, // rsa_pkcs1_sha1
];

/// `h3`, the body of both the ALPN and the ALPS extension
pub const H3_PROTOCOLS: [u8; 5] = [0, 3, 2, b'h', b'3'];
/// Brotli
pub const CERTIFICATE_COMPRESSION: u16 = 2;

/// ECH GREASE with fresh X25519 material for every handshake.
pub fn grease_ech() -> Vec<u8> {
    let mut rng = OsRng;
    let secret = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
    let public_key = x25519_dalek::PublicKey::from(&secret);
    let payload_size = 144 + 32 * (rng.next_u32() as u16 % 4);
    let mut body = vec![0, 0, 1, 0, 1, rng.next_u32() as u8, 0, 32];
    body.extend_from_slice(public_key.as_bytes());
    body.extend_from_slice(&payload_size.to_be_bytes());
    let start = body.len();
    body.resize(start + usize::from(payload_size), 0);
    rng.fill_bytes(&mut body[start..]);
    body
}

/// Turn on quinn's Chrome handshake, with the limits Chrome advertises.
pub fn configure(t: &mut TransportConfig) -> anyhow::Result<()> {
    t.chrome_parrot(true)
        .max_idle_timeout(Some(MAX_IDLE_TIMEOUT.try_into()?))
        .stream_receive_window(INITIAL_STREAM_RECEIVE_WINDOW.try_into()?)
        .receive_window(INITIAL_CONNECTION_RECEIVE_WINDOW.try_into()?)
        .max_concurrent_bidi_streams(MAX_INCOMING_STREAMS.try_into()?)
        .max_concurrent_uni_streams(MAX_INCOMING_UNI_STREAMS.try_into()?)
        .initial_mtu(INITIAL_PACKET_SIZE)
        .min_mtu(INITIAL_PACKET_SIZE);
    Ok(())
}

/// The transport parameters of a client with an empty connection ID, encoded and shuffled as a
/// [`configure`]d quinn sends them.
pub fn transport_parameters() -> Vec<u8> {
    transport_parameters_with_initial_rtt(None)
}

/// Transport parameters with optional `0x3127` initial RTT (microseconds) for resumed sessions.
pub fn transport_parameters_with_initial_rtt(initial_rtt_us: Option<u64>) -> Vec<u8> {
    let mut transport = TransportConfig::default();
    configure(&mut transport).expect("constants in the range of a varint");
    let mut out = quinn_proto::chrome_parrot_transport_parameters(
        &transport,
        &EndpointConfig::default(),
        &[],
        &mut |out| OsRng.fill_bytes(out),
    );
    if let Some(rtt_us) = initial_rtt_us {
        let mut param = Vec::with_capacity(12);
        put_varint(&mut param, TP_INITIAL_RTT_US);
        let mut val = Vec::with_capacity(8);
        put_varint(&mut val, rtt_us);
        put_varint(&mut param, val.len() as u64);
        param.extend_from_slice(&val);
        let boundaries = param_boundaries(&out);
        let at = boundaries[OsRng.next_u32() as usize % boundaries.len()];
        out.splice(at..at, param);
    }
    out
}

fn param_boundaries(buf: &[u8]) -> Vec<usize> {
    let mut bounds = vec![0];
    let mut p = 0;
    while p < buf.len() {
        let Some((_, next)) = read_varint(buf, p) else {
            return vec![buf.len()];
        };
        let Some((len, body)) = read_varint(buf, next) else {
            return vec![buf.len()];
        };
        let Some(end) = body.checked_add(len as usize).filter(|&e| e <= buf.len()) else {
            return vec![buf.len()];
        };
        bounds.push(end);
        p = end;
    }
    bounds
}

fn read_varint(buf: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *buf.get(at)?;
    let n = 1usize << (first >> 6);
    let slice = buf.get(at..at + n)?;
    let mut v = u64::from(first & 0x3f);
    for &b in &slice[1..] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, at + n))
}

fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x40 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 0x4000_0000 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_tps(buf: &[u8]) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        let mut p = 0;
        while p < buf.len() {
            let (id, q) = read_varint(buf, p).unwrap();
            let (len, r) = read_varint(buf, q).unwrap();
            let end = r + len as usize;
            out.push((id, buf[r..end].to_vec()));
            p = end;
        }
        out
    }

    #[test]
    fn trust_anchors_extension_matches_chrome_wire_structure() {
        assert_eq!(EXT_TRUST_ANCHORS, 0xca34);
        assert_eq!(TRUST_ANCHORS_BODY.len(), 186);
        assert!(EXTENSIONS.contains(&EXT_TRUST_ANCHORS));
        let list_len = usize::from(u16::from_be_bytes([
            TRUST_ANCHORS_BODY[0],
            TRUST_ANCHORS_BODY[1],
        ]));
        assert_eq!(list_len + 2, TRUST_ANCHORS_BODY.len());
        let mut p = 2;
        let mut count = 0;
        while p < TRUST_ANCHORS_BODY.len() {
            let oid_len = usize::from(TRUST_ANCHORS_BODY[p]);
            assert!(oid_len > 0 && p + 1 + oid_len <= TRUST_ANCHORS_BODY.len());
            p += 1 + oid_len;
            count += 1;
        }
        assert_eq!(p, TRUST_ANCHORS_BODY.len());
        assert_eq!(count, 28);
    }

    #[test]
    fn initial_rtt_transport_parameter_is_resumed_only_and_shuffled() {
        for _ in 0..16 {
            let full = parse_tps(&transport_parameters_with_initial_rtt(None));
            assert_eq!(full.len(), 13);
            assert!(full.iter().all(|(id, _)| *id != TP_INITIAL_RTT_US));
        }

        let mut positions = std::collections::HashSet::new();
        for _ in 0..64 {
            let resumed = parse_tps(&transport_parameters_with_initial_rtt(Some(203_432)));
            assert_eq!(resumed.len(), 14);
            let idx = resumed
                .iter()
                .position(|(id, _)| *id == TP_INITIAL_RTT_US)
                .unwrap();
            positions.insert(idx);
            let (rtt, end) = read_varint(&resumed[idx].1, 0).unwrap();
            assert_eq!(end, resumed[idx].1.len());
            assert_eq!(rtt, 203_432);
        }
        assert!(positions.len() > 3);
    }
}
