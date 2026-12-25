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
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// The spec's extensions in its own order, before the shuffle
pub const EXTENSIONS: [u16; 11] = [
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
    let mut transport = TransportConfig::default();
    configure(&mut transport).expect("constants in the range of a varint");
    quinn_proto::chrome_parrot_transport_parameters(
        &transport,
        &EndpointConfig::default(),
        &[],
        &mut |out| OsRng.fill_bytes(out),
    )
}
