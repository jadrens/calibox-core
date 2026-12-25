//! The TLS 1.3 messages an observer can read inside Initial packets: a resuming ClientHello of a
//! browser and the ServerHello that accepts it. Every field that would be the output of a key
//! exchange or an encryption is random and has the distribution of a real one.

use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::wire::encode_varint;

const X25519: u16 = 0x001d;
const X25519_MLKEM768: u16 = 0x11ec;
const AES_128_GCM_SHA256: u16 = 0x1301;
const MLKEM_Q: u16 = 3329;

const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const COMPRESS_CERTIFICATE: u16 = 27;
const PRE_SHARED_KEY: u16 = 41;
const EARLY_DATA: u16 = 42;
const SUPPORTED_VERSIONS: u16 = 43;
const PSK_KEY_EXCHANGE_MODES: u16 = 45;
const KEY_SHARE: u16 = 51;
const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
const APPLICATION_SETTINGS: u16 = 0x44cd;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

const H3: &[u8] = &[0, 3, 2, b'h', b'3'];

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// `body` behind a two-byte length.
fn vec16(out: &mut Vec<u8>, body: &[u8]) {
    put16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn list16(items: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    put16(&mut out, items.len() as u16 * 2);
    items.iter().for_each(|&v| put16(&mut out, v));
    out
}

fn random(rng: &mut impl RngCore, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    rng.fill_bytes(&mut out);
    out
}

/// Random bytes would be told apart: only half of them are points on the curve.
fn x25519_share(rng: &mut impl RngCore) -> [u8; 32] {
    let mut secret = [0; 32];
    rng.fill_bytes(&mut secret);
    PublicKey::from(&StaticSecret::from(secret)).to_bytes()
}

/// An ML-KEM-768 encapsulation key: 768 coefficients below q in 12 bits each, and a seed. Servers
/// check the range, so an observer can too.
fn mlkem768_share(rng: &mut impl RngCore, out: &mut Vec<u8>) {
    for _ in 0..384 {
        let (a, b) = (rng.gen_range(0..MLKEM_Q), rng.gen_range(0..MLKEM_Q));
        out.extend_from_slice(&[a as u8, (a >> 8 | b << 4) as u8, (b >> 4) as u8]);
    }
    out.extend_from_slice(&random(rng, 32));
}

fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![ty];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

pub(super) fn client_hello(rng: &mut impl RngCore, sni: &str) -> Vec<u8> {
    let mut extensions = vec![
        (SERVER_NAME, server_name(sni)),
        (
            SUPPORTED_GROUPS,
            list16(&[X25519_MLKEM768, X25519, 0x0017, 0x0018]),
        ),
        (
            SIGNATURE_ALGORITHMS,
            list16(&[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
            ]),
        ),
        (ALPN, H3.to_vec()),
        (APPLICATION_SETTINGS, H3.to_vec()),
        (COMPRESS_CERTIFICATE, vec![2, 0, 2]),
        (SUPPORTED_VERSIONS, vec![2, 3, 4]),
        (PSK_KEY_EXCHANGE_MODES, vec![1, 1]),
        (KEY_SHARE, key_shares(rng)),
        (QUIC_TRANSPORT_PARAMETERS, transport_parameters(rng)),
        (ENCRYPTED_CLIENT_HELLO, grease_ech(rng)),
        (EARLY_DATA, Vec::new()),
    ];
    extensions.shuffle(rng);
    extensions.push((PRE_SHARED_KEY, ticket(rng)));

    let mut list = Vec::new();
    for (ty, body) in extensions {
        put16(&mut list, ty);
        vec16(&mut list, &body);
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&random(rng, 32));
    body.push(0);
    body.extend_from_slice(&list16(&[AES_128_GCM_SHA256, 0x1302, 0x1303]));
    body.extend_from_slice(&[1, 0]);
    vec16(&mut body, &list);
    message(1, &body)
}

/// Accepts the session ticket and the X25519 share of [`client_hello`].
pub(super) fn server_hello(rng: &mut impl RngCore) -> Vec<u8> {
    let mut list = Vec::new();
    put16(&mut list, PRE_SHARED_KEY);
    vec16(&mut list, &[0, 0]);
    put16(&mut list, KEY_SHARE);
    let mut share = Vec::new();
    put16(&mut share, X25519);
    vec16(&mut share, &x25519_share(rng));
    vec16(&mut list, &share);
    put16(&mut list, SUPPORTED_VERSIONS);
    vec16(&mut list, &[3, 4]);

    let mut body = vec![3, 3];
    body.extend_from_slice(&random(rng, 32));
    body.push(0);
    put16(&mut body, AES_128_GCM_SHA256);
    body.push(0);
    vec16(&mut body, &list);
    message(2, &body)
}

fn server_name(sni: &str) -> Vec<u8> {
    let mut name = vec![0];
    vec16(&mut name, sni.as_bytes());
    let mut out = Vec::new();
    vec16(&mut out, &name);
    out
}

fn key_shares(rng: &mut impl RngCore) -> Vec<u8> {
    let mut hybrid = Vec::with_capacity(1216);
    mlkem768_share(rng, &mut hybrid);
    hybrid.extend_from_slice(&x25519_share(rng));
    let mut list = Vec::new();
    put16(&mut list, X25519_MLKEM768);
    vec16(&mut list, &hybrid);
    put16(&mut list, X25519);
    vec16(&mut list, &x25519_share(rng));
    let mut out = Vec::new();
    vec16(&mut out, &list);
    out
}

/// One session ticket and its SHA-256 binder.
fn ticket(rng: &mut impl RngCore) -> Vec<u8> {
    let len = rng.gen_range(160..224);
    let mut identity = Vec::new();
    vec16(&mut identity, &random(rng, len));
    identity.extend_from_slice(&random(rng, 4));
    let mut binder = vec![32];
    binder.extend_from_slice(&random(rng, 32));
    let mut out = Vec::new();
    vec16(&mut out, &identity);
    vec16(&mut out, &binder);
    out
}

fn grease_ech(rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0, 1, rng.r#gen()];
    vec16(&mut out, &x25519_share(rng));
    let len = 144 + 32 * rng.gen_range(0..4);
    vec16(&mut out, &random(rng, len));
    out
}

fn transport_parameters(rng: &mut impl RngCore) -> Vec<u8> {
    let integer = |id: u64, value: u64| {
        let mut body = Vec::new();
        encode_varint(value, &mut body);
        (id, body)
    };
    let mut versions = vec![0, 0, 0, 1];
    let grease = 0x0a0a_0a0a | (rng.next_u32() & 0xf0f0_f0f0);
    versions.extend_from_slice(&grease.to_be_bytes());
    versions.extend_from_slice(&[0, 0, 0, 1]);
    let reserved = 27 + 31 * rng.gen_range(0..1u64 << 32);
    let reserved_len = rng.gen_range(0..16);
    let mut parameters = vec![
        integer(0x01, 30_000),
        integer(0x03, 1472),
        integer(0x04, 15_728_640),
        integer(0x05, 6_291_456),
        integer(0x06, 6_291_456),
        integer(0x07, 6_291_456),
        integer(0x08, 100),
        integer(0x09, 103),
        integer(0x20, 65_536),
        (0x0f, Vec::new()),
        (0x11, versions),
        (reserved, random(rng, reserved_len)),
    ];
    parameters.shuffle(rng);
    let mut out = Vec::new();
    for (id, body) in parameters {
        encode_varint(id, &mut out);
        encode_varint(body.len() as u64, &mut out);
        out.extend_from_slice(&body);
    }
    out
}
