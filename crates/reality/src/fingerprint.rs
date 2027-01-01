//! Browser ClientHello layout after the uTLS `HelloChrome_155` (`HelloChrome_Auto`)
//! preset used by Xray-core (`Chrome 155.0.8059.40` on macOS).
use aws_lc_rs::agreement;
use rand::{Rng, seq::SliceRandom};
use std::io;

/// A browser whose ClientHello the REALITY client imitates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fingerprint {
    #[default]
    Chrome,
}

impl Fingerprint {
    /// Parses the configured `client-fingerprint` name. Only `chrome` is supported.
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "chrome" => Ok(Self::Chrome),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported client fingerprint: {name}"),
            )),
        }
    }
}

fn extension(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn list(ids: &[u16]) -> Vec<u8> {
    let mut out = ((ids.len() * 2) as u16).to_be_bytes().to_vec();
    out.extend(ids.iter().flat_map(|id| id.to_be_bytes()));
    out
}

/// A value of the form 0x?a?a.
fn grease(rng: &mut impl Rng) -> u16 {
    let byte = (rng.next_u32() as u16 & 0xf0) | 0x0a;
    byte << 8 | byte
}

fn random(rng: &mut impl Rng, n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    rng.fill_bytes(&mut out);
    out
}

/// GREASE ECH payload sizes emitted by Chrome 155.
pub const CHROME_ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];

/// GREASE encrypted_client_hello: an outer hello with a fresh X25519
/// encapsulated key and either random bytes or a zeroed caller-owned slot.
fn ech(rng: &mut impl Rng, payload: usize, zeroed: bool) -> io::Result<Vec<u8>> {
    let enc = agreement::PrivateKey::generate(&agreement::X25519)
        .and_then(|key| key.compute_public_key())
        .map_err(|_| io::Error::other("Failed to create ECH key"))?;
    let mut body = vec![0, 0, 1, 0, 1];
    body.push(rng.next_u32() as u8);
    body.extend_from_slice(&(enc.as_ref().len() as u16).to_be_bytes());
    body.extend_from_slice(enc.as_ref());
    body.extend_from_slice(&(payload as u16).to_be_bytes());
    if zeroed {
        body.resize(body.len() + payload, 0);
    } else {
        body.extend(random(rng, payload));
    }
    Ok(body)
}

fn server_name(name: &str) -> Vec<u8> {
    let len = name.len() as u16;
    let mut body = (len + 3).to_be_bytes().to_vec();
    body.push(0);
    body.extend_from_slice(&len.to_be_bytes());
    body.extend_from_slice(name.as_bytes());
    body
}

const ALPN: &[u8] = b"\x00\x0c\x02h2\x08http/1.1";

/// Chrome 155.0.8059.40 Root Store Trust Anchor IDs in lexicographic order.
const CHROME_155_TRUST_ANCHOR_IDS: &[&[u8]] = &[
    &[0x82, 0xdf, 0x13, 0x02, 0x01],
    &[0x82, 0xdf, 0x13, 0x02, 0x06],
    &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e],
    &[0x82, 0xdf, 0x13, 0x02, 0x0f],
    &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13],
    &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01],
    &[0xd6, 0x79, 0x09, 0x04],
    &[0xd6, 0x79, 0x09, 0x05],
    &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07],
    &[0xd6, 0x79, 0x09, 0x08],
    &[0xd6, 0x79, 0x09, 0x0a],
    &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c],
    &[0xd6, 0x79, 0x09, 0x0d],
    &[0xd6, 0x79, 0x09, 0x0f],
];

fn trust_anchors(ids: &[&[u8]]) -> Vec<u8> {
    let list_len: usize = ids.iter().map(|id| 1 + id.len()).sum();
    let mut body = Vec::with_capacity(2 + list_len);
    body.extend_from_slice(&(list_len as u16).to_be_bytes());
    for id in ids {
        body.push(id.len() as u8);
        body.extend_from_slice(id);
    }
    body
}

/// Builds a Chrome 155 ClientHello handshake message (`[0x01, u24_len, ...]`,
/// without the 5-byte TLS record header) offering `X25519MLKEM768` (`mlkem || x25519`)
/// and `X25519`, with a zero-initialized GREASE ECH (`0xfe0d`) payload slot of
/// `ech_payload_len` bytes (`144 | 176 | 208 | 240`). Without `mlkem`, only `X25519` is offered.
///
/// Returns `(hello, slot_range)` so the caller can use the zeroed ClientHello as
/// AEAD AAD and then write the encrypted ECH payload into `hello[slot_range]`.
pub fn chrome_client_hello_ech_slot(
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519: &[u8; 32],
    name: &str,
    mlkem: Option<&[u8]>,
    ech_payload_len: usize,
) -> io::Result<(Vec<u8>, std::ops::Range<usize>)> {
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Chrome ClientHello requires a non-empty server name",
        ));
    }
    if mlkem.is_some_and(|k| k.len() != crate::reality_util::MLKEM768_ENCAPSULATION_KEY_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ML-KEM-768 encapsulation key length",
        ));
    }
    if !CHROME_ECH_PAYLOAD_LENS.contains(&ech_payload_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Chrome GREASE ECH payload length",
        ));
    }
    client_hello_inner(
        Fingerprint::Chrome,
        client_random,
        session_id,
        x25519,
        name,
        mlkem,
        Some(ech_payload_len),
        true,
    )
}

/// The ClientHello handshake message of `fingerprint`. `mlkem` adds the
/// X25519MLKEM768 group and share the preset carries; without it they are
/// left out. Without `ech_payload`, the GREASE ECH has one of Chrome's sizes.
pub(crate) fn client_hello(
    fingerprint: Fingerprint,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519: &[u8],
    name: &str,
    mlkem: Option<&[u8]>,
    ech_payload: Option<usize>,
) -> io::Result<Vec<u8>> {
    Ok(client_hello_inner(
        fingerprint,
        client_random,
        session_id,
        x25519,
        name,
        mlkem,
        ech_payload,
        false,
    )?
    .0)
}

#[allow(clippy::too_many_arguments)]
fn client_hello_inner(
    fingerprint: Fingerprint,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519: &[u8],
    name: &str,
    mlkem: Option<&[u8]>,
    ech_payload: Option<usize>,
    zero_ech_payload: bool,
) -> io::Result<(Vec<u8>, std::ops::Range<usize>)> {
    match fingerprint {
        Fingerprint::Chrome => {}
    }

    let mut rng = rand::rng();
    let hybrid = mlkem.map(|key| [key, x25519].concat());
    let share = |out: &mut Vec<u8>, group: u16, key: &[u8]| extension(out, group, key);
    let mut shares = Vec::new();
    if let Some(key) = &hybrid {
        share(&mut shares, 0x11ec, key);
    }
    share(&mut shares, 0x001d, x25519);

    let (cipher, group, version, sig) = (
        grease(&mut rng),
        grease(&mut rng),
        grease(&mut rng),
        grease(&mut rng),
    );
    let first = grease(&mut rng);
    let mut last = grease(&mut rng);
    if last == first {
        last ^= 0x1010;
    }

    let suites = vec![
        cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut ids = vec![group];
    ids.extend(hybrid.is_some().then_some(0x11ec));
    ids.extend_from_slice(&[0x001d, 0x0017, 0x0018]);

    let mut keys = Vec::new();
    share(&mut keys, group, &[0]);
    keys.extend_from_slice(&shares);

    let payload =
        ech_payload.unwrap_or_else(|| CHROME_ECH_PAYLOAD_LENS[rng.next_u32() as usize % 4]);
    let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(17);
    if !name.is_empty() {
        middle.push((0, server_name(name)));
    }
    middle.extend([
        (23, vec![]),
        (0xff01, vec![0]),
        (10, list(&ids)),
        (11, vec![1, 0]),
        (35, vec![]),
        (16, ALPN.to_vec()),
        (5, vec![1, 0, 0, 0, 0]),
        (
            13,
            list(&[
                sig, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501,
                0x0806, 0x0601,
            ]),
        ),
        (18, vec![]),
        (51, [&(keys.len() as u16).to_be_bytes()[..], &keys].concat()),
        (45, vec![1, 1]),
        (43, vec![6, (version >> 8) as u8, version as u8, 3, 4, 3, 3]),
        (27, vec![2, 0, 2]),
        (17613, b"\x00\x03\x02h2".to_vec()),
        (0xca34, trust_anchors(CHROME_155_TRUST_ANCHOR_IDS)),
        (0xfe0d, ech(&mut rng, payload, zero_ech_payload)?),
    ]);
    // Chrome permutes everything except the GREASE extensions.
    middle.shuffle(&mut rng);
    let mut extensions = Vec::new();
    let mut ech_ext_offset = 0usize;
    extension(&mut extensions, first, &[]);
    for (kind, body) in &middle {
        if *kind == 0xfe0d {
            ech_ext_offset = extensions.len() + 4 + 42;
        }
        extension(&mut extensions, *kind, body);
    }
    extension(&mut extensions, last, &[0]);

    let mut hello = vec![1, 0, 0, 0, 3, 3];
    hello.extend_from_slice(client_random);
    hello.push(32);
    hello.extend_from_slice(session_id);
    hello.extend(list(&suites));
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    let ext_base = hello.len();
    hello.extend_from_slice(&extensions);
    let len = (hello.len() - 4) as u32;
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    let slot_start = ext_base + ech_ext_offset;
    Ok((hello, slot_start..slot_start + payload))
}
