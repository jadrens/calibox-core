//! ClientHello layouts of browsers, after the uTLS presets Xray selects with
//! `fingerprint`: `chrome` is `HelloChrome_133`, `firefox` is
//! `HelloFirefox_148`.
use aws_lc_rs::agreement;
use rand::{Rng, seq::SliceRandom};
use std::io;

/// A browser whose ClientHello the REALITY client imitates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fingerprint {
    Chrome,
    Firefox,
}

impl Fingerprint {
    /// The names Xray uses. Presets not implemented here are refused.
    pub fn parse(name: &str) -> io::Result<Self> {
        match name {
            "chrome" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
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

/// GREASE encrypted_client_hello: an outer hello with random contents.
fn ech(rng: &mut impl Rng, aead: u16, payload: usize) -> Vec<u8> {
    let mut body = vec![0, 0, 1];
    body.extend_from_slice(&aead.to_be_bytes());
    body.push(rng.next_u32() as u8);
    body.extend_from_slice(&[0, 32]);
    body.extend(random(rng, 32));
    body.extend_from_slice(&(payload as u16).to_be_bytes());
    body.extend(random(rng, payload));
    body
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

/// The ClientHello handshake message of `fingerprint`. `mlkem` adds the
/// X25519MLKEM768 group and share the presets carry; without it they are
/// left out.
pub(crate) fn client_hello(
    fingerprint: Fingerprint,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519: &[u8],
    name: &str,
    mlkem: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let mut rng = rand::rng();
    let hybrid = mlkem.map(|key| [key, x25519].concat());
    let share = |out: &mut Vec<u8>, group: u16, key: &[u8]| extension(out, group, key);
    let mut shares = Vec::new();
    if let Some(key) = &hybrid {
        share(&mut shares, 0x11ec, key);
    }
    share(&mut shares, 0x001d, x25519);
    let groups = |rest: &[u16]| {
        let mut ids = Vec::new();
        ids.extend(hybrid.is_some().then_some(0x11ec));
        ids.push(0x001d);
        ids.extend_from_slice(rest);
        ids
    };

    let (suites, extensions): (Vec<u16>, Vec<u8>) = match fingerprint {
        Fingerprint::Chrome => {
            let (cipher, group, version) = (grease(&mut rng), grease(&mut rng), grease(&mut rng));
            let first = grease(&mut rng);
            let mut last = grease(&mut rng);
            if last == first {
                last ^= 0x1010;
            }
            let mut suites = vec![cipher];
            suites.extend_from_slice(&[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ]);
            let mut ids = vec![group];
            ids.extend(groups(&[0x0017, 0x0018]));
            let mut keys = Vec::new();
            share(&mut keys, group, &[0]);
            keys.extend_from_slice(&shares);
            let payload = [128, 160, 192, 224][rng.next_u32() as usize % 4] + 16;
            let mut middle: Vec<(u16, Vec<u8>)> = vec![
                (0, server_name(name)),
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
                        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
                    ]),
                ),
                (18, vec![]),
                (51, [&(keys.len() as u16).to_be_bytes()[..], &keys].concat()),
                (45, vec![1, 1]),
                (43, vec![6, (version >> 8) as u8, version as u8, 3, 4, 3, 3]),
                (27, vec![2, 0, 2]),
                (17613, b"\x00\x03\x02h2".to_vec()),
                (0xfe0d, ech(&mut rng, 1, payload)),
            ];
            // Chrome permutes everything but the GREASE extensions.
            middle.shuffle(&mut rng);
            let mut out = Vec::new();
            extension(&mut out, first, &[]);
            for (kind, body) in &middle {
                extension(&mut out, *kind, body);
            }
            extension(&mut out, last, &[0]);
            (suites, out)
        }
        Fingerprint::Firefox => {
            let suites = vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ];
            // Firefox also sends a P-256 share. REALITY never selects it.
            let p256 = agreement::PrivateKey::generate(&agreement::ECDH_P256)
                .and_then(|key| key.compute_public_key())
                .map_err(|_| io::Error::other("Failed to create P-256 key"))?;
            let mut keys = shares.clone();
            share(&mut keys, 0x0017, p256.as_ref());
            let aead = [1, 3][rng.next_u32() as usize % 2];
            let mut out = Vec::new();
            for (kind, body) in [
                (0, server_name(name)),
                (23, vec![]),
                (0xff01, vec![0]),
                (10, list(&groups(&[0x0017, 0x0018, 0x0019, 0x0100, 0x0101]))),
                (11, vec![1, 0]),
                (16, ALPN.to_vec()),
                (5, vec![1, 0, 0, 0, 0]),
                (34, list(&[0x0403, 0x0503, 0x0603, 0x0203])),
                (18, vec![]),
                (51, [&(keys.len() as u16).to_be_bytes()[..], &keys].concat()),
                (43, vec![4, 3, 4, 3, 3]),
                (
                    13,
                    list(&[
                        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
                        0x0203, 0x0201,
                    ]),
                ),
                (28, vec![0x40, 0x01]),
                (27, vec![6, 0, 1, 0, 2, 0, 3]),
                (0xfe0d, ech(&mut rng, aead, 223 + 16)),
            ] {
                extension(&mut out, kind, &body);
            }
            (suites, out)
        }
    };

    let mut hello = vec![1, 0, 0, 0, 3, 3];
    hello.extend_from_slice(client_random);
    hello.push(32);
    hello.extend_from_slice(session_id);
    hello.extend(list(&suites));
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let len = (hello.len() - 4) as u32;
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    Ok(hello)
}
