//! Keys for upgrading an ECH-splice connection to REALITY TLS 1.3 in place.
//!
//! The masked ClientHello stays the first handshake message and the server
//! answers it with a ServerHello whose random starts with a tag only the two
//! splice peers can derive. The masked ClientHello has no X25519 key of the
//! client, so the client sends one in its first application record, and only
//! then do both sides switch to keys that later leaks do not reveal.
use aws_lc_rs::{constant_time, digest, hmac};
use std::io;

use rand::Rng;

use crate::reality_aead::AeadKey;
use crate::reality_cipher_suite::CipherSuite;
use crate::reality_records::RecordEncryptor;
use crate::reality_tls13_keys::hkdf_expand;
use crate::reality_util::{GROUP_X25519, GROUP_X25519MLKEM768, x25519};

const HELLO_RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Secrets both splice peers derive from the masked ClientHello.
#[derive(Clone)]
pub struct InPlace {
    /// First 16 bytes of the random of an upgrading ServerHello.
    pub tag: [u8; 16],
    /// Vision user ID of the upgraded connection.
    pub vision: [u8; 16],
    pub(crate) auth: [u8; 32],
    shared: [u8; 32],
    salt: [u8; 32],
    hash: [u8; 32],
}

fn extract(salt: &[u8], material: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    hmac::sign(&key, material).as_ref().to_vec()
}

fn expand<const N: usize>(key: &[u8], label: &str, hash: &[u8]) -> io::Result<[u8; N]> {
    let info = [label.as_bytes(), hash].concat();
    hkdf_expand(hmac::HMAC_SHA256, key, &info, N)?
        .try_into()
        .map_err(|_| io::Error::other("key derivation failed"))
}

impl InPlace {
    /// `shared` is the key of the splice mask, `salt` the splice salt and `masked` the ClientHello record as sent on the wire.
    pub fn new(shared: &[u8; 32], salt: &[u8; 32], masked: &[u8]) -> io::Result<Self> {
        let hello = masked
            .get(5..)
            .filter(|hello| hello.len() >= 4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ClientHello too short"))?;
        let hash: [u8; 32] = digest::digest(&digest::SHA256, hello)
            .as_ref()
            .try_into()
            .unwrap();
        let key = extract(salt, shared);
        Ok(Self {
            tag: expand(&key, "calibox-in-place-reality-tag", &hash)?,
            auth: expand(&key, "calibox-in-place-reality-auth", &hash)?,
            vision: expand(&key, "calibox-in-place-vision-uuid", &hash)?,
            shared: *shared,
            salt: *salt,
            hash,
        })
    }

    /// The TLS 1.3 (EC)DHE input, of the hash length of the cipher suite.
    pub(crate) fn secret(&self, len: usize) -> io::Result<Vec<u8>> {
        let key = extract(&self.salt, &self.shared);
        let info = [b"calibox-in-place-reality-secret".as_slice(), &self.hash].concat();
        hkdf_expand(hmac::HMAC_SHA256, &key, &info, len)
    }

    /// Whether `record` is a complete TLS 1.3 ServerHello record carrying
    /// the upgrade tag. A spliced origin ServerHello never does.
    pub fn matches(&self, record: &[u8]) -> bool {
        if record.len() < 49 || record[0] != 22 {
            return false;
        }
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let hello = &record[5..];
        hello.len() == len
            && hello[0] == 2
            && u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize + 4 == len
            && hello[4..6] == [3, 3]
            && hello[6..38] != HELLO_RETRY
            && constant_time::verify_slices_are_equal(&hello[6..22], &self.tag).is_ok()
    }
}

/// Sends the client's X25519 key to the server that has `peer`, in a record as long as the first
/// request of a browser. Returns the shared secret.
pub(crate) fn offer(
    peer: &[u8; 32],
    key: &AeadKey,
    iv: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<[u8; 32]> {
    let mut rng = rand::rng();
    let mut private = [0; 32];
    rng.fill_bytes(&mut private);
    let mut base = [0; 32];
    base[0] = 9;
    let public = x25519(&private, &base)?;
    let size = 90 + (rng.next_u32() % 160) as usize;
    RecordEncryptor::new(key, iv, &mut 0).encrypt_padded(&public, out, size)?;
    x25519(&private, peer)
}

/// The application traffic secret after the exchange.
pub(crate) fn renew(suite: CipherSuite, secret: &[u8], exchange: &[u8; 32]) -> Vec<u8> {
    let key = hmac::Key::new(suite.hmac_algorithm(), exchange);
    hmac::sign(&key, secret).as_ref().to_vec()
}

/// What the server picks from the masked ClientHello.
pub(crate) struct Offer {
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub group: u16,
    /// `h2` or `http/1.1` when the client listed one.
    pub alpn: Option<Vec<u8>>,
}

fn short() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed ClientHello")
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (head, rest) = input.split_at_checked(n).ok_or_else(short)?;
    *input = rest;
    Ok(head)
}

fn block<'a>(input: &mut &'a [u8], width: usize) -> io::Result<&'a [u8]> {
    let len = take(input, width)?
        .iter()
        .fold(0, |n, &b| n << 8 | b as usize);
    take(input, len)
}

impl Offer {
    pub fn parse(masked: &[u8]) -> io::Result<Self> {
        let mut input = masked.get(5..).ok_or_else(short)?;
        take(&mut input, 4 + 2 + 32)?;
        let session_id = block(&mut input, 1)?.to_vec();
        let suite = block(&mut input, 2)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|id| u16::from_be_bytes(*id))
            .find(|id| matches!(id, 0x1301..=0x1303))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no TLS 1.3 suite"))?;
        block(&mut input, 1)?;
        let mut extensions = block(&mut input, 2)?;
        let (mut group, mut alpn) = (None, None);
        while !extensions.is_empty() {
            let kind = take(&mut extensions, 2)?;
            let mut data = block(&mut extensions, 2)?;
            match u16::from_be_bytes([kind[0], kind[1]]) {
                51 => {
                    let mut shares = block(&mut data, 2)?;
                    while !shares.is_empty() && group.is_none() {
                        let id = take(&mut shares, 2)?;
                        let id = u16::from_be_bytes([id[0], id[1]]);
                        let key = block(&mut shares, 2)?;
                        // The client's first usable share wins.
                        let expected = match id {
                            GROUP_X25519 => 32,
                            GROUP_X25519MLKEM768 => 1184 + 32,
                            _ => continue,
                        };
                        if key.len() != expected {
                            return Err(short());
                        }
                        group = Some(id);
                    }
                }
                16 => {
                    let mut names = block(&mut data, 2)?;
                    while !names.is_empty() && alpn.is_none() {
                        let name = block(&mut names, 1)?;
                        if name == b"h2" || name == b"http/1.1" {
                            alpn = Some(name.to_vec());
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            session_id,
            suite,
            group: group
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no usable key share"))?,
            alpn,
        })
    }
}

/// EncryptedExtensions echoing one ALPN protocol.
pub(crate) fn encrypted_extensions(alpn: Option<&[u8]>) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = alpn {
        let len = name.len() as u8;
        extensions.extend_from_slice(&[0, 16, 0, len + 3, 0, len + 1, len]);
        extensions.extend_from_slice(name);
    }
    let len = extensions.len() as u8;
    let mut message = vec![8, 0, 0, len + 2, 0, len];
    message.extend_from_slice(&extensions);
    message
}
