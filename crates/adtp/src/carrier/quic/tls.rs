//! The TLS 1.3 messages an observer can read inside Initial packets: the ClientHello of a
//! browser and the ServerHello that answers it. Every field that would be the output of a key
//! exchange or an encryption is random and has the distribution of a real one.
//!
//! The ML-KEM key of a full ClientHello hides a sealed ADTP packet.

use std::ops::Range;

use calibox_chrome_quic::*;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};

const MLKEM_Q: u16 = 3329;
/// Coefficients of an ML-KEM-768 key, and the length of the key and of a ciphertext.
const COEFFICIENTS: usize = 768;
const MLKEM_KEY: usize = 1184;
const MLKEM_CIPHERTEXT: usize = 1088;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_EARLY_DATA: u16 = 0x002a;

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

/// Bytes that an ML-KEM key hides. It has room for a thousand on average, and the sum over so many
/// coefficients hardly varies.
pub(super) const HIDDEN: usize = 900;

/// How many bits a coefficient can stand for, and the first value of its group. A uniform choice
/// of the group and uniform bits make a uniform coefficient.
fn group(coefficient: u16) -> (u32, u16) {
    match coefficient {
        0..2048 => (11, 0),
        2048..3072 => (10, 2048),
        3072..3328 => (8, 3072),
        _ => (0, 3328),
    }
}

/// An ML-KEM-768 encapsulation key: 768 coefficients below q in 12 bits each, and a seed. Servers
/// check the range, so an observer can too. `hidden` has to look random.
fn mlkem768_share(rng: &mut impl RngCore, hidden: &[u8], out: &mut Vec<u8>) {
    let mut bits = hidden
        .iter()
        .flat_map(|byte| (0..8).map(move |i| u16::from(byte >> i & 1)));
    let mut coefficients = [0; COEFFICIENTS];
    for coefficient in &mut coefficients {
        *coefficient = rng.gen_range(0..MLKEM_Q);
        let (width, first) = group(*coefficient);
        let mut value = *coefficient - first;
        for (i, bit) in (0..width).zip(&mut bits) {
            value = value & !(1 << i) | bit << i;
        }
        *coefficient = first + value;
    }
    for pair in coefficients.chunks(2) {
        let (a, b) = (pair[0], pair[1]);
        out.extend_from_slice(&[a as u8, (a >> 8 | b << 4) as u8, (b >> 4) as u8]);
    }
    out.extend_from_slice(&random(rng, 32));
}

fn hidden_in(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HIDDEN);
    let (mut byte, mut filled) = (0u8, 0);
    let (triples, _) = key.as_chunks::<3>();
    let coefficients = triples.iter().flat_map(|&[a, b, c]| {
        [
            u16::from(a) | u16::from(b & 15) << 8,
            u16::from(b >> 4) | u16::from(c) << 4,
        ]
    });
    for coefficient in coefficients.take(COEFFICIENTS) {
        let (width, first) = group(coefficient);
        let value = coefficient - first;
        for i in 0..width {
            byte |= ((value >> i & 1) as u8) << filled;
            filled += 1;
            if filled == 8 {
                out.push(byte);
                (byte, filled) = (0, 0);
                if out.len() == HIDDEN {
                    return out;
                }
            }
        }
    }
    out
}

/// An ML-KEM-768 ciphertext: 768 coefficients rounded to ten bits and 256 rounded to four.
fn mlkem768_ciphertext(rng: &mut impl RngCore, out: &mut Vec<u8>) {
    let (mut acc, mut filled) = (0u32, 0);
    for (count, bits) in [(768, 10), (256, 4)] {
        for _ in 0..count {
            let x = u32::from(rng.gen_range(0..MLKEM_Q));
            let q = u32::from(MLKEM_Q);
            acc |= ((((x << bits) + q / 2) / q) & ((1 << bits) - 1)) << filled;
            filled += bits;
            while filled >= 8 {
                out.push(acc as u8);
                acc >>= 8;
                filled -= 8;
            }
        }
    }
}

/// The key share of a client, or the one that answers it.
fn share(rng: &mut impl RngCore, group: u16, hidden: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    match hidden {
        Some(hidden) if group == GROUP_X25519_MLKEM768 => mlkem768_share(rng, hidden, &mut out),
        None if group == GROUP_X25519_MLKEM768 => mlkem768_ciphertext(rng, &mut out),
        _ => {}
    }
    out.extend_from_slice(&x25519_share(rng));
    out
}

fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![ty];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// What Chrome sends in one of its extensions.
fn extension(
    ty: u16,
    rng: &mut impl RngCore,
    sni: &str,
    hidden: &[u8],
    initial_rtt: Option<u64>,
) -> Vec<u8> {
    match ty {
        EXT_SERVER_NAME => server_name(sni),
        EXT_SUPPORTED_GROUPS => list16(&SUPPORTED_GROUPS),
        EXT_SIGNATURE_ALGORITHMS => list16(&SIGNATURE_ALGORITHMS),
        EXT_ALPN | EXT_APPLICATION_SETTINGS => H3_PROTOCOLS.to_vec(),
        EXT_CERTIFICATE_COMPRESSION => vec![2, 0, CERTIFICATE_COMPRESSION as u8],
        EXT_SUPPORTED_VERSIONS => vec![2, 3, 4],
        EXT_PSK_KEY_EXCHANGE_MODES => vec![1, 1],
        EXT_KEY_SHARE => key_shares(rng, hidden),
        EXT_QUIC_TRANSPORT_PARAMETERS => transport_parameters_with_initial_rtt(initial_rtt),
        EXT_TRUST_ANCHORS => TRUST_ANCHORS_BODY.to_vec(),
        EXT_ENCRYPTED_CLIENT_HELLO => grease_ech(),
        _ => unreachable!("extension {ty} of the Chrome list has no body here"),
    }
}

/// Which connection a ClientHello opens.
#[derive(Clone, Copy)]
pub(super) enum Form<'a> {
    /// A first one. The ML-KEM key hides these bytes, at most [`HIDDEN`] and random ones after them.
    Full(&'a [u8]),
    /// A later one, with a session ticket, early data, and `0x3127` initial RTT (microseconds).
    Resumed(u64),
}

/// Chrome's ClientHello. A resumption adds two extensions.
pub(super) fn client_hello(rng: &mut impl RngCore, sni: &str, form: Form) -> Vec<u8> {
    let (hidden, initial_rtt) = match form {
        Form::Full(hidden) => (hidden, None),
        Form::Resumed(rtt_us) => (&[][..], Some(rtt_us)),
    };
    let mut extensions: Vec<_> = EXTENSIONS
        .into_iter()
        .map(|ty| (ty, extension(ty, rng, sni, hidden, initial_rtt)))
        .collect();
    if matches!(form, Form::Resumed(_)) {
        extensions.push((EXT_EARLY_DATA, Vec::new()));
    }
    extensions.shuffle(rng);
    if matches!(form, Form::Resumed(_)) {
        extensions.push((EXT_PRE_SHARED_KEY, ticket(rng)));
    }

    let mut list = Vec::new();
    for (ty, body) in extensions {
        put16(&mut list, ty);
        vec16(&mut list, &body);
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&random(rng, 32));
    body.push(0);
    body.extend_from_slice(&list16(&CIPHER_SUITES));
    body.extend_from_slice(&[1, 0]);
    vec16(&mut body, &list);
    message(1, &body)
}

/// The start of `rest` with a length in front, one byte or two bytes wide.
fn take8<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, tail) = rest.split_first()?;
    let (body, tail) = tail.split_at_checked(usize::from(len))?;
    *rest = tail;
    Some(body)
}

fn take16<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk()?;
    let (body, tail) = tail.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
    *rest = tail;
    Some(body)
}

fn take_type(rest: &mut &[u8]) -> Option<u16> {
    let (ty, tail) = rest.split_first_chunk()?;
    *rest = tail;
    Some(u16::from_be_bytes(*ty))
}

/// Put a new ML-KEM key that hides `hidden` into a ClientHello that [`read_client_hello`] accepts.
/// Everything else stays.
pub(super) fn hide_in_client_hello(rng: &mut impl RngCore, message: &mut [u8], hidden: &[u8]) {
    let mut key = Vec::with_capacity(MLKEM_KEY);
    mlkem768_share(rng, hidden, &mut key);
    let at = fields_of(message).expect("a checked ClientHello").key;
    message[at].copy_from_slice(&key);
}

/// The server name in a ClientHello, and what its ML-KEM key may hide.
pub(super) fn read_client_hello(message: &[u8]) -> Option<(String, Vec<u8>)> {
    let fields = fields_of(message)?;
    Some((fields.name, hidden_in(&message[fields.key])))
}

#[cfg(all(test, unix))]
pub(super) fn key_in_client_hello(message: &[u8]) -> Option<Range<usize>> {
    fields_of(message).map(|fields| fields.key)
}

struct Fields {
    name: String,
    /// Where the ML-KEM key is.
    key: Range<usize>,
}

fn fields_of(message: &[u8]) -> Option<Fields> {
    let mut rest = message.strip_prefix(&[1])?.get(3 + 2 + 32..)?;
    take8(&mut rest)?;
    take16(&mut rest)?;
    take8(&mut rest)?;
    let mut extensions = take16(&mut rest)?;
    let (mut name, mut found) = (None, None);
    while !extensions.is_empty() {
        let ty = take_type(&mut extensions)?;
        let mut body = take16(&mut extensions)?;
        match ty {
            EXT_SERVER_NAME => {
                let host = take16(&mut body)?.strip_prefix(&[0])?.get(2..)?;
                name = Some(std::str::from_utf8(host).ok()?.to_owned());
            }
            EXT_KEY_SHARE => {
                let mut shares = take16(&mut body)?;
                while !shares.is_empty() {
                    let group = take_type(&mut shares)?;
                    let key = take16(&mut shares)?;
                    if group == GROUP_X25519_MLKEM768 {
                        let key = key.get(..MLKEM_KEY)?;
                        let start = key.as_ptr().addr() - message.as_ptr().addr();
                        found = Some(start..start + MLKEM_KEY);
                    }
                }
            }
            _ => {}
        }
    }
    Some(Fields {
        name: name?,
        key: found?,
    })
}

/// The ServerHello of a site. Its random fields are drawn anew for every connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ServerHello {
    message: Vec<u8>,
    group: u16,
    /// Where the key share is.
    share: Range<usize>,
}

impl ServerHello {
    const RANDOM: Range<usize> = 6..38;
    /// The random of a HelloRetryRequest starts with this.
    const RETRY: [u8; 4] = [0xcf, 0x21, 0xad, 0x74];

    /// The answer of a server that prefers what Chrome prefers.
    pub(super) fn usual() -> Self {
        Self::with_cipher_suite(CIPHER_SUITES[0])
    }

    pub(super) fn with_cipher_suite(suite: u16) -> Self {
        let mut list = Vec::new();
        put16(&mut list, EXT_KEY_SHARE);
        let mut key = Vec::new();
        put16(&mut key, GROUP_X25519_MLKEM768);
        vec16(&mut key, &[0; MLKEM_CIPHERTEXT + 32]);
        vec16(&mut list, &key);
        put16(&mut list, EXT_SUPPORTED_VERSIONS);
        vec16(&mut list, &[3, 4]);
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        put16(&mut body, suite);
        body.push(0);
        vec16(&mut body, &list);
        Self::parse(message(2, &body)).expect("a well-formed ServerHello")
    }

    pub(super) fn cipher_suite(&self) -> u16 {
        u16::from_be_bytes([self.message[39], self.message[40]])
    }

    /// `None` for a message we could not make ourselves.
    pub(super) fn parse(message: Vec<u8>) -> Option<Self> {
        if message.len() > 4096 {
            return None;
        }
        let fields = message.strip_prefix(&[2])?.get(3 + 2 + 32..)?;
        let declared = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
        if declared + 4 != message.len() || message[Self::RANDOM].starts_with(&Self::RETRY) {
            return None;
        }
        let mut rest = fields;
        take8(&mut rest)?.is_empty().then_some(())?;
        take_type(&mut rest)?;
        rest = rest.strip_prefix(&[0])?;
        let mut extensions = take16(&mut rest)?;
        rest.is_empty().then_some(())?;
        let mut found = None;
        while !extensions.is_empty() {
            let ty = take_type(&mut extensions)?;
            let mut body = take16(&mut extensions)?;
            if ty == EXT_KEY_SHARE {
                // From the end of the message, which `rest` and `extensions` share.
                let after = rest.len() + extensions.len();
                let group = take_type(&mut body)?;
                let key = take16(&mut body)?;
                body.is_empty().then_some(())?;
                let end = message.len() - after;
                found = Some((group, end - key.len()..end));
            }
        }
        let (group, share) = found?;
        let len = match group {
            GROUP_X25519 => 32,
            GROUP_X25519_MLKEM768 => MLKEM_CIPHERTEXT + 32,
            _ => return None,
        };
        (share.len() == len).then_some(Self {
            message,
            group,
            share,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.message.len()
    }

    /// The same with the extension that accepts a session ticket.
    pub(super) fn resumed(&self) -> Self {
        let mut message = self.message.clone();
        put16(&mut message, EXT_PRE_SHARED_KEY);
        vec16(&mut message, &[0, 0]);
        let len = (message.len() as u32 - 4).to_be_bytes();
        message[1..4].copy_from_slice(&len[1..]);
        // Behind the random come an empty session ID, the cipher suite and the compression.
        let list = message.len() as u16 - 44;
        message[42..44].copy_from_slice(&list.to_be_bytes());
        Self {
            message,
            ..self.clone()
        }
    }

    pub(super) fn draw(&self, rng: &mut impl RngCore) -> Vec<u8> {
        let mut out = self.message.clone();
        rng.fill_bytes(&mut out[Self::RANDOM]);
        out[self.share.clone()].copy_from_slice(&share(rng, self.group, None));
        out
    }
}

fn server_name(sni: &str) -> Vec<u8> {
    let mut name = vec![0];
    vec16(&mut name, sni.as_bytes());
    let mut out = Vec::new();
    vec16(&mut out, &name);
    out
}

fn key_shares(rng: &mut impl RngCore, hidden: &[u8]) -> Vec<u8> {
    let mut list = Vec::new();
    for group in KEY_SHARES {
        put16(&mut list, group);
        vec16(&mut list, &share(rng, group, Some(hidden)));
    }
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

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    #[test]
    fn a_key_hides_bytes_and_stays_uniform() {
        let mut rng = StdRng::seed_from_u64(31);
        let mut counts = vec![0u32; usize::from(MLKEM_Q)];
        const KEYS: usize = 400;
        for _ in 0..KEYS {
            let hidden = random(&mut rng, HIDDEN);
            let mut key = Vec::new();
            mlkem768_share(&mut rng, &hidden, &mut key);
            assert_eq!(key.len(), MLKEM_KEY);
            assert!(hidden_in(&key) == hidden);
            for triple in key[..COEFFICIENTS / 2 * 3].chunks(3) {
                let all = u32::from_le_bytes([triple[0], triple[1], triple[2], 0]);
                counts[(all & 0xfff) as usize] += 1;
                counts[(all >> 12) as usize] += 1;
            }
        }
        let mean = (KEYS * COEFFICIENTS) as f64 / f64::from(MLKEM_Q);
        let chi: f64 = counts
            .iter()
            .map(|&n| (f64::from(n) - mean).powi(2) / mean)
            .sum();
        // 3328 degrees of freedom have a deviation of 82.
        assert!((2900.0..3750.0).contains(&chi), "{chi}");
    }

    #[test]
    fn a_ciphertext_has_the_length_of_a_real_one() {
        let mut out = Vec::new();
        mlkem768_ciphertext(&mut StdRng::seed_from_u64(1), &mut out);
        assert_eq!(out.len(), MLKEM_CIPHERTEXT);
    }

    #[test]
    fn a_client_hello_gives_back_what_it_hides() {
        let mut rng = StdRng::seed_from_u64(33);
        let hidden = random(&mut rng, HIDDEN);
        let full = client_hello(&mut rng, "www.example.com", Form::Full(&hidden));
        let (name, got) = read_client_hello(&full).unwrap();
        assert_eq!(name, "www.example.com");
        assert!(got == hidden);
        let resumed = client_hello(&mut rng, "a.example", Form::Resumed(180_000));
        assert_eq!(read_client_hello(&resumed).unwrap().0, "a.example");
        for end in 0..full.len() {
            read_client_hello(&full[..end]);
            ServerHello::parse(full[..end].to_vec());
        }
    }

    #[test]
    fn client_hello_carries_trust_anchors_and_resumed_only_initial_rtt() {
        let mut rng = StdRng::seed_from_u64(34);
        let parse_exts = |msg: &[u8]| {
            let mut rest = &msg[4 + 2 + 32..];
            take8(&mut rest).unwrap();
            take16(&mut rest).unwrap();
            take8(&mut rest).unwrap();
            let mut exts = take16(&mut rest).unwrap();
            let mut out = std::collections::BTreeMap::new();
            while !exts.is_empty() {
                let ty = take_type(&mut exts).unwrap();
                let body = take16(&mut exts).unwrap();
                out.insert(ty, body.to_vec());
            }
            out
        };
        let has_initial_rtt = |tp: &[u8]| {
            let mut rest = tp;
            while !rest.is_empty() {
                let (id, n) = crate::wire::decode_varint(rest).unwrap();
                rest = &rest[n..];
                let (len, m) = crate::wire::decode_varint(rest).unwrap();
                rest = &rest[m..];
                let val = &rest[..len as usize];
                rest = &rest[len as usize..];
                if id == TP_INITIAL_RTT_US {
                    let (v, k) = crate::wire::decode_varint(val).unwrap();
                    assert_eq!(k, val.len());
                    return Some(v);
                }
            }
            None
        };

        let full = parse_exts(&client_hello(
            &mut rng,
            "full.example",
            Form::Full(&[7; 32]),
        ));
        assert_eq!(full[&EXT_TRUST_ANCHORS], TRUST_ANCHORS_BODY);
        assert_eq!(has_initial_rtt(&full[&EXT_QUIC_TRANSPORT_PARAMETERS]), None);

        let resumed = parse_exts(&client_hello(
            &mut rng,
            "resumed.example",
            Form::Resumed(229_906),
        ));
        assert_eq!(resumed[&EXT_TRUST_ANCHORS], TRUST_ANCHORS_BODY);
        assert_eq!(
            has_initial_rtt(&resumed[&EXT_QUIC_TRANSPORT_PARAMETERS]),
            Some(229_906)
        );

        for suite in CIPHER_SUITES {
            assert_eq!(ServerHello::with_cipher_suite(suite).cipher_suite(), suite);
        }
    }

    #[test]
    fn a_server_hello_is_drawn_again_in_the_same_form() {
        let mut rng = StdRng::seed_from_u64(35);
        for hello in [ServerHello::usual(), ServerHello::usual().resumed()] {
            let (a, b) = (hello.draw(&mut rng), hello.draw(&mut rng));
            assert_eq!(a.len(), hello.len());
            let same = a.iter().zip(&b).filter(|(a, b)| a == b).count();
            assert!(same < 100, "{same}");
            for message in [a, b] {
                let parsed = ServerHello::parse(message.clone()).unwrap();
                assert_eq!(parsed.share, hello.share);
                assert_eq!(parsed.group, hello.group);
                assert_eq!(message[..6], hello.message[..6]);
                for end in 0..message.len() {
                    assert_eq!(ServerHello::parse(message[..end].to_vec()), None);
                }
            }
        }
    }

    #[test]
    fn server_hello_rejects_trailing_garbage_and_mismatched_lengths() {
        let mut valid = ServerHello::usual().draw(&mut StdRng::seed_from_u64(99));
        let mut trailing = valid.clone();
        trailing.push(0xAA);
        assert_eq!(ServerHello::parse(trailing), None);

        // Shrink handshake declared length by 2 while keeping buffer length unchanged.
        let bad_len = (valid.len() as u32 - 6).to_be_bytes();
        valid[1..4].copy_from_slice(&bad_len[1..]);
        assert_eq!(ServerHello::parse(valid), None);
    }
}
