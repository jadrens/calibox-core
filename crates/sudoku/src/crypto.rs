// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku (GPL-3.0). See ../THIRD-PARTY.md.

use aws_lc_rs::signature::{ED25519_PUBLIC_KEY_LEN, Ed25519KeyPair, KeyPair};
use rand::rngs::{OsRng, StdRng};
use rand::{RngCore, SeedableRng};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

pub fn shake256_xor(parts: &[&[u8]], dst: &mut [u8]) {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    let mut block = [0u8; 136];
    for chunk in dst.chunks_mut(block.len()) {
        let n = chunk.len();
        reader.read(&mut block[..n]);
        for (d, &m) in chunk.iter_mut().zip(&block[..n]) {
            *d ^= m;
        }
    }
}

pub fn new_rng() -> StdRng {
    StdRng::from_rng(OsRng).expect("OS RNG available")
}

#[inline]
pub fn below(x: u64, n: usize) -> usize {
    (((x & 0xffff_ffff) * (n as u64)) >> 32) as usize
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn x25519_dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = StaticSecret::from(*priv_bytes);
    let public = PublicKey::from(*pub_bytes);
    let shared = secret.diffie_hellman(&public);
    let out = shared.to_bytes();
    if bool::from(out.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(out)
}

pub fn x25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_bytes);
    PublicKey::from(&secret).to_bytes()
}

pub fn ed25519_self_signed_cert(seed: &[u8; 32]) -> anyhow::Result<(Vec<u8>, Vec<u8>, [u8; 32])> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow::anyhow!("sudoku: invalid ed25519 seed"))?;
    let mut pub_bytes = [0u8; ED25519_PUBLIC_KEY_LEN];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());

    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(seed);

    let mut tbs_body = Vec::with_capacity(128);
    tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
    tbs_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    tbs_body.extend_from_slice(&[0x30, 0x20]);
    tbs_body.extend_from_slice(&[0x17, 0x0d]);
    tbs_body.extend_from_slice(b"700101000000Z");
    tbs_body.extend_from_slice(&[0x18, 0x0f]);
    tbs_body.extend_from_slice(b"20991231235959Z");
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    tbs_body.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    tbs_body.extend_from_slice(&pub_bytes);

    let tbs = der_seq(&tbs_body);
    let sig = kp.sign(&tbs);

    let mut cert_body = Vec::with_capacity(tbs.len() + 76);
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    cert_body.extend_from_slice(&[0x03, 0x41, 0x00]);
    cert_body.extend_from_slice(sig.as_ref());

    let cert_der = der_seq(&cert_body);
    Ok((cert_der, pkcs8, pub_bytes))
}

pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> anyhow::Result<[u8; 32]> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow::anyhow!("sudoku: invalid ed25519 seed"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(kp.public_key().as_ref());
    Ok(out)
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(0x30);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}
