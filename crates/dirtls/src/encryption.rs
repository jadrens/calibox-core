//! Xray v26 VLESS post-quantum encryption (`mlkem768x25519plus`).
//!
//! Wire-compatible with `xray-core/proxy/vless/encryption` for both client
//! (`encryption`) and server (`decryption`), supporting:
//! - Modes: `native` (`xor_mode=0`), `xorpub` (`xor_mode=1`), `random` (`xor_mode=2`)
//! - RTT/ticket: client `1rtt` / `0rtt`, server `<N>s` / `<from>-<to>s`
//! - Custom padding length/gap schedules (`prob-min-max`)
//! - Arbitrary chained X25519 and/or ML-KEM-768 authentication keys
//! - Ephemeral ML-KEM-768 + X25519 PFS handshake, AES-256-GCM / ChaCha20-Poly1305 AEAD,
//!   `MaxNonce` rekeying, and `XorConn` header obfuscation.

use crate::{mlkem_seed, vision::Switch};
use aes::Aes256;
use aes_gcm::{
    Aes256Gcm, KeyInit as AeadKeyInit,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::{Rng, RngCore, rngs::OsRng};
use std::{
    collections::{HashMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex, RwLock, atomic::Ordering},
    task::{Context as TaskContext, Poll, ready},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

const MAX_NONCE: [u8; 12] = [255; 12];
const MAX_WRITE_CHUNK: usize = 8192;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const MLKEM768_SEED_LEN: usize = 64;
const X25519_KEY_LEN: usize = 32;

// ============================================================================
// Pure-Rust BLAKE3 derive_key over arbitrary &[u8] context
// ============================================================================
// Go's `lukechampine.com/blake3.DeriveKey(out, string(ctx), key)` accepts
// arbitrary non-UTF8 byte slices as `context`, whereas Rust's `blake3` crate
// only exposes `&str`. Implementing the BLAKE3 spec's two-step derive_key
// directly guarantees bit-for-bit compatibility for binary contexts (`iv`,
// `pfsPublicKey`, `headerAndData`).

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
#[allow(clippy::too_many_arguments)]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        blake3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            for i in 0..16 {
                next[i] = m[MSG_PERMUTATION[i]];
            }
            m = next;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn words_from_le_bytes(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for i in 0..16 {
        words[i] = u32::from_le_bytes([
            padded[4 * i],
            padded[4 * i + 1],
            padded[4 * i + 2],
            padded[4 * i + 3],
        ]);
    }
    words
}

struct Blake3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let out = blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        out[..8].try_into().unwrap()
    }

    fn root_bytes(&self) -> [u8; 32] {
        let out = blake3_compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        );
        let mut bytes = [0u8; 32];
        for i in 0..8 {
            bytes[4 * i..4 * i + 4].copy_from_slice(&out[i].to_le_bytes());
        }
        bytes
    }
}

fn blake3_chunk_output(key: [u32; 8], chunk: &[u8], counter: u64, flags: u32) -> Blake3Output {
    let mut cv = key;
    if chunk.is_empty() {
        return Blake3Output {
            input_cv: cv,
            block_words: [0; 16],
            counter,
            block_len: 0,
            flags: flags | CHUNK_START | CHUNK_END,
        };
    }
    let blocks: Vec<&[u8]> = chunk.chunks(64).collect();
    for (idx, block) in blocks.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == blocks.len();
        let mut block_flags = flags;
        if is_first {
            block_flags |= CHUNK_START;
        }
        if is_last {
            block_flags |= CHUNK_END;
            return Blake3Output {
                input_cv: cv,
                block_words: words_from_le_bytes(block),
                counter,
                block_len: block.len() as u32,
                flags: block_flags,
            };
        }
        let words = words_from_le_bytes(block);
        let compressed = blake3_compress(&cv, &words, counter, block.len() as u32, block_flags);
        cv.copy_from_slice(&compressed[..8]);
    }
    unreachable!()
}

fn blake3_parent_output(
    left: [u32; 8],
    right: [u32; 8],
    key: [u32; 8],
    flags: u32,
) -> Blake3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left);
    block_words[8..16].copy_from_slice(&right);
    Blake3Output {
        input_cv: key,
        block_words,
        counter: 0,
        block_len: 64,
        flags: flags | PARENT,
    }
}

fn blake3_hash_mode(key: [u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    if input.len() <= 1024 {
        return blake3_chunk_output(key, input, 0, flags).root_bytes();
    }
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let chunks: Vec<&[u8]> = input.chunks(1024).collect();
    let last_idx = chunks.len() - 1;
    for (idx, chunk) in chunks.iter().enumerate() {
        let out = blake3_chunk_output(key, chunk, idx as u64, flags);
        if idx < last_idx {
            let mut new_cv = out.chaining_value();
            let mut total_chunks = (idx + 1) as u64;
            while total_chunks & 1 == 0 {
                let left = cv_stack.pop().unwrap();
                new_cv = blake3_parent_output(left, new_cv, key, flags).chaining_value();
                total_chunks >>= 1;
            }
            cv_stack.push(new_cv);
        } else {
            let mut current = out;
            while let Some(left) = cv_stack.pop() {
                current = blake3_parent_output(left, current.chaining_value(), key, flags);
            }
            return current.root_bytes();
        }
    }
    unreachable!()
}

pub(crate) fn blake3_derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let ctx_bytes = blake3_hash_mode(BLAKE3_IV, DERIVE_KEY_CONTEXT, context);
    let mut ctx_words = [0u32; 8];
    for i in 0..8 {
        ctx_words[i] = u32::from_le_bytes([
            ctx_bytes[4 * i],
            ctx_bytes[4 * i + 1],
            ctx_bytes[4 * i + 2],
            ctx_bytes[4 * i + 3],
        ]);
    }
    blake3_hash_mode(ctx_words, DERIVE_KEY_MATERIAL, key_material)
}

// ============================================================================
// AEAD, CTR, Record Headers & Padding
// ============================================================================

enum CipherImpl {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct AeadState {
    cipher: CipherImpl,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = blake3_derive_key(ctx, key);
        let cipher = if use_aes {
            CipherImpl::Aes(Box::new(Aes256Gcm::new(&k.into())))
        } else {
            CipherImpl::ChaCha(Box::new(ChaCha20Poly1305::new(&k.into())))
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in 0..12 {
            self.nonce[11 - i] = self.nonce[11 - i].wrapping_add(1);
            if self.nonce[11 - i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn is_max_nonce(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn seal(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = explicit_nonce.unwrap_or_else(|| self.next_nonce());
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let out = match &self.cipher {
            CipherImpl::Aes(c) => c.encrypt((&nonce).into(), payload),
            CipherImpl::ChaCha(c) => c.encrypt((&nonce).into(), payload),
        };
        out.map_err(|_| anyhow!("VLESS encryption seal failed"))
    }

    fn open(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = explicit_nonce.unwrap_or_else(|| self.next_nonce());
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let out = match &self.cipher {
            CipherImpl::Aes(c) => c.decrypt((&nonce).into(), payload),
            CipherImpl::ChaCha(c) => c.decrypt((&nonce).into(), payload),
        };
        out.map_err(|_| anyhow!("VLESS encryption open failed"))
    }
}

fn new_ctr(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    let k = blake3_derive_key(b"VLESS", key);
    let iv_arr: [u8; 16] = iv.try_into().expect("16-byte CTR IV");
    Aes256Ctr::new(&k.into(), &iv_arr.into())
}

fn encode_length(len: usize) -> [u8; 2] {
    [(len >> 8) as u8, (len & 0xff) as u8]
}

fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

fn encode_header(len: usize) -> [u8; 5] {
    [23, 3, 3, (len >> 8) as u8, (len & 0xff) as u8]
}

fn decode_header(h: &[u8]) -> Result<usize> {
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(17..=16640).contains(&l) {
        bail!("invalid header: {:?}", &h[..5]);
    }
    Ok(l)
}

fn rand_between(a: i64, b: i64) -> i64 {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    if lo == hi {
        return lo;
    }
    OsRng.gen_range(lo..=hi)
}

#[derive(Clone, Debug)]
struct PaddingSpec {
    lens: Vec<[i64; 3]>,
    gaps: Vec<[i64; 3]>,
}

impl PaddingSpec {
    fn parse(parts: &[&str]) -> Result<Self> {
        let mut lens = Vec::new();
        let mut gaps = Vec::new();
        let mut max_len: i64 = 0;
        for (i, s) in parts.iter().enumerate() {
            let x: Vec<&str> = s.split('-').collect();
            ensure!(
                x.len() >= 3 && !x[0].is_empty() && !x[1].is_empty() && !x[2].is_empty(),
                "invalid padding length/gap parameter: {s}"
            );
            let y = [
                x[0].parse::<i64>()
                    .with_context(|| format!("invalid padding prob: {s}"))?,
                x[1].parse::<i64>()
                    .with_context(|| format!("invalid padding min: {s}"))?,
                x[2].parse::<i64>()
                    .with_context(|| format!("invalid padding max: {s}"))?,
            ];
            ensure!(
                y[0] >= 0 && y[1] >= 0 && y[2] >= 0,
                "negative padding length/gap parameter: {s}"
            );
            if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
                bail!("first padding length must not be smaller than 35");
            }
            if i % 2 == 0 {
                lens.push(y);
                max_len = max_len
                    .checked_add(y[1].max(y[2]))
                    .context("padding length overflow")?;
            } else {
                gaps.push(y);
            }
        }
        ensure!(
            max_len <= 18 + 65535,
            "total padding length must not be larger than 65553"
        );
        Ok(Self { lens, gaps })
    }

    fn create(&self) -> (usize, Vec<usize>, Vec<Duration>) {
        let (lens_cfg, gaps_cfg): (&[[i64; 3]], &[[i64; 3]]) = if self.lens.is_empty() {
            (&[[100, 111, 1111], [50, 0, 3333]], &[[75, 0, 111]])
        } else {
            (&self.lens, &self.gaps)
        };
        let mut total = 0usize;
        let mut lens = Vec::with_capacity(lens_cfg.len());
        for y in lens_cfg {
            let l = if y[0] >= rand_between(0, 100) {
                rand_between(y[1], y[2]).max(0) as usize
            } else {
                0
            };
            lens.push(l);
            total += l;
        }
        let mut gaps = Vec::with_capacity(gaps_cfg.len());
        for y in gaps_cfg {
            let g = if y[0] >= rand_between(0, 100) {
                rand_between(y[1], y[2]).max(0) as u64
            } else {
                0
            };
            gaps.push(Duration::from_millis(g));
        }
        (total, lens, gaps)
    }
}

fn parse_mode(mode: &str) -> Result<u32> {
    match mode {
        "native" => Ok(0),
        "xorpub" => Ok(1),
        "random" => Ok(2),
        _ => bail!("unsupported VLESS encryption mode: {mode}"),
    }
}

// ============================================================================
// XorConn state (xor_mode == 2)
// ============================================================================

struct XorHalf {
    ctr: Option<Aes256Ctr>,
    skip: usize,
    header: Vec<u8>,
}

impl XorHalf {
    fn new(ctr: Option<Aes256Ctr>, skip: usize) -> Self {
        Self {
            ctr,
            skip,
            header: Vec::with_capacity(5),
        }
    }

    fn process_write(&mut self, mut buf: &mut [u8]) {
        loop {
            if buf.len() <= self.skip {
                self.skip -= buf.len();
                break;
            }
            buf = &mut buf[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if buf.len() < need {
                self.header.extend_from_slice(buf);
                if let Some(ctr) = &mut self.ctr {
                    ctr.apply_keystream(buf);
                }
                break;
            }
            let (head, rest) = buf.split_at_mut(need);
            self.header.extend_from_slice(head);
            self.skip = decode_header(&self.header).unwrap_or(0);
            self.header.clear();
            if let Some(ctr) = &mut self.ctr {
                ctr.apply_keystream(head);
            }
            buf = rest;
        }
    }

    fn process_read(&mut self, mut buf: &mut [u8]) {
        loop {
            if buf.len() <= self.skip {
                self.skip -= buf.len();
                break;
            }
            buf = &mut buf[self.skip..];
            self.skip = 0;
            let need = 5 - self.header.len();
            if buf.len() < need {
                if let Some(ctr) = &mut self.ctr {
                    ctr.apply_keystream(buf);
                }
                self.header.extend_from_slice(buf);
                break;
            }
            let (head, rest) = buf.split_at_mut(need);
            if let Some(ctr) = &mut self.ctr {
                ctr.apply_keystream(head);
            }
            self.header.extend_from_slice(head);
            self.skip = decode_header(&self.header).unwrap_or(0);
            self.header.clear();
            buf = rest;
        }
    }
}

// ============================================================================
// ClientInstance & ServerInstance
// ============================================================================

enum ClientNfsKey {
    X25519(PublicKey),
    MlKem768(Vec<u8>),
}

struct ClientTicketState {
    expire: Instant,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

pub(crate) struct ClientInstance {
    keys: Vec<ClientNfsKey>,
    key_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    xor_mode: u32,
    seconds: u32,
    padding: PaddingSpec,
    use_aes: bool,
    ticket: RwLock<Option<ClientTicketState>>,
}

impl ClientInstance {
    /// Parse a VLESS `encryption` setting. Returns `Ok(None)` for `""` or `"none"`.
    pub(crate) fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec.is_empty() || spec == "none" {
            return Ok(None);
        }
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS encryption: {spec}"
        );
        let xor_mode = parse_mode(parts[1])?;
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            other => bail!("unsupported VLESS encryption RTT mode: {other}"),
        };
        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for &seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(seg);
            } else {
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(seg)
                    .with_context(|| "invalid Base64 key in VLESS encryption")?;
                raw_keys.push(decoded);
            }
        }
        ensure!(
            !raw_keys.is_empty(),
            "missing public keys in VLESS encryption"
        );
        let padding = PaddingSpec::parse(&padding_parts)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_len = 0usize;
        for raw in &raw_keys {
            match raw.len() {
                X25519_KEY_LEN => {
                    let arr: [u8; 32] = raw.as_slice().try_into().unwrap();
                    let pk = PublicKey::from(arr);
                    ensure!(
                        StaticSecret::from([1; 32])
                            .diffie_hellman(&pk)
                            .was_contributory(),
                        "invalid X25519 public key in VLESS encryption"
                    );
                    keys.push(ClientNfsKey::X25519(pk));
                    relays_len += X25519_KEY_LEN + 32;
                }
                MLKEM768_EK_LEN => {
                    // Validate encapsulation key upfront.
                    EncapsulationKey::new(&ML_KEM_768, raw).map_err(|_| {
                        anyhow!("invalid ML-KEM-768 public key in VLESS encryption")
                    })?;
                    keys.push(ClientNfsKey::MlKem768(raw.clone()));
                    relays_len += MLKEM768_CT_LEN + 32;
                }
                n => bail!("invalid VLESS encryption key length: {n}"),
            }
            hash32s.push(*blake3::hash(raw).as_bytes());
        }
        relays_len -= 32;

        let use_aes = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
        Ok(Some(Arc::new(Self {
            keys,
            key_bytes: raw_keys,
            hash32s,
            relays_len,
            xor_mode,
            seconds,
            padding,
            use_aes,
            ticket: RwLock::new(None),
        })))
    }

    pub(crate) async fn handshake<S>(self: &Arc<Self>, mut conn: S) -> Result<EncryptedStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let use_aes = self.use_aes;
        let iv_and_relays_len = 16 + self.relays_len;
        let pfs_kex_len = 18 + MLKEM768_EK_LEN + X25519_KEY_LEN + 16;
        let (padding_len, mut padding_lens, padding_gaps) = self.padding.create();
        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_kex_len + padding_len];

        let mut iv = [0u8; 16];
        OsRng.fill_bytes(&mut iv);
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.keys.iter().enumerate() {
            let index = match key {
                ClientNfsKey::X25519(server_pk) => {
                    let sk = StaticSecret::random_from_rng(OsRng);
                    let pk = PublicKey::from(&sk);
                    let ss = sk.diffie_hellman(server_pk);
                    ensure!(ss.was_contributory(), "non-contributory X25519 ECDH");
                    nfs_key.copy_from_slice(ss.as_bytes());
                    client_hello[offset..offset + 32].copy_from_slice(pk.as_bytes());
                    32
                }
                ClientNfsKey::MlKem768(ek_bytes) => {
                    let ek = EncapsulationKey::new(&ML_KEM_768, ek_bytes)
                        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
                    let (ct, ss) = ek
                        .encapsulate()
                        .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;
                    nfs_key.copy_from_slice(ss.as_ref());
                    client_hello[offset..offset + MLKEM768_CT_LEN].copy_from_slice(ct.as_ref());
                    MLKEM768_CT_LEN
                }
            };
            if self.xor_mode > 0 {
                new_ctr(&self.key_bytes[j], &iv)
                    .apply_keystream(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = &mut last_ctr {
                ctr.apply_keystream(&mut client_hello[offset..offset + 32]);
            }
            if j + 1 == self.keys.len() {
                break;
            }
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            let mut h = self.hash32s[j + 1];
            next_ctr.apply_keystream(&mut h);
            client_hello[offset + index..offset + index + 32].copy_from_slice(&h);
            last_ctr = Some(next_ctr);
            offset += index + 32;
        }

        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        // 0-RTT path when a cached ticket is still unexpired.
        if self.seconds > 0 {
            let cached = {
                let guard = self.ticket.read().unwrap();
                guard.as_ref().and_then(|st| {
                    (Instant::now() < st.expire).then(|| (st.pfs_key.clone(), st.ticket))
                })
            };
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = Vec::with_capacity(pfs_key.len() + 32);
                united_key.extend_from_slice(&pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let enc_len = nfs_aead.seal(None, &[], &encode_length(32))?;
                let enc_ticket = nfs_aead.seal(None, &[], &ticket)?;
                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&client_hello[..iv_and_relays_len]);
                pre_write.extend_from_slice(&enc_len);
                pre_write.extend_from_slice(&enc_ticket);

                let out_aead = AeadState::new(&enc_ticket, &united_key, use_aes);
                let out_xor = (self.xor_mode == 2)
                    .then(|| XorHalf::new(Some(new_ctr(&united_key, &iv)), pre_write.len()));
                let in_xor = (self.xor_mode == 2).then(|| XorHalf::new(None, 16));

                return Ok(EncryptedStream::new_client_0rtt(
                    conn,
                    use_aes,
                    Arc::clone(self),
                    united_key,
                    pre_write,
                    out_aead,
                    out_xor,
                    in_xor,
                ));
            }
        }

        // 1-RTT path: ephemeral ML-KEM-768 + X25519 PFS key exchange.
        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| anyhow!("ML-KEM-768 keygen failed"))?;
        let mlkem_ek = mlkem_dk
            .encapsulation_key()
            .map_err(|_| anyhow!("ML-KEM-768 ek failed"))?;
        let mlkem_ek_bytes = mlkem_ek
            .key_bytes()
            .map_err(|_| anyhow!("ML-KEM-768 ek bytes failed"))?;
        let x25519_sk = StaticSecret::random_from_rng(OsRng);
        let x25519_pk = PublicKey::from(&x25519_sk);

        let mut pfs_public_key = Vec::with_capacity(MLKEM768_EK_LEN + X25519_KEY_LEN);
        pfs_public_key.extend_from_slice(mlkem_ek_bytes.as_ref());
        pfs_public_key.extend_from_slice(x25519_pk.as_bytes());

        let enc_pfs_len = nfs_aead.seal(None, &[], &encode_length(pfs_kex_len - 18))?;
        let enc_pfs_pk = nfs_aead.seal(None, &[], &pfs_public_key)?;
        let pfs_start = iv_and_relays_len;
        client_hello[pfs_start..pfs_start + 18].copy_from_slice(&enc_pfs_len);
        client_hello[pfs_start + 18..pfs_start + pfs_kex_len].copy_from_slice(&enc_pfs_pk);

        let pad_start = pfs_start + pfs_kex_len;
        let enc_pad_len = nfs_aead.seal(None, &[], &encode_length(padding_len - 18))?;
        let zero_pad = vec![0u8; padding_len - 18 - 16];
        let enc_pad = nfs_aead.seal(None, &[], &zero_pad)?;
        client_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        client_hello[pad_start + 18..pad_start + padding_len].copy_from_slice(&enc_pad);

        // Fragmented write per paddingLens / paddingGaps.
        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut cursor = 0usize;
        for (idx, &l) in padding_lens.iter().enumerate() {
            if l > 0 {
                conn.write_all(&client_hello[cursor..cursor + l]).await?;
                conn.flush().await?;
                cursor += l;
            }
            if let Some(&gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(gap).await;
            }
        }

        // Read server PFS response.
        let mut enc_server_pfs = vec![0u8; MLKEM768_CT_LEN + X25519_KEY_LEN + 16];
        conn.read_exact(&mut enc_server_pfs).await?;
        let server_pfs = nfs_aead.open(Some(MAX_NONCE), &[], &enc_server_pfs)?;
        ensure!(
            server_pfs.len() == MLKEM768_CT_LEN + X25519_KEY_LEN,
            "unexpected server PFS response length"
        );
        let mlkem_ss = mlkem_dk
            .decapsulate(Ciphertext::from(&server_pfs[..MLKEM768_CT_LEN]))
            .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
        let server_x25519_arr: [u8; 32] = server_pfs[MLKEM768_CT_LEN..MLKEM768_CT_LEN + 32]
            .try_into()
            .unwrap();
        let x25519_ss = x25519_sk.diffie_hellman(&PublicKey::from(server_x25519_arr));
        ensure!(x25519_ss.was_contributory(), "non-contributory PFS ECDH");

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(x25519_ss.as_bytes());

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let out_aead = AeadState::new(&pfs_public_key, &united_key, use_aes);
        let mut peer_aead = AeadState::new(&server_pfs, &united_key, use_aes);

        let mut enc_ticket = [0u8; 32];
        conn.read_exact(&mut enc_ticket).await?;
        let ticket_plain = peer_aead.open(None, &[], &enc_ticket)?;
        let ticket: [u8; 16] = ticket_plain
            .try_into()
            .map_err(|_| anyhow!("invalid ticket length"))?;
        let ticket_seconds = decode_length(&ticket[..2]);
        if self.seconds > 0 && ticket_seconds > 0 {
            let mut guard = self.ticket.write().unwrap();
            *guard = Some(ClientTicketState {
                expire: Instant::now() + Duration::from_secs(ticket_seconds as u64),
                pfs_key,
                ticket,
            });
        }

        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;
        let len_plain = peer_aead.open(None, &[], &enc_len)?;
        let peer_padding_len = decode_length(&len_plain[..2]);
        ensure!(
            peer_padding_len >= 16,
            "invalid server padding length: {peer_padding_len}"
        );

        let out_xor =
            (self.xor_mode == 2).then(|| XorHalf::new(Some(new_ctr(&united_key, &iv)), 0));
        let in_xor = (self.xor_mode == 2)
            .then(|| XorHalf::new(Some(new_ctr(&united_key, &ticket)), peer_padding_len));

        Ok(EncryptedStream::new_client_1rtt(
            conn,
            use_aes,
            united_key,
            out_aead,
            peer_aead,
            peer_padding_len,
            out_xor,
            in_xor,
        ))
    }

    fn invalidate_ticket(&self, united_key: &[u8]) {
        let mut guard = self.ticket.write().unwrap();
        if let Some(st) = guard.as_mut()
            && united_key.starts_with(&st.pfs_key)
        {
            st.expire = Instant::now();
        }
    }

    #[cfg(test)]
    pub(crate) fn has_valid_ticket(&self) -> bool {
        self.ticket
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|st| Instant::now() < st.expire)
    }

    #[cfg(test)]
    pub(crate) fn set_use_aes(&mut self, use_aes: bool) {
        self.use_aes = use_aes;
    }
}

enum ServerNfsKey {
    X25519(StaticSecret),
    MlKem768(Box<[u8; 2400]>),
}

/// 0-RTT keys seen for one ticket. Entries are never evicted while the ticket
/// lives, since a forgotten key could be replayed.
#[derive(Default)]
struct ReplayWindow {
    set: HashSet<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
enum Replay {
    Fresh,
    Seen,
    /// The window is full: the ticket takes no more 0-RTT.
    Full,
}

impl ReplayWindow {
    const CAPACITY: usize = 4096;

    fn record(&mut self, key: [u8; 32]) -> Replay {
        if self.set.contains(&key) {
            return Replay::Seen;
        }
        if self.set.len() >= Self::CAPACITY {
            return Replay::Full;
        }
        self.set.insert(key);
        Replay::Fresh
    }
}

struct ServerSession {
    pfs_key: Vec<u8>,
    expire_at: Instant,
    nfs_keys: Mutex<ReplayWindow>,
}

pub(crate) struct ServerInstance {
    keys: Vec<ServerNfsKey>,
    pub_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding: PaddingSpec,
    sessions: RwLock<HashMap<[u8; 16], Arc<ServerSession>>>,
}

impl ServerInstance {
    /// Parse a VLESS `decryption` setting. Returns `Ok(None)` for `""` or `"none"`.
    pub(crate) fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec.is_empty() || spec == "none" {
            return Ok(None);
        }
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS decryption: {spec}"
        );
        let xor_mode = parse_mode(parts[1])?;
        let sec_str = parts[2]
            .strip_suffix('s')
            .ok_or_else(|| anyhow!("invalid VLESS decryption ticket duration: {}", parts[2]))?;
        let (seconds_from, seconds_to) = if let Some((a, b)) = sec_str.split_once('-') {
            let from: i64 = a.parse().context("invalid decryption seconds_from")?;
            let to: i64 = b.parse().context("invalid decryption seconds_to")?;
            ensure!(from >= 0 && to >= 0, "negative decryption ticket duration");
            (from, to)
        } else {
            let from: i64 = sec_str.parse().context("invalid decryption seconds")?;
            ensure!(from >= 0, "negative decryption ticket duration");
            (from, 0)
        };

        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for &seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(seg);
            } else {
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(seg)
                    .with_context(|| "invalid Base64 key in VLESS decryption")?;
                raw_keys.push(decoded);
            }
        }
        ensure!(
            !raw_keys.is_empty(),
            "missing private keys in VLESS decryption"
        );
        let padding = PaddingSpec::parse(&padding_parts)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut pub_bytes = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_len = 0usize;
        for raw in raw_keys {
            match raw.len() {
                X25519_KEY_LEN => {
                    let arr: [u8; 32] = raw.try_into().unwrap();
                    let sk = StaticSecret::from(arr);
                    let pk = PublicKey::from(&sk).to_bytes().to_vec();
                    hash32s.push(*blake3::hash(&pk).as_bytes());
                    pub_bytes.push(pk);
                    keys.push(ServerNfsKey::X25519(sk));
                    relays_len += X25519_KEY_LEN + 32;
                }
                MLKEM768_SEED_LEN => {
                    let seed: [u8; 64] = raw.try_into().unwrap();
                    let (dk_bytes, ek_bytes) = mlkem_seed::expand_seed(seed);
                    // Verify dk is accepted by aws-lc-rs upfront.
                    DecapsulationKey::new(&ML_KEM_768, &dk_bytes)
                        .map_err(|_| anyhow!("invalid ML-KEM-768 seed in VLESS decryption"))?;
                    let ek_vec = ek_bytes.to_vec();
                    hash32s.push(*blake3::hash(&ek_vec).as_bytes());
                    pub_bytes.push(ek_vec);
                    keys.push(ServerNfsKey::MlKem768(Box::new(dk_bytes)));
                    relays_len += MLKEM768_CT_LEN + 32;
                }
                n => bail!("invalid VLESS decryption key length: {n}"),
            }
        }
        relays_len -= 32;

        Ok(Some(Arc::new(Self {
            keys,
            pub_bytes,
            hash32s,
            relays_len,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
            sessions: RwLock::new(HashMap::new()),
        })))
    }

    pub(crate) async fn handshake<S>(
        &self,
        mut conn: S,
        mut fallback: Option<&mut Vec<u8>>,
    ) -> Result<EncryptedStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_len];
        conn.read_exact(&mut iv_and_relays).await?;
        if let Some(fb) = fallback.as_mut() {
            fb.extend_from_slice(&iv_and_relays);
        }

        let iv: [u8; 16] = iv_and_relays[..16].try_into().unwrap();
        let mut relays = iv_and_relays[16..].to_vec();
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 0usize;

        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = &mut last_ctr {
                ctr.apply_keystream(&mut relays[offset..offset + 32]);
            }
            let index = match key {
                ServerNfsKey::X25519(_) => 32,
                ServerNfsKey::MlKem768(_) => MLKEM768_CT_LEN,
            };
            if self.xor_mode > 0 {
                new_ctr(&self.pub_bytes[j], &iv)
                    .apply_keystream(&mut relays[offset..offset + index]);
            }
            match key {
                ServerNfsKey::X25519(sk) => {
                    ensure!(
                        relays[offset + 31] <= 127,
                        "the highest bit of the last byte of peer X25519 public key is not 0"
                    );
                    let pk_arr: [u8; 32] = relays[offset..offset + 32].try_into().unwrap();
                    let ss = sk.diffie_hellman(&PublicKey::from(pk_arr));
                    ensure!(ss.was_contributory(), "non-contributory X25519 ECDH");
                    nfs_key.copy_from_slice(ss.as_bytes());
                }
                ServerNfsKey::MlKem768(dk_bytes) => {
                    let dk = DecapsulationKey::new(&ML_KEM_768, dk_bytes.as_slice())
                        .map_err(|_| anyhow!("ML-KEM-768 dk init failed"))?;
                    let ss = dk
                        .decapsulate(Ciphertext::from(&relays[offset..offset + MLKEM768_CT_LEN]))
                        .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
                    nfs_key.copy_from_slice(ss.as_ref());
                }
            }
            if j + 1 == self.keys.len() {
                break;
            }
            offset += index;
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            next_ctr.apply_keystream(&mut relays[offset..offset + 32]);
            ensure!(
                relays[offset..offset + 32] == self.hash32s[j + 1],
                "unexpected relay hash32"
            );
            last_ctr = Some(next_ctr);
            offset += 32;
        }

        let mut use_aes = true;
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;
        if let Some(fb) = fallback.as_mut() {
            fb.extend_from_slice(&enc_len);
        }

        let dec_len = match nfs_aead.open(None, &[], &enc_len) {
            Ok(plain) => plain,
            Err(_) => {
                use_aes = false;
                nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
                nfs_aead.open(None, &[], &enc_len)?
            }
        };
        if let Some(fb) = fallback.as_mut() {
            fb.clear();
        }
        let length = decode_length(&dec_len[..2]);

        // 0-RTT path
        if length == 32 {
            ensure!(
                self.seconds_from > 0 || self.seconds_to > 0,
                "0-RTT is not allowed"
            );
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            let ticket_plain = nfs_aead.open(None, &[], &enc_ticket)?;
            let ticket: [u8; 16] = ticket_plain
                .try_into()
                .map_err(|_| anyhow!("invalid 0-RTT ticket length"))?;

            let session = {
                let guard = self.sessions.read().unwrap();
                guard
                    .get(&ticket)
                    .filter(|s| Instant::now() < s.expire_at)
                    .cloned()
            };
            // A ticket whose replay window is full is treated as expired, so
            // the client falls back to 1-RTT and gets a new ticket.
            let session = match session {
                Some(session) => {
                    let seen = session.nfs_keys.lock().unwrap().record(nfs_key);
                    ensure!(seen != Replay::Seen, "replay detected");
                    (seen == Replay::Fresh).then_some(session)
                }
                None => None,
            };
            let Some(session) = session else {
                // Send random noise with invalid header to trigger client 1-RTT retry.
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noises = vec![0u8; noise_len];
                loop {
                    OsRng.fill_bytes(&mut noises);
                    if decode_header(&noises[..5]).is_err() {
                        break;
                    }
                }
                let _ = conn.write_all(&noises).await;
                let _ = conn.flush().await;
                bail!("expired ticket");
            };
            let mut united_key = Vec::with_capacity(session.pfs_key.len() + 32);
            united_key.extend_from_slice(&session.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            OsRng.fill_bytes(&mut server_random);
            let out_aead = AeadState::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadState::new(&enc_ticket, &united_key, use_aes);
            let out_xor = (self.xor_mode == 2)
                .then(|| XorHalf::new(Some(new_ctr(&united_key, &server_random)), 16));
            let in_xor =
                (self.xor_mode == 2).then(|| XorHalf::new(Some(new_ctr(&united_key, &iv)), 0));

            return Ok(EncryptedStream::new_server(
                conn,
                use_aes,
                united_key,
                Some(server_random.to_vec()),
                out_aead,
                peer_aead,
                out_xor,
                in_xor,
            ));
        }

        // 1-RTT path
        ensure!(
            length >= MLKEM768_EK_LEN + X25519_KEY_LEN + 16,
            "too short PFS key exchange length: {length}"
        );
        let mut enc_client_pfs = vec![0u8; length];
        conn.read_exact(&mut enc_client_pfs).await?;
        let client_pfs = nfs_aead.open(None, &[], &enc_client_pfs)?;
        ensure!(
            client_pfs.len() >= MLKEM768_EK_LEN + X25519_KEY_LEN,
            "unexpected client PFS length"
        );

        let client_mlkem_ek = EncapsulationKey::new(&ML_KEM_768, &client_pfs[..MLKEM768_EK_LEN])
            .map_err(|_| anyhow!("invalid client ML-KEM-768 ek"))?;
        let (mlkem_ct, mlkem_ss) = client_mlkem_ek
            .encapsulate()
            .map_err(|_| anyhow!("server ML-KEM-768 encapsulate failed"))?;

        let client_x25519_arr: [u8; 32] = client_pfs[MLKEM768_EK_LEN..MLKEM768_EK_LEN + 32]
            .try_into()
            .unwrap();
        let x25519_sk = StaticSecret::random_from_rng(OsRng);
        let x25519_pk = PublicKey::from(&x25519_sk);
        let x25519_ss = x25519_sk.diffie_hellman(&PublicKey::from(client_x25519_arr));
        ensure!(x25519_ss.was_contributory(), "non-contributory PFS ECDH");

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(x25519_ss.as_bytes());

        let mut server_pfs_pk = Vec::with_capacity(MLKEM768_CT_LEN + X25519_KEY_LEN);
        server_pfs_pk.extend_from_slice(mlkem_ct.as_ref());
        server_pfs_pk.extend_from_slice(x25519_pk.as_bytes());

        let mut united_key = Vec::with_capacity(96);
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let mut out_aead = AeadState::new(&server_pfs_pk, &united_key, use_aes);
        let peer_aead = AeadState::new(
            &client_pfs[..MLKEM768_EK_LEN + X25519_KEY_LEN],
            &united_key,
            use_aes,
        );

        let mut ticket = [0u8; 16];
        OsRng.fill_bytes(&mut ticket);
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        let seconds_clamped = seconds.clamp(0, u16::MAX as i64) as usize;
        ticket[..2].copy_from_slice(&encode_length(seconds_clamped));
        if seconds_clamped > 0 {
            let max_ttl = self.seconds_from.max(self.seconds_to).max(0) as u64 + 120;
            let now = Instant::now();
            let mut guard = self.sessions.write().unwrap();
            if guard.len() >= 1024 {
                guard.retain(|_, s| now < s.expire_at);
            }
            if guard.len() >= 4096
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, s)| s.expire_at)
                    .map(|(&k, _)| k)
            {
                guard.remove(&oldest_key);
            }
            if guard.len() < 4096 {
                guard.insert(
                    ticket,
                    Arc::new(ServerSession {
                        pfs_key,
                        expire_at: now + Duration::from_secs(max_ttl),
                        nfs_keys: Mutex::new(ReplayWindow::default()),
                    }),
                );
            } else {
                ticket[..2].copy_from_slice(&encode_length(0));
            }
        }

        let pfs_kex_len = MLKEM768_CT_LEN + X25519_KEY_LEN + 16;
        let enc_ticket_len = 32usize;
        let (padding_len, mut padding_lens, padding_gaps) = self.padding.create();
        let mut server_hello = vec![0u8; pfs_kex_len + enc_ticket_len + padding_len];

        let enc_pfs = nfs_aead.seal(Some(MAX_NONCE), &[], &server_pfs_pk)?;
        let enc_ticket = out_aead.seal(None, &[], &ticket)?;
        let enc_pad_len = out_aead.seal(None, &[], &encode_length(padding_len - 18))?;
        let zero_pad = vec![0u8; padding_len - 18 - 16];
        let enc_pad = out_aead.seal(None, &[], &zero_pad)?;

        server_hello[..pfs_kex_len].copy_from_slice(&enc_pfs);
        server_hello[pfs_kex_len..pfs_kex_len + enc_ticket_len].copy_from_slice(&enc_ticket);
        let pad_start = pfs_kex_len + enc_ticket_len;
        server_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        server_hello[pad_start + 18..pad_start + padding_len].copy_from_slice(&enc_pad);

        padding_lens[0] += pfs_kex_len + enc_ticket_len;
        let mut cursor = 0usize;
        for (idx, &l) in padding_lens.iter().enumerate() {
            if l > 0 {
                conn.write_all(&server_hello[cursor..cursor + l]).await?;
                conn.flush().await?;
                cursor += l;
            }
            if let Some(&gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(gap).await;
            }
        }

        // Read client's trailing padding.
        let mut client_pad_len_enc = [0u8; 18];
        conn.read_exact(&mut client_pad_len_enc).await?;
        let client_pad_len_plain = nfs_aead.open(None, &[], &client_pad_len_enc)?;
        let client_pad_len = decode_length(&client_pad_len_plain[..2]);
        ensure!(
            client_pad_len >= 16,
            "invalid client padding length: {client_pad_len}"
        );
        let mut client_pad_enc = vec![0u8; client_pad_len];
        conn.read_exact(&mut client_pad_enc).await?;
        let _ = nfs_aead.open(None, &[], &client_pad_enc)?;

        let out_xor =
            (self.xor_mode == 2).then(|| XorHalf::new(Some(new_ctr(&united_key, &ticket)), 0));
        let in_xor = (self.xor_mode == 2).then(|| XorHalf::new(Some(new_ctr(&united_key, &iv)), 0));

        Ok(EncryptedStream::new_server(
            conn, use_aes, united_key, None, out_aead, peer_aead, out_xor, in_xor,
        ))
    }

    #[cfg(test)]
    pub(crate) fn clear_sessions(&self) {
        self.sessions.write().unwrap().clear();
    }

    /// Fills every ticket's replay window except for `spare` entries.
    #[cfg(test)]
    pub(crate) fn fill_replay_windows(&self, spare: usize) {
        for session in self.sessions.read().unwrap().values() {
            let mut seen = session.nfs_keys.lock().unwrap();
            let mut n = 0u64;
            while seen.set.len() + spare < ReplayWindow::CAPACITY {
                let mut key = [0xA5u8; 32];
                key[..8].copy_from_slice(&n.to_le_bytes());
                seen.set.insert(key);
                n += 1;
            }
        }
    }
}

// ============================================================================
// EncryptedStream: AsyncRead + AsyncWrite
// ============================================================================

enum ReadState {
    ServerRandom {
        buf: [u8; 16],
        filled: usize,
    },
    PeerPadding {
        buf: Vec<u8>,
        filled: usize,
    },
    Header {
        buf: [u8; 5],
        filled: usize,
    },
    Payload {
        header: [u8; 5],
        buf: Vec<u8>,
        filled: usize,
    },
}

pub(crate) struct EncryptedStream<S> {
    inner: S,
    use_aes: bool,
    united_key: Vec<u8>,
    client_0rtt: Option<Arc<ClientInstance>>,
    pre_write: Option<Vec<u8>>,
    out_aead: AeadState,
    peer_aead: Option<AeadState>,
    out_xor: Option<XorHalf>,
    in_xor: Option<XorHalf>,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_state: ReadState,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    switch: Arc<Switch>,
    direct_read: bool,
}

impl<S> EncryptedStream<S> {
    pub(crate) fn switch(&self) -> Arc<Switch> {
        self.switch.clone()
    }

    pub(crate) fn is_0rtt(&self) -> bool {
        self.client_0rtt.is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn new_client_0rtt(
        inner: S,
        use_aes: bool,
        client: Arc<ClientInstance>,
        united_key: Vec<u8>,
        pre_write: Vec<u8>,
        out_aead: AeadState,
        out_xor: Option<XorHalf>,
        in_xor: Option<XorHalf>,
    ) -> Self {
        Self {
            inner,
            use_aes,
            united_key,
            client_0rtt: Some(client),
            pre_write: Some(pre_write),
            out_aead,
            peer_aead: None,
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_state: ReadState::ServerRandom {
                buf: [0u8; 16],
                filled: 0,
            },
            plain_buf: Vec::new(),
            plain_pos: 0,
            switch: Arc::default(),
            direct_read: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_client_1rtt(
        inner: S,
        use_aes: bool,
        united_key: Vec<u8>,
        out_aead: AeadState,
        peer_aead: AeadState,
        peer_padding_len: usize,
        out_xor: Option<XorHalf>,
        in_xor: Option<XorHalf>,
    ) -> Self {
        Self {
            inner,
            use_aes,
            united_key,
            client_0rtt: None,
            pre_write: None,
            out_aead,
            peer_aead: Some(peer_aead),
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_state: ReadState::PeerPadding {
                buf: vec![0u8; peer_padding_len],
                filled: 0,
            },
            plain_buf: Vec::new(),
            plain_pos: 0,
            switch: Arc::default(),
            direct_read: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_server(
        inner: S,
        use_aes: bool,
        united_key: Vec<u8>,
        pre_write: Option<Vec<u8>>,
        out_aead: AeadState,
        peer_aead: AeadState,
        out_xor: Option<XorHalf>,
        in_xor: Option<XorHalf>,
    ) -> Self {
        Self {
            inner,
            use_aes,
            united_key,
            client_0rtt: None,
            pre_write,
            out_aead,
            peer_aead: Some(peer_aead),
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_state: ReadState::Header {
                buf: [0u8; 5],
                filled: 0,
            },
            plain_buf: Vec::new(),
            plain_pos: 0,
            switch: Arc::default(),
            direct_read: false,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "encrypted stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_read_into(
        inner: &mut S,
        in_xor: &mut Option<XorHalf>,
        cx: &mut TaskContext<'_>,
        dst: &mut [u8],
        filled: &mut usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        let start = *filled;
        let mut read_buf = ReadBuf::new(&mut dst[start..]);
        match Pin::new(inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n > 0 {
                    if let Some(xor) = in_xor.as_mut() {
                        xor.process_read(&mut dst[start..start + n]);
                    }
                    *filled += n;
                }
                Poll::Ready(Ok(n))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        // Vision CommandPaddingDirect bypasses CommonConn AEAD only; outer REALITY stays intact
        // and random xor_mode continues applying out_xor to record headers.
        if this.switch.write.load(Ordering::Acquire) {
            if let Some(xor) = &mut this.out_xor {
                let chunk = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
                let mut raw = chunk.to_vec();
                xor.process_write(&mut raw);
                this.write_buf = raw;
                this.write_pos = 0;
                let _ = this.poll_drain_write(cx)?;
                return Poll::Ready(Ok(chunk.len()));
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let chunk = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
        let header = encode_header(chunk.len() + 16);
        let at_max = this.out_aead.is_max_nonce();
        let sealed = this
            .out_aead
            .seal(None, &header, chunk)
            .map_err(io::Error::other)?;
        let mut record = Vec::with_capacity(5 + sealed.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&sealed);
        if at_max {
            this.out_aead = AeadState::new(&record, &this.united_key, this.use_aes);
        }
        if let Some(pre) = this.pre_write.take() {
            let mut combined = Vec::with_capacity(pre.len() + record.len());
            combined.extend_from_slice(&pre);
            combined.extend_from_slice(&record);
            record = combined;
        }
        if let Some(xor) = &mut this.out_xor {
            xor.process_write(&mut record);
        }
        this.write_buf = record;
        this.write_pos = 0;

        // Best-effort immediate push; remaining bytes drain on next write/flush.
        let _ = this.poll_drain_write(cx)?;
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_drain_write(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.switch.read.load(Ordering::Acquire) {
            if !this.direct_read {
                if this.plain_pos < this.plain_buf.len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outer encrypted data after Vision direct switch",
                    )));
                }
                if !matches!(this.read_state, ReadState::Header { filled: 0, .. }) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected encrypted stream state at Vision direct switch",
                    )));
                }
                this.direct_read = true;
            }
            let before = buf.filled().len();
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            let after = buf.filled().len();
            if after > before
                && let Some(xor) = this.in_xor.as_mut()
            {
                xor.process_read(&mut buf.filled_mut()[before..after]);
            }
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.plain_pos < this.plain_buf.len() {
                let avail = &this.plain_buf[this.plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.plain_pos += n;
                if this.plain_pos == this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match &mut this.read_state {
                ReadState::ServerRandom { buf: rnd, filled } => {
                    while *filled < 16 {
                        match Self::poll_read_into(
                            &mut this.inner,
                            &mut this.in_xor,
                            cx,
                            rnd,
                            filled,
                        ) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                if let Some(client) = this.client_0rtt.take() {
                                    client.invalidate_ticket(&this.united_key);
                                    return Poll::Ready(Err(io::Error::other(
                                        "new handshake needed",
                                    )));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading 0-RTT server random",
                                )));
                            }
                            Poll::Ready(Ok(_)) => {}
                        }
                    }
                    let server_random = *rnd;
                    this.peer_aead = Some(AeadState::new(
                        &server_random,
                        &this.united_key,
                        this.use_aes,
                    ));
                    if let Some(xor) = &mut this.in_xor {
                        xor.ctr = Some(new_ctr(&this.united_key, &server_random));
                    }
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::PeerPadding { buf: pad, filled } => {
                    while *filled < pad.len() {
                        match Self::poll_read_into(
                            &mut this.inner,
                            &mut this.in_xor,
                            cx,
                            pad,
                            filled,
                        ) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading 1-RTT server padding",
                                )));
                            }
                            Poll::Ready(Ok(_)) => {}
                        }
                    }
                    let peer_aead = this.peer_aead.as_mut().expect("peer_aead initialized");
                    peer_aead.open(None, &[], pad).map_err(io::Error::other)?;
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
                ReadState::Header { buf: hdr, filled } => {
                    while *filled < 5 {
                        match Self::poll_read_into(
                            &mut this.inner,
                            &mut this.in_xor,
                            cx,
                            hdr,
                            filled,
                        ) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                if let Some(client) = this.client_0rtt.take() {
                                    client.invalidate_ticket(&this.united_key);
                                    return Poll::Ready(Err(io::Error::other(
                                        "new handshake needed",
                                    )));
                                }
                                if *filled == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading encrypted record header",
                                )));
                            }
                            Poll::Ready(Ok(_)) => {}
                        }
                    }
                    let header = *hdr;
                    let len = match decode_header(&header) {
                        Ok(l) => l,
                        Err(e) => {
                            if let Some(client) = this.client_0rtt.take() {
                                client.invalidate_ticket(&this.united_key);
                                return Poll::Ready(Err(io::Error::other("new handshake needed")));
                            }
                            return Poll::Ready(Err(io::Error::other(e)));
                        }
                    };
                    this.read_state = ReadState::Payload {
                        header,
                        buf: vec![0u8; len],
                        filled: 0,
                    };
                }
                ReadState::Payload {
                    header,
                    buf: payload,
                    filled,
                } => {
                    while *filled < payload.len() {
                        match Self::poll_read_into(
                            &mut this.inner,
                            &mut this.in_xor,
                            cx,
                            payload,
                            filled,
                        ) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                if let Some(client) = this.client_0rtt.take() {
                                    client.invalidate_ticket(&this.united_key);
                                    return Poll::Ready(Err(io::Error::other(
                                        "new handshake needed",
                                    )));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF reading encrypted record payload",
                                )));
                            }
                            Poll::Ready(Ok(_)) => {}
                        }
                    }
                    let peer_aead = this.peer_aead.as_mut().expect("peer_aead initialized");
                    let next_aead = if peer_aead.is_max_nonce() {
                        let mut ctx = Vec::with_capacity(5 + payload.len());
                        ctx.extend_from_slice(header);
                        ctx.extend_from_slice(payload);
                        Some(AeadState::new(&ctx, &this.united_key, this.use_aes))
                    } else {
                        None
                    };
                    let plain = match peer_aead.open(None, header, payload) {
                        Ok(p) => p,
                        Err(e) => {
                            if let Some(client) = this.client_0rtt.take() {
                                client.invalidate_ticket(&this.united_key);
                                return Poll::Ready(Err(io::Error::other("new handshake needed")));
                            }
                            return Poll::Ready(Err(io::Error::other(e)));
                        }
                    };
                    this.client_0rtt = None;
                    if let Some(new_aead) = next_aead {
                        this.peer_aead = Some(new_aead);
                    }
                    this.plain_buf = plain;
                    this.plain_pos = 0;
                    this.read_state = ReadState::Header {
                        buf: [0u8; 5],
                        filled: 0,
                    };
                }
            }
        }
    }
}

pub(crate) fn is_new_handshake_needed_io(err: &io::Error) -> bool {
    err.to_string().contains("new handshake needed")
}

pub(crate) fn is_new_handshake_needed(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.to_string().contains("new handshake needed"))
}

#[cfg(test)]
mod fuzz_regression_tests {
    use super::*;

    #[test]
    fn padding_spec_rejects_negative_and_overflowing_ranges() {
        assert!(PaddingSpec::parse(&["100--5-10"]).is_err());
        assert!(
            PaddingSpec::parse(&["100-9223372036854775807-9223372036854775807", "100-1-10"])
                .is_err()
        );
    }
}
