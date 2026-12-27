// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/session/{symmetric,handshake}.go (GPL-3.0).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::{debug, warn};

use crate::codec::{AsciiDecoder, AsciiDecoderState, AsciiTable, Layout, layout_of};
use crate::crypto::{Shake256, random_bytes, x25519_dh, x25519_public};
use crate::keys::{Credential, PrivateKey, PublicKey, Uid};

type HmacSha256 = Hmac<Sha256>;

pub const PROTOCOL: &[u8] = b"tsudoku/1";
pub const TAG_SIZE: usize = 16;
pub const MAX_BODY: usize = 1024;
pub const MAX_SKEW_MS: i64 = 120_000;
pub const MAX_PROBE_BYTES: usize = 16 * 1024;
pub const PROBE_FIRST_TIMEOUT: Duration = Duration::from_secs(1);
pub const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(3);
pub const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
pub const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(15);
const REPLAY_ROTATE: Duration = Duration::from_secs(240);
const MAX_REPLAY_ENTRIES: usize = 65_536;

#[derive(Clone)]
pub struct Transcript {
    pub h: [u8; 32],
    pub ck: [u8; 32],
}

impl Transcript {
    pub fn new(server_key: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(PROTOCOL);
        hasher.update(server_key);
        let init: [u8; 32] = hasher.finalize().into();
        Self { h: init, ck: init }
    }

    pub fn absorb(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    pub fn absorb_two(&mut self, a: &[u8], b: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(a);
        hasher.update(b);
        self.h = hasher.finalize().into();
    }

    pub fn mix(&mut self, dh: &[u8; 32]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(&self.ck), dh);
        let mut next_ck = [0u8; 32];
        let mut k = [0u8; 32];
        hk.expand(b"ck", &mut next_ck).expect("32-byte HKDF");
        hk.expand(b"k", &mut k).expect("32-byte HKDF");
        self.ck = next_ck;
        k
    }

    pub fn key(&self, label: &str) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::from_prk(&self.ck).expect("32-byte PRK");
        let mut out = [0u8; 32];
        hk.expand(label.as_bytes(), &mut out).expect("32-byte HKDF");
        out
    }

    pub fn tag(&self, k: &[u8; 32], data: &[u8]) -> [u8; TAG_SIZE] {
        let mut mac = HmacSha256::new_from_slice(k).expect("32-byte HMAC key");
        mac.update(&self.h);
        mac.update(data);
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; TAG_SIZE];
        out.copy_from_slice(&full[..TAG_SIZE]);
        out
    }
}

pub fn shake_xor(k: &[u8; 32], label: &str, data: &mut [u8]) {
    let mut s = Shake256::new();
    s.absorb(label.as_bytes());
    s.absorb(k);
    s.squeeze_xor(data);
}

fn extensions(prefix: usize, max_pad: usize) -> Vec<u8> {
    let r = random_bytes::<1>()[0] as usize;
    let n = r % (max_pad + 1);
    let mut b = vec![0u8; prefix + 2 + n];
    b[prefix] = 0;
    b[prefix + 1] = n as u8;
    b
}

pub fn udp_pad(rate: f64) -> usize {
    let clamped = if rate.is_nan() {
        0.0
    } else {
        rate.clamp(0.0, 1.0)
    };
    let bound = (1400.0 / (4.0 * (1.0 + clamped))) as isize - 70;
    bound.clamp(0, 255) as usize
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

struct ReplayState {
    cur: HashSet<[u8; 16]>,
    prev: HashSet<[u8; 16]>,
    rotated: Instant,
}

pub struct ReplayCache {
    inner: Mutex<ReplayState>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ReplayState {
                cur: HashSet::new(),
                prev: HashSet::new(),
                rotated: Instant::now(),
            }),
        }
    }

    pub fn check_and_record(&self, key_prefix: &[u8]) -> bool {
        let mut key = [0u8; 16];
        key.copy_from_slice(&key_prefix[..16]);
        let mut st = self.inner.lock();
        let now = Instant::now();
        if now.duration_since(st.rotated) > REPLAY_ROTATE {
            let prev = std::mem::take(&mut st.cur);
            st.prev = prev;
            st.rotated = now;
        }
        if st.prev.contains(&key) || st.cur.contains(&key) {
            return true;
        }
        if st.cur.len() >= MAX_REPLAY_ENTRIES {
            let prev = std::mem::take(&mut st.cur);
            st.prev = prev;
            st.rotated = now;
        }
        st.cur.insert(key);
        false
    }
}

pub struct ClientHandshake {
    server_pub: [u8; 32],
    user_priv: PrivateKey,
    uid: Uid,
    ss: [u8; 32],
    up: AsciiTable,
    down: AsciiTable,
    rate: f64,
    layout: Layout,
}

pub struct PendingClientHello {
    pub wire_hello: Vec<u8>,
    pub c2s: [u8; 32],
    e_priv: [u8; 32],
    transcript: Transcript,
}

pub struct VerifiedServerHello {
    pub s2c: [u8; 32],
    pub export: [u8; 32],
    pub rest: Vec<u8>,
}

pub struct ServerHelloVerifier {
    down: AsciiTable,
    user_priv: [u8; 32],
    e_priv: [u8; 32],
    transcript: Transcript,
    dec: AsciiDecoderState,
    header: [u8; 34],
    header_got: usize,
    k3: Option<[u8; 32]>,
    body: Vec<u8>,
    body_got: usize,
}

impl ServerHelloVerifier {
    pub fn feed(&mut self, src: &[u8]) -> Result<(usize, Option<[u8; 32]>)> {
        let mut total_used = 0usize;
        if self.header_got < self.header.len() {
            let (n, used) =
                self.dec
                    .decode(&self.down, &mut self.header[self.header_got..], src)?;
            self.header_got += n;
            total_used += used;
            if self.header_got < self.header.len() {
                return Ok((total_used, None));
            }
            let mut f_pub = [0u8; 32];
            f_pub.copy_from_slice(&self.header[..32]);
            self.transcript.absorb(&f_pub);
            let (Some(ee), Some(se)) = (
                x25519_dh(&self.e_priv, &f_pub),
                x25519_dh(&self.user_priv, &f_pub),
            ) else {
                warn!("sudoku: client handshake rejected (invalid server ephemeral key)");
                bail!("sudoku: handshake failed");
            };
            self.transcript.mix(&ee);
            let k3 = self.transcript.mix(&se);
            self.transcript.absorb(&self.header[32..34]);
            let mut head = [self.header[32], self.header[33]];
            shake_xor(&k3, "head", &mut head);
            let ext_len = u16::from_be_bytes(head) as usize;
            if ext_len > MAX_BODY {
                warn!("sudoku: client handshake rejected (server extension too large: {ext_len})");
                bail!("sudoku: handshake failed");
            }
            self.k3 = Some(k3);
            self.body = vec![0u8; ext_len + TAG_SIZE];
        }

        if let Some(k3) = self.k3
            && self.body_got < self.body.len()
        {
            let rem = &src[total_used..];
            if !rem.is_empty() {
                let (n, used) =
                    self.dec
                        .decode(&self.down, &mut self.body[self.body_got..], rem)?;
                self.body_got += n;
                total_used += used;
            }
            if self.body_got < self.body.len() {
                return Ok((total_used, None));
            }
            let ext_len = self.body.len() - TAG_SIZE;
            let expected_tag = self.transcript.tag(&k3, &self.body[..ext_len]);
            if !bool::from(expected_tag.ct_eq(&self.body[ext_len..])) {
                warn!("sudoku: client handshake rejected (server hello tag mismatch)");
                bail!("sudoku: handshake failed");
            }
            self.transcript.absorb(&self.body);
            debug!("sudoku: client server-hello verified (ext_len={ext_len})");
            return Ok((total_used, Some(self.transcript.key("s2c"))));
        }

        Ok((total_used, None))
    }
}

impl ClientHandshake {
    pub fn new(
        server_key: &str,
        private_key: &str,
        padding_rate: f64,
        layout: Layout,
    ) -> Result<Self> {
        let s = PublicKey::parse(server_key)?;
        let u = PrivateKey::parse(private_key)?;
        let Some(ss) = x25519_dh(u.as_bytes(), &s.0) else {
            bail!("sudoku: non-contributory server or user key");
        };
        let up = AsciiTable::new(&s.0, "tsudoku ascii up");
        let down = AsciiTable::new(&s.0, "tsudoku ascii down");
        Ok(Self {
            server_pub: s.0,
            uid: u.uid(),
            user_priv: u,
            ss,
            up,
            down,
            rate: padding_rate.clamp(0.0, 1.0),
            layout,
        })
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn padding_rate(&self) -> f64 {
        self.rate
    }

    pub fn start_hello_verifier(
        &self,
        max_pad: usize,
    ) -> Result<(Vec<u8>, [u8; 32], ServerHelloVerifier)> {
        let pending = self.start_hello(max_pad)?;
        let verifier = ServerHelloVerifier {
            down: AsciiTable::new(&self.server_pub, "tsudoku ascii down"),
            user_priv: *self.user_priv.as_bytes(),
            e_priv: pending.e_priv,
            transcript: pending.transcript,
            dec: AsciiDecoderState::new(self.layout),
            header: [0u8; 34],
            header_got: 0,
            k3: None,
            body: Vec::new(),
            body_got: 0,
        };
        Ok((pending.wire_hello, pending.c2s, verifier))
    }

    pub fn start_hello(&self, max_pad: usize) -> Result<PendingClientHello> {
        let (e_priv, e_pub, es) = loop {
            let cand = random_bytes::<32>();
            if let Some(shared) = x25519_dh(&cand, &self.server_pub) {
                break (cand, x25519_public(&cand), shared);
            }
        };
        let mut t = Transcript::new(&self.server_pub);
        t.absorb(&e_pub);
        let k1 = t.mix(&es);

        let mut body = extensions(8, max_pad);
        body[..8].copy_from_slice(&(now_unix_ms() as u64).to_be_bytes());

        let mut head = [0u8; 10];
        head[..8].copy_from_slice(&self.uid.0);
        head[8..10].copy_from_slice(&(body.len() as u16).to_be_bytes());
        shake_xor(&k1, "head", &mut head);
        t.absorb(&head);

        let k2 = t.mix(&self.ss);
        shake_xor(&k2, "body", &mut body);
        let tag = t.tag(&k2, &body);
        t.absorb_two(&body, &tag);

        let mut plain = Vec::with_capacity(32 + 10 + body.len() + TAG_SIZE);
        plain.extend_from_slice(&e_pub);
        plain.extend_from_slice(&head);
        plain.extend_from_slice(&body);
        plain.extend_from_slice(&tag);

        let mut wire_hello = Vec::new();
        self.up
            .encoder(self.layout, self.rate)
            .append(&mut wire_hello, &plain);
        let c2s = t.key("c2s");
        Ok(PendingClientHello {
            wire_hello,
            c2s,
            e_priv,
            transcript: t,
        })
    }

    pub fn verify_server_hello_packet(
        &self,
        pending: &PendingClientHello,
        pkt: &[u8],
    ) -> Result<VerifiedServerHello> {
        let mut dec = self.down.decoder(self.layout);
        let mut header = [0u8; 34];
        let (got, mut used) = dec.decode(&mut header, pkt)?;
        if got < 34 {
            bail!("sudoku: truncated server hello");
        }
        let mut t = pending.transcript.clone();
        let mut f_pub = [0u8; 32];
        f_pub.copy_from_slice(&header[..32]);
        t.absorb(&f_pub);
        let (Some(ee), Some(se)) = (
            x25519_dh(&pending.e_priv, &f_pub),
            x25519_dh(self.user_priv.as_bytes(), &f_pub),
        ) else {
            bail!("sudoku: handshake failed");
        };
        t.mix(&ee);
        let k3 = t.mix(&se);
        t.absorb(&header[32..34]);
        let mut head = [header[32], header[33]];
        shake_xor(&k3, "head", &mut head);
        let ext_len = u16::from_be_bytes(head) as usize;
        if ext_len > MAX_BODY {
            bail!("sudoku: handshake failed");
        }
        let mut body_and_tag = vec![0u8; ext_len + TAG_SIZE];
        let (got_body, used_body) = dec.decode(&mut body_and_tag, &pkt[used..])?;
        used += used_body;
        if got_body < body_and_tag.len() {
            bail!("sudoku: truncated server hello body");
        }
        let expected_tag = t.tag(&k3, &body_and_tag[..ext_len]);
        if !bool::from(expected_tag.ct_eq(&body_and_tag[ext_len..])) {
            bail!("sudoku: handshake failed");
        }
        t.absorb(&body_and_tag);
        Ok(VerifiedServerHello {
            s2c: t.key("s2c"),
            export: t.key("export"),
            rest: pkt[used..].to_vec(),
        })
    }

    pub async fn verify_server_hello_stream<R: AsyncRead + Unpin>(
        &self,
        pending: &PendingClientHello,
        reader: &mut R,
    ) -> Result<VerifiedServerHello> {
        let mut ar = AsyncAsciiReader::with_layout(&self.down, self.layout);
        let mut header = [0u8; 34];
        ar.read_full(reader, &mut header).await?;

        let mut t = pending.transcript.clone();
        let mut f_pub = [0u8; 32];
        f_pub.copy_from_slice(&header[..32]);
        t.absorb(&f_pub);
        let (Some(ee), Some(se)) = (
            x25519_dh(&pending.e_priv, &f_pub),
            x25519_dh(self.user_priv.as_bytes(), &f_pub),
        ) else {
            bail!("sudoku: handshake failed");
        };
        t.mix(&ee);
        let k3 = t.mix(&se);
        t.absorb(&header[32..34]);
        let mut head = [header[32], header[33]];
        shake_xor(&k3, "head", &mut head);
        let ext_len = u16::from_be_bytes(head) as usize;
        if ext_len > MAX_BODY {
            bail!("sudoku: handshake failed");
        }
        let mut body_and_tag = vec![0u8; ext_len + TAG_SIZE];
        ar.read_full(reader, &mut body_and_tag).await?;
        let expected_tag = t.tag(&k3, &body_and_tag[..ext_len]);
        if !bool::from(expected_tag.ct_eq(&body_and_tag[ext_len..])) {
            bail!("sudoku: handshake failed");
        }
        t.absorb(&body_and_tag);
        Ok(VerifiedServerHello {
            s2c: t.key("s2c"),
            export: t.key("export"),
            rest: ar.into_rest(),
        })
    }
}

struct RegisteredUser {
    uid: Uid,
    index: usize,
    pub_key: [u8; 32],
    ss: [u8; 32],
}

pub struct ServerHandshake {
    priv_key: PrivateKey,
    pub_key: [u8; 32],
    users: HashMap<Uid, RegisteredUser>,
    up: AsciiTable,
    down: AsciiTable,
    rate: f64,
    replay: ReplayCache,
}

pub struct AcceptedSession {
    pub reply: Vec<u8>,
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
    pub export: [u8; 32],
    pub rest: Vec<u8>,
    pub uid: Uid,
    pub user_index: usize,
    pub layout: Layout,
}

pub struct ProbeReader<R> {
    pub inner: R,
    pub recorded: Vec<u8>,
    start: Instant,
}

impl<R: AsyncRead + Unpin> ProbeReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            recorded: Vec::with_capacity(512),
            start: Instant::now(),
        }
    }

    pub async fn read_some(&mut self, dst: &mut [u8]) -> Result<usize> {
        if self.recorded.len() >= MAX_PROBE_BYTES {
            bail!("sudoku: handshake probe exceeded {MAX_PROBE_BYTES} bytes");
        }
        let now = Instant::now();
        let total_deadline = self.start + PROBE_TOTAL_TIMEOUT;
        if now >= total_deadline {
            bail!("sudoku: handshake timed out");
        }
        let step_deadline = if self.recorded.is_empty() {
            (self.start + PROBE_FIRST_TIMEOUT).min(total_deadline)
        } else {
            (now + PROBE_IDLE_TIMEOUT).min(total_deadline)
        };
        let cap = (MAX_PROBE_BYTES - self.recorded.len()).min(dst.len());
        let wait = step_deadline.saturating_duration_since(now);
        let n = tokio::time::timeout(wait, self.inner.read(&mut dst[..cap]))
            .await
            .map_err(|_| anyhow::anyhow!("sudoku: handshake read timeout"))??;
        if n == 0 {
            bail!("sudoku: unexpected EOF during handshake");
        }
        self.recorded.extend_from_slice(&dst[..n]);
        Ok(n)
    }
}

impl ServerHandshake {
    pub fn new(
        private_key: &str,
        credentials: &[(String, usize)],
        padding_rate: f64,
    ) -> Result<Self> {
        let p = PrivateKey::parse(private_key)?;
        let pub_key = p.public_key().0;
        let up = AsciiTable::new(&pub_key, "tsudoku ascii up");
        let down = AsciiTable::new(&pub_key, "tsudoku ascii down");
        let mut users = HashMap::with_capacity(credentials.len());
        for (cred_str, index) in credentials {
            let cred = Credential::parse(cred_str)?;
            let Some(ss) = x25519_dh(p.as_bytes(), &cred.public_key.0) else {
                bail!("sudoku: non-contributory user public key");
            };
            if users
                .insert(
                    cred.uid,
                    RegisteredUser {
                        uid: cred.uid,
                        index: *index,
                        pub_key: cred.public_key.0,
                        ss,
                    },
                )
                .is_some()
            {
                bail!("sudoku: duplicate user credential");
            }
        }
        Ok(Self {
            priv_key: p,
            pub_key,
            users,
            up,
            down,
            rate: padding_rate.clamp(0.0, 1.0),
            replay: ReplayCache::new(),
        })
    }

    pub fn public_key_encoded(&self) -> String {
        PublicKey(self.pub_key).encode()
    }

    pub fn padding_rate(&self) -> f64 {
        self.rate
    }

    pub fn accept_packet(&self, hello: &[u8]) -> Result<AcceptedSession> {
        if hello.is_empty() || hello.len() > MAX_PROBE_BYTES {
            bail!("sudoku: invalid packet hello length");
        }
        let layout = layout_of(hello[0]);
        let mut dec = self.up.decoder(layout);
        let mut header = [0u8; 42];
        let (got, mut used) = dec.decode(&mut header, hello)?;
        if got < 42 {
            bail!("sudoku: truncated client hello");
        }
        let (user, k2, mut t, e_pub, body_len) = self.verify_client_header(&header)?;
        let mut body_and_tag = vec![0u8; body_len + TAG_SIZE];
        let (got_body, used_body) = dec.decode(&mut body_and_tag, &hello[used..])?;
        used += used_body;
        if got_body < body_and_tag.len() {
            bail!("sudoku: truncated client hello body");
        }
        self.finish_accept(
            user,
            &k2,
            &mut t,
            &e_pub,
            &mut body_and_tag,
            layout,
            hello[used..].to_vec(),
            udp_pad(self.rate),
        )
    }

    pub async fn accept_stream<R: AsyncRead + Unpin>(
        &self,
        probe: &mut ProbeReader<R>,
    ) -> Result<AcceptedSession> {
        let mut ar = AsyncAsciiReader::auto(&self.up);
        let mut header = [0u8; 42];
        ar.read_full_probe(probe, &mut header).await?;
        let layout = ar.layout.unwrap_or(Layout::Dense);
        let (user, k2, mut t, e_pub, body_len) = self.verify_client_header(&header)?;
        let mut body_and_tag = vec![0u8; body_len + TAG_SIZE];
        ar.read_full_probe(probe, &mut body_and_tag).await?;
        self.finish_accept(
            user,
            &k2,
            &mut t,
            &e_pub,
            &mut body_and_tag,
            layout,
            ar.into_rest(),
            255,
        )
    }

    fn verify_client_header<'a>(
        &'a self,
        header: &[u8; 42],
    ) -> Result<(&'a RegisteredUser, [u8; 32], Transcript, [u8; 32], usize)> {
        let mut e_pub = [0u8; 32];
        e_pub.copy_from_slice(&header[..32]);
        let Some(es) = x25519_dh(self.priv_key.as_bytes(), &e_pub) else {
            bail!("sudoku: handshake failed");
        };
        let mut t = Transcript::new(&self.pub_key);
        t.absorb(&e_pub);
        let k1 = t.mix(&es);
        let mut head = [0u8; 10];
        head.copy_from_slice(&header[32..42]);
        t.absorb(&head);
        shake_xor(&k1, "head", &mut head);
        let mut uid_bytes = [0u8; 8];
        uid_bytes.copy_from_slice(&head[..8]);
        let body_len = u16::from_be_bytes([head[8], head[9]]) as usize;
        let Some(user) = self.users.get(&Uid(uid_bytes)) else {
            debug!("sudoku: server handshake rejected (unknown user)");
            bail!("sudoku: handshake failed");
        };
        if !(8..=MAX_BODY).contains(&body_len) {
            debug!("sudoku: server handshake rejected (invalid body len: {body_len})");
            bail!("sudoku: handshake failed");
        }
        let k2 = t.mix(&user.ss);
        Ok((user, k2, t, e_pub, body_len))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_accept(
        &self,
        user: &RegisteredUser,
        k2: &[u8; 32],
        t: &mut Transcript,
        e_pub: &[u8; 32],
        body_and_tag: &mut [u8],
        layout: Layout,
        rest: Vec<u8>,
        max_pad: usize,
    ) -> Result<AcceptedSession> {
        let body_len = body_and_tag.len() - TAG_SIZE;
        let expected_tag = t.tag(k2, &body_and_tag[..body_len]);
        if !bool::from(expected_tag.ct_eq(&body_and_tag[body_len..])) {
            debug!("sudoku: server handshake rejected (client hello tag mismatch)");
            bail!("sudoku: handshake failed");
        }
        t.absorb(body_and_tag);
        shake_xor(k2, "body", &mut body_and_tag[..body_len]);
        let sent_ms = u64::from_be_bytes(body_and_tag[..8].try_into().unwrap()) as i64;
        let diff_ms = now_unix_ms().saturating_sub(sent_ms);
        if !(-MAX_SKEW_MS..=MAX_SKEW_MS).contains(&diff_ms) {
            debug!("sudoku: server handshake rejected (clock skew {diff_ms}ms)");
            bail!("sudoku: handshake failed");
        }
        if self.replay.check_and_record(&e_pub[..16]) {
            debug!("sudoku: server handshake rejected (replayed client hello)");
            bail!("sudoku: handshake failed");
        }
        let c2s = t.key("c2s");

        let (_f_priv, f_pub, ee, se) = loop {
            let cand = random_bytes::<32>();
            if let (Some(ee), Some(se)) = (x25519_dh(&cand, e_pub), x25519_dh(&cand, &user.pub_key))
            {
                break (cand, x25519_public(&cand), ee, se);
            }
        };
        t.absorb(&f_pub);
        t.mix(&ee);
        let k3 = t.mix(&se);

        let mut ext = extensions(0, max_pad);
        let mut head = (ext.len() as u16).to_be_bytes();
        shake_xor(&k3, "head", &mut head);
        t.absorb(&head);
        shake_xor(&k3, "body", &mut ext);
        let tag2 = t.tag(&k3, &ext);
        t.absorb_two(&ext, &tag2);

        let mut plain_reply = Vec::with_capacity(32 + 2 + ext.len() + TAG_SIZE);
        plain_reply.extend_from_slice(&f_pub);
        plain_reply.extend_from_slice(&head);
        plain_reply.extend_from_slice(&ext);
        plain_reply.extend_from_slice(&tag2);

        let mut reply = Vec::new();
        self.down
            .encoder(layout, self.rate)
            .append(&mut reply, &plain_reply);
        let s2c = t.key("s2c");
        let export = t.key("export");
        Ok(AcceptedSession {
            reply,
            c2s,
            s2c,
            export,
            rest,
            uid: user.uid,
            user_index: user.index,
            layout,
        })
    }
}

struct AsyncAsciiReader<'a> {
    table: &'a AsciiTable,
    decoder: Option<AsciiDecoder<'a>>,
    layout: Option<Layout>,
    raw: Vec<u8>,
    off: usize,
}

impl<'a> AsyncAsciiReader<'a> {
    fn auto(table: &'a AsciiTable) -> Self {
        Self {
            table,
            decoder: None,
            layout: None,
            raw: Vec::new(),
            off: 0,
        }
    }

    fn with_layout(table: &'a AsciiTable, layout: Layout) -> Self {
        Self {
            table,
            decoder: Some(table.decoder(layout)),
            layout: Some(layout),
            raw: Vec::new(),
            off: 0,
        }
    }

    async fn read_full<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        dst: &mut [u8],
    ) -> Result<()> {
        let mut got = 0usize;
        let mut tmp = [0u8; 4096];
        while got < dst.len() {
            if self.off >= self.raw.len() {
                let n = reader.read(&mut tmp).await?;
                if n == 0 {
                    bail!("sudoku: unexpected EOF reading handshake");
                }
                self.raw.clear();
                self.raw.extend_from_slice(&tmp[..n]);
                self.off = 0;
            }
            let dec = self.decoder.get_or_insert_with(|| {
                let l = layout_of(self.raw[self.off]);
                self.layout = Some(l);
                self.table.decoder(l)
            });
            let (n, used) = dec.decode(&mut dst[got..], &self.raw[self.off..])?;
            got += n;
            self.off += used;
        }
        Ok(())
    }

    async fn read_full_probe<R: AsyncRead + Unpin>(
        &mut self,
        probe: &mut ProbeReader<R>,
        dst: &mut [u8],
    ) -> Result<()> {
        let mut got = 0usize;
        let mut tmp = [0u8; 4096];
        while got < dst.len() {
            if self.off >= self.raw.len() {
                let n = probe.read_some(&mut tmp).await?;
                self.raw.clear();
                self.raw.extend_from_slice(&tmp[..n]);
                self.off = 0;
            }
            let dec = self.decoder.get_or_insert_with(|| {
                let l = layout_of(self.raw[self.off]);
                self.layout = Some(l);
                self.table.decoder(l)
            });
            let (n, used) = dec.decode(&mut dst[got..], &self.raw[self.off..])?;
            got += n;
            self.off += used;
        }
        Ok(())
    }

    fn into_rest(self) -> Vec<u8> {
        if self.off >= self.raw.len() {
            Vec::new()
        } else {
            self.raw[self.off..].to_vec()
        }
    }
}
