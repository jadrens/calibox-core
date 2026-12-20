// dirtls compatibility with jadrens/Xray-core transport/internet/reality/ech_splice.go (MPL-2.0).
use crate::{hello::*, tokens::TOKENS};
use aes::cipher::{KeyIvInit, StreamCipher};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use calibox_reality::in_place::InPlace;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};

const HEADER: [u8; 5] = [0, 0, 1, 0, 1];
const BUCKETS: [usize; 4] = [144, 176, 208, 240];
/// The client can finish a REALITY TLS 1.3 handshake on this connection.
const IN_PLACE: u8 = 1;
const MATCH_SNI: u8 = 2;
const ORIGINAL_ECH: u8 = 4;
const HTTPS: u8 = 8;
const TOKENS_USED: u8 = 16;
const COMPACT: u8 = 32;

pub(crate) fn normalize_cover(raw: &str) -> Result<String> {
    validate(raw, 443)?;
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !name.is_empty() && name.parse::<IpAddr>().is_err(),
        "invalid cover server name"
    );
    Ok(name)
}

pub(crate) fn normalize_covers(covers: Vec<String>) -> Result<Vec<String>> {
    ensure!(!covers.is_empty(), "expected nonempty server names");
    let mut normalized = Vec::with_capacity(covers.len());
    for raw in covers {
        let name = normalize_cover(&raw)?;
        if !normalized.contains(&name) {
            normalized.push(name);
        }
    }
    Ok(normalized)
}

pub(crate) fn matched_cover_in<'a>(covers: &'a [String], ext: &[u8]) -> Option<&'a str> {
    let host = sni_host(ext)?.trim_end_matches('.');
    covers
        .iter()
        .find(|cover| cover.eq_ignore_ascii_case(host))
        .map(String::as_str)
}

pub struct Identity {
    pub cover: String,
    covers: Vec<String>,
    salt: [u8; 32],
    pub(crate) user: [u8; 2],
}
impl Identity {
    pub fn new(cover: String, secret: String, id: String) -> Result<Self> {
        Self::with_covers(vec![cover], secret, id)
    }
    pub fn with_covers(covers: Vec<String>, secret: String, id: String) -> Result<Self> {
        ensure!(
            !covers.is_empty() && secret.len() >= 8,
            "invalid dirtls identity"
        );
        let normalized = normalize_covers(covers)?;
        let mut uuid = crate::config::user_id(&id)?;
        uuid[6..8].fill(0);
        let hash = Sha256::new()
            .chain_update(b"xray-ech-uid-v4:")
            .chain_update(uuid)
            .finalize();
        let salt = Sha256::new()
            .chain_update(b"xray-reality-ech-splice-v4:")
            .chain_update(secret)
            .finalize()
            .into();
        Ok(Self {
            cover: normalized[0].clone(),
            covers: normalized,
            salt,
            user: [hash[0], hash[1]],
        })
    }
    /// Returns the configured cover matched by an SNI extension body.
    pub fn matched_cover(&self, ext: &[u8]) -> Option<&str> {
        matched_cover_in(&self.covers, ext)
    }
    pub fn matches_sni(&self, ext: &[u8]) -> bool {
        self.matched_cover(ext).is_some()
    }
    fn keys(
        &self,
        sk: &StaticSecret,
        other: &PublicKey,
        header: &[u8],
        server: &PublicKey,
    ) -> Result<(Keys, [u8; 32])> {
        let shared = sk.diffie_hellman(other);
        ensure!(shared.was_contributory(), "invalid key exchange");
        let mut material = [0; 64];
        let info = [
            b"xray-reality-ech-splice-v4-etm".as_slice(),
            &header[8..40],
            server.as_bytes(),
            &header[5..6],
        ]
        .concat();
        hkdf::Hkdf::<Sha256>::new(Some(&self.salt), shared.as_bytes())
            .expand(&info, &mut material)
            .map_err(|_| anyhow::anyhow!("key derivation failed"))?;
        let keys = Keys {
            cipher: ctr::Ctr128BE::<aes::Aes128>::new_from_slices(
                &material[..16],
                &material[16..32],
            )
            .unwrap(),
            mac: Hmac::<Sha256>::new_from_slice(&material[32..]).unwrap(),
        };
        Ok((keys, shared.to_bytes()))
    }
    #[cfg(test)]
    pub fn seal(&self, raw: &[u8], host: &str, port: u16, server: &PublicKey) -> Result<Vec<u8>> {
        Ok(self.mask(raw, host, port, server)?.record)
    }
    /// Masks a ClientHello and announces the in-place upgrade capability.
    pub fn mask(&self, raw: &[u8], host: &str, port: u16, server: &PublicKey) -> Result<Sealed> {
        validate(host, port)?;
        let mut hello = Hello::parse(raw)?;
        let mut data = vec![0x40 | IN_PLACE];
        data.extend(&clock()?.to_be_bytes()[1..]);
        data.extend(self.user);
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                data.push(1);
                data.extend(ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                data.push(3);
                data.extend(ip.octets());
            }
            Err(_) => {
                let tokenized = tokenize(host);
                if tokenized.len() < host.len() {
                    data[0] |= TOKENS_USED;
                }
                data.extend([2, tokenized.len() as u8]);
                data.extend(tokenized);
            }
        }
        if port == 443 {
            data[0] |= HTTPS;
        } else {
            data.extend(port.to_be_bytes());
        }
        if let Some(i) = hello.find(SNI) {
            data.push(i as u8);
            let orig = &hello.extensions[i].1;
            if host.parse::<IpAddr>().is_err() && *orig == sni(host) {
                data[0] |= MATCH_SNI;
            } else {
                append(&mut data, orig);
            }
        } else {
            data.push(255);
        }
        if let Some(i) = hello.find(ECH) {
            data[0] |= ORIGINAL_ECH;
            let orig = &hello.extensions[i].1;
            if let Some(code) = compact(orig) {
                data[0] |= COMPACT;
                data.extend([code, orig[5]]);
                data.extend(&orig[8..40]);
                data.extend(&orig[42..]);
            } else {
                append(&mut data, orig);
            }
        }
        let required = data.len() + 9;
        let size = if required <= 144 {
            BUCKETS[rand::random::<usize>() % 4]
        } else {
            (required - 16).next_multiple_of(32) + 16
        };
        let pad = size - required;
        data.resize(size - 9, 0);
        data.push(pad as u8);
        let ephemeral = StaticSecret::random_from_rng(OsRng);
        let mut header = HEADER.to_vec();
        header.push(rand::random());
        append(&mut header, PublicKey::from(&ephemeral).as_bytes());
        header.extend((size as u16).to_be_bytes());
        let (mut keys, shared) = self.keys(&ephemeral, server, &header, server)?;
        header.resize(42 + size, 0);
        hello.replace(SNI, sni(&self.cover));
        hello.replace(ECH, header);
        let (mut record, index) = hello.encode()?;
        keys.cipher.apply_keystream(&mut data);
        keys.mac.update(&record);
        keys.mac.update(&data);
        data.extend(&keys.mac.finalize().into_bytes()[..8]);
        record[index + 42..index + 42 + size].copy_from_slice(&data);
        let upgrade = InPlace::new(&shared, &self.salt, &record)?;
        Ok(Sealed {
            record,
            upgrade,
            ephemeral: ephemeral.to_bytes(),
        })
    }
    pub fn open(
        &self,
        raw: &[u8],
        private: &StaticSecret,
        users: &std::collections::HashMap<[u8; 2], usize>,
    ) -> Result<Opened> {
        let mut hello = Hello::parse(raw)?;
        let i = hello.find(ECH).context("no ECH")?;
        let j = hello.find(SNI).context("no SNI")?;
        ensure!(self.matches_sni(&hello.extensions[j].1), "SNI mismatch");
        let ext = &hello.extensions[i].1;
        ensure!(valid_header(ext) && ext.len() >= 42 + 144, "bad ECH header");
        let ephemeral: [u8; 32] = ext[8..40].try_into()?;
        let (mut keys, shared) = self.keys(
            private,
            &PublicKey::from(ephemeral),
            ext,
            &PublicKey::from(private),
        )?;
        let (mut aad, index) = hello.encode()?;
        aad[index + 42..index + ext.len()].fill(0);
        let (ciphertext, tag) = ext[42..].split_at(ext.len() - 50);
        keys.mac.update(&aad);
        keys.mac.update(ciphertext);
        keys.mac
            .verify_truncated_left(tag)
            .map_err(|_| anyhow::anyhow!("dirtls authentication failed"))?;
        let mut plaintext = ciphertext.to_vec();
        keys.cipher.apply_keystream(&mut plaintext);
        let mut input = plaintext.as_slice();
        let flags = byte(&mut input)?;
        ensure!(flags & 0xc0 == 0x40, "unsupported dirtls version");
        let timestamp =
            u32::from_be_bytes([0, byte(&mut input)?, byte(&mut input)?, byte(&mut input)?]);
        let diff = (clock()?.wrapping_sub(timestamp) << 8) as i32 >> 8;
        ensure!(diff.unsigned_abs() <= 60, "expired identity");
        let user = *users
            .get(take(&mut input, 2)?)
            .context("unknown identity")?;
        let kind = byte(&mut input)?;
        ensure!(
            kind == 2 || flags & (TOKENS_USED | MATCH_SNI) == 0,
            "invalid domain flags"
        );
        let host = match kind {
            1 => Ipv4Addr::from(<[u8; 4]>::try_from(take(&mut input, 4)?)?).to_string(),
            3 => Ipv6Addr::from(<[u8; 16]>::try_from(take(&mut input, 16)?)?).to_string(),
            2 => {
                let len = byte(&mut input)?;
                let encoded = take(&mut input, len.into())?;
                let mut value = String::new();
                for &c in encoded {
                    if c < 128 {
                        value.push(c as char)
                    } else {
                        ensure!(flags & TOKENS_USED != 0, "invalid byte");
                        value.push_str(
                            TOKENS
                                .get((c - 128) as usize)
                                .context("invalid domain token")?,
                        );
                    }
                }
                value
            }
            _ => anyhow::bail!("invalid address type"),
        };
        let port = if flags & HTTPS != 0 {
            443
        } else {
            number(&mut input)?
        };
        validate(&host, port)?;
        let pos = byte(&mut input)?;
        let original = if pos == 255 {
            ensure!(flags & MATCH_SNI == 0, "invalid SNI");
            None
        } else if flags & MATCH_SNI != 0 {
            Some(sni(&host))
        } else {
            Some(block(&mut input)?.to_vec())
        };
        if flags & ORIGINAL_ECH == 0 {
            hello.extensions.remove(i);
        } else if flags & COMPACT != 0 {
            let len = *BUCKETS
                .get(byte(&mut input)? as usize)
                .context("unknown ECH size")?;
            let mut restored = HEADER.to_vec();
            restored.push(byte(&mut input)?);
            append(&mut restored, take(&mut input, 32)?);
            append(&mut restored, take(&mut input, len)?);
            hello.extensions[i].1 = restored;
        } else {
            hello.extensions[i].1 = block(&mut input)?.to_vec();
        }
        let (last, rest) = input.split_last().context("no padding")?;
        ensure!(
            *last as usize == rest.len() && rest.iter().all(|&c| c == 0),
            "invalid padding"
        );
        let index = hello.find(SNI).context("missing SNI")?;
        if let Some(value) = original {
            ensure!(index == pos as usize, "wrong SNI index");
            hello.extensions[index].1 = value;
        } else {
            hello.extensions.remove(index);
        }
        let upgrade = (flags & IN_PLACE != 0)
            .then(|| InPlace::new(&shared, &self.salt, raw))
            .transpose()?;
        Ok(Opened {
            upgrade,
            user,
            original: hello.encode()?.0,
            host,
            port,
            ephemeral,
        })
    }
}
struct Keys {
    cipher: ctr::Ctr128BE<aes::Aes128>,
    mac: Hmac<Sha256>,
}
/// A masked ClientHello and what the client needs to answer an upgrade.
pub struct Sealed {
    pub record: Vec<u8>,
    pub upgrade: InPlace,
    pub ephemeral: [u8; 32],
}
pub struct Opened {
    /// Set when the client accepts an in-place REALITY upgrade.
    pub upgrade: Option<InPlace>,
    pub user: usize,
    pub original: Vec<u8>,
    pub host: String,
    pub port: u16,
    pub ephemeral: [u8; 32],
}
fn valid_header(ext: &[u8]) -> bool {
    ext.len() >= 42
        && ext[..5] == HEADER
        && ext[6..8] == [0, 32]
        && u16::from_be_bytes([ext[40], ext[41]]) as usize == ext.len() - 42
}
fn sni_host(mut ext: &[u8]) -> Option<&str> {
    let mut list = block(&mut ext).ok()?;
    if !ext.is_empty() || list.is_empty() {
        return None;
    }
    let mut host = None;
    while !list.is_empty() {
        let kind = byte(&mut list).ok()?;
        let data = block(&mut list).ok()?;
        if kind == 0 {
            if host.is_some() || data.is_empty() {
                return None;
            }
            host = Some(std::str::from_utf8(data).ok()?);
        }
    }
    host
}
fn compact(ext: &[u8]) -> Option<u8> {
    if !valid_header(ext) {
        return None;
    }
    BUCKETS
        .iter()
        .position(|v| *v == ext.len() - 42)
        .map(|i| i as u8)
}
fn clock() -> Result<u32> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32)
}
pub fn key(input: &str) -> Result<[u8; 32]> {
    URL_SAFE_NO_PAD
        .decode(input)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid key length"))
}
pub(crate) fn validate(host: &str, port: u16) -> Result<()> {
    ensure!(
        port > 0
            && (1..=255).contains(&host.len())
            && host.is_ascii()
            && !host.contains(['\r', '\n', '\t', ' ', '/', '\\', '[', ']', '%', '\0']),
        "invalid dirtls target"
    );
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !matches!(name.as_str(), "v1.mux.cool" | "v1.rvs.cool"),
        "reserved target"
    );
    if let Ok(ip) = name.parse::<IpAddr>() {
        ensure!(
            !ip.is_multicast() && !ip.is_unspecified() && ip == ip.to_canonical(),
            "invalid IP"
        );
        match ip {
            IpAddr::V4(v) => ensure!(
                u32::from(v) >> 17 != u32::from(Ipv4Addr::new(198, 18, 0, 0)) >> 17,
                "unexpected fake IP"
            ),
            IpAddr::V6(v) => ensure!(
                !v.is_unique_local() && v.segments()[..3] != [0x2001, 2, 0],
                "unexpected fake IP"
            ),
        }
    }
    Ok(())
}
fn tokenize(mut name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    while !name.is_empty() {
        let best = TOKENS
            .iter()
            .enumerate()
            .filter(|(_, s)| s.len() > 1 && name.starts_with(**s))
            .max_by_key(|(_, s)| s.len());
        if let Some((i, s)) = best {
            encoded.push(128 + i as u8);
            name = &name[s.len()..];
        } else {
            encoded.push(name.as_bytes()[0]);
            name = &name[1..];
        }
    }
    encoded
}
