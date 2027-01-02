//! The application's ClientHello with a cover name, and a block in the ECH payload that says
//! where it goes. Everybody else sees a browser that sends GREASE.
use crate::{
    block,
    hello::*,
    names,
    side::{Key, Part},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use calibox_reality::in_place::InPlace;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};

/// The payload sizes that Chrome picks from.
pub(crate) const CHROME: [usize; 4] = [144, 176, 208, 240];
/// The parts of an ECH extension in front of its payload.
const ECH_HEADER: usize = 42;
/// In front of the application's own ECH payload, which stays.
const SHARED: usize = 32;
/// The application sent no ECH, so all of the payload is free.
const OWN: usize = 64;
/// Version, port, type and user. Only the outer cipher covers them.
const OPEN: usize = 3;
const VERSION: u8 = 0x10;
/// Instead of [`VERSION`]: the end of the application's payload comes over the side channel.
const CUT: u8 = 0x20;
const OTHER_PORT: u8 = 0x08;
const IPV4: u8 = 1;
const IPV6: u8 = 2;
const DOMAIN: u8 = 3;
const IPV4_SNI: u8 = 4;
const IPV6_SNI: u8 = 5;
/// Seconds that the clocks may differ.
const SKEW: u32 = 60;

/// What happens to a ClientHello whose ECH payload would become too large.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum EchOverflow {
    /// It travels inside a REALITY connection that looks like Chrome.
    #[default]
    RealityChrome,
    /// It is spliced with the smallest payload, and the rest takes the side channel. Until that is
    /// open, as `reality-chrome`.
    SideChannel,
    /// It is spliced all the same.
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EchLimit {
    pub(crate) max: usize,
    pub(crate) overflow: EchOverflow,
}

impl Default for EchLimit {
    fn default() -> Self {
        Self {
            max: CHROME[3],
            overflow: EchOverflow::default(),
        }
    }
}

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

/// One account of a server.
pub(crate) struct Member {
    pub(crate) index: usize,
    key: [u8; 32],
}

pub(crate) struct Identity {
    #[cfg(test)]
    pub(crate) cover: String,
    covers: Vec<String>,
    salt: [u8; 32],
    pub(crate) user: [u8; 2],
    key: [u8; 32],
}

fn derive(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The keys of the outer and the inner cipher.
struct Keys {
    outer: [u8; 32],
    shared: Option<[u8; 32]>,
}

impl Keys {
    fn inner(&self, user: &[u8; 32]) -> [u8; 32] {
        match &self.shared {
            Some(shared) => derive(user, &[b"own", shared]),
            None => derive(user, &[b"shared"]),
        }
    }
}

impl Identity {
    pub(crate) fn new(cover: String, secret: String, id: String) -> Result<Self> {
        Self::with_covers(vec![cover], secret, id)
    }

    pub(crate) fn with_covers(covers: Vec<String>, secret: String, id: String) -> Result<Self> {
        ensure!(
            !covers.is_empty() && secret.len() >= 8,
            "invalid dirtls identity"
        );
        let covers = normalize_covers(covers)?;
        let mut uuid = crate::config::user_id(&id)?;
        uuid[6..8].fill(0);
        let salt = Sha256::new()
            .chain_update(b"calibox-dirtls-secret:")
            .chain_update(secret)
            .finalize()
            .into();
        let tag = derive(&salt, &[b"tag", &uuid]);
        Ok(Self {
            #[cfg(test)]
            cover: covers[0].clone(),
            covers,
            salt,
            user: [tag[0], tag[1]],
            key: derive(&salt, &[b"user", &uuid]),
        })
    }

    pub(crate) fn member(&self, index: usize) -> Member {
        Member {
            index,
            key: self.key,
        }
    }

    /// Returns the configured cover matched by an SNI extension body.
    pub(crate) fn matched_cover(&self, ext: &[u8]) -> Option<&str> {
        matched_cover_in(&self.covers, ext)
    }

    pub(crate) fn matches_sni(&self, ext: &[u8]) -> bool {
        self.matched_cover(ext).is_some()
    }

    fn keys(&self, shared: Option<[u8; 32]>) -> Keys {
        let outer = match &shared {
            Some(shared) => derive(&self.salt, &[b"outer own", shared]),
            None => derive(&self.salt, &[b"outer shared"]),
        };
        Keys { outer, shared }
    }

    /// Hides where the ClientHello `raw` goes, or says how it has to travel instead.
    pub(crate) fn mask(
        &self,
        raw: &[u8],
        host: &str,
        port: u16,
        server: &PublicKey,
        limit: EchLimit,
    ) -> Result<Masked> {
        validate(host, port)?;
        let mut hello = Hello::parse(raw)?;
        let sni_ext = hello.find(SNI).map(|i| hello.extensions[i].1.as_slice());
        let mut rest = None;
        let (keys, mut data, ech) = if let Some(i) = hello.find(ECH) {
            let ext = &hello.extensions[i].1;
            if !valid_ech(ext) {
                return Ok(Masked::Reality(None));
            }
            let len = ext.len() - ECH_HEADER;
            let size = len + SHARED;
            let chrome = CHROME.contains(&len) && hello.starts_with_grease();
            // The size only depends on the one that the application chose. Another rule would
            // make some sizes more common than others.
            let mut instead = chrome.then(|| if size > CHROME[3] { CHROME[0] } else { size });
            let mut payload = &ext[ECH_HEADER..];
            if limit.overflow != EchOverflow::Ignore {
                if !chrome {
                    return Ok(Masked::Reality(None));
                }
                if size > limit.max {
                    instead = Some(CHROME[0]);
                    if limit.overflow == EchOverflow::RealityChrome {
                        return Ok(Masked::Reality(instead));
                    }
                    let (start, end) = payload.split_at(CHROME[0] - SHARED);
                    payload = start;
                    rest = Some(end.to_vec());
                }
            }
            let size = payload.len() + SHARED;
            let mut data = vec![0; SHARED];
            if self.describe(host, port, sni_ext, &mut data).is_none() {
                return Ok(Masked::Reality(instead));
            }
            if rest.is_some() {
                data[0] ^= VERSION ^ CUT;
            }
            let mut ech = ext[..ECH_HEADER - 2].to_vec();
            ech.extend((size as u16).to_be_bytes());
            ech.resize(ECH_HEADER + SHARED, 0);
            ech.extend_from_slice(payload);
            (self.keys(None), data, ech)
        } else {
            let mut data = vec![0; OWN];
            if self.describe(host, port, sni_ext, &mut data).is_none() {
                return Ok(Masked::Reality(None));
            }
            let sizes: Vec<_> = CHROME.into_iter().filter(|&n| n <= limit.max).collect();
            let size = *sizes.choose(&mut OsRng).unwrap_or(&CHROME[0]);
            let ephemeral = StaticSecret::random_from_rng(OsRng);
            let shared = ephemeral.diffie_hellman(server);
            ensure!(shared.was_contributory(), "invalid key exchange");
            let mut ech = vec![0, 0, 1, 0, 1, rand::random()];
            append(&mut ech, PublicKey::from(&ephemeral).as_bytes());
            ech.extend((size as u16).to_be_bytes());
            ech.resize(ECH_HEADER + size, 0);
            OsRng.fill_bytes(&mut ech[ECH_HEADER + OWN..]);
            (self.keys(Some(shared.to_bytes())), data, ech)
        };
        hello.replace(SNI, sni(&self.covers[0]));
        hello.replace(ECH, ech);
        let (mut record, index) = hello.encode()?;
        let hash = bind(server, &record);
        let inner = keys.inner(&self.key);
        let (open, hidden) = data.split_at_mut(OPEN);
        block::encrypt(&inner, &[&hash[..], open].concat(), hidden);
        block::encrypt(&keys.outer, &hash, &mut data);
        record[index + ECH_HEADER..][..data.len()].copy_from_slice(&data);
        let upgrade = InPlace::new(&inner, &self.salt, &record)?;
        let rest = rest.map(|rest| Part {
            key: key_of(&data),
            rest,
        });
        Ok(Masked::Splice(Box::new(Sealed {
            record,
            upgrade,
            rest,
        })))
    }

    /// Writes the target into `out`. `None` if it does not fit.
    fn describe(&self, host: &str, port: u16, ext: Option<&[u8]>, out: &mut [u8]) -> Option<()> {
        let name = match ext {
            Some(ext) => Some(sni_host(ext).filter(|name| sni(name) == ext)?),
            None => None,
        };
        let (kind, address, name) = match (host.parse(), name) {
            (Ok(IpAddr::V4(ip)), None) => (IPV4, ip.octets().to_vec(), None),
            (Ok(IpAddr::V6(ip)), None) => (IPV6, ip.octets().to_vec(), None),
            (Ok(IpAddr::V4(ip)), name) => (IPV4_SNI, ip.octets().to_vec(), name),
            (Ok(IpAddr::V6(ip)), name) => (IPV6_SNI, ip.octets().to_vec(), name),
            (Err(_), Some(name)) if name == host => (DOMAIN, vec![], Some(name)),
            _ => return None,
        };
        out[0] = VERSION | kind;
        out[1..OPEN].copy_from_slice(&self.user);
        let mut fixed = clock().ok()?.to_be_bytes().to_vec();
        if port != 443 {
            out[0] |= OTHER_PORT;
            fixed.extend(port.to_be_bytes());
        }
        fixed.extend(address);
        let (start, rest) = out[OPEN..].split_at_mut_checked(fixed.len())?;
        start.copy_from_slice(&fixed);
        match name {
            Some(name) => names::encode(name, rest),
            None => Some(()),
        }
    }

    pub(crate) fn open(
        &self,
        raw: &[u8],
        private: &StaticSecret,
        members: &HashMap<[u8; 2], Member>,
    ) -> Result<Opened> {
        let hello = Hello::parse(raw)?;
        let i = hello.find(ECH).context("no ECH")?;
        let j = hello.find(SNI).context("no SNI")?;
        ensure!(self.matches_sni(&hello.extensions[j].1), "SNI mismatch");
        let ext = &hello.extensions[i].1;
        ensure!(valid_ech(ext), "bad ECH header");
        let server = PublicKey::from(private);
        if let Ok(opened) = self.open_as(&hello, i, self.keys(None), &server, members) {
            return Ok(opened);
        }
        let ephemeral: [u8; 32] = ext[8..40].try_into()?;
        let shared = private.diffie_hellman(&PublicKey::from(ephemeral));
        ensure!(shared.was_contributory(), "invalid key exchange");
        let keys = self.keys(Some(shared.to_bytes()));
        self.open_as(&hello, i, keys, &server, members)
    }

    fn open_as(
        &self,
        hello: &Hello,
        i: usize,
        keys: Keys,
        server: &PublicKey,
        members: &HashMap<[u8; 2], Member>,
    ) -> Result<Opened> {
        let own = keys.shared.is_some();
        let len = if own { OWN } else { SHARED };
        let mut hello = hello.clone();
        let payload = hello.extensions[i].1.get_mut(ECH_HEADER..ECH_HEADER + len);
        let payload = payload.context("short ECH payload")?;
        let mut data = payload.to_vec();
        payload.fill(0);
        let nonce = data[..32].try_into()?;
        let key = key_of(&data);
        let (mut record, index) = hello.encode()?;
        let hash = bind(server, &record);
        record[index + ECH_HEADER..][..len].copy_from_slice(&data);

        block::decrypt(&keys.outer, &hash, &mut data);
        let (open, hidden) = data.split_at_mut(OPEN);
        let cut = open[0] & 0xf0 == CUT;
        ensure!(
            open[0] & 0xf0 == VERSION || cut && !own,
            "not a dirtls block"
        );
        let member = members.get(&open[1..]).context("unknown identity")?;
        let inner = keys.inner(&member.key);
        block::decrypt(&inner, &[&hash[..], open].concat(), hidden);
        let mut input = &*hidden;
        let time = u32::from_be_bytes(take(&mut input, 4)?.try_into()?);
        ensure!(clock()?.abs_diff(time) <= SKEW, "expired identity");
        let port = if open[0] & OTHER_PORT != 0 {
            number(&mut input)?
        } else {
            443
        };
        let kind = open[0] & 7;
        let address = match kind {
            IPV4 | IPV4_SNI => {
                let ip = <[u8; 4]>::try_from(take(&mut input, 4)?)?;
                Some(Ipv4Addr::from(ip).to_string())
            }
            IPV6 | IPV6_SNI => {
                let ip = <[u8; 16]>::try_from(take(&mut input, 16)?)?;
                Some(Ipv6Addr::from(ip).to_string())
            }
            DOMAIN => None,
            _ => anyhow::bail!("unknown target type"),
        };
        let name = if matches!(kind, IPV4 | IPV6) {
            ensure!(input.iter().all(|&b| b == 0), "invalid padding");
            None
        } else {
            Some(names::decode(input).context("invalid name")?)
        };
        let host = address.or_else(|| name.clone()).context("no target")?;
        validate(&host, port)?;

        if own {
            hello.extensions.remove(i);
        } else {
            let ext = &mut hello.extensions[i].1;
            ext.drain(ECH_HEADER..ECH_HEADER + SHARED);
            let len = (ext.len() - ECH_HEADER) as u16;
            ext[ECH_HEADER - 2..ECH_HEADER].copy_from_slice(&len.to_be_bytes());
        }
        let j = hello.find(SNI).context("no SNI")?;
        match name {
            Some(name) => hello.extensions[j].1 = sni(&name),
            None => drop(hello.extensions.remove(j)),
        }
        Ok(Opened {
            upgrade: InPlace::new(&inner, &self.salt, &record)?,
            user: member.index,
            original: hello.encode()?.0,
            host,
            port,
            nonce,
            cut: cut.then_some(key),
        })
    }
}

fn key_of(block: &[u8]) -> Key {
    *block.first_chunk().expect("a block has 32 bytes")
}

/// Ties a block to the server and to the rest of the ClientHello.
fn bind(server: &PublicKey, record: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"calibox-dirtls-block:")
        .chain_update(server.as_bytes())
        .chain_update(record)
        .finalize()
        .into()
}

pub(crate) enum Masked {
    Splice(Box<Sealed>),
    /// REALITY has to carry it, with an ECH payload of this size if there is one.
    Reality(Option<usize>),
}

/// A masked ClientHello and what the client needs to answer an upgrade.
pub(crate) struct Sealed {
    pub(crate) record: Vec<u8>,
    pub(crate) upgrade: InPlace,
    /// Has to reach the server over the side channel.
    pub(crate) rest: Option<Part>,
}

pub(crate) struct Opened {
    pub(crate) upgrade: InPlace,
    pub(crate) user: usize,
    pub(crate) original: Vec<u8>,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// A second ClientHello with the same value is a replay.
    pub(crate) nonce: [u8; 32],
    /// The end of the ECH payload in `original` is missing. It has this name on the side channel.
    pub(crate) cut: Option<Key>,
}

impl Opened {
    /// Puts the missing end of the ECH payload back.
    pub(crate) fn complete(&mut self, rest: &[u8]) -> Result<()> {
        let mut hello = Hello::parse(&self.original)?;
        let i = hello.find(ECH).context("no ECH")?;
        let ext = &mut hello.extensions[i].1;
        ext.extend_from_slice(rest);
        let len = (ext.len() - ECH_HEADER) as u16;
        ext[ECH_HEADER - 2..ECH_HEADER].copy_from_slice(&len.to_be_bytes());
        self.original = hello.encode()?.0;
        self.cut = None;
        Ok(())
    }
}

/// An outer hello with HKDF-SHA256, any of the three AEADs and an X25519 key.
fn valid_ech(ext: &[u8]) -> bool {
    ext.len() >= ECH_HEADER
        && ext[..4] == [0, 0, 1, 0]
        && matches!(ext[4], 1..=3)
        && ext[6..8] == [0, 32]
        && u16::from_be_bytes([ext[40], ext[41]]) as usize == ext.len() - ECH_HEADER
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
