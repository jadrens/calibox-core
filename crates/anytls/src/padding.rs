use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use md5::{Digest, Md5};
use parking_lot::RwLock;
use rand::Rng;

/// Exact default padding scheme from `sagernet/sing-anytls`.
pub const DEFAULT_PADDING_SCHEME: &str = "\
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// Sentinel emitted by [`PaddingFactory::generate_record_payload_sizes`] for `c`.
pub const CHECK_MARK: i32 = -1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PaddingEntry {
    CheckMark,
    Range { min: u32, max: u32 },
}

/// Parsed AnyTLS padding scheme matching `sing-anytls/padding`.
#[derive(Clone, Debug)]
pub struct PaddingFactory {
    raw_scheme: Vec<u8>,
    md5_hex: String,
    stop: u32,
    rules: BTreeMap<u32, Vec<PaddingEntry>>,
}

impl PaddingFactory {
    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes()).expect("default padding scheme is valid")
    }

    pub fn from_lines(lines: &[String]) -> Result<Self> {
        if lines.is_empty() {
            return Ok(Self::default_scheme());
        }
        Self::parse(lines.join("\n").as_bytes())
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(raw)
            .map_err(|e| anyhow::anyhow!("anytls padding scheme must be valid utf-8: {e}"))?;
        let mut stop: Option<u32> = None;
        let mut rules: BTreeMap<u32, Vec<PaddingEntry>> = BTreeMap::new();

        for (line_idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                bail!("anytls padding scheme line {}: missing '='", line_idx + 1);
            };
            let key = k.trim();
            let val = v.trim();
            if key == "stop" {
                stop = Some(val.parse::<u32>().map_err(|e| {
                    anyhow::anyhow!(
                        "anytls padding scheme line {}: invalid stop: {e}",
                        line_idx + 1
                    )
                })?);
                continue;
            }
            let pkt = key.parse::<u32>().map_err(|e| {
                anyhow::anyhow!(
                    "anytls padding scheme line {}: invalid packet index '{key}': {e}",
                    line_idx + 1
                )
            })?;
            let mut entries = Vec::new();
            for part in val.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                if token == "c" {
                    entries.push(PaddingEntry::CheckMark);
                    continue;
                }
                let (min, max) = if let Some((a, b)) = token.split_once('-') {
                    let a = a.trim().parse::<u32>().map_err(|e| {
                        anyhow::anyhow!(
                            "anytls padding scheme line {}: invalid range start '{a}': {e}",
                            line_idx + 1
                        )
                    })?;
                    let b = b.trim().parse::<u32>().map_err(|e| {
                        anyhow::anyhow!(
                            "anytls padding scheme line {}: invalid range end '{b}': {e}",
                            line_idx + 1
                        )
                    })?;
                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                    if lo == 0 || hi == 0 {
                        continue;
                    }
                    (lo, hi)
                } else {
                    let n = token.parse::<u32>().map_err(|e| {
                        anyhow::anyhow!(
                            "anytls padding scheme line {}: invalid size '{token}': {e}",
                            line_idx + 1
                        )
                    })?;
                    if n == 0 {
                        continue;
                    }
                    (n, n)
                };
                entries.push(PaddingEntry::Range { min, max });
            }
            if !entries.is_empty() {
                rules.insert(pkt, entries);
            }
        }

        let Some(stop) = stop else {
            bail!("anytls padding scheme missing 'stop='");
        };

        let raw_scheme = raw.to_vec();
        let md5_hex = md5_lower_hex(&raw_scheme);
        Ok(Self {
            raw_scheme,
            md5_hex,
            stop,
            rules,
        })
    }

    pub fn raw_scheme(&self) -> &[u8] {
        &self.raw_scheme
    }

    pub fn md5_hex(&self) -> &str {
        &self.md5_hex
    }

    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// Generate target record payload sizes for packet index `pkt`.
    /// Note: in `sing-anytls`, `rand.Int(rand.Reader, big.NewInt(max - min))` generates `[min, max)`
    /// when `max > min` (and `min` when `min == max`). Using `min..max` matches `sing-anytls` exactly.
    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<i32> {
        let Some(entries) = self.rules.get(&pkt) else {
            return Vec::new();
        };
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            match *entry {
                PaddingEntry::CheckMark => out.push(CHECK_MARK),
                PaddingEntry::Range { min, max } => {
                    let size = if min >= max {
                        min
                    } else {
                        rng.gen_range(min..max)
                    };
                    out.push(size.min(i32::MAX as u32) as i32);
                }
            }
        }
        out
    }

    /// Generate the initial handshake `padding0` byte length from rule `0` (`pad[0]`).
    pub fn generate_padding0_len(&self) -> usize {
        self.generate_record_payload_sizes(0)
            .into_iter()
            .find(|&v| v > 0)
            .map_or(0, |v| v as usize)
    }
}

/// Thread-safe hot-swappable padding scheme handle shared across client sessions.
#[derive(Clone)]
pub struct SharedPadding {
    inner: Arc<RwLock<Arc<PaddingFactory>>>,
}

impl SharedPadding {
    pub fn new(factory: PaddingFactory) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(factory))),
        }
    }

    pub fn current(&self) -> Arc<PaddingFactory> {
        Arc::clone(&self.inner.read())
    }

    pub fn update_raw(&self, raw: &[u8]) -> Result<Arc<PaddingFactory>> {
        let factory = Arc::new(PaddingFactory::parse(raw)?);
        *self.inner.write() = Arc::clone(&factory);
        Ok(factory)
    }
}

impl Default for SharedPadding {
    fn default() -> Self {
        Self::new(PaddingFactory::default_scheme())
    }
}

pub fn md5_lower_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    let mut out = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
