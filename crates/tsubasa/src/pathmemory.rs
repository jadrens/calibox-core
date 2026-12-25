// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Per-client path memory for Careful Resume (RFC 9959).
//!
//! Translates `AFK-in-RL/tsubasa`'s `relay/pathmemory.go`. Each measurement is
//! stored under three prefix widths (IPv4 `/32`, `/24`, `/16`; IPv6 `/128`,
//! `/48`, `/32`). Recall picks the narrowest non-expired match and scales the
//! remembered bandwidth down by `1 / (1 << level)`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::cc::Resume;
use crate::stream::Stats;

/// Maximum age before a remembered path measurement stops being trusted.
pub const PATH_MEMORY_LIFE: Duration = Duration::from_secs(3600);

/// Maximum number of stored `(user_idx, prefix)` entries across all widths.
pub const PATH_MEMORY_MAX: usize = 4096 * 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Prefix {
    V4 { addr: u32, bits: u8 },
    V6 { addr: u128, bits: u8 },
}

impl Prefix {
    fn from_v4(addr: u32, bits: u8) -> Self {
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        Self::V4 {
            addr: addr & mask,
            bits,
        }
    }

    fn from_v6(addr: u128, bits: u8) -> Self {
        let mask = if bits == 0 {
            0
        } else {
            u128::MAX << (128 - bits)
        };
        Self::V6 {
            addr: addr & mask,
            bits,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PathKey {
    user_idx: usize,
    prefix: Prefix,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    resume: Resume,
    at: Instant,
}

fn path_keys(user_idx: usize, addr: IpAddr) -> [PathKey; 3] {
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            let raw = u32::from(v4);
            [
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v4(raw, 32),
                },
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v4(raw, 24),
                },
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v4(raw, 16),
                },
            ]
        }
        IpAddr::V6(v6) => {
            let raw = u128::from(v6);
            [
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v6(raw, 128),
                },
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v6(raw, 48),
                },
                PathKey {
                    user_idx,
                    prefix: Prefix::from_v6(raw, 32),
                },
            ]
        }
    }
}

/// Thread-safe multi-width path measurement cache for Careful Resume.
pub struct PathMemory {
    entries: Mutex<HashMap<PathKey, Entry>>,
}

impl Default for PathMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl PathMemory {
    /// Creates an empty path memory cache.
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the narrowest remembered [`Resume`] for `(user_idx, addr)` at
    /// `now` along with its match level (`0` exact, `1` `/24` or `/48`, `2`
    /// `/16` or `/32`). Bandwidth is scaled by `1.0 / (1 << level)`.
    pub fn recall(&self, user_idx: usize, addr: IpAddr, now: Instant) -> Option<(Resume, usize)> {
        let keys = path_keys(user_idx, addr);
        let entries = self.entries.lock();
        for (level, key) in keys.iter().enumerate() {
            let Some(entry) = entries.get(key) else {
                continue;
            };
            if now.saturating_duration_since(entry.at) > PATH_MEMORY_LIFE {
                continue;
            }
            let mut resume = entry.resume;
            resume.bandwidth /= (1u32 << level) as f64;
            return Some((resume, level));
        }
        None
    }

    /// Stores path measurements from `stats` when startup has filled the pipe
    /// and bandwidth and min RTT are positive.
    pub fn remember(&self, user_idx: usize, addr: IpAddr, stats: &Stats, now: Instant) {
        if !stats.filled || stats.bw <= 0.0 || stats.min_rtt.is_zero() {
            return;
        }
        let resume = Resume {
            bandwidth: stats.bw,
            min_rtt: stats.min_rtt,
            loss: stats.loss.max(0.0),
            seen: stats.packet_loss,
        };
        self.remember_resume(user_idx, addr, resume, now);
    }

    /// Stores `resume` under all three prefix widths for `(user_idx, addr)`.
    pub fn remember_resume(&self, user_idx: usize, addr: IpAddr, resume: Resume, now: Instant) {
        let keys = path_keys(user_idx, addr);
        let mut entries = self.entries.lock();
        for key in keys {
            if !entries.contains_key(&key) && entries.len() >= PATH_MEMORY_MAX {
                let evict = entries
                    .iter()
                    .find(|(_, v)| now.saturating_duration_since(v.at) > PATH_MEMORY_LIFE)
                    .map(|(k, _)| *k)
                    .or_else(|| entries.keys().next().copied());
                if let Some(old) = evict {
                    entries.remove(&old);
                }
            }
            entries.insert(key, Entry { resume, at: now });
        }
    }

    /// Forgets the entry stored at prefix width `level` for `(user_idx, addr)`.
    pub fn forget(&self, user_idx: usize, addr: IpAddr, level: usize) {
        if level >= 3 {
            return;
        }
        let keys = path_keys(user_idx, addr);
        self.entries.lock().remove(&keys[level]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_stats(bw: f64, rtt_ms: u64) -> Stats {
        Stats {
            filled: true,
            bw,
            min_rtt: Duration::from_millis(rtt_ms),
            loss: 0.02,
            packet_loss: 0.03,
            ..Stats::default()
        }
    }

    #[test]
    fn ipv4_exact_slash24_slash16_scaling() {
        let mem = PathMemory::new();
        let now = Instant::now();
        let origin = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let same_24 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
        let same_16 = IpAddr::V4(Ipv4Addr::new(198, 51, 200, 5));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

        // Unfilled stats are ignored.
        let mut unfilled = sample_stats(10_000.0, 20);
        unfilled.filled = false;
        mem.remember(0, origin, &unfilled, now);
        assert!(mem.recall(0, origin, now).is_none());

        mem.remember(0, origin, &sample_stats(8_000_000.0, 40), now);

        let (r0, lvl0) = mem.recall(0, origin, now).unwrap();
        assert_eq!(lvl0, 0);
        assert!((r0.bandwidth - 8_000_000.0).abs() < 1e-6);

        let (r1, lvl1) = mem.recall(0, same_24, now).unwrap();
        assert_eq!(lvl1, 1);
        assert!((r1.bandwidth - 4_000_000.0).abs() < 1e-6);

        let (r2, lvl2) = mem.recall(0, same_16, now).unwrap();
        assert_eq!(lvl2, 2);
        assert!((r2.bandwidth - 2_000_000.0).abs() < 1e-6);

        assert!(mem.recall(0, other, now).is_none());
        assert!(mem.recall(1, origin, now).is_none());

        // IPv4-mapped IPv6 address matches IPv4 entries.
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 10).to_ipv6_mapped());
        let (_, lvl_m) = mem.recall(0, mapped, now).unwrap();
        assert_eq!(lvl_m, 0);
    }

    #[test]
    fn ipv6_slash48_and_slash32_scaling() {
        let mem = PathMemory::new();
        let now = Instant::now();
        let origin = IpAddr::V6("2001:db8:abcd:1::1".parse::<Ipv6Addr>().unwrap());
        let same_48 = IpAddr::V6("2001:db8:abcd:ffff::9".parse::<Ipv6Addr>().unwrap());
        let same_32 = IpAddr::V6("2001:db8:1234::5".parse::<Ipv6Addr>().unwrap());
        let other = IpAddr::V6("2001:db9::1".parse::<Ipv6Addr>().unwrap());

        mem.remember_resume(
            2,
            origin,
            Resume {
                bandwidth: 4_000_000.0,
                min_rtt: Duration::from_millis(50),
                loss: 0.0,
                seen: 0.0,
            },
            now,
        );

        let (r1, lvl1) = mem.recall(2, same_48, now).unwrap();
        assert_eq!(lvl1, 1);
        assert!((r1.bandwidth - 2_000_000.0).abs() < 1e-6);

        let (r2, lvl2) = mem.recall(2, same_32, now).unwrap();
        assert_eq!(lvl2, 2);
        assert!((r2.bandwidth - 1_000_000.0).abs() < 1e-6);

        assert!(mem.recall(2, other, now).is_none());
    }

    #[test]
    fn forget_at_matched_level_and_ttl_expiry() {
        let mem = PathMemory::new();
        let now = Instant::now();
        let origin = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40));
        let sibling = IpAddr::V4(Ipv4Addr::new(10, 20, 30, 99));

        mem.remember(0, origin, &sample_stats(4_000_000.0, 25), now);

        // Forget /24 match only; /32 and /16 remain.
        mem.forget(0, sibling, 1);
        let (r, lvl) = mem.recall(0, sibling, now).unwrap();
        assert_eq!(lvl, 2);
        assert!((r.bandwidth - 1_000_000.0).abs() < 1e-6);
        assert_eq!(mem.recall(0, origin, now).unwrap().1, 0);

        // Forget exact match falls back to /16.
        mem.forget(0, origin, 0);
        assert_eq!(mem.recall(0, origin, now).unwrap().1, 2);

        // Expired after PATH_MEMORY_LIFE.
        let later = now + PATH_MEMORY_LIFE + Duration::from_secs(1);
        assert!(mem.recall(0, origin, later).is_none());
    }
}
