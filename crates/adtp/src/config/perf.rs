use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{AdtpError, Result};

/// Performance profile aligned with `calibox-config` (`perf.profile`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerfProfile {
    LowMemory,
    #[default]
    Balanced,
    MaxThroughput,
}

/// SIMD selection mode aligned with `calibox-config` (`perf.gf256-fec` / `perf.checksum`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimdMode {
    #[default]
    Auto,
    Scalar,
    Simd,
}

/// ADTP performance parameters derived from `perf.profile` and SIMD settings.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AdtpPerf {
    pub profile: PerfProfile,
    pub gf256_fec: SimdMode,
    pub checksum: SimdMode,
    pub conn_window: usize,
    pub stream_window: usize,
    pub fec_max_window: u8,
    pub replay_window_packets: usize,
    pub slab_pool_bytes: usize,
    #[serde(skip)]
    explicit_mask: u8,
}

impl PartialEq for AdtpPerf {
    fn eq(&self, other: &Self) -> bool {
        self.profile == other.profile
            && self.gf256_fec == other.gf256_fec
            && self.checksum == other.checksum
            && self.conn_window == other.conn_window
            && self.stream_window == other.stream_window
            && self.fec_max_window == other.fec_max_window
            && self.replay_window_packets == other.replay_window_packets
            && self.slab_pool_bytes == other.slab_pool_bytes
    }
}

impl Eq for AdtpPerf {}

impl<'de> Deserialize<'de> for AdtpPerf {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Default, Deserialize)]
        #[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
        struct AdtpPerfWire {
            profile: Option<PerfProfile>,
            gf256_fec: Option<SimdMode>,
            checksum: Option<SimdMode>,
            conn_window: Option<usize>,
            stream_window: Option<usize>,
            fec_max_window: Option<u8>,
            replay_window_packets: Option<usize>,
            slab_pool_bytes: Option<usize>,
        }

        let w = AdtpPerfWire::deserialize(deserializer)?;
        let mut mask = 0u8;
        let base_profile = match w.profile {
            Some(p) => {
                mask |= 1 << 0;
                p
            }
            None => PerfProfile::Balanced,
        };
        let mut out = AdtpPerf::from_profile(base_profile);
        if let Some(v) = w.gf256_fec {
            out.gf256_fec = v;
            mask |= 1 << 1;
        }
        if let Some(v) = w.checksum {
            out.checksum = v;
            mask |= 1 << 2;
        }
        if let Some(v) = w.conn_window {
            out.conn_window = v;
            mask |= 1 << 3;
        }
        if let Some(v) = w.stream_window {
            out.stream_window = v;
            mask |= 1 << 4;
        }
        if let Some(v) = w.fec_max_window {
            out.fec_max_window = v;
            mask |= 1 << 5;
        }
        if let Some(v) = w.replay_window_packets {
            out.replay_window_packets = v;
            mask |= 1 << 6;
        }
        if let Some(v) = w.slab_pool_bytes {
            out.slab_pool_bytes = v;
            mask |= 1 << 7;
        }
        out.explicit_mask = mask;
        Ok(out)
    }
}

impl AdtpPerf {
    pub fn from_profile(profile: PerfProfile) -> Self {
        match profile {
            PerfProfile::LowMemory => Self {
                profile,
                gf256_fec: SimdMode::Auto,
                checksum: SimdMode::Auto,
                conn_window: 1024 * 1024,
                stream_window: 256 * 1024,
                fec_max_window: 16,
                replay_window_packets: 512,
                slab_pool_bytes: 512 * 1024,
                explicit_mask: 0,
            },
            PerfProfile::Balanced => Self {
                profile,
                gf256_fec: SimdMode::Auto,
                checksum: SimdMode::Auto,
                conn_window: 4 * 1024 * 1024,
                stream_window: 1024 * 1024,
                fec_max_window: 32,
                replay_window_packets: 2048,
                slab_pool_bytes: 2 * 1024 * 1024,
                explicit_mask: 0,
            },
            PerfProfile::MaxThroughput => Self {
                profile,
                gf256_fec: SimdMode::Auto,
                checksum: SimdMode::Auto,
                conn_window: 16 * 1024 * 1024,
                stream_window: 4 * 1024 * 1024,
                fec_max_window: 64,
                replay_window_packets: 4096,
                slab_pool_bytes: 8 * 1024 * 1024,
                explicit_mask: 0,
            },
        }
    }

    /// Inherit global `perf` defaults while preserving any per-node `transport.config.perf` overrides.
    pub fn inherit_defaults_from(&mut self, global: AdtpPerf) {
        let saved = *self;
        let mask = self.explicit_mask;
        if (mask & (1 << 0)) == 0 {
            *self = global;
            self.explicit_mask = mask;
            if (mask & (1 << 1)) != 0 {
                self.gf256_fec = saved.gf256_fec;
            }
            if (mask & (1 << 2)) != 0 {
                self.checksum = saved.checksum;
            }
            if (mask & (1 << 3)) != 0 {
                self.conn_window = saved.conn_window;
            }
            if (mask & (1 << 4)) != 0 {
                self.stream_window = saved.stream_window;
            }
            if (mask & (1 << 5)) != 0 {
                self.fec_max_window = saved.fec_max_window;
            }
            if (mask & (1 << 6)) != 0 {
                self.replay_window_packets = saved.replay_window_packets;
            }
            if (mask & (1 << 7)) != 0 {
                self.slab_pool_bytes = saved.slab_pool_bytes;
            }
        } else {
            if (mask & (1 << 1)) == 0 {
                self.gf256_fec = global.gf256_fec;
            }
            if (mask & (1 << 2)) == 0 {
                self.checksum = global.checksum;
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.conn_window < 64 * 1024 {
            return Err(AdtpError::InvalidConfig(
                "perf.conn_window must be at least 64 KiB".into(),
            ));
        }
        if self.stream_window < 16 * 1024 {
            return Err(AdtpError::InvalidConfig(
                "perf.stream_window must be at least 16 KiB".into(),
            ));
        }
        if self.stream_window > self.conn_window {
            return Err(AdtpError::InvalidConfig(
                "perf.stream_window cannot exceed perf.conn_window".into(),
            ));
        }
        if !(1..=64).contains(&self.fec_max_window) {
            return Err(AdtpError::InvalidConfig(
                "perf.fec_max_window must be in 1..=64".into(),
            ));
        }
        if self.replay_window_packets < 64 {
            return Err(AdtpError::InvalidConfig(
                "perf.replay_window_packets must be at least 64".into(),
            ));
        }
        if self.slab_pool_bytes == 0 {
            return Err(AdtpError::InvalidConfig(
                "perf.slab_pool_bytes must be greater than 0".into(),
            ));
        }
        Ok(())
    }
}

impl Default for AdtpPerf {
    fn default() -> Self {
        Self::from_profile(PerfProfile::Balanced)
    }
}
