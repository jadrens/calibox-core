use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::error::{AdtpError, Result};

fn parse_psk_str(raw: &str) -> std::result::Result<[u8; 32], String> {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    };
    let s = raw.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid hex psk".to_string())?;
        }
        return Ok(out);
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(s)
            && bytes.len() == 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    Err("psk must be a 32-byte array, 64-char hex string, or base64-encoded 32-byte key".into())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PskRepr {
    Bytes([u8; 32]),
    Text(String),
}

impl PskRepr {
    fn into_key(self) -> std::result::Result<[u8; 32], String> {
        match self {
            Self::Bytes(b) => Ok(b),
            Self::Text(s) => parse_psk_str(&s),
        }
    }
}

fn deserialize_opt_psk<'de, D>(deserializer: D) -> std::result::Result<Option<[u8; 32]>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<PskRepr>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(PskRepr::Text(ref s)) if s.trim().is_empty() => Ok(None),
        Some(repr) => repr.into_key().map(Some).map_err(D::Error::custom),
    }
}

fn deserialize_psks<'de, D>(deserializer: D) -> std::result::Result<Vec<[u8; 32]>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<PskRepr>::deserialize(deserializer)?;
    items
        .into_iter()
        .map(|item| item.into_key().map_err(D::Error::custom))
        .collect()
}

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
        Ok(())
    }
}

impl Default for AdtpPerf {
    fn default() -> Self {
        Self::from_profile(PerfProfile::Balanced)
    }
}

/// Local sender policy for FEC and retransmit BBR3. No wire negotiation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Startup {
    Conservative,
    #[default]
    Normal,
    Aggressive,
    Insane,
}

impl Startup {
    pub(crate) const fn initial_cwnd(self) -> u64 {
        match self {
            Self::Conservative => 12 * 1024,
            Self::Normal => 24 * 1024,
            Self::Aggressive => 48 * 1024,
            Self::Insane => 96 * 1024,
        }
    }

    pub(crate) const fn initial_pacing(self) -> u64 {
        let mib_per_sec = match self {
            Self::Conservative => 32,
            Self::Normal => 64,
            Self::Aggressive => 128,
            Self::Insane => 256,
        };
        mib_per_sec * 1024 * 1024
    }

    /// Extra window per four bytes acknowledged on a clean path.
    pub(crate) const fn growth_quarters(self) -> u64 {
        match self {
            Self::Conservative => 2,
            Self::Normal => 7,
            Self::Aggressive => 10,
            Self::Insane => 16,
        }
    }

    pub(crate) const fn warm_cap(self) -> u64 {
        match self {
            Self::Conservative => 128 * 1024,
            Self::Normal => 512 * 1024,
            Self::Aggressive => 2 * 1024 * 1024,
            // No separate trial cap. Keep the transport-wide cwnd bound.
            Self::Insane => crate::cc::MAX_CWND_BYTES,
        }
    }

    fn validate(self, cc: CongestionConfig) -> Result<()> {
        if self != Self::Normal && (cc.ml_startup || !matches!(cc.algo, CcAlgo::Auto | CcAlgo::Bbr3)) {
            return Err(AdtpError::InvalidConfig(
                "non-default startup requires FEC or retransmit auto/bbr3 with ml-startup disabled".into(),
            ));
        }
        Ok(())
    }
}

/// Optional per-sender overrides. Integer percentages use 100 for 1.0.
/// Omitted values keep the selected preset, including its dynamic guards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct StartupOverrides {
    pub initial_cwnd_kib: Option<u16>,
    pub initial_pacing_mib_s: Option<u16>,
    pub ack_growth_percent: Option<u16>,
    pub warm_cap_kib: Option<u16>,
    pub probe_limit_percent: Option<u16>,
    pub fec_warm_percent: Option<u16>,
    pub fec_reopen_percent: Option<u16>,
    pub fec_slow_percent: Option<u16>,
    pub fec_slow_delay_us: Option<u16>,
    pub fec_max_rounds: Option<u16>,
    pub fec_validation_rounds: Option<u16>,
    pub fec_validation_growth_percent: Option<u16>,
    pub fec_validation_cap_percent: Option<u16>,
    pub retx_warm_percent: Option<u16>,
    pub retx_warm_bdp_percent: Option<u16>,
    pub retx_warm_cap_mb_s: Option<u16>,
    pub retx_pacing_gain_percent: Option<u16>,
    pub retx_cwnd_gain_percent: Option<u16>,
    pub retx_progress_percent: Option<u16>,
    pub retx_stall_rounds: Option<u16>,
    pub retx_flight_limit_percent: Option<u16>,
    pub retx_early_brake: Option<bool>,
}

impl StartupOverrides {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn initial_cwnd(&self, tier: Startup) -> u64 {
        self.initial_cwnd_kib.map_or_else(|| tier.initial_cwnd(), |n| u64::from(n) * 1024)
    }

    pub(crate) fn initial_pacing(&self, tier: Startup) -> u64 {
        self.initial_pacing_mib_s.map_or_else(|| tier.initial_pacing(), |n| u64::from(n) * 1024 * 1024)
    }

    pub(crate) fn warm_cap(&self, tier: Startup) -> u64 {
        self.warm_cap_kib.map_or_else(|| tier.warm_cap(), |n| u64::from(n) * 1024)
    }

    pub(crate) fn growth_percent(&self, tier: Startup) -> u64 {
        self.ack_growth_percent.map_or_else(|| tier.growth_quarters() * 25, u64::from)
    }

    pub(crate) fn probe_percent(&self, tier: Startup) -> u64 {
        self.probe_limit_percent.map_or_else(|| match tier {
            Startup::Conservative => 90,
            Startup::Normal => 100,
            Startup::Aggressive => 125,
            Startup::Insane => 0,
        }, u64::from)
    }

    fn validate(&self, tier: Startup, mode: AdtpMode, cc: CongestionConfig) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        if cc.ml_startup || !matches!(cc.algo, CcAlgo::Auto | CcAlgo::Bbr3) {
            return Err(AdtpError::InvalidConfig(
                "startup-overrides requires FEC or retransmit auto/bbr3 with ml-startup disabled".into(),
            ));
        }
        macro_rules! check {
            ($field:ident, $range:expr $(, $mode:ident)?) => {
                if let Some(value) = self.$field {
                    let key = stringify!($field).replace('_', "-");
                    $(
                        if mode != AdtpMode::$mode {
                            return Err(AdtpError::InvalidConfig(
                                format!("startup-overrides.{key} requires {} mode", stringify!($mode)),
                            ));
                        }
                    )?
                    if !($range).contains(&value) {
                        return Err(AdtpError::InvalidConfig(
                            format!("startup-overrides.{key} must be in {:?}", $range),
                        ));
                    }
                }
            };
        }
        check!(initial_cwnd_kib, 6..=1024);
        check!(initial_pacing_mib_s, 1..=1024);
        check!(ack_growth_percent, 1..=800);
        check!(warm_cap_kib, 6..=32768);
        check!(probe_limit_percent, 0..=400);
        check!(fec_warm_percent, 1..=100, Fec);
        check!(fec_reopen_percent, 100..=400, Fec);
        check!(fec_slow_percent, 1..=100, Fec);
        check!(fec_slow_delay_us, 1..=15000, Fec);
        check!(fec_max_rounds, 1..=64, Fec);
        check!(fec_validation_rounds, 1..=8, Fec);
        check!(fec_validation_growth_percent, 0..=100, Fec);
        check!(fec_validation_cap_percent, 100..=200, Fec);
        check!(retx_warm_percent, 1..=100, Retransmit);
        check!(retx_warm_bdp_percent, 1..=200, Retransmit);
        check!(retx_warm_cap_mb_s, 1..=1024, Retransmit);
        check!(retx_pacing_gain_percent, 100..=800, Retransmit);
        check!(retx_cwnd_gain_percent, 100..=800, Retransmit);
        check!(retx_progress_percent, 101..=200, Retransmit);
        check!(retx_stall_rounds, 1..=32, Retransmit);
        check!(retx_flight_limit_percent, 0..=800, Retransmit);
        if mode != AdtpMode::Retransmit && self.retx_early_brake.is_some() {
            return Err(AdtpError::InvalidConfig(
                "startup-overrides.retx-early-brake requires retransmit mode".into(),
            ));
        }
        if self.warm_cap(tier) < self.initial_cwnd(tier) {
            return Err(AdtpError::InvalidConfig(
                "startup-overrides.warm-cap-kib must cover the initial congestion window".into(),
            ));
        }
        Ok(())
    }
}

/// ADTP transport mode selected by `cid & 1` and handshake extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum AdtpMode {
    /// Default FEC mode (`cid & 1 == 0`): driven by 2D `UtilityOptimizer` (no BBR),
    /// unified `FEC_ACK`, `FEC_REPAIR`, `DIAL_UPDATE`, and conservative stream ARQ fallback.
    #[default]
    Fec = 0,
    /// Explicit Retransmit mode (`cid & 1 == 1`): zero FEC memory allocation,
    /// minimal `RETX_ACK`, zero `T_fec_grace`, driven by RACK-TLP + BBRv3/Copa.
    Retransmit = 1,
}

impl AdtpMode {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Fec),
            1 => Some(Self::Retransmit),
            _ => None,
        }
    }

    /// Derive transport mode from the LSB of the 32-bit connection ID (`cid & 1`).
    #[inline]
    pub const fn from_cid(cid: u32) -> Self {
        if (cid & 1) == 0 {
            Self::Fec
        } else {
            Self::Retransmit
        }
    }

    /// Stamp the mode bit into the LSB of a 32-bit connection ID.
    #[inline]
    pub const fn apply_to_cid(self, cid: u32) -> u32 {
        match self {
            Self::Fec => cid & !1u32,
            Self::Retransmit => cid | 1u32,
        }
    }

    #[inline]
    pub const fn is_fec(self) -> bool {
        matches!(self, Self::Fec)
    }

    #[inline]
    pub const fn is_retransmit(self) -> bool {
        matches!(self, Self::Retransmit)
    }
}

/// FEC codec variants per ADTP v1 §7.1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum FecCodec {
    None = 0x00,
    XorTail = 0x01,
    #[default]
    RlcGf256 = 0x02,
    RsBlock = 0x03,
}

impl FecCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::None),
            0x01 => Some(Self::XorTail),
            0x02 => Some(Self::RlcGf256),
            0x03 => Some(Self::RsBlock),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// FEC scheduling policy per ADTP v1 §5.4 / §7.2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum FecPolicy {
    Off = 0x00,
    #[default]
    Auto = 0x01,
    Fixed = 0x02,
}

impl FecPolicy {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Off),
            0x01 => Some(Self::Auto),
            0x02 => Some(Self::Fixed),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Congestion control algorithm per ADTP v1 §8.1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum CcAlgo {
    #[default]
    Auto = 0x00,
    Bbr3 = 0x01,
    Copa = 0x02,
    BrutalGuarded = 0x03,
    Brutal = 0x04,
}

impl CcAlgo {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Auto),
            0x01 => Some(Self::Bbr3),
            0x02 => Some(Self::Copa),
            0x03 => Some(Self::BrutalGuarded),
            0x04 => Some(Self::Brutal),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Data-plane cipher suite per ADTP v1 §5.1 / §5.4.
///
/// Defaults to `None` (`0x00`) to avoid double-encryption and 16B AEAD tag overhead
/// when carrying already-encrypted upper-layer protocols (SS2022 / VLESS).
/// Also provides Calibox unofficial software-fast cipher suites (`auto-fast`,
/// `chacha8-poly1305`, `chacha12-poly1305`, `chacha8-lite`) for CPUs without AES-NI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CipherSuite {
    #[default]
    None,
    Auto,
    #[serde(rename = "auto-fast")]
    AutoFast,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "chacha8-poly1305")]
    ChaCha8Poly1305,
    #[serde(rename = "chacha12-poly1305")]
    ChaCha12Poly1305,
    #[serde(rename = "chacha8-lite")]
    ChaCha8Lite,
}

impl CipherSuite {
    /// Returns `true` if data-plane encryption is disabled (`CipherSuite::None`).
    #[inline]
    pub fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    /// Authentication tag overhead per short-header data packet in bytes (`0` for `None`, `16` for AEAD).
    #[inline]
    pub fn tag_len(self) -> usize {
        if self.is_none() {
            0
        } else {
            crate::crypto::AEAD_TAG_LEN
        }
    }

    /// Wire ID for negotiated concrete cipher suites (`0xE1..=0xE3` are Calibox unofficial fast suites).
    pub fn wire_id(self) -> u8 {
        match self.resolve() {
            CipherSuite::None => 0x00,
            CipherSuite::ChaCha20Poly1305 => 0x01,
            CipherSuite::Aes128Gcm => 0x02,
            CipherSuite::ChaCha8Poly1305 => 0xE1,
            CipherSuite::ChaCha12Poly1305 => 0xE2,
            CipherSuite::ChaCha8Lite => 0xE3,
            CipherSuite::Auto | CipherSuite::AutoFast => unreachable!(),
        }
    }

    pub fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x00 => Some(Self::None),
            0x01 => Some(Self::ChaCha20Poly1305),
            0x02 => Some(Self::Aes128Gcm),
            0xE1 => Some(Self::ChaCha8Poly1305),
            0xE2 => Some(Self::ChaCha12Poly1305),
            0xE3 => Some(Self::ChaCha8Lite),
            _ => None,
        }
    }

    /// Resolve `Auto` / `AutoFast` according to CPU hardware AES availability.
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if cpu_has_aes_hw() {
                    Self::Aes128Gcm
                } else {
                    Self::ChaCha20Poly1305
                }
            }
            Self::AutoFast => {
                if cpu_has_aes_hw() {
                    Self::Aes128Gcm
                } else {
                    Self::ChaCha8Poly1305
                }
            }
            concrete => concrete,
        }
    }

    /// Preferred ordered list advertised in `CLIENT_HELLO` (and evaluated by `SERVER_HELLO`).
    pub fn preferred_list(self) -> Vec<u8> {
        match self {
            Self::None => vec![0x00],
            Self::Auto => {
                if cpu_has_aes_hw() {
                    vec![0x02, 0x01, 0xE2, 0xE1, 0xE3]
                } else {
                    vec![0x01, 0xE2, 0xE1, 0xE3, 0x02]
                }
            }
            Self::AutoFast => {
                if cpu_has_aes_hw() {
                    vec![0x02, 0xE1, 0xE3, 0xE2, 0x01]
                } else {
                    vec![0xE1, 0xE3, 0xE2, 0x01, 0x02]
                }
            }
            Self::ChaCha20Poly1305 => vec![0x01],
            Self::Aes128Gcm => vec![0x02],
            Self::ChaCha8Poly1305 => vec![0xE1],
            Self::ChaCha12Poly1305 => vec![0xE2],
            Self::ChaCha8Lite => vec![0xE3],
        }
    }
}

fn cpu_has_aes_hw() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Outer transport carrier variant determined directly by `transport.type`
/// (`adtp-udp`, `adtp-ftcp-mimic`, or `adtp-ftcp-tun`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    #[default]
    Udp,
    FtcpMimic,
    FtcpTun,
}

/// eBPF object source for `adtp-ftcp-mimic`: `"built-in"` (default) or a custom `.o` file path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EbpfObject {
    #[default]
    BuiltIn,
    Path(PathBuf),
}

impl EbpfObject {
    pub fn is_built_in(&self) -> bool {
        matches!(self, Self::BuiltIn)
    }

    pub fn as_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::BuiltIn => None,
            Self::Path(p) => Some(p.as_path()),
        }
    }
}

impl Serialize for EbpfObject {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::BuiltIn => serializer.serialize_str("built-in"),
            Self::Path(p) => serializer.serialize_str(&p.to_string_lossy()),
        }
    }
}

impl<'de> Deserialize<'de> for EbpfObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(D::Error::custom(
                "ebpf-object cannot be empty; use 'built-in' or a file path",
            ));
        }
        if trimmed == "built-in" {
            Ok(Self::BuiltIn)
        } else {
            Ok(Self::Path(PathBuf::from(trimmed)))
        }
    }
}

/// Dedicated TUN interface IP + prefix length in CIDR notation (`IP/prefix`, e.g. `100.127.250.1/30`).
///
/// On Linux `adtp-ftcp-tun`, `addr` is assigned to the kernel-side TUN device (e.g. `.1`), while
/// the adjacent host IP in the subnet (e.g. `.2`) is used by the user-space ADTP Fake-TCP stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunIpCidr {
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

impl TunIpCidr {
    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim();
        let Some((ip_part, prefix_part)) = s.split_once('/') else {
            return Err(format!(
                "tun-ip '{raw}' must be in CIDR format 'IP/prefix' (e.g. '100.127.250.1/30')"
            ));
        };
        let addr: std::net::IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address in tun-ip '{raw}'"))?;
        let prefix_len: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid prefix length in tun-ip '{raw}'"))?;
        match addr {
            std::net::IpAddr::V4(v4) => {
                if v4.is_unspecified() {
                    return Err(format!(
                        "tun-ip '{raw}' cannot use unspecified 0.0.0.0; specify a concrete TUN host CIDR like '100.127.250.1/30' or omit tun-ip for auto-allocation"
                    ));
                }
                if !(1..=30).contains(&prefix_len) {
                    return Err(format!(
                        "IPv4 tun-ip '{raw}' prefix length must be in 1..=30 (needs both kernel TUN IP and virtual Fake-TCP peer IP)"
                    ));
                }
                let u = u32::from(v4);
                let host_mask = (1u32 << (32 - prefix_len)) - 1;
                let host_part = u & host_mask;
                if host_part == 0 || host_part == host_mask {
                    return Err(format!(
                        "IPv4 tun-ip '{raw}' must be a usable host address inside the subnet, not network/broadcast"
                    ));
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_unspecified() {
                    return Err(format!("tun-ip '{raw}' cannot use unspecified ::"));
                }
                if !(1..=126).contains(&prefix_len) {
                    return Err(format!("IPv6 tun-ip '{raw}' prefix length must be in 1..=126"));
                }
            }
        }
        Ok(Self { addr, prefix_len })
    }

    /// Returns `(kernel_tun_host_ipv4, virtual_stack_peer_ipv4, prefix_len)` for IPv4 CIDR.
    pub fn ipv4_pair(self) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr, u8)> {
        let std::net::IpAddr::V4(host) = self.addr else {
            return None;
        };
        let u = u32::from(host);
        let host_mask = (1u32 << (32 - self.prefix_len)) - 1;
        let net = u & !host_mask;
        let host_part = u & host_mask;
        let peer_part = if host_part + 1 < host_mask {
            host_part + 1
        } else {
            host_part - 1
        };
        Some((
            host,
            std::net::Ipv4Addr::from(net | peer_part),
            self.prefix_len,
        ))
    }
}

impl std::fmt::Display for TunIpCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl Serialize for TunIpCidr {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TunIpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw).map_err(D::Error::custom)
    }
}

/// FEC configuration block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct FecConfig {
    pub codec: FecCodec,
    pub policy: FecPolicy,
    pub max_window: u8,
    /// Fixed redundancy in basis points (1000 = 10.0%) when `policy == Fixed`.
    pub fixed_redundancy_bps: u16,
    /// Fixed RS/block data shards K (optional; defaults to `max_window.min(16)`).
    pub fixed_k: u8,
    /// Fixed RS/block parity shards M.
    pub fixed_m: u8,
}

impl Default for FecConfig {
    fn default() -> Self {
        Self {
            codec: FecCodec::RlcGf256,
            policy: FecPolicy::Auto,
            max_window: 32,
            fixed_redundancy_bps: 2000,
            fixed_k: 10,
            fixed_m: 3,
        }
    }
}

impl FecConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1..=64).contains(&self.max_window) {
            return Err(AdtpError::InvalidConfig(
                "fec.max_window must be in 1..=64".into(),
            ));
        }
        if self.fixed_redundancy_bps > 10_000 {
            return Err(AdtpError::InvalidConfig(
                "fec.fixed_redundancy_bps must be in 0..=10000".into(),
            ));
        }
        if self.policy == FecPolicy::Fixed && self.codec == FecCodec::RsBlock {
            if self.fixed_k == 0 || self.fixed_m == 0 {
                return Err(AdtpError::InvalidConfig(
                    "rs-block requires fixed_k >= 1 and fixed_m >= 1".into(),
                ));
            }
            if usize::from(self.fixed_k) + usize::from(self.fixed_m) > 64 {
                return Err(AdtpError::InvalidConfig(
                    "rs-block requires fixed_k + fixed_m <= 64".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Congestion control configuration block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct CongestionConfig {
    pub algo: CcAlgo,
    /// Local, opt-in BBR3 startup advice. No wire negotiation.
    pub ml_startup: bool,
    /// Reuse a cached BBR3 delivery peak for one new connection.
    pub warm_start: bool,
    /// Allow a conservative reverse-direction hint when no send history exists.
    pub rx_warm_start: bool,
    /// Target uplink rate in bytes/sec (B/s) for `brutal` / `brutal-guarded`.
    pub up_bps: u64,
    /// Target downlink rate in bytes/sec (B/s) for `brutal` / `brutal-guarded`.
    pub down_bps: u64,
    /// Queueing delay guardrail threshold in ms for `brutal-guarded`.
    pub guard_delay_ms: u16,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            algo: CcAlgo::Auto,
            ml_startup: false,
            warm_start: true,
            rx_warm_start: true,
            up_bps: 100 * 131_072,   // 100 Mbps (1024-based)
            down_bps: 200 * 131_072, // 200 Mbps
            guard_delay_ms: 45,
        }
    }
}

impl CongestionConfig {
    pub fn validate(&self) -> Result<()> {
        if self.ml_startup && !matches!(self.algo, CcAlgo::Auto | CcAlgo::Bbr3) {
            return Err(AdtpError::InvalidConfig(
                "ml-startup requires auto or bbr3".into(),
            ));
        }
        if matches!(self.algo, CcAlgo::Brutal | CcAlgo::BrutalGuarded)
            && (self.up_bps == 0 || self.down_bps == 0)
        {
            return Err(AdtpError::InvalidConfig(
                "brutal / brutal-guarded requires non-zero up_bps and down_bps".into(),
            ));
        }
        if self.guard_delay_ms == 0 || self.guard_delay_ms > 5_000 {
            return Err(AdtpError::InvalidConfig(
                "congestion.guard_delay_ms must be in 1..=5000".into(),
            ));
        }
        Ok(())
    }
}

/// MTU budget configuration per ADTP v1 §9.3.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct MtuConfig {
    pub initial: u16,
    pub max: u16,
}

impl Default for MtuConfig {
    fn default() -> Self {
        Self {
            initial: 1380,
            max: 1460,
        }
    }
}

impl MtuConfig {
    pub fn validate(&self) -> Result<()> {
        if self.initial < 1200 {
            return Err(AdtpError::InvalidConfig(
                "mtu.initial must be at least 1200".into(),
            ));
        }
        if self.max < self.initial || self.max > 9000 {
            return Err(AdtpError::InvalidConfig(
                "mtu.max must be >= mtu.initial and <= 9000".into(),
            ));
        }
        Ok(())
    }
}

/// Carrier-specific options for `adtp-ftcp-mimic` and `adtp-ftcp-tun`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct CarrierOptions {
    /// Physical NIC name for `adtp-ftcp-mimic` eBPF TC/XDP attachment (auto-detected if `None`).
    pub ebpf_iface: Option<String>,
    /// eBPF object for `adtp-ftcp-mimic`: `"built-in"` (default) or a custom `.o` file path.
    pub ebpf_object: EbpfObject,
    /// Dedicated TUN device name for `adtp-ftcp-tun` (optional, auto-assigned if `None`).
    pub tun_name: Option<String>,
    /// Dedicated TUN CIDR (`IP/prefix`, e.g. `100.127.250.1/30`) for `adtp-ftcp-tun` (auto-allocated if `None`).
    pub tun_ip: Option<TunIpCidr>,
    /// Allow a server-side `adtp-ftcp-mimic` listener to also accept plain `adtp-udp` packets on the same port.
    pub allow_udp_fallback: bool,
}

impl CarrierOptions {
    pub fn validate_for_carrier(&self, carrier: CarrierKind) -> Result<()> {
        if carrier != CarrierKind::FtcpMimic {
            if self.ebpf_iface.is_some() {
                return Err(AdtpError::InvalidConfig(
                    "ebpf-iface is only valid on adtp-ftcp-mimic transport".into(),
                ));
            }
            if !self.ebpf_object.is_built_in() {
                return Err(AdtpError::InvalidConfig(
                    "ebpf-object is only valid on adtp-ftcp-mimic transport".into(),
                ));
            }
            if self.allow_udp_fallback {
                return Err(AdtpError::InvalidConfig(
                    "allow-udp-fallback is only valid on adtp-ftcp-mimic transport".into(),
                ));
            }
        } else if let Some(ref iface) = self.ebpf_iface
            && iface.trim().is_empty()
        {
            return Err(AdtpError::InvalidConfig(
                "ebpf-iface cannot be empty".into(),
            ));
        }

        if carrier != CarrierKind::FtcpTun {
            if self.tun_name.is_some() {
                return Err(AdtpError::InvalidConfig(
                    "tun-name is only valid on adtp-ftcp-tun transport".into(),
                ));
            }
            if self.tun_ip.is_some() {
                return Err(AdtpError::InvalidConfig(
                    "tun-ip is only valid on adtp-ftcp-tun transport".into(),
                ));
            }
        } else if let Some(ref name) = self.tun_name
            && name.trim().is_empty()
        {
            return Err(AdtpError::InvalidConfig("tun-name cannot be empty".into()));
        }
        Ok(())
    }
}

/// ADTP client configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientConfig {
    pub server_addr: SocketAddr,
    pub bind_addr: Option<SocketAddr>,
    #[serde(default, deserialize_with = "deserialize_opt_psk")]
    pub psk: Option<[u8; 32]>,
    #[serde(skip)]
    pub carrier: CarrierKind,
    pub ebpf_iface: Option<String>,
    pub ebpf_object: EbpfObject,
    pub tun_name: Option<String>,
    pub tun_ip: Option<TunIpCidr>,
    pub enable_zero_rtt: bool,
    pub cipher: CipherSuite,
    /// Transport mode (`fec` default, `retransmit` explicit zero-FEC path).
    pub mode: AdtpMode,
    /// Continuous FEC utility dial in `[-100, 100]` (default `0`: delay knee).
    /// - `dial == 0`: delay knee (maximize goodput near minimum delay)
    /// - `dial > 0`: shift toward higher goodput with congestion guardrail
    /// - `dial < 0`: exponential reduction of recovery failure rate δ(s) = 10^(-2 + s/25)
    pub dial: i8,
    /// Local startup policy for new connections.
    pub startup: Startup,
    #[serde(skip_serializing_if = "StartupOverrides::is_empty")]
    pub startup_overrides: StartupOverrides,
    pub fec: FecConfig,
    pub congestion: CongestionConfig,
    pub mtu: MtuConfig,
    pub perf: AdtpPerf,
    pub max_streams: u64,
    pub max_datagram_size: u16,
    pub keepalive_interval_sec: u16,
    pub idle_timeout_sec: u16,
    pub handshake_timeout_ms: u64,
    pub algo_switch_caps: u8,
    pub max_pool_connections: usize,
    /// Maximum number of per-IP historical path profiles cached in memory (`0` disables).
    pub path_cache_capacity: usize,
    /// FEC profile TTL in seconds. Retransmit peaks only expire by capacity.
    pub path_cache_ttl_secs: u64,
    /// Protocol version to propose in `CLIENT_HELLO` (defaults to `0x0001`).
    pub protocol_version: u16,
    /// Supported versions advertised in `CLIENT_HELLO`.
    pub supported_versions: Vec<u16>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: "127.0.0.1:443".parse().unwrap(),
            bind_addr: None,
            psk: None,
            carrier: CarrierKind::Udp,
            ebpf_iface: None,
            ebpf_object: EbpfObject::BuiltIn,
            tun_name: None,
            tun_ip: None,
            enable_zero_rtt: true,
            cipher: CipherSuite::None,
            mode: AdtpMode::Fec,
            dial: 0,
            startup: Startup::Normal,
            startup_overrides: StartupOverrides::default(),
            fec: FecConfig::default(),
            congestion: CongestionConfig::default(),
            mtu: MtuConfig::default(),
            perf: AdtpPerf::default(),
            max_streams: 256,
            max_datagram_size: 1200,
            keepalive_interval_sec: 15,
            idle_timeout_sec: 120,
            handshake_timeout_ms: 5_000,
            algo_switch_caps: 0x07,
            max_pool_connections: 1,
            path_cache_capacity: crate::optimizer::DEFAULT_PATH_CACHE_CAPACITY,
            path_cache_ttl_secs: crate::optimizer::DEFAULT_PATH_CACHE_TTL_SECS,
            protocol_version: crate::crypto::ADTP_VERSION_1,
            supported_versions: vec![crate::crypto::ADTP_VERSION_1],
        }
    }
}

impl ClientConfig {
    pub fn carrier_options(&self) -> CarrierOptions {
        CarrierOptions {
            ebpf_iface: self.ebpf_iface.clone(),
            ebpf_object: self.ebpf_object.clone(),
            tun_name: self.tun_name.clone(),
            tun_ip: self.tun_ip,
            allow_udp_fallback: false,
        }
    }

    pub fn keepalive_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.keepalive_interval_sec))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.idle_timeout_sec))
    }

    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.handshake_timeout_ms)
    }

    pub fn validate(&self) -> Result<()> {
        self.carrier_options().validate_for_carrier(self.carrier)?;
        if let Some(psk) = self.psk {
            if psk == [0u8; 32] {
                return Err(AdtpError::InvalidConfig("psk must not be all zeros".into()));
            }
        } else if !self.cipher.is_none() {
            return Err(AdtpError::InvalidConfig(
                "encrypted cipher requires a non-empty psk".into(),
            ));
        }
        if !(-100..=100).contains(&self.dial) {
            return Err(AdtpError::InvalidConfig(
                "dial must be in -100..=100".into(),
            ));
        }
        if self.mode == AdtpMode::Retransmit && self.dial != 0 {
            return Err(AdtpError::InvalidConfig(
                "dial is only supported in fec mode".into(),
            ));
        }
        if self.mode == AdtpMode::Fec && self.congestion != CongestionConfig::default() {
            return Err(AdtpError::InvalidConfig(
                "congestion is only supported in retransmit mode".into(),
            ));
        }
        self.fec.validate()?;
        self.congestion.validate()?;
        self.startup.validate(self.congestion)?;
        self.startup_overrides.validate(self.startup, self.mode, self.congestion)?;
        self.mtu.validate()?;
        self.perf.validate()?;
        if self.max_streams == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_streams must be at least 1".into(),
            ));
        }
        if !(5..=120).contains(&self.keepalive_interval_sec) {
            return Err(AdtpError::InvalidConfig(
                "keepalive_interval_sec must be in 5..=120".into(),
            ));
        }
        if self.idle_timeout_sec < self.keepalive_interval_sec {
            return Err(AdtpError::InvalidConfig(
                "idle_timeout_sec must be >= keepalive_interval_sec".into(),
            ));
        }
        if self.handshake_timeout_ms < 100 {
            return Err(AdtpError::InvalidConfig(
                "handshake_timeout_ms must be >= 100".into(),
            ));
        }
        if self.max_pool_connections == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_pool_connections must be >= 1".into(),
            ));
        }
        if self.supported_versions.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "supported_versions must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// ADTP server configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    /// Optional authorized PSKs (multi-user O(1) lookup by `psk_id`).
    /// Required when `cipher != CipherSuite::None`; optional (handshake MAC auth) when `cipher == CipherSuite::None`.
    #[serde(default, deserialize_with = "deserialize_psks")]
    pub psks: Vec<[u8; 32]>,
    #[serde(skip)]
    pub carrier: CarrierKind,
    pub ebpf_iface: Option<String>,
    pub ebpf_object: EbpfObject,
    pub tun_name: Option<String>,
    pub tun_ip: Option<TunIpCidr>,
    /// Accept plain `adtp-udp` packets alongside `adtp-ftcp-mimic` on the same UDP port.
    pub allow_udp_fallback: bool,
    pub allow_zero_rtt: bool,
    pub replay_window_ms: u64,
    pub replay_cache_capacity: usize,
    pub cipher: CipherSuite,
    /// Default transport mode for accepted connections (`fec` default; client may request `retransmit`).
    pub mode: AdtpMode,
    /// Default FEC utility dial in `[-100, 100]` (default `0`).
    pub dial: i8,
    /// Local startup policy for new connections.
    pub startup: Startup,
    #[serde(skip_serializing_if = "StartupOverrides::is_empty")]
    pub startup_overrides: StartupOverrides,
    pub fec: FecConfig,
    pub congestion: CongestionConfig,
    pub mtu: MtuConfig,
    pub perf: AdtpPerf,
    pub max_streams: u64,
    pub max_datagram_size: u16,
    pub keepalive_interval_sec: u16,
    pub idle_timeout_sec: u16,
    pub algo_switch_caps: u8,
    /// Maximum number of per-IP historical path profiles cached in memory (`0` disables).
    pub path_cache_capacity: usize,
    /// FEC profile TTL in seconds. Retransmit peaks only expire by capacity.
    pub path_cache_ttl_secs: u64,
    pub supported_versions: Vec<u16>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:443".parse().unwrap(),
            psks: Vec::new(),
            carrier: CarrierKind::Udp,
            ebpf_iface: None,
            ebpf_object: EbpfObject::BuiltIn,
            tun_name: None,
            tun_ip: None,
            allow_udp_fallback: false,
            allow_zero_rtt: true,
            replay_window_ms: 30_000,
            replay_cache_capacity: 65_536,
            cipher: CipherSuite::None,
            mode: AdtpMode::Fec,
            dial: 0,
            startup: Startup::Normal,
            startup_overrides: StartupOverrides::default(),
            fec: FecConfig::default(),
            congestion: CongestionConfig::default(),
            mtu: MtuConfig::default(),
            perf: AdtpPerf::default(),
            max_streams: 256,
            max_datagram_size: 1200,
            keepalive_interval_sec: 15,
            idle_timeout_sec: 120,
            algo_switch_caps: 0x07,
            path_cache_capacity: crate::optimizer::DEFAULT_PATH_CACHE_CAPACITY,
            path_cache_ttl_secs: crate::optimizer::DEFAULT_PATH_CACHE_TTL_SECS,
            supported_versions: vec![crate::crypto::ADTP_VERSION_1],
        }
    }
}

impl ServerConfig {
    pub fn carrier_options(&self) -> CarrierOptions {
        CarrierOptions {
            ebpf_iface: self.ebpf_iface.clone(),
            ebpf_object: self.ebpf_object.clone(),
            tun_name: self.tun_name.clone(),
            tun_ip: self.tun_ip,
            allow_udp_fallback: self.allow_udp_fallback,
        }
    }

    pub fn keepalive_interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.keepalive_interval_sec))
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.idle_timeout_sec))
    }

    pub fn validate(&self) -> Result<()> {
        self.carrier_options().validate_for_carrier(self.carrier)?;
        if !self.cipher.is_none() && self.psks.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "server requires at least one PSK for encrypted cipher".into(),
            ));
        }
        if self.psks.contains(&[0u8; 32]) {
            return Err(AdtpError::InvalidConfig(
                "server psks must not contain an all-zero key".into(),
            ));
        }
        if self.replay_window_ms == 0 || self.replay_window_ms > 300_000 {
            return Err(AdtpError::InvalidConfig(
                "replay_window_ms must be in 1..=300000".into(),
            ));
        }
        if self.replay_cache_capacity < 16 {
            return Err(AdtpError::InvalidConfig(
                "replay_cache_capacity must be at least 16".into(),
            ));
        }
        if !(-100..=100).contains(&self.dial) {
            return Err(AdtpError::InvalidConfig(
                "dial must be in -100..=100".into(),
            ));
        }
        if self.mode == AdtpMode::Retransmit && self.dial != 0 {
            return Err(AdtpError::InvalidConfig(
                "dial is only supported in fec mode".into(),
            ));
        }
        if self.mode == AdtpMode::Fec && self.congestion != CongestionConfig::default() {
            return Err(AdtpError::InvalidConfig(
                "congestion is only supported in retransmit mode".into(),
            ));
        }
        self.fec.validate()?;
        self.congestion.validate()?;
        self.startup.validate(self.congestion)?;
        self.startup_overrides.validate(self.startup, self.mode, self.congestion)?;
        self.mtu.validate()?;
        self.perf.validate()?;
        if self.max_streams == 0 {
            return Err(AdtpError::InvalidConfig(
                "max_streams must be at least 1".into(),
            ));
        }
        if !(5..=120).contains(&self.keepalive_interval_sec) {
            return Err(AdtpError::InvalidConfig(
                "keepalive_interval_sec must be in 5..=120".into(),
            ));
        }
        if self.idle_timeout_sec < self.keepalive_interval_sec {
            return Err(AdtpError::InvalidConfig(
                "idle_timeout_sec must be >= keepalive_interval_sec".into(),
            ));
        }
        if self.supported_versions.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "supported_versions must not be empty".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_capacity_defaults_to_128_and_is_configurable() {
        assert_eq!(ClientConfig::default().path_cache_capacity, 128);
        assert_eq!(ServerConfig::default().path_cache_capacity, 128);
        let client: ClientConfig = serde_json::from_str(r#"{"path-cache-capacity":7}"#).unwrap();
        let server: ServerConfig = serde_json::from_str(r#"{"path-cache-capacity":0}"#).unwrap();
        assert_eq!(client.path_cache_capacity, 7);
        assert_eq!(server.path_cache_capacity, 0);
    }

    #[test]
    fn warm_start_defaults_on() {
        assert!(ClientConfig::default().congestion.rx_warm_start);
        assert!(ServerConfig::default().congestion.rx_warm_start);
        let rx_off: CongestionConfig = serde_json::from_str(r#"{"rx-warm-start":false}"#).unwrap();
        assert!(!rx_off.rx_warm_start && rx_off.warm_start);
        assert!(ClientConfig::default().congestion.warm_start);
        assert!(ServerConfig::default().congestion.warm_start);
        let cfg: CongestionConfig = serde_json::from_str(r#"{"warm-start":false}"#).unwrap();
        assert!(!cfg.warm_start);
        assert!(!cfg.ml_startup);
    }

    #[test]
    fn startup_is_local_and_validated_on_both_endpoints() {
        assert_eq!(ClientConfig::default().startup, Startup::Normal);
        assert_eq!(ServerConfig::default().startup, Startup::Normal);
        for (name, policy) in [
            ("conservative", Startup::Conservative),
            ("normal", Startup::Normal),
            ("aggressive", Startup::Aggressive),
            ("insane", Startup::Insane),
        ] {
            for mode in ["fec", "retransmit"] {
                let json = serde_json::json!({"startup": name, "mode": mode});
                let client: ClientConfig = serde_json::from_value(json.clone()).unwrap();
                let server: ServerConfig = serde_json::from_value(json).unwrap();
                assert_eq!(client.startup, policy);
                assert_eq!(server.startup, policy);
                client.validate().unwrap();
                server.validate().unwrap();
            }
        }
        assert!(serde_json::from_str::<ClientConfig>(r#"{"startup":"unknown"}"#).is_err());
        let mut client = ClientConfig {
            mode: AdtpMode::Retransmit,
            startup: Startup::Aggressive,
            ..Default::default()
        };
        client.congestion.ml_startup = true;
        assert!(client.validate().is_err());
        client.congestion.ml_startup = false;
        client.congestion.algo = CcAlgo::Copa;
        assert!(client.validate().is_err());
    }

    #[test]
    fn ml_startup_is_opt_in_and_retransmit_only() {
        let mut cfg: CongestionConfig = serde_json::from_str(r#"{"ml-startup":true}"#).unwrap();
        assert!(cfg.ml_startup && cfg.validate().is_ok());
        assert!(!CongestionConfig::default().ml_startup);
        cfg.algo = CcAlgo::Bbr3;
        let mut client = ClientConfig {
            congestion: cfg,
            ..Default::default()
        };
        assert!(client.validate().is_err());
        client.mode = AdtpMode::Retransmit;
        assert!(client.validate().is_ok());
        cfg.algo = CcAlgo::Copa;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn client_and_server_config_validation() {
        // Default cipher is None: psk/psks are optional.
        let mut client = ClientConfig::default();
        assert_eq!(client.cipher, CipherSuite::None);
        assert!(client.psk.is_none());
        assert!(client.validate().is_ok());

        // All-zero explicit PSK is rejected even with cipher=none.
        client.psk = Some([0u8; 32]);
        assert!(client.validate().is_err());

        // Encrypted cipher requires non-empty PSK.
        client.cipher = CipherSuite::ChaCha20Poly1305;
        client.psk = None;
        assert!(client.validate().is_err());
        client.psk = Some([7u8; 32]);
        assert!(client.validate().is_ok());

        client.mtu.initial = 1000;
        assert!(client.validate().is_err());
        client.mtu = MtuConfig::default();

        client.fec.policy = FecPolicy::Fixed;
        client.fec.codec = FecCodec::RsBlock;
        client.fec.fixed_k = 50;
        client.fec.fixed_m = 20;
        assert!(client.validate().is_err());

        let mut server = ServerConfig::default();
        assert_eq!(server.cipher, CipherSuite::None);
        assert!(server.validate().is_ok());
        server.cipher = CipherSuite::Aes128Gcm;
        assert!(server.validate().is_err());
        server.psks.push([9u8; 32]);
        assert!(server.validate().is_ok());

        // Mode-scoped validation: dial is FEC-only; congestion is Retransmit-only.
        let mut retx_client = ClientConfig {
            mode: AdtpMode::Retransmit,
            ..Default::default()
        };
        assert!(retx_client.validate().is_ok());
        retx_client.congestion.algo = CcAlgo::Bbr3;
        assert!(retx_client.validate().is_ok());
        retx_client.dial = 15;
        assert!(retx_client.validate().is_err());

        let mut fec_client = ClientConfig {
            mode: AdtpMode::Fec,
            dial: -25,
            ..Default::default()
        };
        assert!(fec_client.validate().is_ok());
        fec_client.congestion.algo = CcAlgo::Copa;
        assert!(fec_client.validate().is_err());

        let mut retx_server = ServerConfig {
            mode: AdtpMode::Retransmit,
            dial: 10,
            ..Default::default()
        };
        assert!(retx_server.validate().is_err());
        retx_server.dial = 0;
        retx_server.congestion.algo = CcAlgo::Bbr3;
        assert!(retx_server.validate().is_ok());

        let fec_server = ServerConfig {
            mode: AdtpMode::Fec,
            congestion: CongestionConfig {
                algo: CcAlgo::Bbr3,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(fec_server.validate().is_err());
    }

    #[test]
    fn perf_profiles_match_spec() {
        let low = AdtpPerf::from_profile(PerfProfile::LowMemory);
        assert_eq!(low.conn_window, 1024 * 1024);
        assert_eq!(low.stream_window, 256 * 1024);
        assert_eq!(low.fec_max_window, 16);

        let bal = AdtpPerf::from_profile(PerfProfile::Balanced);
        assert_eq!(bal.conn_window, 4 * 1024 * 1024);
        assert_eq!(bal.stream_window, 1024 * 1024);
        assert_eq!(bal.fec_max_window, 32);

        let max = AdtpPerf::from_profile(PerfProfile::MaxThroughput);
        assert_eq!(max.conn_window, 16 * 1024 * 1024);
        assert_eq!(max.stream_window, 4 * 1024 * 1024);
        assert_eq!(max.fec_max_window, 64);

        let parsed_max: AdtpPerf =
            serde_json::from_value(serde_json::json!({ "profile": "max-throughput" })).unwrap();
        assert_eq!(parsed_max.conn_window, 16 * 1024 * 1024);
        assert_eq!(parsed_max.stream_window, 4 * 1024 * 1024);
        assert_eq!(parsed_max.fec_max_window, 64);

        let parsed_override: AdtpPerf = serde_json::from_value(serde_json::json!({
            "profile": "max-throughput",
            "stream-window": 8 * 1024 * 1024
        }))
        .unwrap();
        assert_eq!(parsed_override.conn_window, 16 * 1024 * 1024);
        assert_eq!(parsed_override.stream_window, 8 * 1024 * 1024);

        let mut node_perf: AdtpPerf = serde_json::from_value(serde_json::json!({
            "conn-window": 8 * 1024 * 1024
        }))
        .unwrap();
        node_perf.inherit_defaults_from(max);
        assert_eq!(node_perf.conn_window, 8 * 1024 * 1024);
        assert_eq!(node_perf.stream_window, 4 * 1024 * 1024);
        assert_eq!(node_perf.fec_max_window, 64);

        let obj_builtin: EbpfObject =
            serde_json::from_value(serde_json::json!("built-in")).unwrap();
        assert_eq!(obj_builtin, EbpfObject::BuiltIn);
        let obj_path: EbpfObject =
            serde_json::from_value(serde_json::json!("./adtp_mimic.o")).unwrap();
        assert_eq!(obj_path, EbpfObject::Path(PathBuf::from("./adtp_mimic.o")));

        let cidr: TunIpCidr =
            serde_json::from_value(serde_json::json!("100.127.250.1/30")).unwrap();
        assert_eq!(
            cidr.ipv4_pair(),
            Some((
                std::net::Ipv4Addr::new(100, 127, 250, 1),
                std::net::Ipv4Addr::new(100, 127, 250, 2),
                30
            ))
        );
        assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("0.0.0.0/24")).is_err());
        assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("10.200.0.1")).is_err());
        assert!(serde_json::from_value::<TunIpCidr>(serde_json::json!("10.200.0.0/24")).is_err());

        // Legacy backend/backend-opts fields must be rejected, and carrier-scoped options enforced.
        assert!(
            serde_json::from_value::<ClientConfig>(serde_json::json!({ "backend": "udp" }))
                .is_err()
        );
        let mut wrong_scope = ClientConfig {
            carrier: CarrierKind::Udp,
            tun_name: Some("adtp0".into()),
            ..Default::default()
        };
        assert!(wrong_scope.validate().is_err());
        wrong_scope.carrier = CarrierKind::FtcpTun;
        assert!(wrong_scope.validate().is_ok());

        let mut bad_fallback = ServerConfig {
            carrier: CarrierKind::Udp,
            allow_udp_fallback: true,
            ..Default::default()
        };
        assert!(bad_fallback.validate().is_err());
        bad_fallback.carrier = CarrierKind::FtcpTun;
        assert!(bad_fallback.validate().is_err());
        bad_fallback.carrier = CarrierKind::FtcpMimic;
        assert!(bad_fallback.validate().is_ok());
    }

    #[test]
    fn psk_deserializes_from_hex_base64_and_bytes() {
        let key = [0xABu8; 32];
        let hex_key = "ab".repeat(32);
        let b64_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key);

        let c_empty: ClientConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(c_empty.cipher, CipherSuite::None);
        assert_eq!(c_empty.psk, None);

        let c_hex: ClientConfig =
            serde_json::from_value(serde_json::json!({ "psk": hex_key })).unwrap();
        assert_eq!(c_hex.psk, Some(key));

        let c_b64: ClientConfig =
            serde_json::from_value(serde_json::json!({ "psk": b64_key })).unwrap();
        assert_eq!(c_b64.psk, Some(key));

        let c_arr: ClientConfig =
            serde_json::from_value(serde_json::json!({ "psk": key.to_vec() })).unwrap();
        assert_eq!(c_arr.psk, Some(key));

        let s: ServerConfig = serde_json::from_value(serde_json::json!({
            "psks": [hex_key, b64_key, key.to_vec()]
        }))
        .unwrap();
        assert_eq!(s.psks, vec![key, key, key]);
    }

    #[test]
    fn startup_overrides_validation_and_serde() {
        // Default/empty overrides are omitted from JSON and valid even with Copa / ml-startup.
        let default_client = ClientConfig::default();
        let serialized = serde_json::to_value(&default_client).unwrap();
        assert!(serialized.get("startup-overrides").is_none());

        for algo in [CcAlgo::Copa, CcAlgo::Bbr3] {
            let mut c = ClientConfig {
                mode: AdtpMode::Retransmit,
                ..Default::default()
            };
            c.congestion.algo = algo;
            c.congestion.ml_startup = algo == CcAlgo::Bbr3;
            c.validate().unwrap();
        }

        // Round-trip valid kebab-case FEC overrides.
        let fec_json = serde_json::json!({
            "mode": "fec",
            "startup": "normal",
            "startup-overrides": {
                "initial-cwnd-kib": 32,
                "initial-pacing-mib-s": 80,
                "ack-growth-percent": 150,
                "warm-cap-kib": 1024,
                "probe-limit-percent": 110,
                "fec-warm-percent": 90,
                "fec-reopen-percent": 120,
                "fec-slow-percent": 65,
                "fec-slow-delay-us": 3000,
                "fec-max-rounds": 12,
                "fec-validation-rounds": 3,
                "fec-validation-growth-percent": 20,
                "fec-validation-cap-percent": 120
            }
        });
        let fec_cfg: ClientConfig = serde_json::from_value(fec_json).unwrap();
        fec_cfg.validate().unwrap();
        let fec_rt: ClientConfig =
            serde_json::from_value(serde_json::to_value(&fec_cfg).unwrap()).unwrap();
        assert_eq!(fec_rt.startup_overrides, fec_cfg.startup_overrides);

        // Round-trip valid kebab-case Retransmit overrides.
        let retx_json = serde_json::json!({
            "mode": "retransmit",
            "startup": "aggressive",
            "startup-overrides": {
                "retx-warm-percent": 80,
                "retx-warm-bdp-percent": 90,
                "retx-warm-cap-mb-s": 100,
                "retx-pacing-gain-percent": 250,
                "retx-cwnd-gain-percent": 220,
                "retx-progress-percent": 115,
                "retx-stall-rounds": 4,
                "retx-flight-limit-percent": 150,
                "retx-early-brake": true
            }
        });
        let retx_cfg: ServerConfig = serde_json::from_value(retx_json).unwrap();
        retx_cfg.validate().unwrap();
        assert_eq!(retx_cfg.startup_overrides.retx_early_brake, Some(true));

        // Unknown field rejected.
        assert!(serde_json::from_str::<ClientConfig>(
            r#"{"startup-overrides":{"unknown-knob":1}}"#
        )
        .is_err());

        // Cross-mode fields rejected.
        for bad in [
            r#"{"mode":"retransmit","startup-overrides":{"fec-warm-percent":80}}"#,
            r#"{"mode":"fec","startup-overrides":{"retx-warm-percent":80}}"#,
            r#"{"mode":"fec","startup-overrides":{"retx-early-brake":true}}"#,
            r#"{"mode":"retransmit","congestion":{"ml-startup":true},"startup-overrides":{"initial-cwnd-kib":32}}"#,
            r#"{"mode":"retransmit","congestion":{"algo":"copa"},"startup-overrides":{"initial-cwnd-kib":32}}"#,
            r#"{"mode":"fec","startup-overrides":{"initial-cwnd-kib":5}}"#,
            r#"{"mode":"fec","startup-overrides":{"ack-growth-percent":0}}"#,
            r#"{"mode":"retransmit","startup-overrides":{"retx-progress-percent":100}}"#,
            r#"{"mode":"fec","startup-overrides":{"fec-validation-rounds":9}}"#,
            r#"{"mode":"fec","startup-overrides":{"initial-cwnd-kib":64,"warm-cap-kib":32}}"#,
            r#"{"mode":"fec","startup":"aggressive","startup-overrides":{"warm-cap-kib":32}}"#,
        ] {
            let cfg: ClientConfig = serde_json::from_str(bad).unwrap();
            assert!(cfg.validate().is_err(), "expected validation failure for {bad}");
        }
    }
}
