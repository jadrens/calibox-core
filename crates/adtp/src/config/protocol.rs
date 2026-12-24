use serde::{Deserialize, Serialize};

use crate::error::{AdtpError, Result};

/// How lost stream data is recovered. Used only when both ends ask for `coded`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StreamRecovery {
    /// Send the lost frames again.
    #[default]
    Arq,
    /// Code stream data in stripes and replace any lost packet by any fresh repair symbol.
    Coded,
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

/// How the sender decides forward redundancy in `FecPolicy::Auto` (see `recovery_model`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryPolicy {
    /// Pre-existing dial-anchored heuristic (`analytic_redundancy` + SPSA + residual MLP).
    Legacy,
    /// ARQ only while the sender is backlogged (capacity-optimal with feedback); the
    /// `Legacy` rule while it is application-limited.
    #[default]
    Analytic,
    /// ARQ only while backlogged; closed-form delay/overhead plan `(s, r)` otherwise.
    DelayModel,
    /// `DelayModel` with the overhead price tuned online by a discounted-UCB bandit.
    Online,
    /// `DelayModel` with the redundancy adjusted by the embedded residual MLP.
    Neural,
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
    /// Redundancy decision rule under `policy = auto`.
    pub recovery: RecoveryPolicy,
    /// Price of redundancy in the recovery cost model, in thousandths: sending `y` extra
    /// wire bytes per source byte costs as much as `y * price / 1000` ARQ recovery times
    /// of delay on every packet.
    pub overhead_price_milli: u16,
    /// Learn the part of the standing delay that does not respond to rate backoff and
    /// exclude it from the queue estimate (ablation switch).
    pub exogenous_delay_filter: bool,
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
            recovery: RecoveryPolicy::default(),
            overhead_price_milli: 250,
            exogenous_delay_filter: true,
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
