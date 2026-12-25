use super::{
    BRUTAL_GAIN_RANGE, BRUTAL_RATE_RANGE, BbrOverrides, BbrProfile, CcImpl, TcpCongestion,
};
use crate::units::deserialize_opt_byte_rate;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, de::Error as _};

/// `tcp-congestion`: congestion control for one TCP leg only.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TcpCongestionConfig {
    #[serde(default)]
    algorithm: CcAlgorithm,
    #[serde(default)]
    prefer: CcPrefer,
    bbr_profile: Option<CcProfile>,
    bbr_overrides: Option<CcOverrides>,
    warm_start: Option<bool>,
    ecn: Option<CcEcn>,
    #[serde(default, deserialize_with = "deserialize_opt_byte_rate")]
    brutal_rate: Option<u64>,
    brutal_cwnd_gain: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcAlgorithm {
    #[default]
    Bbr,
    Brutal,
    System,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcPrefer {
    #[default]
    Ebpf,
    Kernel,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcProfile {
    #[default]
    Standard,
    Conservative,
    Aggressive,
    Insane,
}

/// How eBPF BBR treats congestion marks. Negotiation stays with the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CcEcn {
    /// Respond as the profile, or `ecn-*` in `bbr-overrides`, says.
    #[default]
    Auto,
    /// Ignore the marks.
    Off,
}

/// ecn_factor_pct, ecn_thresh_pct and ecn_classic_cut_pct in cbcc.h.
const ECN_WORDS: u32 = 0b111 << 21;

#[derive(Clone, Debug)]
struct CcOverrides(BbrOverrides);

impl<'de> Deserialize<'de> for CcOverrides {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OverridesVisitor;
        impl<'de> serde::de::Visitor<'de> for OverridesVisitor {
            type Value = CcOverrides;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a map of eBPF BBR profile overrides")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                enum Kind {
                    Gain,
                    OptionalGain,
                    Integer(std::ops::RangeInclusive<u32>),
                }
                use Kind::*;
                let mut out = BbrOverrides::default();
                while let Some(key) = map.next_key::<String>()? {
                    // Word indices in tools/kernel/ebpf/tcp-cc/cbcc.h. Word 14 is controlled by warm-start.
                    let (i, kind) = match key.as_str() {
                        "startup-pacing-gain" => (0, Gain),
                        "startup-cwnd-gain" => (1, Gain),
                        "drain-gain" => (2, Gain),
                        "cwnd-gain" => (3, Gain),
                        "probe-up-gain" => (4, Gain),
                        "probe-down-gain" => (5, Gain),
                        "full-bw-thresh" => (6, Gain),
                        "full-bw-cnt" => (7, Integer(1..=255)),
                        "startup-loss-pct" => (8, Integer(0..=100)),
                        "min-rtt-win-ms" => (9, Integer(1..=3_600_000)),
                        "probe-rtt-ms" => (10, Integer(0..=60_000)),
                        "extra-acked-gain" => (11, OptionalGain),
                        "loss-thresh-pct" => (12, Integer(0..=100)),
                        "cwnd-min-target" => (13, Integer(1..=65_535)),
                        "warm-cwnd-cap" => (15, Integer(0..=u32::MAX)),
                        "warm-rx-cwnd-cap" => (16, Integer(0..=u32::MAX)),
                        "warm-pacing-pct" => (17, Integer(0..=1000)),
                        "warm-bdp-pct" => (18, Integer(0..=1000)),
                        "warm-rounds" => (19, Integer(0..=255)),
                        "downgrade-pct" => (20, Integer(0..=100)),
                        "ecn-factor-pct" => (21, Integer(0..=100)),
                        "ecn-thresh-pct" => (22, Integer(0..=100)),
                        "ecn-classic-cut-pct" => (23, Integer(0..=90)),
                        _ => {
                            return Err(M::Error::custom(format!(
                                "unknown bbr-overrides key {key}"
                            )));
                        }
                    };
                    if out.mask & (1 << i) != 0 {
                        return Err(M::Error::custom(format!(
                            "duplicate bbr-overrides key {key}"
                        )));
                    }
                    out.values[i] = match kind {
                        Gain | OptionalGain => {
                            let gain = map.next_value::<f64>()?;
                            let scaled = (gain * 256.0).round();
                            if !(0.0..=16.0).contains(&gain)
                                || (scaled == 0.0 && matches!(kind, Gain))
                            {
                                return Err(M::Error::custom(format!(
                                    "invalid bbr-overrides.{key} gain"
                                )));
                            }
                            scaled as u32
                        }
                        Integer(range) => {
                            let value = map.next_value::<u32>()?;
                            if !range.contains(&value) {
                                return Err(M::Error::custom(format!(
                                    "bbr-overrides.{key} must be in {range:?}"
                                )));
                            }
                            value
                        }
                    };
                    out.mask |= 1 << i;
                }
                Ok(CcOverrides(out))
            }
        }
        deserializer.deserialize_map(OverridesVisitor)
    }
}

impl TcpCongestionConfig {
    /// Validate the options. `None` keeps the system default (`algorithm: system`).
    pub fn resolve(self) -> Result<Option<TcpCongestion>> {
        let prefer = match self.prefer {
            CcPrefer::Ebpf => CcImpl::Ebpf,
            CcPrefer::Kernel => CcImpl::Kernel,
        };
        match self.algorithm {
            CcAlgorithm::System => {
                ensure!(
                    self.bbr_profile.is_none()
                        && self.bbr_overrides.is_none()
                        && self.warm_start.is_none()
                        && self.ecn.is_none()
                        && self.brutal_rate.is_none()
                        && self.brutal_cwnd_gain.is_none(),
                    "tcp-congestion: algorithm system takes no other options"
                );
                Ok(None)
            }
            CcAlgorithm::Bbr => {
                ensure!(
                    self.brutal_rate.is_none() && self.brutal_cwnd_gain.is_none(),
                    "tcp-congestion: brutal-rate and brutal-cwnd-gain need algorithm brutal"
                );
                let mut overrides = self.bbr_overrides.map(|o| o.0).unwrap_or_default();
                if self.ecn == Some(CcEcn::Off) {
                    ensure!(
                        overrides.mask & ECN_WORDS == 0,
                        "tcp-congestion: ecn off conflicts with ecn-* in bbr-overrides"
                    );
                    // The words are still zero, so selecting them disables each response.
                    overrides.mask |= ECN_WORDS;
                }
                Ok(Some(TcpCongestion::Bbr {
                    profile: match self.bbr_profile.unwrap_or_default() {
                        CcProfile::Standard => BbrProfile::Standard,
                        CcProfile::Conservative => BbrProfile::Conservative,
                        CcProfile::Aggressive => BbrProfile::Aggressive,
                        CcProfile::Insane => BbrProfile::Insane,
                    },
                    overrides,
                    warm_start: self.warm_start.unwrap_or(true),
                    prefer,
                }))
            }
            CcAlgorithm::Brutal => {
                ensure!(
                    self.bbr_profile.is_none()
                        && self.bbr_overrides.is_none()
                        && self.warm_start.is_none()
                        && self.ecn.is_none(),
                    "tcp-congestion: bbr-profile, bbr-overrides, warm-start and ecn need algorithm bbr"
                );
                let rate = self
                    .brutal_rate
                    .context("tcp-congestion: algorithm brutal requires brutal-rate")?;
                ensure!(
                    BRUTAL_RATE_RANGE.contains(&rate),
                    "tcp-congestion: brutal-rate must be between 500 Kbps and 1 Tbps"
                );
                let gain = self.brutal_cwnd_gain.unwrap_or(2.0);
                let tenths = (gain * 10.0).round();
                ensure!(
                    gain.is_finite()
                        && BRUTAL_GAIN_RANGE.contains(&(tenths as u32))
                        && tenths >= 0.0,
                    "tcp-congestion: brutal-cwnd-gain must be between 0.5 and 8.0"
                );
                Ok(Some(TcpCongestion::Brutal {
                    rate,
                    cwnd_gain: tenths as u32,
                    prefer,
                }))
            }
        }
    }
}
