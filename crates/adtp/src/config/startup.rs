use serde::{Deserialize, Serialize};

use crate::error::{AdtpError, Result};

use super::protocol::{AdtpMode, CcAlgo, CongestionConfig};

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

    pub(super) fn validate(self, cc: CongestionConfig) -> Result<()> {
        if self != Self::Normal
            && (cc.ml_startup || !matches!(cc.algo, CcAlgo::Auto | CcAlgo::Bbr3))
        {
            return Err(AdtpError::InvalidConfig(
                "non-default startup requires FEC or retransmit auto/bbr3 with ml-startup disabled"
                    .into(),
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
    pub(super) fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn initial_cwnd(&self, tier: Startup) -> u64 {
        self.initial_cwnd_kib
            .map_or_else(|| tier.initial_cwnd(), |n| u64::from(n) * 1024)
    }

    pub(crate) fn initial_pacing(&self, tier: Startup) -> u64 {
        self.initial_pacing_mib_s
            .map_or_else(|| tier.initial_pacing(), |n| u64::from(n) * 1024 * 1024)
    }

    pub(crate) fn warm_cap(&self, tier: Startup) -> u64 {
        self.warm_cap_kib
            .map_or_else(|| tier.warm_cap(), |n| u64::from(n) * 1024)
    }

    pub(crate) fn growth_percent(&self, tier: Startup) -> u64 {
        self.ack_growth_percent
            .map_or_else(|| tier.growth_quarters() * 25, u64::from)
    }

    pub(crate) fn probe_percent(&self, tier: Startup) -> u64 {
        self.probe_limit_percent.map_or_else(
            || match tier {
                Startup::Conservative => 90,
                Startup::Normal => 100,
                Startup::Aggressive => 125,
                Startup::Insane => 0,
            },
            u64::from,
        )
    }

    pub(super) fn validate(
        &self,
        tier: Startup,
        mode: AdtpMode,
        cc: CongestionConfig,
    ) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        if cc.ml_startup || !matches!(cc.algo, CcAlgo::Auto | CcAlgo::Bbr3) {
            return Err(AdtpError::InvalidConfig(
                "startup-overrides requires FEC or retransmit auto/bbr3 with ml-startup disabled"
                    .into(),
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
