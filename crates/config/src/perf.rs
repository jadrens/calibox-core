use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerfProfile {
    LowMemory,
    #[default]
    Balanced,
    MaxThroughput,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpMatcherMode {
    #[default]
    Auto,
    BinarySearch,
    #[serde(rename = "dir24-8")]
    Dir24_8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DomainMatcherMode {
    #[default]
    Auto,
    Compact,
    Fast,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimdMode {
    #[default]
    Auto,
    Scalar,
    Simd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedIpMatcher {
    BinarySearch,
    Dir24_8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedDomainMatcher {
    Compact,
    Fast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedSimd {
    Scalar,
    Simd,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PerfConfig {
    pub profile: PerfProfile,
    pub ip_matcher: IpMatcherMode,
    pub domain_matcher: DomainMatcherMode,
    pub checksum: SimdMode,
    pub salamander_xor: SimdMode,
    pub gf256_fec: SimdMode,
    pub relay_buffer_kb: Option<usize>,
    pub splice_pipe_kb: Option<usize>,
    pub tun_tcp_buffer_kb: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedPerf {
    pub profile: PerfProfile,
    pub ip_matcher: ResolvedIpMatcher,
    pub domain_matcher: ResolvedDomainMatcher,
    pub checksum: ResolvedSimd,
    pub salamander_xor: ResolvedSimd,
    pub gf256_fec: ResolvedSimd,
    pub relay_buffer_bytes: usize,
    pub splice_pipe_bytes: usize,
    pub tun_tcp_buffer_bytes: u32,
}

/// Runtime CPU SIMD capability check (AVX2/SSE2 on x86_64, NEON on aarch64).
pub fn cpu_supports_simd() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2") || std::arch::is_x86_feature_detected!("sse2")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("neon")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

impl PerfConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(kb) = self.relay_buffer_kb {
            ensure!(
                (4..=1024).contains(&kb),
                "perf.relay-buffer-kb must be between 4 and 1024"
            );
        }
        if let Some(kb) = self.splice_pipe_kb {
            ensure!(
                (16..=1024).contains(&kb),
                "perf.splice-pipe-kb must be between 16 and 1024"
            );
        }
        if let Some(kb) = self.tun_tcp_buffer_kb {
            ensure!(
                (8..=256).contains(&kb),
                "perf.tun-tcp-buffer-kb must be between 8 and 256"
            );
        }
        Ok(())
    }

    pub fn resolve(&self) -> ResolvedPerf {
        self.resolve_with_simd(cpu_supports_simd())
    }

    pub fn resolve_with_simd(&self, simd_supported: bool) -> ResolvedPerf {
        let auto_simd = if simd_supported {
            ResolvedSimd::Simd
        } else {
            ResolvedSimd::Scalar
        };
        let ip_matcher = match self.ip_matcher {
            IpMatcherMode::Auto => match self.profile {
                PerfProfile::LowMemory | PerfProfile::Balanced => ResolvedIpMatcher::BinarySearch,
                PerfProfile::MaxThroughput => ResolvedIpMatcher::Dir24_8,
            },
            IpMatcherMode::BinarySearch => ResolvedIpMatcher::BinarySearch,
            IpMatcherMode::Dir24_8 => ResolvedIpMatcher::Dir24_8,
        };
        let domain_matcher = match self.domain_matcher {
            DomainMatcherMode::Auto => match self.profile {
                PerfProfile::LowMemory => ResolvedDomainMatcher::Compact,
                PerfProfile::Balanced | PerfProfile::MaxThroughput => ResolvedDomainMatcher::Fast,
            },
            DomainMatcherMode::Compact => ResolvedDomainMatcher::Compact,
            DomainMatcherMode::Fast => ResolvedDomainMatcher::Fast,
        };
        let checksum = match self.checksum {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let salamander_xor = match self.salamander_xor {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let gf256_fec = match self.gf256_fec {
            SimdMode::Auto => auto_simd,
            SimdMode::Scalar => ResolvedSimd::Scalar,
            SimdMode::Simd => ResolvedSimd::Simd,
        };
        let relay_buffer_kb = self.relay_buffer_kb.unwrap_or(match self.profile {
            PerfProfile::LowMemory => 16,
            PerfProfile::Balanced => 64,
            PerfProfile::MaxThroughput => 128,
        });
        let splice_pipe_kb = self.splice_pipe_kb.unwrap_or(match self.profile {
            PerfProfile::LowMemory => 64,
            PerfProfile::Balanced => 64,
            PerfProfile::MaxThroughput => 256,
        });
        let tun_tcp_buffer_kb = self.tun_tcp_buffer_kb.unwrap_or(match self.profile {
            PerfProfile::LowMemory => 16,
            PerfProfile::Balanced => 64,
            PerfProfile::MaxThroughput => 128,
        });
        ResolvedPerf {
            profile: self.profile,
            ip_matcher,
            domain_matcher,
            checksum,
            salamander_xor,
            gf256_fec,
            relay_buffer_bytes: relay_buffer_kb * 1024,
            splice_pipe_bytes: splice_pipe_kb * 1024,
            tun_tcp_buffer_bytes: (tun_tcp_buffer_kb * 1024) as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use std::path::Path;

    fn parse_with_perf(extra: &str) -> Result<Config> {
        let yaml = format!(
            "inbounds:\n  - {{ name: local, type: socks5, listen: '127.0.0.1:17891' }}\nroute:\n  - 'MATCH,DIRECT'\n{extra}\n"
        );
        Config::parse(Path::new("cfg.yaml"), &yaml)
    }

    #[test]
    fn perf_profiles_resolve_defaults_and_simd_fallback() {
        let def = parse_with_perf("").unwrap();
        assert_eq!(def.perf, PerfConfig::default());
        let r = def.perf.resolve_with_simd(true);
        assert_eq!(r.profile, PerfProfile::Balanced);
        assert_eq!(r.ip_matcher, ResolvedIpMatcher::BinarySearch);
        assert_eq!(r.domain_matcher, ResolvedDomainMatcher::Fast);
        assert_eq!(r.checksum, ResolvedSimd::Simd);
        assert_eq!(r.salamander_xor, ResolvedSimd::Simd);
        assert_eq!(r.gf256_fec, ResolvedSimd::Simd);
        assert_eq!(r.relay_buffer_bytes, 64 * 1024);
        assert_eq!(r.splice_pipe_bytes, 64 * 1024);
        assert_eq!(r.tun_tcp_buffer_bytes, 64 * 1024);

        let low = parse_with_perf("perf:\n  profile: low-memory\n").unwrap();
        let rl = low.perf.resolve_with_simd(false);
        assert_eq!(rl.ip_matcher, ResolvedIpMatcher::BinarySearch);
        assert_eq!(rl.domain_matcher, ResolvedDomainMatcher::Compact);
        assert_eq!(rl.checksum, ResolvedSimd::Scalar);
        assert_eq!(rl.salamander_xor, ResolvedSimd::Scalar);
        assert_eq!(rl.gf256_fec, ResolvedSimd::Scalar);
        assert_eq!(rl.relay_buffer_bytes, 16 * 1024);
        assert_eq!(rl.splice_pipe_bytes, 64 * 1024);
        assert_eq!(rl.tun_tcp_buffer_bytes, 16 * 1024);

        let max = parse_with_perf("perf:\n  profile: max-throughput\n").unwrap();
        let rm = max.perf.resolve_with_simd(true);
        assert_eq!(rm.ip_matcher, ResolvedIpMatcher::Dir24_8);
        assert_eq!(rm.domain_matcher, ResolvedDomainMatcher::Fast);
        assert_eq!(rm.checksum, ResolvedSimd::Simd);
        assert_eq!(rm.salamander_xor, ResolvedSimd::Simd);
        assert_eq!(rm.gf256_fec, ResolvedSimd::Simd);
        assert_eq!(rm.relay_buffer_bytes, 128 * 1024);
        assert_eq!(rm.splice_pipe_bytes, 256 * 1024);
        assert_eq!(rm.tun_tcp_buffer_bytes, 128 * 1024);
    }

    #[test]
    fn perf_individual_overrides_and_bounds_validation() {
        let custom = parse_with_perf(
            r#"
perf:
  profile: low-memory
  ip-matcher: dir24-8
  domain-matcher: fast
  checksum: scalar
  salamander-xor: simd
  gf256-fec: scalar
  relay-buffer-kb: 4
  splice-pipe-kb: 1024
  tun-tcp-buffer-kb: 256
"#,
        )
        .unwrap();
        let rc = custom.perf.resolve_with_simd(true);
        assert_eq!(rc.ip_matcher, ResolvedIpMatcher::Dir24_8);
        assert_eq!(rc.domain_matcher, ResolvedDomainMatcher::Fast);
        assert_eq!(rc.checksum, ResolvedSimd::Scalar);
        assert_eq!(rc.salamander_xor, ResolvedSimd::Simd);
        assert_eq!(rc.gf256_fec, ResolvedSimd::Scalar);
        assert_eq!(rc.relay_buffer_bytes, 4 * 1024);
        assert_eq!(rc.splice_pipe_bytes, 1024 * 1024);
        assert_eq!(rc.tun_tcp_buffer_bytes, 256 * 1024);

        for bad in [
            "perf:\n  relay-buffer-kb: 3",
            "perf:\n  relay-buffer-kb: 1025",
            "perf:\n  splice-pipe-kb: 15",
            "perf:\n  splice-pipe-kb: 1025",
            "perf:\n  tun-tcp-buffer-kb: 7",
            "perf:\n  tun-tcp-buffer-kb: 257",
            "perf:\n  unknown-field: true",
            "perf:\n  profile: turbo",
        ] {
            assert!(
                parse_with_perf(bad).is_err(),
                "invalid perf config must fail: {bad}"
            );
        }
    }
}
