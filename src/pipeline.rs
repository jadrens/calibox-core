//! Pre-compiled datapath stage table (`DatapathPipeline`).
//!
//! Runtime feature flags (`sniffing`, `mitm_active`, `stats_active`, `tcp_splice`) pack into a
//! 4-bit mask that indexes a `const` table of 16 static stage pipelines. Hot TCP/UDP paths load
//! a `&'static DatapathPipeline` via a single relaxed `AtomicU8::load` — zero locks, zero
//! `Arc` refcount traffic, and zero allocations. Disabled stages are physically absent
//! from the active slices so they are never entered on the datapath.

use std::sync::atomic::{AtomicU8, Ordering};

/// Runtime feature flags controlling which optional stages are compiled into the active
/// datapath pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineFlags {
    pub sniffing: bool,
    pub mitm_active: bool,
    pub stats_active: bool,
    pub tcp_splice: bool,
}

impl Default for PipelineFlags {
    fn default() -> Self {
        Self {
            sniffing: false,
            mitm_active: false,
            stats_active: false,
            tcp_splice: true,
        }
    }
}

impl PipelineFlags {
    pub const BIT_SNIFFING: u8 = 1 << 0;
    pub const BIT_MITM_ACTIVE: u8 = 1 << 1;
    pub const BIT_STATS_ACTIVE: u8 = 1 << 2;
    pub const BIT_TCP_SPLICE: u8 = 1 << 3;

    #[inline(always)]
    pub const fn index(self) -> u8 {
        (self.sniffing as u8)
            | ((self.mitm_active as u8) << 1)
            | ((self.stats_active as u8) << 2)
            | ((self.tcp_splice as u8) << 3)
    }

    #[inline(always)]
    pub const fn from_index(index: u8) -> Self {
        Self {
            sniffing: (index & Self::BIT_SNIFFING) != 0,
            mitm_active: (index & Self::BIT_MITM_ACTIVE) != 0,
            stats_active: (index & Self::BIT_STATS_ACTIVE) != 0,
            tcp_splice: (index & Self::BIT_TCP_SPLICE) != 0,
        }
    }
}

/// Pre-dispatch TCP stages executed before routing decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub enum TcpPreStage {
    Sniff,
}

/// Post-dispatch TCP interception stages executed before outbound transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub enum TcpInterceptStage {
    IcmpTunnel,
    MitmCapture,
}

/// TCP outbound transport stages tried in order until one handles the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub enum TcpTransportStage {
    DirectRelay,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    DirectSplice,
    CopyBidirectional,
}

/// UDP session wrapper layers applied in order around the raw outbound association.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpLayerStage {
    SwitchUdp,
    AccountLimit,
    StatsMeter,
}

/// Outcome returned by a pipeline stage indicating whether execution should proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub enum StageOutcome {
    Continue,
    Handled,
}

/// Human-readable names of the active stages in a [`DatapathPipeline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct PipelineStageNames {
    pub tcp_pre_dispatch: &'static [&'static str],
    pub tcp_intercept: &'static [&'static str],
    pub tcp_transport: &'static [&'static str],
    pub udp_session_layers: &'static [&'static str],
}

/// Immutable, statically allocated stage lists for a specific [`PipelineFlags`] state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatapathPipeline {
    pub flags: PipelineFlags,
    pub tcp_pre_dispatch: &'static [TcpPreStage],
    pub tcp_intercept: &'static [TcpInterceptStage],
    pub tcp_transport: &'static [TcpTransportStage],
    pub udp_session_layers: &'static [UdpLayerStage],
}

impl DatapathPipeline {
    /// Returns static string names for every stage present in this compiled pipeline.
    #[allow(dead_code)]
    pub const fn stage_names(&self) -> PipelineStageNames {
        let tcp_pre_dispatch: &'static [&'static str] = if self.flags.sniffing {
            &["sniff"]
        } else {
            &[]
        };
        let tcp_intercept: &'static [&'static str] = if self.flags.mitm_active {
            &["icmp_tunnel", "mitm_capture"]
        } else {
            &["icmp_tunnel"]
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let tcp_transport: &'static [&'static str] = if self.flags.tcp_splice {
            &["direct_relay", "direct_splice", "copy_bidirectional"]
        } else {
            &["copy_bidirectional"]
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let tcp_transport: &'static [&'static str] = if self.flags.tcp_splice {
            &["direct_relay", "copy_bidirectional"]
        } else {
            &["copy_bidirectional"]
        };
        let udp_session_layers: &'static [&'static str] = if self.flags.stats_active {
            &["switch_udp", "account_limit", "stats_meter"]
        } else {
            &["switch_udp", "account_limit"]
        };
        PipelineStageNames {
            tcp_pre_dispatch,
            tcp_intercept,
            tcp_transport,
            udp_session_layers,
        }
    }
}

const fn build_pipeline(index: u8) -> DatapathPipeline {
    let flags = PipelineFlags::from_index(index);

    let tcp_pre_dispatch: &'static [TcpPreStage] = if flags.sniffing {
        &[TcpPreStage::Sniff]
    } else {
        &[]
    };
    let tcp_intercept: &'static [TcpInterceptStage] = if flags.mitm_active {
        &[
            TcpInterceptStage::IcmpTunnel,
            TcpInterceptStage::MitmCapture,
        ]
    } else {
        &[TcpInterceptStage::IcmpTunnel]
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let tcp_transport: &'static [TcpTransportStage] = if flags.tcp_splice {
        &[
            TcpTransportStage::DirectRelay,
            TcpTransportStage::DirectSplice,
            TcpTransportStage::CopyBidirectional,
        ]
    } else {
        &[TcpTransportStage::CopyBidirectional]
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let tcp_transport: &'static [TcpTransportStage] = if flags.tcp_splice {
        &[
            TcpTransportStage::DirectRelay,
            TcpTransportStage::CopyBidirectional,
        ]
    } else {
        &[TcpTransportStage::CopyBidirectional]
    };
    let udp_session_layers: &'static [UdpLayerStage] = if flags.stats_active {
        &[
            UdpLayerStage::SwitchUdp,
            UdpLayerStage::AccountLimit,
            UdpLayerStage::StatsMeter,
        ]
    } else {
        &[UdpLayerStage::SwitchUdp, UdpLayerStage::AccountLimit]
    };

    DatapathPipeline {
        flags,
        tcp_pre_dispatch,
        tcp_intercept,
        tcp_transport,
        udp_session_layers,
    }
}

/// Pre-compiled table indexed by `PipelineFlags::index()` (`0..16`).
const PIPELINE_TABLE: [DatapathPipeline; 16] = [
    build_pipeline(0),
    build_pipeline(1),
    build_pipeline(2),
    build_pipeline(3),
    build_pipeline(4),
    build_pipeline(5),
    build_pipeline(6),
    build_pipeline(7),
    build_pipeline(8),
    build_pipeline(9),
    build_pipeline(10),
    build_pipeline(11),
    build_pipeline(12),
    build_pipeline(13),
    build_pipeline(14),
    build_pipeline(15),
];

/// Lock-free atomic handle selecting the active [`DatapathPipeline`] from [`PIPELINE_TABLE`].
pub struct CompiledPipeline(AtomicU8);

impl Default for CompiledPipeline {
    fn default() -> Self {
        Self::new(PipelineFlags::default())
    }
}

impl CompiledPipeline {
    /// Creates a new handle initialized to the compiled pipeline for `flags`.
    pub const fn new(flags: PipelineFlags) -> Self {
        Self(AtomicU8::new(flags.index()))
    }

    /// Loads the currently active static pipeline with a single relaxed atomic load.
    #[inline(always)]
    pub fn load(&self) -> &'static DatapathPipeline {
        let idx = (self.0.load(Ordering::Relaxed) & 0b1111) as usize;
        &PIPELINE_TABLE[idx]
    }

    /// Atomically replaces all pipeline flags at once.
    #[inline]
    pub fn reconfigure(&self, flags: PipelineFlags) {
        self.0.store(flags.index(), Ordering::Release);
    }

    /// Returns the currently active [`PipelineFlags`].
    #[inline]
    #[allow(dead_code)]
    pub fn flags(&self) -> PipelineFlags {
        PipelineFlags::from_index(self.0.load(Ordering::Relaxed))
    }

    #[inline]
    fn set_bit(&self, mask: u8, enabled: bool) {
        if enabled {
            self.0.fetch_or(mask, Ordering::Release);
        } else {
            self.0.fetch_and(!mask, Ordering::Release);
        }
    }

    /// Atomically enables or disables the `sniffing` bit without clobbering other flags.
    #[inline]
    pub fn set_sniffing(&self, enabled: bool) {
        self.set_bit(PipelineFlags::BIT_SNIFFING, enabled);
    }

    /// Atomically enables or disables the `mitm_active` bit without clobbering other flags.
    #[inline]
    pub fn set_mitm_active(&self, enabled: bool) {
        self.set_bit(PipelineFlags::BIT_MITM_ACTIVE, enabled);
    }

    /// Atomically enables or disables the `stats_active` bit without clobbering other flags.
    #[inline]
    pub fn set_stats_active(&self, enabled: bool) {
        self.set_bit(PipelineFlags::BIT_STATS_ACTIVE, enabled);
    }

    /// Atomically enables or disables the `tcp_splice` bit without clobbering other flags.
    #[inline]
    #[allow(dead_code)]
    pub fn set_tcp_splice(&self, enabled: bool) {
        self.set_bit(PipelineFlags::BIT_TCP_SPLICE, enabled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_sixteen_flag_combinations_map_cleanly() {
        for mask in 0u8..16 {
            let flags = PipelineFlags::from_index(mask);
            assert_eq!(flags.index(), mask);

            let compiled = CompiledPipeline::new(flags);
            let pipe = compiled.load();
            assert_eq!(pipe.flags, flags);
            assert_eq!(compiled.flags(), flags);

            // Sniffing omitted completely when disabled.
            if flags.sniffing {
                assert_eq!(pipe.tcp_pre_dispatch, &[TcpPreStage::Sniff]);
                assert_eq!(pipe.stage_names().tcp_pre_dispatch, &["sniff"]);
            } else {
                assert!(pipe.tcp_pre_dispatch.is_empty());
                assert!(pipe.stage_names().tcp_pre_dispatch.is_empty());
            }

            // MitmCapture omitted completely when disabled.
            assert!(pipe.tcp_intercept.contains(&TcpInterceptStage::IcmpTunnel));
            assert_eq!(
                pipe.tcp_intercept.contains(&TcpInterceptStage::MitmCapture),
                flags.mitm_active
            );
            if flags.mitm_active {
                assert_eq!(
                    pipe.tcp_intercept,
                    &[
                        TcpInterceptStage::IcmpTunnel,
                        TcpInterceptStage::MitmCapture,
                    ]
                );
                assert_eq!(
                    pipe.stage_names().tcp_intercept,
                    &["icmp_tunnel", "mitm_capture"]
                );
            } else {
                assert_eq!(pipe.tcp_intercept, &[TcpInterceptStage::IcmpTunnel]);
                assert_eq!(pipe.stage_names().tcp_intercept, &["icmp_tunnel"]);
            }

            // Transport list respects tcp_splice flag.
            if flags.tcp_splice {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    assert_eq!(
                        pipe.tcp_transport,
                        &[
                            TcpTransportStage::DirectRelay,
                            TcpTransportStage::DirectSplice,
                            TcpTransportStage::CopyBidirectional,
                        ]
                    );
                    assert_eq!(
                        pipe.stage_names().tcp_transport,
                        &["direct_relay", "direct_splice", "copy_bidirectional"]
                    );
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    assert_eq!(
                        pipe.tcp_transport,
                        &[
                            TcpTransportStage::DirectRelay,
                            TcpTransportStage::CopyBidirectional,
                        ]
                    );
                    assert_eq!(
                        pipe.stage_names().tcp_transport,
                        &["direct_relay", "copy_bidirectional"]
                    );
                }
            } else {
                assert_eq!(pipe.tcp_transport, &[TcpTransportStage::CopyBidirectional]);
                assert_eq!(pipe.stage_names().tcp_transport, &["copy_bidirectional"]);
            }

            // StatsMeter omitted completely when disabled.
            assert_eq!(
                pipe.udp_session_layers.contains(&UdpLayerStage::StatsMeter),
                flags.stats_active
            );
            if flags.stats_active {
                assert_eq!(
                    pipe.udp_session_layers,
                    &[
                        UdpLayerStage::SwitchUdp,
                        UdpLayerStage::AccountLimit,
                        UdpLayerStage::StatsMeter,
                    ]
                );
                assert_eq!(
                    pipe.stage_names().udp_session_layers,
                    &["switch_udp", "account_limit", "stats_meter"]
                );
            } else {
                assert_eq!(
                    pipe.udp_session_layers,
                    &[UdpLayerStage::SwitchUdp, UdpLayerStage::AccountLimit]
                );
                assert_eq!(
                    pipe.stage_names().udp_session_layers,
                    &["switch_udp", "account_limit"]
                );
            }
        }
    }

    #[test]
    fn disabled_features_are_absent_from_default_pipeline() {
        let compiled = CompiledPipeline::default();
        let pipe = compiled.load();
        assert_eq!(
            pipe.flags,
            PipelineFlags {
                sniffing: false,
                mitm_active: false,
                stats_active: false,
                tcp_splice: true,
            }
        );
        assert!(pipe.tcp_pre_dispatch.is_empty());
        assert!(!pipe.tcp_intercept.contains(&TcpInterceptStage::MitmCapture));
        assert!(!pipe.udp_session_layers.contains(&UdpLayerStage::StatsMeter));
    }

    #[test]
    fn reconfigure_and_individual_setters_do_not_clobber() {
        let compiled = CompiledPipeline::default();

        compiled.set_sniffing(true);
        assert_eq!(
            compiled.flags(),
            PipelineFlags {
                sniffing: true,
                mitm_active: false,
                stats_active: false,
                tcp_splice: true,
            }
        );

        compiled.set_tcp_splice(false);
        assert_eq!(
            compiled.flags(),
            PipelineFlags {
                sniffing: true,
                mitm_active: false,
                stats_active: false,
                tcp_splice: false,
            }
        );
        assert_eq!(
            compiled.load().tcp_transport,
            &[TcpTransportStage::CopyBidirectional]
        );

        compiled.set_stats_active(true);
        compiled.set_mitm_active(true);
        assert_eq!(
            compiled.flags(),
            PipelineFlags {
                sniffing: true,
                mitm_active: true,
                stats_active: true,
                tcp_splice: false,
            }
        );

        compiled.set_sniffing(false);
        compiled.set_mitm_active(false);
        compiled.set_tcp_splice(true);
        assert_eq!(
            compiled.flags(),
            PipelineFlags {
                sniffing: false,
                mitm_active: false,
                stats_active: true,
                tcp_splice: true,
            }
        );

        compiled.reconfigure(PipelineFlags {
            sniffing: true,
            mitm_active: true,
            stats_active: false,
            tcp_splice: false,
        });
        let pipe = compiled.load();
        assert_eq!(pipe.tcp_pre_dispatch, &[TcpPreStage::Sniff]);
        assert!(pipe.tcp_intercept.contains(&TcpInterceptStage::MitmCapture));
        assert!(!pipe.udp_session_layers.contains(&UdpLayerStage::StatsMeter));
        assert_eq!(pipe.tcp_transport, &[TcpTransportStage::CopyBidirectional]);
    }

    #[test]
    fn concurrent_flag_updates_preserve_distinct_bits() {
        use std::sync::Arc;
        use std::thread;

        let compiled = Arc::new(CompiledPipeline::default());
        let c1 = Arc::clone(&compiled);
        let c2 = Arc::clone(&compiled);
        let c3 = Arc::clone(&compiled);
        let c4 = Arc::clone(&compiled);

        let t1 = thread::spawn(move || {
            for _ in 0..10_000 {
                c1.set_sniffing(true);
                c1.set_sniffing(false);
            }
            c1.set_sniffing(true);
        });
        let t2 = thread::spawn(move || {
            for _ in 0..10_000 {
                c2.set_mitm_active(true);
                c2.set_mitm_active(false);
            }
            c2.set_mitm_active(false);
        });
        let t3 = thread::spawn(move || {
            for _ in 0..10_000 {
                c3.set_stats_active(true);
                c3.set_stats_active(false);
            }
            c3.set_stats_active(true);
        });
        let t4 = thread::spawn(move || {
            for _ in 0..10_000 {
                c4.set_tcp_splice(false);
                c4.set_tcp_splice(true);
            }
            c4.set_tcp_splice(false);
        });

        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();
        t4.join().unwrap();

        assert_eq!(
            compiled.flags(),
            PipelineFlags {
                sniffing: true,
                mitm_active: false,
                stats_active: true,
                tcp_splice: false,
            }
        );
    }
}
