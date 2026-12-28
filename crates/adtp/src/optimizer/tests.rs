use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::clock::Instant;

use crate::config::{Startup, StartupOverrides};

use super::startup::RESUME_TRAIN_BYTES;
use super::*;

#[test]
fn standalone_d0_route_shift_recovery_and_turbo_loss_x_floor() {
    // 1) Standalone record_rtt_sample 2-bucket 60-RTT upward route-shift recovery:
    // Start at 20ms RTT for 10 RTTs, then jump route base RTT to 80ms for 125 RTTs.
    let mut opt = UtilityOptimizer::new(50, 1300, 16);
    for _ in 0..10 {
        opt.on_observation(UtilityObservation {
            rtt_us: 20_000.0,
            d_avg_us: 20_200.0,
            d_p95_us: 20_800.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(opt.d0_us() <= 21_000.0);
    for _ in 0..125 {
        opt.on_observation(UtilityObservation {
            rtt_us: 80_000.0,
            d_avg_us: 80_500.0,
            d_p95_us: 82_000.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 0,
            phys_received: 800,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        opt.d0_us() >= 78_000.0,
        "standalone 2x60-RTT tracker must adopt 80ms route shift, got d0_us={}",
        opt.d0_us()
    );

    // 2) dial=100 under 3% non-congestive random loss maintains 0% FEC and x >= 1.03
    let mut turbo = UtilityOptimizer::new(100, 1300, 16);
    let mut last = turbo.decision();
    for _ in 0..35 {
        last = turbo.on_observation(UtilityObservation {
            rtt_us: 80_000.0,
            d_avg_us: 80_500.0,
            d_p95_us: 82_000.0,
            goodput_bps: 11_800_000.0,
            delivery_rate_bps: 12_100_000.0,
            phys_lost: 24,
            phys_received: 776,
            burst_len: 1.05,
            rank_deficit: 0,
        });
        assert_eq!(last.y, 0.0, "dial=100 must keep 0.0% FEC under 3% loss");
    }
    assert!(
        last.x >= 1.03,
        "dial=100 unqueued under 3% random loss must hold x >= 1.03, got x={}",
        last.x
    );
}

#[test]
fn zero_loss_suppression_even_at_dial_minus_100() {
    let mut opt = UtilityOptimizer::new(-100, 1300, 16);
    assert_eq!(opt.y(), 0.0);

    // Sustained 0% loss for 30 RTTs -> redundancy must stay strictly 0%
    for _ in 0..30 {
        let d = opt.on_observation(UtilityObservation {
            rtt_us: 20_000.0,
            d_avg_us: 20_500.0,
            d_p95_us: 21_500.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
        assert!(
            d.y < 1e-6,
            "clean link at dial=-100 must suppress FEC redundancy, got y={}",
            d.y
        );
    }

    // Sudden 5% bursty loss -> must immediately ramp redundancy up!
    let d_loss = opt.on_observation(UtilityObservation {
        rtt_us: 21_000.0,
        d_avg_us: 21_500.0,
        d_p95_us: 25_000.0,
        goodput_bps: 8_500_000.0,
        delivery_rate_bps: 9_000_000.0,
        phys_lost: 10,
        phys_received: 190,
        burst_len: 2.5,
        rank_deficit: 2,
    });
    assert!(
        d_loss.y > 0.15,
        "loss onset at dial=-100 must ramp FEC immediately, got y={}",
        d_loss.y
    );

    // Return to sustained 0% loss -> must converge back to 0%
    let mut final_y = d_loss.y;
    for _ in 0..25 {
        final_y = opt
            .on_observation(UtilityObservation {
                rtt_us: 20_000.0,
                d_avg_us: 20_200.0,
                d_p95_us: 21_000.0,
                goodput_bps: 10_000_000.0,
                delivery_rate_bps: 10_000_000.0,
                phys_lost: 0,
                phys_received: 200,
                burst_len: 1.0,
                rank_deficit: 0,
            })
            .y;
    }
    assert!(
        final_y < 1e-6,
        "returning to clean link must decay FEC back to 0, got y={final_y}"
    );
}

#[test]
fn dial_failure_prob_and_weights() {
    assert!((target_failure_prob(0) - 1e-2).abs() < 1e-9);
    assert!((target_failure_prob(-50) - 1e-4).abs() < 1e-9);
    assert!((target_failure_prob(-100) - 1e-6).abs() < 1e-9);

    for dial in [-100, -50, 0, 50, 100] {
        let w = UtilityWeights::from_dial(dial);
        assert!((w.a_goodput + w.b_avg_delay + w.c_p95_delay - 1.0).abs() < 1e-9);
    }

    // Under 5% loss, lower dial -> higher analytic redundancy
    let y_hi = analytic_redundancy(0.05, 2.0, 16, 100);
    let y_mid = analytic_redundancy(0.05, 2.0, 16, 0);
    let y_lo = analytic_redundancy(0.05, 2.0, 16, -100);
    assert!(y_hi < y_mid && y_mid < y_lo);
}

#[test]
fn fast_guardrail_backs_off_on_queue_inflation() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    for _ in 0..10 {
        opt.on_observation(UtilityObservation {
            rtt_us: 20_000.0,
            d_avg_us: 20_500.0,
            d_p95_us: 21_000.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    let x_before = opt.x();
    // Sustained queue inflation (>= 2 consecutive RTTs without throughput growth) triggers backoff
    let mut d_after = opt.decision();
    for _ in 0..2 {
        d_after = opt.on_observation(UtilityObservation {
            rtt_us: 45_000.0,
            d_avg_us: 45_000.0,
            d_p95_us: 60_000.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        d_after.x < x_before,
        "sustained queue inflation must trigger fast guardrail backoff: before={x_before}, after={}",
        d_after.x
    );
}

#[test]
fn absolute_deadband_protects_loopback_and_wifi_jitter() {
    // 1) Sub-ms loopback (D0 = 0.25 ms) with 0.8 ms OS scheduling jitter:
    // utility must suffer zero delay penalty and cwnd/pacing must stay unlocked.
    let u_lo = evaluate_utility(100_000_000.0, 100_000_000.0, 250.0, 1_000.0, 2_500.0, 0);
    assert!(
        (u_lo - 1.0).abs() < 1e-9,
        "sub-ms loopback within deadband must have U=1.0, got {u_lo}"
    );

    let mut opt_lo = UtilityOptimizer::new(0, 1300, 16);
    for i in 0..20 {
        let jitter = if i % 2 == 0 { 250.0 } else { 1_200.0 };
        let d = opt_lo.on_observation(UtilityObservation {
            rtt_us: jitter,
            d_avg_us: 700.0,
            d_p95_us: 1_400.0,
            goodput_bps: 120_000_000.0,
            delivery_rate_bps: 120_000_000.0,
            phys_lost: 0,
            phys_received: 1000,
            burst_len: 1.0,
            rank_deficit: 0,
        });
        assert!(
            d.cwnd_bytes >= 1536 * 1024,
            "loopback cwnd must stay unlocked (>= 1.5 MiB), got {}",
            d.cwnd_bytes
        );
        assert!(
            d.pacing_rate_bps >= 1_000_000_000.0,
            "loopback pacing must stay unlocked, got {}",
            d.pacing_rate_bps
        );
    }

    // 2) High-jitter Wi-Fi (40 ms base + 15-25 ms random jitter) must not collapse x
    let mut opt_wifi = UtilityOptimizer::new(0, 1300, 16);
    for i in 0..30 {
        let jitter = ((i * 7) % 25) as f64 * 1_000.0;
        let rtt = 40_000.0 + jitter;
        opt_wifi.on_observation(UtilityObservation {
            rtt_us: rtt,
            d_avg_us: 50_000.0,
            d_p95_us: 64_000.0,
            goodput_bps: 20_000_000.0,
            delivery_rate_bps: 20_000_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        opt_wifi.x() >= 0.85,
        "Wi-Fi random jitter without saturation must not collapse x, got x={}",
        opt_wifi.x()
    );
}

#[test]
fn wifi_isolated_400ms_spike_does_not_collapse_bandwidth_or_x() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    // Warm up on a 20 ms, 40 Mbps Wi-Fi link
    for _ in 0..10 {
        opt.on_observation(UtilityObservation {
            rtt_us: 20_000.0,
            d_avg_us: 22_000.0,
            d_p95_us: 26_000.0,
            goodput_bps: 40_000_000.0,
            delivery_rate_bps: 40_000_000.0,
            phys_lost: 0,
            phys_received: 250,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    // Inject periodic isolated 400 ms Wi-Fi beacon/roaming spikes every 6 RTTs
    for i in 0..24 {
        let is_spike = i % 6 == 0;
        opt.on_observation(UtilityObservation {
            rtt_us: if is_spike { 400_000.0 } else { 21_000.0 },
            d_avg_us: if is_spike { 60_000.0 } else { 25_000.0 },
            d_p95_us: 400_000.0,
            goodput_bps: if is_spike { 2_000_000.0 } else { 38_000_000.0 },
            delivery_rate_bps: if is_spike { 2_000_000.0 } else { 38_000_000.0 },
            phys_lost: if is_spike { 2 } else { 0 },
            phys_received: if is_spike { 18 } else { 240 },
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        opt.x() >= 0.85,
        "isolated 400 ms Wi-Fi spikes must not collapse x, got x={}",
        opt.x()
    );
    assert!(
        opt.bw.bw_est_bps >= 30_000_000.0,
        "isolated 400 ms Wi-Fi spikes must not collapse bw_est_bps, got {}",
        opt.bw.bw_est_bps
    );
}

#[test]
fn ge_wireless_burst_does_not_falsely_trigger_policer_cliff() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    // Simulate 100 ms wireless link with ~8% Gilbert-Elliott bursty loss
    for i in 0..25 {
        let burst_hit = i % 5 == 2;
        opt.on_observation(UtilityObservation {
            rtt_us: 102_000.0,
            d_avg_us: 103_000.0,
            d_p95_us: 108_000.0,
            goodput_bps: 8_000_000.0,
            delivery_rate_bps: 9_000_000.0,
            phys_lost: if burst_hit { 16 } else { 4 },
            phys_received: if burst_hit { 34 } else { 96 },
            burst_len: if burst_hit { 3.0 } else { 2.0 },
            rank_deficit: if burst_hit { 2 } else { 0 },
        });
    }
    assert_eq!(
        opt.policer.policer_bw_cap_bps, None,
        "GE wireless bursts must not falsely engage policer_bw_cap_bps"
    );
    assert!(
        opt.y() >= 0.15,
        "GE wireless bursts at dial=0 must keep FEC active, got y={}",
        opt.y()
    );
}

#[test]
fn simulated_tail_delay_ignores_link_jitter_and_tracks_loss_and_fec() {
    // 1) Pure 0% loss -> simulated D_avg and D_p95 equal D0 regardless of FEC
    let pf0 = fec_block_fail_prob(0.0, 1.0, 16, 0.0);
    assert_eq!(pf0, 0.0);
    let (avg0, p95_0) = simulate_delivery_delay_us(20_000.0, 0.0, pf0);
    assert!((avg0 - 20_000.0).abs() < 1e-6);
    assert!((p95_0 - 20_000.0).abs() < 1e-6);

    // 2) 8% GE loss without FEC (y=0) -> P_fail=0.08 >= 0.05 -> D_p95 jumps >= 2 * D0
    let pf_no_fec = fec_block_fail_prob(0.08, 2.0, 16, 0.0);
    assert!((pf_no_fec - 0.08).abs() < 1e-6);
    let (_, p95_no_fec) = simulate_delivery_delay_us(100_000.0, 0.0, pf_no_fec);
    assert!(
        p95_no_fec >= 200_000.0,
        "expected >= 2*D0 tail, got {p95_no_fec}"
    );

    // 3) 8% GE loss with 35% FEC -> P_fail drops well below 0.05 -> D_p95 collapses back near D0
    let pf_with_fec = fec_block_fail_prob(0.08, 2.0, 16, 0.35);
    assert!(
        pf_with_fec < 0.03,
        "expected P_fail < 0.03, got {pf_with_fec}"
    );
    let (_, p95_with_fec) = simulate_delivery_delay_us(100_000.0, 0.0, pf_with_fec);
    assert!(
        p95_with_fec < 115_000.0,
        "FEC should pull simulated P95 back near D0, got {p95_with_fec}"
    );
}

#[test]
fn shallow_policer_model_locks_wmax_and_suppresses_useless_fec() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    // Clean warmup at 20 Mbps, 40 ms RTT
    for _ in 0..4 {
        opt.on_observation(UtilityObservation {
            rtt_us: 40_000.0,
            d_avg_us: 40_500.0,
            d_p95_us: 41_000.0,
            goodput_bps: 2_400_000.0,
            delivery_rate_bps: 2_400_000.0,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    // Overshoot shallow 32 KiB policer: 20% tail-drop with 0 ms queue growth
    opt.on_observation(UtilityObservation {
        rtt_us: 41_000.0,
        d_avg_us: 41_000.0,
        d_p95_us: 42_000.0,
        goodput_bps: 2_200_000.0,
        delivery_rate_bps: 2_200_000.0,
        phys_lost: 40,
        phys_received: 160,
        burst_len: 1.2,
        rank_deficit: 0,
    });
    assert!(
        opt.policer.w_max_ratio.is_some(),
        "shallow policer cliff must identify w_max_ratio"
    );
    assert!(
        opt.y() <= 0.01,
        "shallow policer with clean baseline must suppress useless FEC, got y={}",
        opt.y()
    );
    // Subsequent steady RTTs under the policer must keep FEC suppressed
    for _ in 0..6 {
        opt.on_observation(UtilityObservation {
            rtt_us: 40_500.0,
            d_avg_us: 40_500.0,
            d_p95_us: 41_500.0,
            goodput_bps: 2_350_000.0,
            delivery_rate_bps: 2_350_000.0,
            phys_lost: 2,
            phys_received: 198,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        opt.y() <= 0.02,
        "steady shallow policer must keep FEC near 0, got y={}",
        opt.y()
    );
}

#[test]
fn exponential_startup_and_self_learning_probe_bw() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    let init_aggr = opt.probe_aggressiveness();

    // ColdStart grows the initial window on newly acknowledged bytes.
    let d0 = opt.decision();
    opt.on_ack_progress(d0.cwnd_bytes as u64);
    let d1 = opt.decision();
    assert!(
        d1.cwnd_bytes as f64 >= d0.cwnd_bytes as f64 * 2.0,
        "ColdStart must grow exponentially (>=2.0x/RTT): {} -> {}",
        d0.cwnd_bytes,
        d1.cwnd_bytes
    );

    // Ramp cleanly on a 10 MB/s pipe until Steady
    for i in 0..8 {
        let bw = if i < 2 {
            2_000_000.0 * (i as f64 + 1.0)
        } else {
            4_000_000.0
        };
        opt.on_observation(UtilityObservation {
            rtt_us: 30_000.0,
            d_avg_us: 30_000.0,
            d_p95_us: 31_000.0,
            goodput_bps: bw,
            delivery_rate_bps: bw,
            phys_lost: 0,
            phys_received: 200,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert_eq!(opt.pacing.phase, OptPhase::Steady);

    // Now link expands 5x (4 MB/s -> 20 MB/s): probe should chain exponentially and raise aggressiveness
    let mut max_probe_x = 1.0_f64;
    let mut bw = 4_000_000.0_f64;
    for _ in 0..8 {
        if opt.pacing.probing_bw {
            bw = (bw * 1.45).min(20_000_000.0);
        }
        let dec = opt.on_observation(UtilityObservation {
            rtt_us: 30_000.0,
            d_avg_us: 30_000.0,
            d_p95_us: 31_000.0,
            goodput_bps: bw,
            delivery_rate_bps: bw,
            phys_lost: 0,
            phys_received: 250,
            burst_len: 1.0,
            rank_deficit: 0,
        });
        max_probe_x = max_probe_x.max(dec.x);
    }
    assert!(
        max_probe_x >= 1.75,
        "successful chained probes must ramp exponentially, got max_probe_x={max_probe_x:.2}"
    );
    assert!(
        opt.probe_aggressiveness() > init_aggr,
        "successful probes must self-learn higher aggressiveness: {} <= {}",
        opt.probe_aggressiveness(),
        init_aggr
    );

    // Repeated wall hits (ceiling flat at 20 MB/s) must self-decay aggressiveness and back off cooldown
    let peak_aggr = opt.probe_aggressiveness();
    for _ in 0..10 {
        opt.on_observation(UtilityObservation {
            rtt_us: 30_000.0,
            d_avg_us: 30_000.0,
            d_p95_us: 31_000.0,
            goodput_bps: 20_000_000.0,
            delivery_rate_bps: 20_000_000.0,
            phys_lost: 0,
            phys_received: 250,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(
        opt.probe_aggressiveness() < peak_aggr,
        "hitting ceiling must self-decay aggressiveness: {} >= {}",
        opt.probe_aggressiveness(),
        peak_aggr
    );
}

#[test]
fn send_history_always_wins_over_reverse_estimates() {
    let cache = PathProfileCache::default();
    let ip = IpAddr::from([192, 0, 2, 1]);
    let rx = crate::cc::RetxPath {
        reverse: true,
        rate: 16_000_000,
        rtt_us: 40_000,
        observed: Instant::now(),
    };
    cache.put_retx(ip, 1, rx, None);
    let reverse = cache.borrow_retx(ip, 1).unwrap();
    assert!(reverse.reverse);
    let tx = crate::cc::RetxPath {
        reverse: false,
        rate: 1_000_000,
        ..rx
    };
    cache.put_retx(ip, 1, tx, None);
    cache.put_retx(ip, 1, rx, None);
    let direct = cache.borrow_retx(ip, 1).unwrap();
    assert!(!direct.reverse);
    assert_eq!(direct.rate, tx.rate);
}

#[test]
fn retx_history_persists_until_lru_eviction() {
    let path = crate::cc::RetxPath {
        reverse: false,
        rate: 5_000_000,
        rtt_us: 40_000,
        observed: Instant::now(),
    };
    let a = IpAddr::from([192, 0, 2, 1]);
    let b = IpAddr::from([192, 0, 2, 2]);
    let c = IpAddr::from([192, 0, 2, 3]);
    let cache = PathProfileCache::new(2, Duration::ZERO);
    cache.put_retx(a, 1, path, None);
    cache.put_retx(b, 1, path, None);
    assert!(cache.borrow_retx(a, 2).is_none());
    let lease = cache.borrow_retx(a, 1).unwrap();
    assert!(cache.borrow_retx(a, 1).is_none());
    drop(lease);
    cache.put_retx(c, 1, path, None);
    assert_eq!(cache.len(), 2);
    assert!(cache.borrow_retx(b, 1).is_none());
    assert!(cache.borrow_retx(a, 1).is_some());
    assert!(cache.borrow_retx(a, 1).is_some());
    cache.invalidate(a);
    assert!(cache.borrow_retx(a, 1).is_none());
    cache.clear();
    assert!(cache.is_empty());
}

#[test]
fn retx_only_confirmed_probes_can_lower_their_own_peak() {
    let ip = IpAddr::from([192, 0, 2, 1]);
    let cache = PathProfileCache::default();
    assert_eq!(cache.capacity(), 128);
    let path = |rate| crate::cc::RetxPath {
        reverse: false,
        rate,
        rtt_us: 40_000,
        observed: Instant::now(),
    };
    cache.put_retx(ip, 1, path(5_000_000), None);
    cache.put_retx(ip, 1, path(1_000_000), None);
    let first = cache.borrow_retx(ip, 1).unwrap();
    assert_eq!(first.rate, 5_000_000);
    let first_weak = Arc::downgrade(&first);
    cache.put_retx(ip, 1, path(8_000_000), None);
    cache.put_retx(ip, 1, path(2_000_000), Some(&first_weak));
    let latest = cache.borrow_retx(ip, 1).unwrap();
    assert_eq!(latest.rate, 8_000_000);
    let latest_weak = Arc::downgrade(&latest);
    cache.put_retx(ip, 1, path(3_000_000), Some(&latest_weak));
    assert_eq!(cache.borrow_retx(ip, 1).unwrap().rate, 3_000_000);
}

#[test]
fn retx_weak_token_downgrades_cached_peak_after_lease_release() {
    let ip = IpAddr::from([192, 0, 2, 42]);
    let cache = PathProfileCache::default();
    let now = Instant::now();
    let initial = crate::cc::RetxPath {
        reverse: false,
        rate: 12_000_000,
        rtt_us: 50_000,
        observed: now,
    };
    cache.put_retx(ip, 1, initial, None);

    // Driver 1 borrows lease, takes Weak identity token, then releases Arc lease once Resume finishes.
    let lease1 = cache.borrow_retx(ip, 1).unwrap();
    let weak1 = Arc::downgrade(&lease1);
    assert!(
        cache.borrow_retx(ip, 1).is_none(),
        "active lease blocks concurrent borrow"
    );
    drop(lease1);

    // Concurrent driver 2 can now borrow immediately after lease release!
    let lease2 = cache
        .borrow_retx(ip, 1)
        .expect("concurrent borrow succeeds after release");
    drop(lease2);

    // 2+ RTTs later, Driver 1's PeakProbe confirms decline and saves using `weak1`.
    let declined = crate::cc::RetxPath {
        reverse: false,
        rate: 4_000_000,
        rtt_us: 50_000,
        observed: now + Duration::from_millis(200),
    };
    cache.put_retx(ip, 1, declined, Some(&weak1));
    assert_eq!(
        cache.borrow_retx(ip, 1).unwrap().rate,
        4_000_000,
        "Weak identity token must still confirm decline after Arc lease release"
    );
}

#[test]
fn fec_entries_do_not_starve_put_retx_and_store_evicts_global_lru() {
    let base = Instant::now();
    let ip1: IpAddr = "10.1.0.1".parse().unwrap();
    let ip2: IpAddr = "10.1.0.2".parse().unwrap();
    let ip3: IpAddr = "10.1.0.3".parse().unwrap();
    let ip4: IpAddr = "10.1.0.4".parse().unwrap();

    let mk_fec = |bw: f64| PathProfile {
        d0_us: 40_000.0,
        bw_est_bps: bw,
        w_max_ratio: None,
        overload_slope: 0.0,
        p_base: 0.0,
        l_burst: 1.0,
        probe_aggressiveness: 1.0,
        samples_rtts: 10,
        updated_at: base,
    };
    let mk_retx = |rate: u64, t: Instant| crate::cc::RetxPath {
        reverse: false,
        rate,
        rtt_us: 40_000,
        observed: t,
    };

    // 1) Cache full of expired FEC entries: put_retx purges expired FEC entries instead of starving.
    let cache = PathProfileCache::new(2, Duration::from_secs(10));
    cache.put_at(ip1, mk_fec(10_000_000.0), base);
    cache.put_at(ip2, mk_fec(20_000_000.0), base);
    assert_eq!(cache.len(), 2);
    let after_ttl = base + Duration::from_secs(20);
    cache.put_retx_at(ip3, 1, mk_retx(8_000_000, after_ttl), None, after_ttl);
    assert_eq!(cache.len(), 1);
    assert!(cache.borrow_retx(ip3, 1).is_some());

    // 2) Cache full of ACTIVE FEC entries: put_retx evicts oldest FEC entry instead of starving.
    let cache2 = PathProfileCache::new(2, Duration::from_secs(600));
    cache2.put_at(ip1, mk_fec(10_000_000.0), base);
    cache2.put_at(ip2, mk_fec(20_000_000.0), base);
    cache2.put_retx_at(ip3, 1, mk_retx(8_000_000, base), None, base);
    assert_eq!(cache2.len(), 2);
    assert!(
        cache2.get_at(ip1, base).is_none(),
        "oldest FEC ip1 should be evicted"
    );
    assert!(
        cache2.get_at(ip2, base).is_some(),
        "newer FEC ip2 should remain"
    );
    assert!(
        cache2.borrow_retx(ip3, 1).is_some(),
        "newly inserted retx ip3 must exist"
    );

    // 3) store() evicts globally older FEC entry instead of newer retx entry.
    // Right now ip2 was accessed (older than ip3 which was just borrowed above).
    // Touch ip3 so ip3 is strictly newer than ip2, then insert FEC ip4.
    let _ = cache2.borrow_retx(ip3, 1).unwrap();
    cache2.put_at(ip4, mk_fec(30_000_000.0), base + Duration::from_secs(1));
    assert_eq!(cache2.len(), 2);
    assert!(
        cache2.get_at(ip2, base + Duration::from_secs(1)).is_none(),
        "globally older ip2 must be evicted"
    );
    assert!(
        cache2.borrow_retx(ip3, 1).is_some(),
        "more recently accessed retx ip3 must survive"
    );
    assert!(cache2.get_at(ip4, base + Duration::from_secs(1)).is_some());
}

#[test]
fn fec_periodic_save_does_not_double_count_samples_rtts() {
    let ip: IpAddr = "192.0.2.77".parse().unwrap();
    let cache = PathProfileCache::default();
    let mut opt = UtilityOptimizer::new(0, 1200, 16);
    let obs = UtilityObservation {
        rtt_us: 40_000.0,
        d_avg_us: 40_000.0,
        d_p95_us: 41_000.0,
        goodput_bps: 5_000_000.0,
        delivery_rate_bps: 5_000_000.0,
        phys_lost: 0,
        phys_received: 100,
        burst_len: 1.0,
        rank_deficit: 0,
    };
    let mut last_saved = 0u64;

    for _ in 0..16 {
        opt.on_observation(obs);
    }
    cache.save_fec_with_delta(ip, &opt, &mut last_saved);
    assert_eq!(cache.get(ip).unwrap().samples_rtts, 16);

    for _ in 0..16 {
        opt.on_observation(obs);
    }
    cache.save_fec_with_delta(ip, &opt, &mut last_saved);
    assert_eq!(cache.get(ip).unwrap().samples_rtts, 32);

    // Repeating save with no new RTTs does not inflate samples_rtts.
    cache.save_fec_with_delta(ip, &opt, &mut last_saved);
    assert_eq!(cache.get(ip).unwrap().samples_rtts, 32);

    // 4 more RTTs on close -> total 36, not 16+32+36 = 84.
    for _ in 0..4 {
        opt.on_observation(obs);
    }
    cache.save_fec_with_delta(ip, &opt, &mut last_saved);
    assert_eq!(cache.get(ip).unwrap().samples_rtts, 36);
}

#[test]
fn path_profile_cache_enforces_lru_capacity_and_ttl() {
    let base = Instant::now();
    let cache = PathProfileCache::new(3, Duration::from_secs(60));
    let ip1: IpAddr = "10.0.0.1".parse().unwrap();
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();
    let ip3: IpAddr = "10.0.0.3".parse().unwrap();
    let ip4: IpAddr = "10.0.0.4".parse().unwrap();

    let mk = |bw: f64, d0: f64| PathProfile {
        d0_us: d0,
        bw_est_bps: bw,
        w_max_ratio: None,
        overload_slope: 0.0,
        p_base: 0.0,
        l_burst: 1.0,
        probe_aggressiveness: 1.2,
        samples_rtts: 10,
        updated_at: base,
    };

    cache.put_at(ip1, mk(10_000_000.0, 40_000.0), base);
    cache.put_at(ip2, mk(20_000_000.0, 50_000.0), base);
    cache.put_at(ip3, mk(30_000_000.0, 60_000.0), base);
    assert_eq!(cache.len(), 3);

    // Touch ip1 so ip2 becomes least-recently-used
    assert!(cache.get_at(ip1, base + Duration::from_secs(1)).is_some());
    cache.put_at(
        ip4,
        mk(40_000_000.0, 70_000.0),
        base + Duration::from_secs(2),
    );
    assert_eq!(cache.len(), 3);
    assert!(
        cache.get_at(ip2, base + Duration::from_secs(3)).is_none(),
        "LRU ip2 must be evicted"
    );
    assert!(
        cache.get_at(ip1, base + Duration::from_secs(3)).is_some(),
        "recently touched ip1 must stay"
    );
    assert!(cache.get_at(ip4, base + Duration::from_secs(3)).is_some());

    // EWMA merge on fresh update
    cache.put_at(
        ip1,
        mk(20_000_000.0, 40_000.0),
        base + Duration::from_secs(5),
    );
    let merged = cache.get_at(ip1, base + Duration::from_secs(6)).unwrap();
    assert!(
        (merged.bw_est_bps - 17_000_000.0).abs() < 1.0,
        "expected 0.3*10M + 0.7*20M = 17M"
    );

    // TTL expiry
    assert!(
        cache.get_at(ip1, base + Duration::from_secs(70)).is_none(),
        "entry past TTL must expire"
    );

    // Zero capacity disables caching
    let disabled = PathProfileCache::new(0, Duration::from_secs(60));
    disabled.put_at(ip1, mk(10_000_000.0, 40_000.0), base);
    assert!(disabled.is_empty());
    assert!(disabled.get_at(ip1, base).is_none());
}

#[test]
fn fec_queued_startup_holds_growth_until_delay_recovers() {
    let mut opt = UtilityOptimizer::new(0, 1200, 16);
    opt.bw.has_bw_sample = true;
    opt.bw.bw_est_bps = 2_500_000.0;
    opt.delay.d0_us = 40_000.0;
    opt.pacing.startup_cwnd_bytes = 200_000.0;
    let before = opt.decision();
    let now = Instant::now();
    opt.on_startup_ack(1200, false, 46_000, now);
    opt.on_ack_progress(1200);
    assert_eq!(before.cwnd_bytes, opt.decision().cwnd_bytes);
    assert!(opt.decision().pacing_rate_bps < before.pacing_rate_bps);
    opt.on_startup_ack(1200, false, 40_000, now + Duration::from_millis(10));
    opt.on_ack_progress(1200);
    assert!(opt.decision().cwnd_bytes > before.cwnd_bytes);
}

#[test]
fn fec_startup_controls_initial_window_growth_and_warm_cap() {
    for (tier, initial_kib, quarters, expected_flight) in [
        (Startup::Conservative, 12, 2, 128 * 1024),
        (Startup::Normal, 24, 7, 512 * 1024),
        (Startup::Aggressive, 48, 10, 2 * 1024 * 1024),
        (Startup::Insane, 96, 16, 4_000_000),
    ] {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        opt.set_startup(tier);
        let initial = initial_kib * 1024;
        assert_eq!(opt.decision().cwnd_bytes, initial);
        assert_eq!(opt.decision().pacing_rate_bps, tier.initial_pacing() as f64);
        opt.on_ack_progress(initial as u64);
        assert_eq!(opt.decision().cwnd_bytes, initial + initial * quarters / 4);
        let mut warm = UtilityOptimizer::new(0, 1200, 16);
        warm.set_startup(tier);
        assert!(warm.seed_from_profile(&warm_profile(100_000_000.0)));
        assert_eq!(warm.decision().cwnd_bytes, expected_flight);
        assert_eq!(warm.y(), 0.0);
    }
}

#[test]
fn fec_resume_reopens_on_moderate_growth_only_for_faster_tiers() {
    for tier in [
        Startup::Conservative,
        Startup::Normal,
        Startup::Aggressive,
        Startup::Insane,
    ] {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        opt.set_startup(tier);
        assert!(opt.seed_from_profile(&warm_profile(2_500_000.0)));
        opt.on_resume_sent(RESUME_TRAIN_BYTES);
        let start = Instant::now();
        for n in 0..=10 {
            opt.on_startup_ack(4096, false, 40_000, start + Duration::from_micros(1250 * n));
        }
        assert_eq!(opt.is_resuming_from_cache(), tier == Startup::Conservative);
    }
}

fn warm_profile(bw_est_bps: f64) -> PathProfile {
    PathProfile {
        d0_us: 40_000.0,
        bw_est_bps,
        w_max_ratio: None,
        overload_slope: 0.0,
        p_base: 0.0,
        l_burst: 1.0,
        probe_aggressiveness: 1.0,
        samples_rtts: 10,
        updated_at: Instant::now(),
    }
}

#[test]
fn fec_full_trial_requires_recent_stable_delivery_and_is_single_use() {
    let ip = "192.0.2.1".parse().unwrap();
    let cache = PathProfileCache::new(2, Duration::from_secs(600));
    let mut sender = UtilityOptimizer::new(0, 1200, 16);
    let obs = UtilityObservation {
        rtt_us: 40_000.0,
        d_avg_us: 40_000.0,
        d_p95_us: 41_000.0,
        goodput_bps: 2_500_000.0,
        delivery_rate_bps: 2_500_000.0,
        phys_lost: 0,
        phys_received: 80,
        burst_len: 1.0,
        rank_deficit: 0,
    };
    for _ in 0..8 {
        sender.on_observation(obs);
    }
    cache.save_fec(ip, &sender);
    let trial = |startup| {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        opt.set_startup(startup);
        assert!(cache.resume_fec(ip, &mut opt));
        opt.resume.resume_train.unwrap().full_trial
    };
    assert!(!trial(Startup::Conservative));
    assert!(trial(Startup::Normal));
    assert!(!trial(Startup::Normal));
    assert!(!trial(Startup::Aggressive));
    cache.save_fec(ip, &sender);
    let later = Instant::now() + Duration::from_secs(61);
    assert!(!cache.lookup(ip, later, true).unwrap().1);
    sender.on_observation(UtilityObservation {
        rtt_us: 60_000.0,
        ..obs
    });
    cache.save_fec(ip, &sender);
    assert!(!trial(Startup::Normal));
}

#[test]
fn fec_full_trial_rejects_weak_or_changed_history() {
    let mut opt = UtilityOptimizer::new(0, 1200, 16);
    let p = warm_profile(2_500_000.0);
    for profile in [
        PathProfile {
            samples_rtts: 5,
            ..p.clone()
        },
        PathProfile {
            p_base: 0.001,
            ..p.clone()
        },
        PathProfile {
            l_burst: 2.0,
            ..p.clone()
        },
        PathProfile {
            overload_slope: 0.5,
            ..p.clone()
        },
    ] {
        assert!(opt.seed_trial(&profile, true));
        assert!(!opt.resume.resume_train.as_ref().unwrap().full_trial);
    }
    assert!(opt.seed_trial(
        &PathProfile {
            w_max_ratio: Some(1.2),
            ..p.clone()
        },
        true
    ));
    assert_eq!(opt.bw.bw_est_bps, 2_000_000.0);
    let cache = PathProfileCache::new(1, Duration::from_secs(600));
    let ip = "192.0.2.1".parse().unwrap();
    cache.put(ip, p);
    cache.store(ip, warm_profile(1_250_000.0), Instant::now(), true);
    assert!(!cache.lookup(ip, Instant::now(), true).unwrap().1);
}

#[test]
fn fec_peak_reuse_requires_matching_live_acks() {
    for (eligible, step_us, loss, rtt, restored) in [
        (true, 1600, false, 40_000, true),
        (false, 1600, false, 40_000, false),
        (true, 2600, false, 40_000, false),
        (true, 1600, true, 40_000, false),
        (true, 1600, false, 46_000, false),
    ] {
        let mut opt = UtilityOptimizer::new(0, 1200, 16);
        assert!(opt.seed_trial(&warm_profile(2_500_000.0), eligible));
        assert_eq!(opt.bw.bw_est_bps, 2_125_000.0);
        opt.on_resume_sent(RESUME_TRAIN_BYTES);
        let start = Instant::now();
        for n in 0..=10 {
            opt.on_startup_ack(4096, loss, rtt, start + Duration::from_micros(n * step_us));
        }
        assert_eq!(opt.resumed_full_rate, restored);
        assert_eq!(
            opt.bw.bw_est_bps,
            if restored { 2_500_000.0 } else { 2_125_000.0 }
        );
    }
}

#[test]
fn fec_normal_reduces_stale_peak_before_queue_overflows() {
    let mut opt = warm_optimizer();
    let start = Instant::now();
    for n in 0..=3 {
        opt.on_startup_ack(4096, false, 43_000, start + Duration::from_micros(n * 2700));
    }
    assert!(opt.bw.bw_est_bps < 1_600_000.0);
    assert_eq!(opt.bw.g_max_bps, opt.bw.bw_est_bps);
    assert!(!opt.resumed_full_rate);
}

fn warm_optimizer() -> UtilityOptimizer {
    let mut opt = UtilityOptimizer::new(0, 1200, 16);
    assert!(opt.seed_from_profile(&warm_profile(2_500_000.0)));
    opt.on_resume_sent(RESUME_TRAIN_BYTES);
    opt
}

#[test]
fn resume_fast_delivery_reopens_startup_without_inflating_bandwidth() {
    let mut opt = warm_optimizer();
    let start = Instant::now();
    let seeded = opt.bw.bw_est_bps;
    let before = opt.decision();
    opt.on_startup_ack(4096, false, 40_000, start);
    for n in 1..=10 {
        opt.on_startup_ack(4096, false, 44_500, start + Duration::from_millis(n));
        opt.on_ack_progress(4096);
    }
    assert!(!opt.is_resuming_from_cache());
    assert_eq!(opt.bw.bw_est_bps, seeded);
    // A fast train reopens growth, but the pacing brake waits for the queue to drain.
    assert!(opt.decision().pacing_rate_bps <= before.pacing_rate_bps);
    opt.on_startup_ack(4096, false, 40_000, start + Duration::from_millis(11));
    opt.on_ack_progress(4096);
    assert!(opt.decision().pacing_rate_bps > before.pacing_rate_bps);
    assert_eq!(opt.pacing.phase, OptPhase::ColdStart);
}

#[test]
fn resume_rejects_compressed_sparse_lossy_and_queued_trains() {
    let start = Instant::now();
    for (micros, loss, rtt) in [
        (200, false, 40_000),
        (80_000, false, 40_000),
        (8_000, true, 40_000),
        (8_000, false, 46_000),
        (8_000, false, 15_000),
        (17_000, false, 40_000),
    ] {
        let mut opt = warm_optimizer();
        opt.on_startup_ack(4096, false, 40_000, start);
        opt.on_startup_ack(
            20 * 1024,
            false,
            40_000,
            start + Duration::from_micros(micros / 2),
        );
        opt.on_startup_ack(20 * 1024, loss, rtt, start + Duration::from_micros(micros));
        assert!(opt.is_resuming_from_cache());
    }
}

#[test]
fn resume_slow_queued_delivery_cuts_stale_window() {
    let mut opt = warm_optimizer();
    let start = Instant::now();
    let before = opt.decision();
    for n in 0..=2 {
        opt.on_startup_ack(8192, false, 46_000, start + Duration::from_millis(10 * n));
    }
    assert!(opt.is_resuming_from_cache());
    assert!(opt.decision().cwnd_bytes < before.cwnd_bytes / 2);
    assert!(opt.decision().pacing_rate_bps < before.pacing_rate_bps / 2.0);
}

#[test]
fn careful_resume_warm_starts_and_retreats_on_rtt_mismatch() {
    // Conn 1 learns a 25 MB/s (200 Mbps), 60 ms RTT clean link
    let mut opt1 = UtilityOptimizer::new(0, 1200, 16);
    for _ in 0..6 {
        opt1.on_observation(UtilityObservation {
            rtt_us: 60_000.0,
            d_avg_us: 60_000.0,
            d_p95_us: 61_000.0,
            goodput_bps: 25_000_000.0,
            delivery_rate_bps: 25_000_000.0,
            phys_lost: 0,
            phys_received: 500,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    let profile = opt1
        .export_path_profile()
        .expect("learned profile must export");

    // Conn 2 uses a bounded initial flight until physical ACKs validate the path.
    let mut opt2 = UtilityOptimizer::new(0, 1200, 16);
    assert!(opt2.seed_from_profile(&profile));
    assert!(opt2.is_resuming_from_cache());
    let init_dec = opt2.decision();
    assert_eq!(init_dec.cwnd_bytes, 512 * 1024);
    assert!(
        init_dec.pacing_rate_bps > 18_000_000.0,
        "warm-start pacing must allow the initial train, got {}",
        init_dec.pacing_rate_bps
    );

    // Matching RTT validates cleanly and promotes to Steady in 2 RTTs
    for _ in 0..2 {
        opt2.on_observation(UtilityObservation {
            rtt_us: 61_000.0,
            d_avg_us: 61_000.0,
            d_p95_us: 62_000.0,
            goodput_bps: 22_000_000.0,
            delivery_rate_bps: 22_000_000.0,
            phys_lost: 0,
            phys_received: 400,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    }
    assert!(!opt2.is_resuming_from_cache());
    assert_eq!(opt2.pacing.phase, OptPhase::Steady);

    // Conn 3 hits a route change / congested narrower path (RTT jumps 3x + 20% loss): must retreat!
    let mut opt3 = UtilityOptimizer::new(0, 1200, 16);
    assert!(opt3.seed_from_profile(&profile));
    let dec_retreat = opt3.on_observation(UtilityObservation {
        rtt_us: 190_000.0,
        d_avg_us: 190_000.0,
        d_p95_us: 210_000.0,
        goodput_bps: 3_000_000.0,
        delivery_rate_bps: 3_000_000.0,
        phys_lost: 40,
        phys_received: 160,
        burst_len: 2.0,
        rank_deficit: 0,
    });
    assert!(!opt3.is_resuming_from_cache());
    assert!(
        dec_retreat.pacing_rate_bps < 5_000_000.0,
        "safe retreat must immediately drop pacing toward live rate, got {}",
        dec_retreat.pacing_rate_bps
    );
}

#[test]
fn dial_curve_calibration_and_clean_link_parity() {
    let y100 = analytic_redundancy(0.03, 1.0, 16, 100);
    let y50 = analytic_redundancy(0.03, 1.0, 16, 50);
    let y0 = analytic_redundancy(0.03, 1.0, 16, 0);
    let ym50 = analytic_redundancy(0.03, 1.0, 16, -50);
    assert_eq!(y100, 0.0, "dial=100 must output 0% FEC");
    assert!(
        (y50 - 0.0309).abs() < 0.005,
        "dial=50 at 3% loss must be ~3.1% FEC, got {y50:.4}"
    );
    assert!(
        (0.09..=0.14).contains(&y0),
        "dial=0 at 3% loss must sit at diminishing-returns knee, got {y0:.4}"
    );
    assert!(
        (ym50 - 1.50 * y0).abs() < 0.01,
        "dial=-50 must add +50% extra margin over dial=0 knee: ym50={ym50:.4}, y0={y0:.4}"
    );

    for dial in [0i8, 50, 100] {
        let mut opt = UtilityOptimizer::new(dial, 1350, 16);
        let mut dec = opt.decision();
        for _ in 0..16 {
            dec = opt.on_observation(UtilityObservation {
                rtt_us: 80_000.0,
                d_avg_us: 80_500.0,
                d_p95_us: 81_500.0,
                goodput_bps: 12_500_000.0,
                delivery_rate_bps: 12_500_000.0,
                phys_lost: 0,
                phys_received: 750,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        assert_eq!(dec.y, 0.0, "dial={dial} on 0% loss must suppress FEC to 0");
        assert!(
            dec.pacing_rate_bps >= 12_500_000.0 * 1.03,
            "dial={dial} on 0% loss must sustain full line-rate pacing, got {}",
            dec.pacing_rate_bps
        );
    }
}

#[test]
fn fec_startup_overrides_apply_per_connection_without_changing_defaults() {
    let mut opt = UtilityOptimizer::new(0, 1200, 16);
    let overrides = StartupOverrides {
        initial_cwnd_kib: Some(40),
        initial_pacing_mib_s: Some(80),
        ack_growth_percent: Some(50),
        warm_cap_kib: Some(256),
        fec_warm_percent: Some(95),
        fec_validation_rounds: Some(4),
        fec_validation_growth_percent: Some(10),
        fec_validation_cap_percent: Some(105),
        fec_reopen_percent: Some(140),
        fec_slow_percent: Some(80),
        fec_slow_delay_us: Some(1_000),
        fec_max_rounds: Some(3),
        ..StartupOverrides::default()
    };
    opt.configure_startup(Startup::Normal, overrides);
    let base = UtilityOptimizer::new(0, 1200, 16);

    assert_eq!(opt.decision().cwnd_bytes, 40 * 1024);
    assert_eq!(opt.decision().pacing_rate_bps, 80.0 * 1024.0 * 1024.0);
    assert_eq!(base.decision().cwnd_bytes, 24 * 1024);
    assert_eq!(base.decision().pacing_rate_bps, 64.0 * 1024.0 * 1024.0);

    opt.on_ack_progress(40 * 1024);
    assert_eq!(opt.decision().cwnd_bytes, 60 * 1024);

    let mut warm = UtilityOptimizer::new(0, 1200, 16);
    warm.configure_startup(Startup::Normal, overrides);
    assert!(warm.seed_trial(&warm_profile(100_000_000.0), true));
    assert!(!warm.resume.resume_train.as_ref().unwrap().full_trial);
    assert_eq!(warm.resume.resume_validate_rtts, 4);
    assert_eq!(warm.bw.bw_est_bps, 95_000_000.0);
    assert_eq!(warm.decision().cwnd_bytes, 256 * 1024);

    let mut policed = UtilityOptimizer::new(0, 1200, 16);
    policed.configure_startup(Startup::Normal, overrides);
    let mut p = warm_profile(100_000_000.0);
    p.w_max_ratio = Some(1.2);
    assert!(policed.seed_trial(&p, true));
    assert_eq!(policed.bw.bw_est_bps, 80_000_000.0);

    let mut val = UtilityOptimizer::new(0, 1200, 16);
    val.configure_startup(Startup::Normal, overrides);
    assert!(val.seed_from_profile(&warm_profile(2_500_000.0)));
    let seeded_cwnd = val.pacing.startup_cwnd_bytes;
    let bdp = val.bw.bw_est_bps * (val.delay.d0_us / 1_000_000.0);
    val.on_ack_progress(10_000);
    assert_eq!(
        val.pacing.startup_cwnd_bytes,
        (seeded_cwnd + 1_000.0).min(bdp * 1.05)
    );

    let mut slow = UtilityOptimizer::new(0, 1200, 16);
    slow.configure_startup(Startup::Normal, overrides);
    assert!(slow.seed_from_profile(&warm_profile(2_500_000.0)));
    slow.on_resume_sent(RESUME_TRAIN_BYTES);
    let start = Instant::now();
    slow.on_startup_ack(1024, false, 41_500, start);
    slow.on_startup_ack(8 * 1024, false, 41_500, start + Duration::from_millis(5));
    slow.on_startup_ack(8 * 1024, false, 41_500, start + Duration::from_millis(10));
    assert!(slow.bw.bw_est_bps < 2_500_000.0 * 0.95);

    let mut reopen = UtilityOptimizer::new(0, 1200, 16);
    reopen.configure_startup(Startup::Normal, overrides);
    assert!(reopen.seed_from_profile(&warm_profile(2_500_000.0)));
    reopen.on_resume_sent(RESUME_TRAIN_BYTES);
    for n in 0..=10 {
        reopen.on_startup_ack(4096, false, 40_000, start + Duration::from_micros(1250 * n));
    }
    assert!(reopen.is_resuming_from_cache());

    let mut rounds = UtilityOptimizer::new(0, 1200, 16);
    rounds.configure_startup(Startup::Normal, overrides);
    let obs = UtilityObservation {
        rtt_us: 40_000.0,
        d_avg_us: 40_000.0,
        d_p95_us: 41_000.0,
        goodput_bps: 1_000_000.0,
        delivery_rate_bps: 1_000_000.0,
        phys_lost: 0,
        phys_received: 50,
        burst_len: 1.0,
        rank_deficit: 0,
    };
    for i in 0..3 {
        let mut o = obs;
        o.delivery_rate_bps = 1_000_000.0 * (1.0 + i as f64);
        o.goodput_bps = o.delivery_rate_bps;
        rounds.on_observation(o);
    }
    assert_ne!(rounds.pacing.phase, OptPhase::ColdStart);
}

fn window(rtt_ms: f64, rate: f64, lost: u64, received: u64) -> UtilityObservation {
    UtilityObservation {
        rtt_us: rtt_ms * 1_000.0,
        d_avg_us: rtt_ms * 1_000.0,
        d_p95_us: rtt_ms * 1_000.0,
        goodput_bps: rate,
        delivery_rate_bps: rate,
        phys_lost: lost,
        phys_received: received,
        burst_len: if lost > 0 { 3.0 } else { 1.0 },
        rank_deficit: 0,
    }
}

#[test]
fn first_bulk_overrun_after_clean_short_responses_uses_physical_delivery() {
    let run = |clean_windows, received, burst_len| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.observe_min_rtt(120_000.0);
        for _ in 0..clean_windows {
            opt.set_interval_app_limited(true);
            opt.on_observation(window(120.0, 500_000.0, 0, 48));
        }
        assert!(!opt.bw.has_bw_sample);
        opt.set_interval_app_limited(true);
        opt.on_observation(UtilityObservation {
            burst_len,
            goodput_bps: 15_000_000.0,
            ..window(120.5, 12_000_000.0, received * 2, received)
        });
        opt
    };

    let opt = run(8, 240, 20.0);
    assert!(opt.bw.has_bw_sample);
    assert_eq!(opt.pacing.phase, OptPhase::Steady);
    assert!(opt.policer.policer_cooldown > 0);
    assert_eq!(opt.policer.p_base, 0.0);
    assert_eq!(opt.decision().y, 0.0);
    assert!((12_000_000.0..12_500_000.0).contains(&opt.decision().pacing_rate_bps));

    // A short history, small sample or scattered losses do not identify a bucket.
    for other in [run(1, 240, 20.0), run(8, 32, 20.0), run(8, 240, 1.5)] {
        assert!(other.policer.policer_bw_cap_bps.is_none());
    }
}

/// Loss on a paced (application-limited) flow is not the overshoot of a push it never made.
#[test]
fn app_limited_loss_onset_ramps_fec_without_policer_lockout() {
    for dial in [-100, 0] {
        let mut opt = UtilityOptimizer::new(dial, 1300, 16);
        for _ in 0..12 {
            opt.set_interval_app_limited(true);
            opt.on_observation(window(40.0, 5_000_000.0, 0, 90));
        }
        assert_eq!(opt.y(), 0.0, "dial={dial}: no redundancy on a clean link");
        let onset = opt.on_loss_onset(0.08, 3.0, 0);
        assert!(
            onset.y >= 0.10,
            "dial={dial}: sub-RTT onset must protect, y={}",
            onset.y
        );
        opt.set_interval_app_limited(true);
        let closed = opt.on_observation(window(40.0, 2_500_000.0, 20, 90));
        assert!(
            closed.y >= 0.10,
            "dial={dial}: RTT close must keep protection, y={}",
            closed.y
        );
        assert_eq!(opt.policer.policer_cooldown, 0, "dial={dial}");
        assert!(opt.policer.w_max_ratio.is_none(), "dial={dial}");
    }

    // A backlogged sender in the same state really did push: the guard must still hold.
    let mut bulk = UtilityOptimizer::new(0, 1300, 16);
    for i in 0..3 {
        bulk.on_observation(window(40.0, 2_000_000.0 * f64::from(i + 1), 0, 90));
    }
    assert_eq!(bulk.on_loss_onset(0.08, 3.0, 0).y, 0.0);
}

/// Overflow loss of a backlogged sender is forgotten quickly, sparse traffic forgets slowly.
#[test]
fn clean_windows_clear_loss_faster_for_backlogged_senders() {
    let after_clean = |app_limited: bool| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.pacing.phase = OptPhase::Steady;
        opt.policer.p_fast = 0.10;
        opt.policer.p_slow = 0.10;
        opt.policer.p_base = 0.10;
        for _ in 0..4 {
            opt.set_interval_app_limited(app_limited);
            opt.on_observation(window(40.0, 250_000.0, 0, 12));
        }
        opt.policer.p_slow
    };
    let (backlogged, sparse) = (after_clean(false), after_clean(true));
    assert!(backlogged < 0.03, "backlogged p_slow={backlogged}");
    assert!(sparse > 0.06, "sparse p_slow={sparse}");
}

/// Three 120 ms windows are barely one round trip at 300 ms: too early to call the standing
/// delay exogenous. The same three windows are three round trips at 50 ms.
#[test]
fn drain_test_counts_round_trips_not_observation_windows() {
    let learned_after = |d0_ms: f64| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        for _ in 0..20 {
            opt.on_observation(window(d0_ms, 2_500_000.0, 0, 200));
        }
        opt.pacing.phase = OptPhase::Steady;
        (1..=60).find(|_| {
            // Keep the preconditions of the drain test fixed; only its clock is under test.
            opt.delay.jitter_spread_ema_us = 20_000.0;
            opt.pacing.x = 0.70;
            let rate = 0.70 * opt.bw.bw_est_bps;
            opt.on_observation(window(d0_ms + 100.0, rate, 0, 200));
            opt.delay.exo_delay_us > 0.0
        })
    };
    let long = learned_after(300.0).unwrap_or(usize::MAX);
    assert!(long >= 10, "300 ms path decided after {long} windows");
}

#[test]
fn long_rtt_waits_for_feedback_before_declaring_a_startup_plateau() {
    for (rtt_ms, expected) in [(40.0, OptPhase::Steady), (600.0, OptPhase::ColdStart)] {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        for _ in 0..5 {
            opt.on_observation(window(rtt_ms, 200_000.0, 0, 20));
        }
        assert_eq!(opt.pacing.phase, expected);
        for _ in 0..5 {
            opt.on_observation(window(rtt_ms, 200_000.0, 0, 20));
        }
        assert_eq!(opt.pacing.phase, OptPhase::Steady);
    }
}

#[test]
fn long_rtt_drains_a_standing_queue_before_a_quarter_round_trip() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    for _ in 0..10 {
        opt.on_observation(window(600.0, 1_250_000.0, 0, 100));
    }
    for _ in 0..4 {
        opt.on_observation(window(670.0, 1_250_000.0, 0, 100));
    }
    assert!(opt.pacing.sustained_q_rtts > 0);
}

#[test]
fn sparse_repair_budget_tracks_loss_and_spare_capacity() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.set_recovery(crate::config::RecoveryPolicy::Analytic, 0.25, true);
    opt.delay.d0_us = 300_000.0;
    opt.traffic.last_app_limited = true;
    opt.traffic.src_pkt_rate = 40.0;
    opt.traffic.src_byte_rate = 50_000.0;
    opt.policer.p_fast = 0.03;
    opt.y = 0.11;
    opt.refresh_plan();
    assert_eq!(opt.decision().y, 0.22);
    opt.y = 0.29;
    opt.refresh_plan();
    assert_eq!(opt.decision().y, 0.29);
    opt.y = 0.11;
    opt.bw.has_bw_sample = true;
    opt.bw.bw_est_bps = 100_000.0;
    opt.traffic.src_byte_rate = 72_000.0;
    opt.refresh_plan();
    let expected = 0.85 * 97_000.0 / 72_000.0 - 1.0;
    assert!((opt.decision().y - expected).abs() < 1e-9);
    opt.policer.p_fast = 0.0;
    opt.y = 0.0;
    opt.refresh_plan();
    assert_eq!(opt.decision().y, 0.0);
}

#[test]
fn sparse_repair_budget_respects_congestion_and_traffic_class() {
    let check = |change: fn(&mut UtilityOptimizer)| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.set_recovery(crate::config::RecoveryPolicy::Analytic, 0.25, true);
        opt.delay.d0_us = 40_000.0;
        opt.traffic.last_app_limited = true;
        opt.traffic.src_pkt_rate = 150.0;
        opt.traffic.src_byte_rate = 180_000.0;
        opt.policer.p_fast = 0.03;
        opt.y = 0.11;
        opt.refresh_plan();
        assert_eq!(opt.decision().y, 0.22);
        change(&mut opt);
        opt.refresh_plan();
        assert_eq!(opt.decision().y, 0.11);
    };
    check(|opt| opt.delay.last_unqueued = false);
    check(|opt| opt.traffic.last_app_limited = false);
    check(|opt| opt.traffic.app_limited_ema = 0.2);
    check(|opt| opt.policer.policer_cooldown = 1);
    check(|opt| opt.policer.w_max_ratio = Some(1.0));
    check(|opt| opt.dial = 50);
    check(|opt| opt.traffic.src_byte_rate = 10_000.0);
    check(|opt| {
        opt.traffic.src_pkt_rate = 500.0;
        opt.traffic.src_byte_rate = 600_000.0;
    });
}

#[test]
fn queued_first_flight_arms_the_startup_brake() {
    let mut opt = UtilityOptimizer::new(0, 1300, 48);
    opt.observe_min_rtt(120_000.0);
    let flight = opt.pacing.overrides.initial_cwnd(opt.pacing.startup);
    assert!(!opt.queued_startup_window(flight));
    opt.on_startup_ack(1300, false, 160_000, Instant::now());
    assert!(!opt.queued_startup_window(flight - 1));
    assert!(opt.queued_startup_window(flight));
    let decision = opt.on_observation(window(160.0, 12_000_000.0, 0, 1000));
    assert!(decision.pacing_rate_bps <= 12_000_000.0 * 1.035);
    assert!(!opt.queued_startup_window(flight));
}

#[test]
fn clean_feedback_reopens_startup_after_a_slow_initial_train() {
    let mut opt = UtilityOptimizer::new(0, 1300, 48);
    opt.pacing.initial_train.limit = Some(3_000_000);
    let sample = window(120.0, 3_000_000.0, 0, 270);
    let first = opt.on_observation(sample);
    assert!(first.pacing_rate_bps <= 3_150_001.0);

    let limited = |change: fn(&mut UtilityOptimizer)| {
        let mut guarded = opt.clone();
        change(&mut guarded);
        assert!(guarded.on_observation(sample).pacing_rate_bps <= 3_150_001.0);
    };
    limited(|o| o.pacing.startup_queued = true);
    limited(|o| o.set_startup(Startup::Conservative));
    limited(|o| o.pacing.overrides.probe_limit_percent = Some(100));
    limited(|o| o.set_recovery(crate::config::RecoveryPolicy::Legacy, 0.25, true));

    let reopened = opt.on_observation(sample);
    assert!(reopened.pacing_rate_bps > 3_000_000.0 * 1.08);
    let delivered = run_lagged_link(&mut opt, 12_000_000.0, 120_000.0, 2, 6);
    assert!(delivered.iter().any(|&rate| rate >= 11_000_000.0));
}

#[test]
fn low_loss_bulk_releases_repair_budget_only_on_saturated_streams() {
    let mut bulk = UtilityOptimizer::new(0, 1300, 48);
    bulk.set_recovery(crate::config::RecoveryPolicy::Analytic, 0.25, true);
    bulk.delay.d0_us = 120_000.0;
    bulk.bw.has_bw_sample = true;
    bulk.bw.bw_est_bps = 12_000_000.0;
    bulk.traffic.src_byte_rate = 11_000_000.0;
    bulk.traffic.app_limited_ema = 0.1;
    bulk.traffic.busy_secs = 1.0;
    bulk.policer.p_fast = 0.01;
    bulk.y = 0.04;
    bulk.refresh_plan();
    assert_eq!(bulk.decision().y, 0.0);

    let protected = |change: fn(&mut UtilityOptimizer)| {
        let mut opt = bulk.clone();
        change(&mut opt);
        opt.refresh_plan();
        assert!(opt.decision().y > 0.0);
    };
    protected(|opt| opt.traffic.busy_secs = 0.3);
    protected(|opt| opt.traffic.src_byte_rate = 5_000_000.0);
    protected(|opt| opt.traffic.last_app_limited = true);
    protected(|opt| opt.traffic.thin_ema = 0.6);
    protected(|opt| opt.note_datagram_sent(Instant::now()));
    protected(|opt| opt.policer.l_burst = 3.0);
    protected(|opt| opt.policer.p_fast = 0.05);
}

#[test]
fn standing_queue_drains_more_sharply_on_excess_loss() {
    let mut opt = UtilityOptimizer::new(0, 1300, 48);
    opt.pacing.phase = OptPhase::Steady;
    opt.rtt_count = 10;
    opt.observe_min_rtt(120_000.0);
    opt.bw.has_bw_sample = true;
    opt.push_bw_sample(12_500_000.0);
    opt.policer.p_base = 0.20;
    opt.policer.p_slow = 0.20;
    opt.policer.p_fast = 0.20;
    opt.policer.startup_min_loss = Some(0.12);
    opt.pacing.x = 0.85;
    for _ in 0..3 {
        opt.record_rtt_sample(200_000.0);
    }
    let mut surge = opt.clone();
    let mut clean_start = opt.clone();
    clean_start.policer.startup_min_loss = Some(0.0);
    let normal = opt.on_observation(window(200.0, 10e6, 200, 800));
    let overloaded = surge.on_observation(window(200.0, 10e6, 350, 650));
    assert!(opt.pacing.draining_queue && surge.pacing.draining_queue);
    assert_eq!(normal.x, 0.85);
    assert!(overloaded.x < normal.x);
    assert!(clean_start.on_observation(window(200.0, 10e6, 200, 800)).x < normal.x);
}

#[test]
fn bulk_can_overlap_retransmission_with_two_coding_windows() {
    let mut opt = UtilityOptimizer::new(0, 1300, 48);
    opt.delay.d0_us = 120_000.0;
    opt.bw.has_bw_sample = true;
    opt.bw.bw_est_bps = 1_000_000.0;
    opt.traffic.src_byte_rate = 850_000.0;
    opt.traffic.app_limited_ema = 0.1;
    opt.traffic.busy_secs = 1.0;
    opt.policer.p_fast = 0.10;
    opt.y = 0.2;
    // A standing queue must not make the window count look larger.
    opt.delay.recent_rtts.push_back(250_000.0);
    opt.traffic.src_pkt_rate = 600.0;
    assert!(!opt.capacity_limited());
    opt.traffic.src_pkt_rate = 700.0;
    assert!(opt.capacity_limited());
    opt.traffic.src_byte_rate = 500_000.0;
    assert!(!opt.capacity_limited());
    opt.delay.last_unqueued = false;
    assert!(opt.capacity_limited());
    opt.note_datagram_sent(Instant::now());
    assert!(!opt.capacity_limited());
}

/// Feed a link whose deliveries show what was sent `lag` windows earlier, as real ones do.
fn run_lagged_link(
    opt: &mut UtilityOptimizer,
    capacity: f64,
    rtt_us: f64,
    lag: usize,
    windows: usize,
) -> Vec<f64> {
    let mut sent = VecDeque::from(vec![opt.decision().pacing_rate_bps / 1.035; lag]);
    let mut delivered = Vec::new();
    for _ in 0..windows {
        let rate = sent.pop_front().unwrap().min(capacity);
        let pkts = (rate * rtt_us.min(OBS_WINDOW_MAX_US) / 1e6 / 1300.0) as u64;
        let d = opt.on_observation(UtilityObservation {
            rtt_us,
            d_avg_us: rtt_us,
            d_p95_us: rtt_us,
            goodput_bps: rate,
            delivery_rate_bps: rate,
            phys_lost: 0,
            phys_received: pkts,
            burst_len: 1.0,
            rank_deficit: 0,
        });
        sent.push_back(d.pacing_rate_bps / 1.035);
        delivered.push(rate);
    }
    delivered
}

/// A probe is acknowledged one round trip after it was sent. Judged any earlier it always
/// fails, and a sender that left startup early then needs many seconds to find the capacity.
#[test]
fn steady_probe_waits_for_its_own_acknowledgements() {
    for (rtt_us, lag) in [(40_000.0, 1), (120_000.0, 1), (300_000.0, 3)] {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.pacing.phase = OptPhase::Steady;
        opt.bw.bw_window = [0.0; 12];
        opt.push_bw_sample(3_000_000.0);
        opt.bw.g_max_bps = 3_000_000.0;
        opt.bw.has_bw_sample = true;
        opt.observe_min_rtt(rtt_us);
        let got = run_lagged_link(&mut opt, 12_000_000.0, rtt_us, lag + 1, 80);
        assert!(
            got[40..].iter().any(|r| *r >= 11_000_000.0),
            "rtt {rtt_us}: {:?}",
            got.iter().map(|r| (*r / 1e5) as u32).collect::<Vec<_>>()
        );
    }
}

/// Five percent loss that leaves delivery growing is the path's own and must not slow
/// startup down. The same loss once delivery stops following the sender is an overload.
#[test]
fn startup_opens_up_under_random_loss_but_not_under_overload() {
    let window = |opt: &mut UtilityOptimizer, rate: f64| {
        let pkts = (rate * 0.1 / 1300.0) as u64;
        opt.on_observation(UtilityObservation {
            rtt_us: 100_000.0,
            d_avg_us: 100_000.0,
            d_p95_us: 100_000.0,
            goodput_bps: rate,
            delivery_rate_bps: rate,
            phys_lost: pkts / 20,
            phys_received: pkts - pkts / 20,
            burst_len: 1.0,
            rank_deficit: 0,
        });
    };
    let growth = |opt: &mut UtilityOptimizer| {
        let before = opt.pacing.startup_cwnd_bytes;
        opt.on_ack_progress(10_000);
        (opt.pacing.startup_cwnd_bytes - before) / 10_000.0
    };
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(100_000.0);
    for rate in [1e6, 2e6, 4e6] {
        window(&mut opt, rate);
        assert!(opt.policer.startup_loss_random);
    }
    assert!(growth(&mut opt) > 1.5);
    assert!(
        opt.x() * (1.0 + opt.y()) > 2.3,
        "x={} y={}",
        opt.x(),
        opt.y()
    );
    window(&mut opt, 4e6);
    assert!(!opt.policer.startup_loss_random);
    assert!(growth(&mut opt) <= 1.0);
}

/// High loss counts as the path's own only if it was there at a lower rate already.
#[test]
fn startup_accepts_high_loss_only_if_it_did_not_come_with_the_rate() {
    let random_after = |losses: [u64; 3]| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.observe_min_rtt(100_000.0);
        for (rate, percent) in [1e6, 2e6, 4e6].into_iter().zip(losses) {
            let pkts = (rate * 0.1 / 1300.0) as u64;
            opt.on_observation(UtilityObservation {
                rtt_us: 100_000.0,
                d_avg_us: 100_000.0,
                d_p95_us: 100_000.0,
                goodput_bps: rate,
                delivery_rate_bps: rate,
                phys_lost: pkts * percent / 100,
                phys_received: pkts - pkts * percent / 100,
                burst_len: 1.0,
                rank_deficit: 0,
            });
        }
        opt.pacing.phase == OptPhase::ColdStart && opt.policer.startup_loss_random
    };
    assert!(random_after([20, 20, 22]));
    assert!(!random_after([0, 0, 22]));
}

/// Bulk traffic relies on retransmission: a loss estimate alone must not bring repairs back.
#[test]
fn repair_share_covers_loss_only_when_the_plan_repairs() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.policer.p_base = 0.2;
    opt.policer.p_slow = 0.2;
    opt.policer.p_fast = 0.2;
    opt.y = 0.1;
    opt.traffic.last_app_limited = true;
    opt.delay.last_unqueued = true;
    opt.traffic.plan.y = 0.0;
    assert_eq!(opt.repair_share(), 0.0);
    opt.traffic.plan.y = 0.1;
    let y = opt.repair_share();
    assert!(y / (1.0 + y) > 0.2, "{y}");
    opt.traffic.last_app_limited = false;
    assert_eq!(opt.repair_share(), opt.decision().y);
}

#[test]
fn shallow_fifo_15ms_tail_drop_exits_startup_and_suppresses_fec() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    // Two clean ramp windows on a 100 Mbit/s (12.5 MB/s) link.
    for (rtt_ms, rate) in [(120.0, 2_000_000.0), (120.0, 8_000_000.0)] {
        opt.on_observation(window(rtt_ms, rate, 0, 200));
    }
    // Hit 15 ms shallow FIFO tail-drop: rtt jumps to 135 ms and drops 28%.
    opt.on_observation(window(135.0, 12_500_000.0, 56, 144));
    assert_eq!(
        opt.pacing.phase,
        OptPhase::Steady,
        "15ms queue + tail-drop must exit ColdStart"
    );
    assert!(
        opt.bw.bw_est_bps <= 13_500_000.0,
        "shallow FIFO tail-drop must not inflate bw_est_bps, got {}",
        opt.bw.bw_est_bps
    );
    // Subsequent steady window at the same shallow cliff locks W_max and keeps FEC suppressed.
    opt.on_observation(window(135.0, 12_500_000.0, 30, 170));
    assert!(
        opt.y() <= 0.02,
        "shallow FIFO tail-drop must keep FEC suppressed, got y={}",
        opt.y()
    );
}

#[test]
fn probe_rtt_prevents_standing_queue_from_poisoning_d0_and_adopts_real_shift() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    for _ in 0..4 {
        opt.on_observation(window(120.0, 12_500_000.0, 0, 200));
    }
    opt.pacing.phase = OptPhase::Steady;

    // 1) Expired min_rtt jump to 135ms triggers ProbeRTT drain instead of shifting d0_us.
    opt.observe_min_rtt(135_000.0);
    assert_eq!(opt.delay.probe_rtt_rtts, 2);
    assert!((opt.d0_us() - 120_000.0).abs() < 1e-3);
    // Draining reveals the true 120ms base RTT -> clears ProbeRTT and keeps d0_us at 120ms.
    opt.on_observation(window(120.5, 8_000_000.0, 0, 120));
    assert_eq!(opt.delay.probe_rtt_rtts, 0);
    assert!(opt.d0_us() <= 121_000.0);

    // 2) If RTT stays genuinely elevated across the 2-window drain, adopt the route shift.
    opt.observe_min_rtt(160_000.0);
    assert_eq!(opt.delay.probe_rtt_rtts, 2);
    opt.on_observation(window(160.0, 8_000_000.0, 0, 120));
    assert_eq!(opt.delay.probe_rtt_rtts, 1);
    opt.on_observation(window(160.0, 8_000_000.0, 0, 120));
    assert_eq!(opt.delay.probe_rtt_rtts, 0);
    assert!(
        opt.d0_us() >= 158_000.0,
        "expected real route shift adoption, got {}",
        opt.d0_us()
    );
}

#[test]
fn burst_loss_in_cold_start_does_not_trigger_raw_wall_cliff_and_releases_stale_cap() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    // Clean first window -> startup_min_loss = Some(0.0).
    for rate in [1_500_000.0, 4_000_000.0, 9_000_000.0] {
        opt.on_observation(window(120.0, rate, 0, 180));
    }
    assert_eq!(opt.pacing.phase, OptPhase::ColdStart);
    // Early burst fragment during ColdStart must NOT trip raw_wall_cliff.
    opt.on_observation(UtilityObservation {
        rtt_us: 120_500.0,
        d_avg_us: 120_500.0,
        d_p95_us: 121_000.0,
        goodput_bps: 7_500_000.0,
        delivery_rate_bps: 8_800_000.0,
        phys_lost: 35,
        phys_received: 165,
        burst_len: 1.7,
        rank_deficit: 0,
    });
    assert!(
        opt.policer.policer_bw_cap_bps.is_none(),
        "ColdStart burst fragment must not lock policer_bw_cap_bps"
    );

    // Even if a stale policer cap was set, non-overpushed burst loss below cap releases it.
    opt.pacing.phase = OptPhase::Steady;
    opt.policer.w_max_ratio = Some(1.05);
    opt.policer.policer_bw_cap_bps = Some(12_000_000.0);
    opt.policer.policer_cap_rtts = 35;
    opt.policer.policer_cooldown = 0;
    opt.policer.p_base = 0.005;
    opt.pacing.x = 1.00;
    opt.y = 0.0;
    opt.pacing.probing_bw = false;
    opt.pacing.probe_pending = 0;
    opt.policer.prev_rtt_x = 1.0;
    opt.on_observation(UtilityObservation {
        rtt_us: 120_500.0,
        d_avg_us: 120_500.0,
        d_p95_us: 121_000.0,
        goodput_bps: 9_000_000.0,
        delivery_rate_bps: 9_500_000.0,
        phys_lost: 14,
        phys_received: 186,
        burst_len: 3.2,
        rank_deficit: 0,
    });
    assert!(
        opt.policer.policer_bw_cap_bps.is_none() && opt.policer.w_max_ratio.is_none(),
        "persistent below-cap burst loss must release stale policer cap"
    );
}

#[test]
fn steady_uniform_zero_queue_wall_triggers_raw_wall_cliff_and_holds_cap() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    for rate in [2_000_000.0, 6_000_000.0, 12_000_000.0] {
        opt.on_observation(window(120.0, rate, 0, 200));
    }
    opt.pacing.phase = OptPhase::Steady;
    opt.policer.startup_min_loss = Some(0.0);
    opt.policer.l_burst = 1.1;
    opt.policer.p_base = 0.004;
    opt.pacing.x = 1.20;
    opt.y = 0.0;
    opt.policer.prev_rtt_x = 1.20;
    opt.policer.prev_rtt_wire_load = 1.20;
    opt.on_observation(UtilityObservation {
        rtt_us: 121_000.0,
        d_avg_us: 121_000.0,
        d_p95_us: 122_000.0,
        goodput_bps: 10_000_000.0,
        delivery_rate_bps: 12_100_000.0,
        phys_lost: 40,
        phys_received: 160,
        burst_len: 1.1,
        rank_deficit: 0,
    });
    assert!(
        opt.policer.policer_bw_cap_bps.is_some() && opt.policer.w_max_ratio.is_some(),
        "uniform zero-queue rate wall in Steady must set policer cap"
    );
    let cap_before = opt.policer.policer_bw_cap_bps;
    // Clean cruising at cap keeps policer_bw_cap_bps locked.
    opt.on_observation(window(120.5, 11_900_000.0, 0, 200));
    assert!(opt.policer.policer_bw_cap_bps.is_some() && opt.policer.policer_cap_rtts > 0);
    assert!(cap_before.unwrap() <= 12_100_000.0);
}

/// Startup may take more rounds on a lossy path, as long as the rate still rises.
#[test]
fn startup_keeps_opening_while_the_rate_rises_without_a_queue() {
    let phase_after = |rounds: u32, growth: f64, rtt_ms: f64| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.observe_min_rtt(100_000.0);
        let mut rate = 300_000.0;
        for round in 0..rounds {
            let rtt_ms = if round < 3 { 100.0 } else { rtt_ms };
            opt.on_observation(window(rtt_ms, rate, 20, 80));
            rate *= growth;
        }
        opt.pacing.phase
    };
    assert_eq!(phase_after(14, 1.2, 100.0), OptPhase::ColdStart);
    assert_eq!(phase_after(14, 1.0, 100.0), OptPhase::Steady);
    assert_eq!(phase_after(14, 1.2, 125.0), OptPhase::Steady);
    assert_eq!(phase_after(21, 1.2, 100.0), OptPhase::Steady);
}

/// Repairs that are planned but not sent must not pass for overload: the loss estimate
/// would stay low and the rate would no longer make up for the loss.
#[test]
fn held_back_repairs_do_not_hide_the_loss_rate_of_the_path() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    opt.pacing.phase = OptPhase::Steady;
    opt.bw.has_bw_sample = true;
    opt.rtt_count = 20;
    opt.policer.startup_min_loss = Some(0.25);
    opt.bw.bw_est_bps = 3_000_000.0;
    opt.bw.g_max_bps = 3_000_000.0;
    opt.policer.p_base = 0.08;
    opt.policer.p_fast = 0.08;
    opt.policer.p_slow = 0.08;
    for _ in 0..12 {
        opt.pacing.x = 1.0;
        opt.y = 0.4;
        opt.traffic.plan.y = 0.0;
        opt.on_observation(window(120.0, 2_100_000.0, 60, 140));
    }
    assert!(opt.policer.p_base > 0.25, "p_base={}", opt.policer.p_base);
}

/// A few late arrivals among many real losses are no proof that the path only reorders.
#[test]
fn spurious_losses_count_by_their_share_of_all_losses() {
    let p_base_after = |lost: u64, spurious: u64| {
        let mut opt = UtilityOptimizer::new(0, 1300, 16);
        opt.policer.p_base = 0.3;
        opt.policer.p_fast = 0.3;
        opt.policer.p_slow = 0.3;
        opt.policer.recent_lost = lost as f64;
        opt.on_spurious_losses(spurious);
        opt.policer.p_base
    };
    assert!(p_base_after(60, 4) > 0.25);
    assert!(p_base_after(4, 4) < 0.08);
    assert!(p_base_after(0, 6) < 0.04);
}

/// Sparse datagrams get enough repairs to arrive in time, but only while they are a small part
/// of a path without a queue.
#[test]
fn sparse_datagrams_get_repairs_for_low_delay() {
    let start = Instant::now();
    let flow = |p: f64, dial: i8| {
        let mut opt = UtilityOptimizer::new(dial, 1300, 48);
        (opt.policer.p_base, opt.policer.p_slow, opt.policer.p_fast) = (p, p, p);
        (opt.y, opt.traffic.plan.y) = (0.1, 0.1);
        (opt.traffic.last_app_limited, opt.delay.last_unqueued) = (true, true);
        (opt.bw.has_bw_sample, opt.bw.bw_est_bps) = (true, 12_000_000.0);
        (opt.traffic.src_pkt_rate, opt.traffic.src_byte_rate) = (200.0, 110_000.0);
        opt.traffic.traffic_start = Some(start);
        opt.note_datagram_sent(start);
        opt.traffic.datagram_repairs = recovery::RepairBudget::with_rate(1e9);
        opt
    };
    let share = |p| flow(p, 0).repair_share();
    assert!(share(0.01) < 0.5, "{}", share(0.01));
    assert!(share(0.05) > 0.9 && share(0.05) < 1.2, "{}", share(0.05));
    assert!(share(0.3) > 2.4 && share(0.3) < 3.0, "{}", share(0.3));
    assert!(flow(0.1, -100).repair_share() > share(0.1));
    assert!(flow(0.1, 50).repair_share() < 0.5);

    // A rate change alone must resync the encoder even if the plan stays put.
    let mut faster = flow(0.2, 0);
    let end = start + Duration::from_millis(400);
    faster.note_datagram_sent(end);
    assert!(faster.on_traffic_sample(end, 240, 132_000, false));
    assert!(faster.repair_share() < share(0.2));

    let usual = |change: fn(&mut UtilityOptimizer)| {
        let mut opt = flow(0.2, 0);
        change(&mut opt);
        opt.repair_share()
    };
    let plain = usual(|o| o.traffic.last_datagram_at = None);
    assert!(plain <= 0.5, "{plain}");
    assert_eq!(usual(|o| o.policer.policer_cooldown = 1), plain);
    assert!(usual(|o| o.delay.last_unqueued = false) <= plain);
    // A flow of 6 MB/s on a path of 12 MB/s has no room for copies.
    assert_eq!(usual(|o| o.traffic.src_byte_rate = 6_000_000.0), plain);
    // Without a measured capacity, repairs stay within a fixed rate.
    let slow = usual(|o| (o.bw.bw_est_bps, o.traffic.src_byte_rate) = (120_000.0, 300_000.0));
    assert!((slow - 500.0 / 300.0).abs() < 1e-9, "{slow}");
}

/// Repairs that fill the path would delay the datagrams more than the loss does.
#[test]
fn repairs_for_datagrams_give_way_to_a_queue() {
    let mut budget = recovery::RepairBudget::default();
    let first = budget.rate();
    for _ in 0..10 {
        budget.update(budget.rate(), false);
    }
    let grown = budget.rate();
    assert!(grown > 3.0 * first);
    budget.update(0.1 * grown, false);
    assert_eq!(budget.rate(), grown, "grows only while it is used");
    budget.update(200_000.0, true);
    let cut = budget.rate();
    assert!((cut - 140_000.0).abs() < 1.0, "{cut}");
    for _ in 0..20 {
        budget.update(budget.rate(), false);
    }
    assert!(budget.rate() < 200_000.0, "{}", budget.rate());
}

#[test]
fn app_limited_windows_never_shrink_bw_or_exit_startup_even_with_echo_delay() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);

    for _ in 0..24 {
        opt.set_interval_app_limited(true);
        opt.on_observation(UtilityObservation {
            rtt_us: 136_000.0,
            d_avg_us: 136_000.0,
            d_p95_us: 140_000.0,
            goodput_bps: 650_000.0,
            delivery_rate_bps: 520_000.0,
            phys_lost: 10,
            phys_received: 40,
            burst_len: 1.25,
            rank_deficit: 0,
        });
    }
    assert_eq!(opt.pacing.phase, OptPhase::ColdStart);
    assert!(!opt.bw.has_bw_sample);
    assert!(
        opt.bw_est_bps() >= 16_000_000.0,
        "app-limited startup windows must not lower initial bw_est_bps, got {}",
        opt.bw_est_bps()
    );

    opt.on_observation(UtilityObservation {
        rtt_us: 120_500.0,
        d_avg_us: 120_500.0,
        d_p95_us: 121_000.0,
        goodput_bps: 9_600_000.0,
        delivery_rate_bps: 9_600_000.0,
        phys_lost: 20,
        phys_received: 80,
        burst_len: 1.25,
        rank_deficit: 0,
    });
    let measured = opt.bw_est_bps();
    assert!(measured >= 11_000_000.0, "got {measured}");

    for _ in 0..10 {
        opt.set_interval_app_limited(true);
        opt.on_observation(window(138.0, 500_000.0, 10, 40));
    }
    assert_eq!(opt.pacing.phase, OptPhase::ColdStart);
    assert!(
        opt.bw_est_bps() >= measured,
        "subsequent app-limited windows must not shrink measured bw_est_bps: {} < {measured}",
        opt.bw_est_bps()
    );
}

#[test]
fn post_startup_rising_unqueued_samples_ramp_multiplicatively_under_20pct_loss() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);
    opt.pacing.phase = OptPhase::Steady;
    opt.bw.has_bw_sample = true;
    opt.rtt_count = 10;
    opt.bw.bw_window = [0.0; 12];
    opt.push_bw_sample(1_500_000.0);
    opt.bw.g_max_bps = 1_500_000.0;
    opt.bw.smoothed_raw_rate_bps = 1_200_000.0;
    opt.policer.p_base = 0.20;
    opt.policer.p_slow = 0.20;
    opt.policer.p_fast = 0.20;
    opt.y = 0.50;
    opt.policer.startup_min_loss = Some(0.0);

    let wire_capacity = 15_000_000.0;
    let mut sent = VecDeque::from(vec![opt.decision().pacing_rate_bps / 1.035; 2]);
    let mut max_x = 1.0_f64;
    let mut reached_80pct_at = None;

    for step in 0..16 {
        let wire_rate = sent.pop_front().unwrap().min(wire_capacity);
        let raw_delivery = wire_rate * 0.80;
        let total_pkts = ((wire_rate * 0.12 / 1300.0).round() as u64).max(25);
        let lost_pkts = (total_pkts / 5).max(1);
        let recv_pkts = total_pkts - lost_pkts;
        let dec = opt.on_observation(UtilityObservation {
            rtt_us: 120_300.0,
            d_avg_us: 120_400.0,
            d_p95_us: 121_000.0,
            goodput_bps: raw_delivery,
            delivery_rate_bps: raw_delivery,
            phys_lost: lost_pkts,
            phys_received: recv_pkts,
            burst_len: 1.25,
            rank_deficit: 0,
        });
        assert!(
            !opt.has_policer_cap() && !opt.has_wmax_cap(),
            "step {step}: 20% random loss climb must not lock policer/wmax"
        );
        max_x = max_x.max(dec.x);
        if reached_80pct_at.is_none() && opt.bw_est_bps() >= wire_capacity * 0.80 {
            reached_80pct_at = Some(step);
        }
        sent.push_back(dec.pacing_rate_bps / 1.035);
    }

    assert!(
        max_x >= 1.55,
        "unqueued rising steady climb must probe multiplicatively, got max_x={max_x:.2}"
    );
    assert!(
        reached_80pct_at.is_some_and(|s| s <= 14),
        "must reach 80% of 15 MB/s within <=14 RTT windows, got {reached_80pct_at:?}, final bw={}",
        opt.bw_est_bps()
    );
}

#[test]
fn constant_20pct_random_loss_does_not_lock_policer_wmax_and_releases_stale_caps() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);

    // One early 20-packet clean window sets startup_min_loss = Some(0.0), followed by 20% random loss.
    opt.on_observation(window(120.0, 1_500_000.0, 0, 20));
    for (rtt_ms, wire_bps, pkts) in [
        (120.5, 3_000_000.0, 50u64),
        (120.5, 6_000_000.0, 100),
        (120.5, 10_000_000.0, 160),
        (185.0, 14_800_000.0, 220),
        (185.0, 15_000_000.0, 220),
    ] {
        let lost = pkts / 5;
        opt.on_observation(UtilityObservation {
            burst_len: 1.25,
            ..window(rtt_ms, wire_bps * 0.80, lost, pkts - lost)
        });
    }
    assert_eq!(opt.pacing.phase, OptPhase::Steady);

    for step in 0..30 {
        let dec = opt.on_observation(UtilityObservation {
            rtt_us: 121_000.0,
            d_avg_us: 121_000.0,
            d_p95_us: 122_000.0,
            goodput_bps: 12_000_000.0,
            delivery_rate_bps: 12_000_000.0,
            phys_lost: 44,
            phys_received: 176,
            burst_len: 1.25,
            rank_deficit: 0,
        });
        assert!(
            !opt.has_policer_cap() && !opt.has_wmax_cap(),
            "step {step}: constant 20% random loss must not trigger policer/wmax cap"
        );
        assert!(
            dec.y >= 0.30,
            "step {step}: FEC protection must stay active under 20% random loss, got y={}",
            dec.y
        );
    }
    assert!(
        opt.bw_est_bps() >= 14_000_000.0,
        "bw_est_bps must stay near 15 MB/s instead of eroding, got {}",
        opt.bw_est_bps()
    );

    // A stale w_max_ratio + policer_bw_cap_bps with planned y > 0 must release under unqueued constant loss.
    opt.policer.w_max_ratio = Some(1.10);
    opt.policer.policer_bw_cap_bps = Some(12_500_000.0);
    opt.policer.policer_cap_rtts = 40;
    opt.policer.wmax_cap_rtts = 48;
    opt.policer.policer_cooldown = 4;
    opt.policer.p_base = 0.049;
    opt.pacing.x = 1.00;
    opt.y = 0.35;
    opt.pacing.probing_bw = false;
    opt.pacing.probe_pending = 0;
    opt.policer.prev_rtt_x = 1.00;
    for _ in 0..4 {
        opt.on_observation(UtilityObservation {
            rtt_us: 121_000.0,
            d_avg_us: 121_000.0,
            d_p95_us: 122_000.0,
            goodput_bps: 10_000_000.0,
            delivery_rate_bps: 10_000_000.0,
            phys_lost: 40,
            phys_received: 160,
            burst_len: 1.25,
            rank_deficit: 0,
        });
    }
    assert!(
        !opt.has_wmax_cap() && !opt.has_policer_cap(),
        "stale policer/wmax cap must release on unqueued rate-independent loss"
    );

    // Even on a quiet path without new cliffs, w_max_ratio expires after its bounded TTL.
    let mut ttl_opt = UtilityOptimizer::new(0, 1300, 16);
    ttl_opt.observe_min_rtt(120_000.0);
    ttl_opt.pacing.phase = OptPhase::Steady;
    ttl_opt.bw.has_bw_sample = true;
    ttl_opt.rtt_count = 8;
    ttl_opt.push_bw_sample(10_000_000.0);
    ttl_opt.bw.g_max_bps = 10_000_000.0;
    ttl_opt.policer.w_max_ratio = Some(1.08);
    ttl_opt.policer.wmax_cap_rtts = 48;
    for _ in 0..50 {
        ttl_opt.pacing.x = 1.00;
        ttl_opt.pacing.probing_bw = false;
        ttl_opt.pacing.probe_pending = 0;
        ttl_opt.on_observation(window(120.5, 9_900_000.0, 0, 180));
    }
    assert!(
        !ttl_opt.has_wmax_cap(),
        "w_max_ratio cap must expire once its TTL elapses without a new policer cliff"
    );
}

#[test]
fn sustained_real_queue_exits_cold_start_even_when_app_limited_and_high_srtt_caps_cwnd() {
    let mut opt = UtilityOptimizer::new(0, 1300, 16);
    opt.observe_min_rtt(120_000.0);

    // App-limited windows with no real queue must not grow x or cwnd.
    opt.pacing.startup_cwnd_bytes = 256.0 * 1024.0;
    let before_app_lim = opt.decision();
    for _ in 0..4 {
        opt.set_interval_app_limited(true);
        let dec = opt.on_observation(window(120.5, 500_000.0, 0, 40));
        assert_eq!(opt.pacing.phase, OptPhase::ColdStart);
        assert!(
            dec.cwnd_bytes <= before_app_lim.cwnd_bytes,
            "app-limited ColdStart window must not grow cwnd: {} > {}",
            dec.cwnd_bytes,
            before_app_lim.cwnd_bytes
        );
    }

    // High SRTT (>= 2x baseline) must stop ACK-clocked cwnd growth even before bw_est is locked.
    opt.observe_srtt(250_000.0);
    let cwnd_at_high_srtt = opt.decision().cwnd_bytes;
    opt.on_ack_progress(128 * 1024);
    assert_eq!(
        opt.decision().cwnd_bytes,
        cwnd_at_high_srtt,
        "cwnd must not grow while srtt >= 2x baseline"
    );

    // Sustained real queueing (ack_delay already removed) must exit ColdStart and capture bw_est
    // regardless of app_limited.
    for _ in 0..3 {
        opt.set_interval_app_limited(true);
        opt.on_observation(window(165.0, 12_000_000.0, 1, 99));
    }
    assert_eq!(
        opt.pacing.phase,
        OptPhase::Steady,
        "sustained real queueing must exit ColdStart even when app_limited"
    );
    assert!(opt.bw.has_bw_sample);
    assert!(
        opt.bw_est_bps() >= 11_000_000.0 && opt.bw_est_bps() <= 13_500_000.0,
        "real queue exit must adopt delivery rate, got {}",
        opt.bw_est_bps()
    );

    // Once the startup queue drains in Steady, app-limited windows must not trigger ProbeBW
    // or grow cwnd.
    opt.observe_srtt(120_500.0);
    for _ in 0..3 {
        opt.on_observation(window(120.5, 12_000_000.0, 0, 120));
    }
    let steady_cwnd = opt.decision().cwnd_bytes;
    for _ in 0..10 {
        opt.set_interval_app_limited(true);
        let dec = opt.on_observation(window(120.5, 500_000.0, 0, 40));
        assert!(
            dec.cwnd_bytes <= steady_cwnd,
            "app-limited Steady window must not grow cwnd: {} > {}",
            dec.cwnd_bytes,
            steady_cwnd
        );
    }
}

#[test]
fn low_loss_lagged_fifo_steady_drain_does_not_underflow_and_20pct_stays_uncapped() {
    // Round 4 (f1ac78a) regressed ~3% at 0%/1% loss because:
    // 1) ColdStart exit set x=0.78 with 1.50x cwnd_gain and Steady guardrail compounded
    //    `x *= 0.80` down to 0.65 (`cwnd = 0.65 * 1.50 = 0.975 BDP < 1 BDP`) across 1-RTT
    //    wire lag + 1-RTT med3 lag when `p_base < 0.02`.
    // 2) Asymmetric SPSA (+c_x vs clamped x_min) and un-drained 1.01x post-ProbeBW cruise
    //    repeatedly crept queue up into new 0.65x drain underflows.
    const D0_US: f64 = 120_000.0;
    const CAP_BPS: f64 = 12_500_000.0;
    const RTT_S: f64 = 0.120;
    const BDP_BYTES: f64 = CAP_BPS * RTT_S;

    for loss_pct in [0u64, 1] {
        let mut opt = UtilityOptimizer::new(0, 1350, 16);
        opt.observe_min_rtt(D0_US);
        for (rtt_ms, rate) in [
            (120.0, 3_000_000.0),
            (124.0, 8_000_000.0),
            (174.0, CAP_BPS),
            (174.0, CAP_BPS),
        ] {
            let lost = 200 * loss_pct / 100;
            opt.on_observation(window(rtt_ms, rate, lost, 200 - lost));
        }
        assert_eq!(opt.pacing.phase, OptPhase::Steady);

        let init_dec = opt.decision();
        assert!(
            init_dec.x >= 0.80,
            "loss={loss_pct}%: ColdStart queue exit must not cut x below 0.80, got {}",
            init_dec.x
        );
        let mut q_bytes = 0.45 * BDP_BYTES;
        let mut lag_pipe =
            VecDeque::from([(init_dec.pacing_rate_bps / 1.035, init_dec.cwnd_bytes as f64)]);
        let mut min_x = init_dec.x;
        let mut min_cwnd = init_dec.cwnd_bytes;
        let mut steady_drained = 0.0_f64;
        let mut steady_rtts = 0u64;

        for step in 0..90 {
            let (paced_bps, cwnd_lim) = lag_pipe.pop_front().unwrap();
            let sent_bytes = (paced_bps * RTT_S).min((cwnd_lim - q_bytes).max(0.0));
            let avail = q_bytes + sent_bytes;
            let drained = avail.min(BDP_BYTES);
            q_bytes = avail - drained;
            if step >= 4 {
                steady_drained += drained;
                steady_rtts += 1;
            }
            let obs_rtt_us = D0_US + (q_bytes / CAP_BPS) * 1_000_000.0;
            let total_pkts = (drained / 1350.0).max(20.0) as u64;
            let lost_pkts = total_pkts * loss_pct / 100;
            let recv_pkts = total_pkts - lost_pkts;
            let phys_bps = (drained / RTT_S) * (recv_pkts as f64 / total_pkts as f64);
            let dec = opt.on_observation(UtilityObservation {
                rtt_us: obs_rtt_us,
                d_avg_us: obs_rtt_us,
                d_p95_us: obs_rtt_us + 1_000.0,
                goodput_bps: phys_bps,
                delivery_rate_bps: phys_bps,
                phys_lost: lost_pkts,
                phys_received: recv_pkts,
                burst_len: 1.0,
                rank_deficit: 0,
            });
            min_x = min_x.min(dec.x);
            min_cwnd = min_cwnd.min(dec.cwnd_bytes);
            lag_pipe.push_back((dec.pacing_rate_bps / 1.035, dec.cwnd_bytes as f64));
        }

        let util = steady_drained / (steady_rtts as f64 * BDP_BYTES);
        assert!(
            min_x >= 0.80,
            "loss={loss_pct}%: pure delay drain must not compound x below 0.80, got {min_x:.3}"
        );
        assert!(
            min_cwnd >= (BDP_BYTES * 1.60) as usize,
            "loss={loss_pct}%: drain cwnd must keep >= 1.6x BDP cushion, got {min_cwnd}"
        );
        assert!(
            util >= 0.99,
            "loss={loss_pct}%: steady FIFO utilization must stay >= 99%, got {util:.4}"
        );
        assert!(!opt.has_policer_cap() && !opt.has_wmax_cap());
    }

    // High-loss (20% random loss) non-collapse check under the same lagged link + queue pulse.
    let mut hi = UtilityOptimizer::new(0, 1350, 16);
    hi.observe_min_rtt(D0_US);
    for rate in [2_500_000.0, 6_000_000.0, 10_000_000.0, 10_000_000.0] {
        hi.on_observation(window(120.5, rate, 40, 160));
    }
    for step in 0..60 {
        let rtt_ms = if (20..=23).contains(&step) {
            195.0
        } else {
            122.0
        };
        let dec = hi.on_observation(window(rtt_ms, 10_000_000.0, 40, 160));
        assert!(
            dec.x >= 0.80,
            "20% baseline random loss must not collapse x below 0.80, got {}",
            dec.x
        );
        assert!(
            !hi.has_policer_cap() && !hi.has_wmax_cap(),
            "20% random loss must never lock policer/wmax cap at step {step}"
        );
    }
    assert!(
        hi.bw_est_bps() >= 11_500_000.0,
        "20% random loss bw_est_bps must compensate back near 12.5 MB/s, got {}",
        hi.bw_est_bps()
    );
}

#[test]
fn steady_mid_random_loss_stays_compensated_and_unqueued_spsa_keeps_full_rate() {
    const D0_US: f64 = 120_000.0;
    const CAP_BPS: f64 = 12_500_000.0;

    for loss_pct in [1u64, 5, 10] {
        let mut opt = UtilityOptimizer::new(0, 1350, 16);
        opt.observe_min_rtt(D0_US);
        let phys_bps = CAP_BPS * (100 - loss_pct) as f64 / 100.0;
        let lost = 200 * loss_pct / 100;
        let recv = 200 - lost;
        for rate in [3_000_000.0, 8_000_000.0] {
            opt.on_observation(window(121.0, rate, lost, recv));
        }
        for _ in 0..8 {
            opt.on_observation(window(121.0, phys_bps, lost, recv));
        }
        assert_eq!(opt.pacing.phase, OptPhase::Steady);

        for step in 0..40 {
            let rtt_ms = if step % 6 == 2 { 127.0 } else { 121.5 };
            let dec = opt.on_observation(window(rtt_ms, phys_bps, lost, recv));
            assert!(
                dec.x >= 1.00,
                "loss={loss_pct}% step={step}: unqueued dial=0 steady x must not dip below 1.00, got {}",
                dec.x
            );
            assert!(
                !opt.has_policer_cap() && !opt.has_wmax_cap(),
                "loss={loss_pct}% step={step}: random loss must not lock policer/wmax"
            );
        }
        assert!(
            opt.bw_est_bps() >= CAP_BPS * 0.985,
            "loss={loss_pct}%: steady bw_est_bps must compensate random loss back to capacity, got {}",
            opt.bw_est_bps()
        );
    }
}
