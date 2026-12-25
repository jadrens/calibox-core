use std::time::Duration;

use crate::clock::Instant;

use crate::arq::DeliveryRateSample;
use crate::config::{CcAlgo, Startup, StartupOverrides};

use super::bbr3::PathLoss;
use super::*;

fn trial_path(now: Instant) -> RetxPath {
    RetxPath {
        reverse: false,
        rate: 12_000_000,
        rtt_us: 100_000,
        observed: now,
    }
}

#[test]
fn startup_tiers_control_first_flight_growth_and_history() {
    let now = Instant::now();
    for (tier, initial_kib, quarters, expected_flight) in [
        (Startup::Conservative, 12, 2, 128 * 1024),
        (Startup::Normal, 24, 7, 512 * 1024),
        (Startup::Aggressive, 48, 10, 2 * 1024 * 1024),
        (Startup::Insane, 96, 16, 3_200_000),
    ] {
        let mut cc = Bbr3::from_snapshot(&Default::default());
        cc.set_startup(tier);
        let initial = initial_kib * 1024;
        assert_eq!(cc.cwnd_bytes(), initial);
        assert_eq!(cc.pacing_rate_bps(), tier.initial_pacing());
        cc.on_packet_sent(initial, now);
        cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
        assert_eq!(cc.cwnd_bytes(), initial + 300 * quarters);

        let mut warm = Bbr3::from_snapshot(&Default::default());
        warm.set_startup(tier);
        assert!(warm.resume(RetxPath {
            rate: 24_000_000,
            ..trial_path(now)
        }));
        assert_eq!(warm.cwnd_bytes(), expected_flight);
        warm.on_packet_sent(initial, now);
        let rate = if tier == Startup::Conservative {
            12_000_000
        } else {
            24_000_000
        };
        assert_eq!(warm.pacing_rate_bps(), rate);
        warm.on_ack(1200, 0, 0, 100_000, 100_000, 25_000, now);
        assert!(warm.resume.is_none());
    }
}

#[test]
fn insane_history_respects_transport_window_bound() {
    let mut cc = Bbr3::from_snapshot(&Default::default());
    cc.set_startup(Startup::Insane);
    assert!(cc.resume(RetxPath {
        rate: 200_000_000,
        rtt_us: 500_000,
        ..trial_path(Instant::now())
    }));
    assert_eq!(cc.cwnd_bytes(), MAX_CWND_BYTES);
}

#[test]
fn reverse_hint_is_bounded_and_never_confirms_a_send_peak() {
    let now = Instant::now();
    let mut cc = Bbr3::from_snapshot(&Default::default());
    assert!(cc.resume(RetxPath {
        reverse: true,
        ..trial_path(now)
    }));
    assert_eq!(cc.cwnd_bytes(), 64 * 1024);
    cc.on_packet_sent(INITIAL_CWND_BYTES, now);
    assert_eq!(cc.pacing_rate_bps(), 6_000_000);
    assert!(cc.peak_probe.is_none() && cc.learned_path().is_none());
    cc.on_ack(1200, 0, 0, 100_000, 100_000, 25_000, now);
    assert!(cc.resume.is_none() && !cc.confirmed_decline());
}

#[test]
fn resume_is_bounded_and_waits_for_delivery() {
    let now = Instant::now();
    let mut cc = Bbr3::from_snapshot(&Default::default());
    assert!(!cc.resume(RetxPath {
        rate: 100_000,
        ..trial_path(now)
    }));
    assert!(!cc.is_resuming());
    assert!(cc.resume(trial_path(now)));
    assert!(cc.is_resuming());
    assert_eq!(cc.cwnd_bytes(), 512 * 1024);
    assert_eq!(
        cc.pacing_rate_bps(),
        CcStateSnapshot::default().pacing_rate_bps
    );
    cc.on_packet_sent(INITIAL_CWND_BYTES, now);
    assert_eq!(cc.pacing_rate_bps(), 12_000_000);
    cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
    assert_eq!(cc.cwnd_bytes(), 512 * 1024);
    assert!(!cc.has_bw_sample);
    cc.on_ack(
        400_000,
        0,
        0,
        100_000,
        100_000,
        0,
        now + Duration::from_millis(45),
    );
    assert!(cc.resume.is_none());
    assert!(!cc.is_resuming());
    assert!(cc.learned_path().is_none());
    assert_eq!(cc.pacing_rate_bps(), cc.pacing_rate);
}

#[test]
fn history_never_caps_a_faster_live_controller() {
    let now = Instant::now();
    let mut warm = Bbr3::from_snapshot(&Default::default());
    let mut cold = Bbr3::from_snapshot(&Default::default());
    assert!(warm.resume(RetxPath {
        rate: 3_000_000,
        ..trial_path(now)
    }));
    for cc in [&mut warm, &mut cold] {
        cc.set_ml_startup(true);
        cc.on_packet_sent(INITIAL_CWND_BYTES, now);
    }
    for ms in 1..=20 {
        let t = now + Duration::from_millis(ms);
        for cc in [&mut warm, &mut cold] {
            cc.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: 12_000_000,
                is_app_limited: false,
                delivered: 10_000,
                interval_us: 833,
            });
            cc.on_ack(10_000, 0, 0, 100_000, 100_000, 0, t);
        }
        assert!(warm.cwnd_bytes() >= cold.cwnd_bytes());
        assert!(warm.pacing_rate_bps() >= cold.pacing_rate_bps());
        assert_eq!(warm.startup_profile(), cold.startup_profile());
        assert_eq!(warm.bw_window, cold.bw_window);
    }
    assert!(warm.resume.is_none());
    assert_eq!(warm.cwnd_bytes(), cold.cwnd_bytes());
    assert_eq!(warm.pacing_rate_bps(), cold.pacing_rate_bps());
}

#[test]
fn resume_falls_back_on_loss_delay_route_shift_and_slow_delivery() {
    let now = Instant::now();
    for (lost, queue, rtt, ms) in [
        (1200, 0, 100_000, 1),
        (0, 20_000, 100_000, 5),
        (0, 0, 60_000, 1),
        (0, 0, 100_000, 55),
    ] {
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(cc.resume(trial_path(now)));
        cc.on_ack(1200, 0, 0, 100_000, 100_000, 0, now);
        cc.on_ack(
            1200,
            0,
            lost,
            rtt,
            rtt,
            queue,
            now + Duration::from_millis(ms),
        );
        assert_eq!(cc.cwnd_bytes(), cc.cwnd);
        assert!(cc.cwnd < 40_000);
        assert!(cc.resume.is_none() && !cc.has_bw_sample);
    }
}

#[test]
fn history_requires_consecutive_bulk_windows() {
    let mut now = Instant::now();
    let mut cc = Bbr3::from_snapshot(&Default::default());
    cc.on_packet_sent(1200, now);
    for (i, delivered) in [400_000, 500_000, 600_000, 450_000].into_iter().enumerate() {
        now += Duration::from_millis(100);
        cc.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: 8_000_000,
            is_app_limited: i < 2,
            delivered,
            interval_us: 100_000,
        });
        cc.on_ack(delivered, 0, 0, 100_000, 100_000, 0, now);
        assert_eq!(cc.learned_path().is_some(), i == 3);
    }
    assert_eq!(cc.learned_path().unwrap().rate, 6_000_000);
}

#[test]
fn partial_ack_does_not_consume_probe_but_stale_attempts_expire() {
    let start = Instant::now();
    for (delay, expected) in [(200, true), (600, false)] {
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(cc.resume(trial_path(start)));
        let probe = cc.peak_probe.as_mut().unwrap();
        probe.sent(1200, start);
        probe.sent(36_000, start + Duration::from_millis(3));
        let sample = |ms| RetxPath {
            reverse: false,
            rate: 2_000_000,
            rtt_us: 100_000,
            observed: start + Duration::from_millis(ms),
        };
        assert!(probe.observe(sample(100), false, false).is_none());
        assert!(probe.observe(sample(delay), true, true).is_none());
        assert_eq!(
            probe.observe(sample(delay + 100), true, true).is_some(),
            expected
        );
    }
}

#[test]
fn queue_drain_needs_stronger_delivery_evidence() {
    let now = Instant::now();
    for (rate, lower) in [(4_000_000, true), (7_000_000, false)] {
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(cc.resume(trial_path(now)));
        let probe = cc.peak_probe.as_mut().unwrap();
        probe.sent(1200, now);
        probe.sent(48_000, now + Duration::from_millis(4));
        let sample = |ms| RetxPath {
            reverse: false,
            rate,
            rtt_us: 100_000,
            observed: now + Duration::from_millis(ms),
        };
        assert!(probe.observe(sample(100), true, true).is_none());
        assert_eq!(probe.observe(sample(200), true, false).is_some(), lower);
    }
}

#[test]
fn downgrade_needs_a_real_peak_attempt_pressure_and_two_bulk_windows() {
    for (offered, limited, queue, expect_lower) in [
        (6_000_000, false, 35_000, false),
        (12_000_000, true, 35_000, false),
        (12_000_000, false, 0, false),
        (12_000_000, false, 35_000, true),
    ] {
        let start = Instant::now();
        let mut cc = Bbr3::from_snapshot(&Default::default());
        assert!(cc.resume(trial_path(start)));
        cc.on_packet_sent(INITIAL_CWND_BYTES, start);
        for ms in 1..=10 {
            cc.on_packet_sent(offered / 1000, start + Duration::from_millis(ms));
        }
        for round in 1..=2 {
            let now = start + Duration::from_millis(100 * round);
            cc.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: 4_000_000,
                is_app_limited: limited,
                delivered: 400_000,
                interval_us: 100_000,
            });
            cc.on_ack(400_000, 0, 0, 100_000, 100_000, queue, now);
            assert_eq!(cc.confirmed_decline(), expect_lower && round == 2);
        }
        if expect_lower {
            assert_eq!(cc.learned_path().unwrap().rate, 4_000_000);
            cc.on_ack(
                1_200_000,
                0,
                0,
                100_000,
                100_000,
                0,
                start + Duration::from_millis(300),
            );
            assert!(!cc.confirmed_decline());
        }
    }
}

#[test]
fn peak_probe_counts_first_packet_and_sub_2ms_cwnd_limited_burst() {
    let start = Instant::now();
    let mut cc = Bbr3::from_snapshot(&Default::default());
    assert!(cc.resume(trial_path(start)));
    // Advance past initial cwnd so PeakProbe becomes eligible.
    cc.on_packet_sent(INITIAL_CWND_BYTES, start);

    // First packet contributes bytes (not dropped) and burst completes in < 2ms with cwnd_limited.
    cc.on_packet_sent(16 * 1024, start + Duration::from_micros(100));
    cc.on_packet_sent(8 * 1024, start + Duration::from_micros(900));
    assert!(cc.peak_probe.as_ref().unwrap().attempted.is_none());
    cc.note_cwnd_limited(start + Duration::from_micros(900));
    assert!(
        cc.peak_probe.as_ref().unwrap().attempted.is_some(),
        "sub-2ms burst hitting cwnd limit must mark PeakProbe attempted"
    );
}

#[test]
fn bbr3_non_monotonic_timestamp_does_not_panic() {
    let base = Instant::now();
    let mut cc = Bbr3::from_snapshot(&Default::default());
    cc.on_packet_sent(INITIAL_CWND_BYTES, base);
    // First bulk window closes at base + 200ms (sets self.previous.observed = base + 200ms).
    let t1 = base + Duration::from_millis(200);
    cc.on_rate_sample(DeliveryRateSample {
        delivery_rate_bps: 8_000_000,
        is_app_limited: false,
        delivered: 200_000,
        interval_us: 100_000,
    });
    cc.on_ack(200_000, 0, 0, 100_000, 100_000, 0, t1);

    // Next bulk window closes with an earlier timestamp than prev.observed (e.g. non-monotonic test clock).
    let t_earlier = base + Duration::from_millis(150);
    // Force a new window open at base + 10ms so elapsed >= win_dur when closing at t_earlier.
    cc.on_ack(
        1_000,
        0,
        0,
        100_000,
        100_000,
        0,
        base + Duration::from_millis(10),
    );
    cc.on_rate_sample(DeliveryRateSample {
        delivery_rate_bps: 8_000_000,
        is_app_limited: false,
        delivered: 200_000,
        interval_us: 100_000,
    });
    cc.on_ack(200_000, 0, 0, 100_000, 100_000, 0, t_earlier);
}

#[test]
fn bbr3_conservative_probe_bw_allows_cwnd_below_initial_cwnd() {
    let t0 = Instant::now();
    let mut cc = Bbr3::from_snapshot(&CcStateSnapshot::default());
    cc.set_startup(Startup::Conservative);
    assert_eq!(cc.cwnd_bytes(), 12 * 1024);

    // Small BDP path: 100 KB/s at 40ms RTT -> BDP = 4 KB, 2.25 * BDP = 9 KB (< 24 KiB INITIAL_CWND_BYTES).
    cc.btl_bw = 100_000;
    cc.has_bw_sample = true;
    cc.in_startup = false;
    cc.on_ack(
        4_000,
        0,
        0,
        40_000,
        40_000,
        0,
        t0 + Duration::from_millis(50),
    );
    assert!(
        cc.cwnd_bytes() < INITIAL_CWND_BYTES,
        "ProbeBW must clamp at MIN_CWND_BYTES, not INITIAL_CWND_BYTES; got {}",
        cc.cwnd_bytes()
    );
    assert!(cc.cwnd_bytes() >= MIN_CWND_BYTES);
}

#[test]
fn apply_clamp_handles_u64_max_without_overflow_or_distortion() {
    let now = Instant::now();
    let until = now + Duration::from_secs(1);
    let clamped_hi = apply_clamp(u64::MAX, Some((u64::MAX, until)), now);
    assert_eq!(clamped_hi, u64::MAX);

    let expected_lo = ((u128::from(u64::MAX) * 3) / 4) as u64;
    let clamped_lo = apply_clamp(1, Some((u64::MAX, until)), now);
    assert_eq!(clamped_lo, expected_lo);
}

#[test]
fn hot_switch_preserves_state_and_clamps_first_rtt() {
    let now = Instant::now();
    let snap = CcStateSnapshot {
        cwnd_bytes: 128 * 1024,
        pacing_rate_bps: 4_000_000,
        min_rtt_us: 30_000,
        srtt_us: 40_000,
        est_btl_bw_bps: 4_000_000,
        bytes_in_flight: 16 * 1024,
        last_switch_instant: now,
    };
    let bbr = build_cc(CcAlgo::Bbr3, &snap, 20_000_000, 45);
    let mut brutal = hot_switch_cc(
        bbr.as_ref(),
        CcAlgo::BrutalGuarded,
        16 * 1024,
        20_000_000,
        45,
        now,
    );

    // Immediately after switch (within 1 SRTT), pacing rate is clamped to <= 1.25 * 4MB/s = 5MB/s.
    brutal.on_ack(
        4000,
        0,
        0,
        40_000,
        30_000,
        5_000,
        now + Duration::from_millis(5),
    );
    assert!(brutal.pacing_rate_bps() <= 5_000_000);
    assert!(brutal.pacing_rate_bps() >= 3_000_000);
}

#[test]
fn ml_does_not_override_application_limits_or_hot_switches() {
    let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
    assert!(bbr.advisor.is_none());
    bbr.set_ml_startup(true);
    bbr.on_rate_sample(DeliveryRateSample {
        is_app_limited: true,
        ..Default::default()
    });
    assert!(bbr.advisor.as_ref().unwrap().inactive);
    bbr.set_ml_startup(false);
    assert!(bbr.advisor.is_none());
    let mut switched = Bbr3::from_snapshot(&CcStateSnapshot {
        bytes_in_flight: 4096,
        ..Default::default()
    });
    switched.set_ml_startup(true);
    assert!(switched.advisor.is_none());
}

#[test]
fn partial_first_ack_does_not_expand_to_unmeasured_bdp() {
    let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
    let now = Instant::now();
    bbr.on_packet_sent(INITIAL_CWND_BYTES, now);
    bbr.on_ack(
        1400,
        0,
        0,
        150_000,
        150_000,
        0,
        now + Duration::from_millis(150),
    );
    assert!(!bbr.has_bw_sample);
    assert!((INITIAL_CWND_BYTES..=INITIAL_CWND_BYTES + 2800).contains(&bbr.cwnd_bytes()));
    assert!(bbr.pacing_rate_bps() < 1_000_000);
}

#[test]
fn initial_ack_spacing_only_limits_startup() {
    let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
    let now = Instant::now();
    bbr.train
        .observe(1400, now, bbr.min_rtt_us, bbr.startup.initial_cwnd());
    bbr.train.observe(
        8400,
        now + Duration::from_micros(100),
        bbr.min_rtt_us,
        bbr.startup.initial_cwnd(),
    );
    assert_eq!(bbr.train.limit, None, "ignore compressed ACKs");
    bbr.train.observe(
        5600,
        now + Duration::from_micros(1400),
        bbr.min_rtt_us,
        bbr.startup.initial_cwnd(),
    );
    assert_eq!(bbr.train.limit, Some(10_350_000));
    bbr.train.observe(
        1400,
        now + Duration::from_millis(100),
        bbr.min_rtt_us,
        bbr.startup.initial_cwnd(),
    );
    assert_eq!(bbr.train.limit, Some(10_350_000));
    assert!(!bbr.has_bw_sample);
}

#[test]
fn bbr3_startup_fast_ramp_up_does_not_exit_prematurely() {
    let t0 = Instant::now();
    let snap = CcStateSnapshot::default();
    let mut bbr = Bbr3::from_snapshot(&snap);
    // Simulate 100ms idle/handshake gap before first packet sent
    let t_send = t0 + Duration::from_millis(100);
    bbr.on_packet_sent(INITIAL_CWND_BYTES, t_send);

    // RTT 1 (+40ms): first partial ACK arrives, then rest of 256 KiB flight
    let t1 = t_send + Duration::from_millis(40);
    bbr.on_ack(12 * 1024, 0, 0, 40_000, 40_000, 0, t1);
    assert!(bbr.in_startup, "partial first ACK must not exit STARTUP");
    bbr.on_ack(
        244 * 1024,
        0,
        0,
        40_000,
        40_000,
        0,
        t1 + Duration::from_millis(2),
    );
    assert!(bbr.in_startup);
    assert!(
        bbr.cwnd_bytes() >= INITIAL_CWND_BYTES + 256 * 1024,
        "cwnd should grow by full acked flight in RTT 1"
    );

    // RTT 2 (+80ms): 512 KiB delivered -> cwnd grows > 768 KiB
    let t2 = t1 + Duration::from_millis(42);
    bbr.on_ack(512 * 1024, 0, 0, 40_000, 40_000, 0, t2);
    assert!(bbr.in_startup);
    assert!(
        bbr.cwnd_bytes() >= 768 * 1024,
        "cwnd should reach >= 768 KiB by RTT 2"
    );
    assert!(bbr.pacing_rate_bps() >= 25 * 1024 * 1024);
}

#[test]
fn bbr3_lightweight_probe_rtt_after_10s_and_route_shift() {
    let t0 = Instant::now();
    let snap = CcStateSnapshot {
        cwnd_bytes: 512 * 1024,
        pacing_rate_bps: 10_000_000,
        min_rtt_us: 40_000,
        srtt_us: 40_000,
        est_btl_bw_bps: 10_000_000,
        bytes_in_flight: 100 * 1024,
        last_switch_instant: t0,
    };
    let mut bbr = Bbr3::from_snapshot(&snap);
    bbr.in_startup = false;
    bbr.min_rtt_stamp = t0;

    // Normal Cruise ACK at t0 + 1s: not in PROBE_RTT, cwnd ~ 2.25 * BDP (~900 KiB).
    bbr.on_ack(
        12 * 1024,
        0,
        0,
        40_000,
        40_000,
        0,
        t0 + Duration::from_secs(1),
    );
    assert!(!bbr.is_in_probe_rtt());
    let cruise_cwnd = bbr.cwnd_bytes();
    assert!(cruise_cwnd >= 700 * 1024);

    // At t0 + 10.5s, route shifts to 120ms and RttEstimator expires min_rtt -> 120ms.
    let t_probe = t0 + Duration::from_millis(10_500);
    bbr.on_ack(12 * 1024, 0, 0, 120_000, 120_000, 0, t_probe);
    assert!(
        bbr.is_in_probe_rtt(),
        "must enter lightweight PROBE_RTT after 10s"
    );
    // Lightweight PROBE_RTT uses 0.5 * BDP (10 MB/s * 120ms / 2 = 600 KiB), NOT 4 MSS.
    let probe_cwnd = bbr.cwnd_bytes();
    assert!(
        (500 * 1024..=700 * 1024).contains(&probe_cwnd),
        "expected ~0.5*BDP cwnd in PROBE_RTT, got {probe_cwnd}"
    );

    // After 250ms (>= max(200ms, 120ms)), PROBE_RTT exits and adopts the new 120ms min_rtt.
    bbr.on_ack(
        12 * 1024,
        0,
        0,
        120_000,
        120_000,
        0,
        t_probe + Duration::from_millis(250),
    );
    assert!(
        !bbr.is_in_probe_rtt(),
        "PROBE_RTT must exit after max(200ms, SRTT)"
    );
    assert_eq!(bbr.snapshot(0, t_probe).min_rtt_us, 120_000);
}

#[test]
fn bbr3_app_limited_samples_preserve_btl_bw_and_startup() {
    let t0 = Instant::now();
    let snap = CcStateSnapshot {
        cwnd_bytes: 512 * 1024,
        pacing_rate_bps: 10_000_000,
        min_rtt_us: 40_000,
        srtt_us: 40_000,
        est_btl_bw_bps: 10_000_000,
        bytes_in_flight: 100 * 1024,
        last_switch_instant: t0,
    };
    let mut bbr = Bbr3::from_snapshot(&snap);

    // Feed 15 consecutive RTT windows of low-rate app-limited RPC traffic (500 KB/s).
    for round in 1..=15u64 {
        let t = t0 + Duration::from_millis(round * 50);
        bbr.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: 500_000,
            is_app_limited: true,
            delivered: 10_000,
            interval_us: 20_000,
        });
        bbr.on_ack(10_000, 0, 0, 40_000, 40_000, 0, t);
    }

    // Neither btl_bw nor STARTUP should be polluted by app-limited traffic.
    assert!(
        bbr.in_startup,
        "app-limited bursts must not prematurely exit STARTUP"
    );
    assert!(
        bbr.snapshot(0, t0).est_btl_bw_bps >= 10_000_000,
        "app-limited low-rate samples must not erode btl_bw"
    );

    // An app-limited burst that EXCEEDS current btl_bw (15 MB/s) IS adopted immediately.
    bbr.on_rate_sample(DeliveryRateSample {
        delivery_rate_bps: 15_000_000,
        is_app_limited: true,
        delivered: 30_000,
        interval_us: 2_000,
    });
    assert!(
        bbr.snapshot(0, t0).est_btl_bw_bps >= 15_000_000,
        "higher app-limited sample should raise btl_bw"
    );
}

#[test]
fn bbr3_startup_overrides_apply_per_connection_without_changing_defaults() {
    let t0 = Instant::now();
    let snap = CcStateSnapshot::default();
    let mut bbr = Bbr3::from_snapshot(&snap);
    let default_bbr = Bbr3::from_snapshot(&snap);
    let overrides = StartupOverrides {
        initial_cwnd_kib: Some(48),
        initial_pacing_mib_s: Some(96),
        ack_growth_percent: Some(50),
        warm_cap_kib: Some(256),
        retx_warm_percent: Some(60),
        retx_warm_bdp_percent: Some(100),
        retx_warm_cap_mb_s: Some(50),
        retx_pacing_gain_percent: Some(320),
        retx_cwnd_gain_percent: Some(300),
        retx_progress_percent: Some(150),
        retx_stall_rounds: Some(2),
        retx_flight_limit_percent: Some(150),
        retx_early_brake: Some(true),
        ..StartupOverrides::default()
    };
    bbr.configure_startup(Startup::Normal, overrides);

    // Initial cwnd/pacing overrides do not affect a separate default controller.
    assert_eq!(bbr.cwnd_bytes(), 48 * 1024);
    assert_eq!(bbr.pacing_rate_bps(), 96 * 1024 * 1024);
    assert_eq!(default_bbr.cwnd_bytes(), 24 * 1024);
    assert_eq!(default_bbr.pacing_rate_bps(), 64 * 1024 * 1024);

    // ACK growth uses ack_growth_percent (50%).
    bbr.on_ack(48 * 1024, 0, 0, 40_000, 40_000, 0, t0);
    assert_eq!(bbr.cwnd_bytes(), 72 * 1024);

    // Pacing gain, cwnd gain, and flight limit apply on measured bandwidth.
    // Deliver enough bytes in the 45ms window so the bulk window average reaches ~10 MB/s.
    bbr.on_rate_sample(DeliveryRateSample {
        delivery_rate_bps: 10_000_000,
        is_app_limited: false,
        delivered: 400_000,
        interval_us: 40_000,
    });
    bbr.on_ack(
        400_000,
        0,
        0,
        40_000,
        40_000,
        0,
        t0 + Duration::from_millis(45),
    );
    assert!(bbr.has_bw_sample);
    let measured = bbr.btl_bw;
    let bdp = measured * 40_000 / 1_000_000;
    assert_eq!(bbr.cwnd_bytes(), bdp * 150 / 100); // 150% flight limit (below 300% cwnd gain)
    assert_eq!(bbr.pacing_rate_bps(), measured * 320 / 100); // 320% pacing gain

    // Early brake engages between 2 ms and 4 ms queuing delay when retx_early_brake = true.
    bbr.on_ack(
        10_000,
        0,
        0,
        43_000,
        43_000,
        3_000,
        t0 + Duration::from_millis(50),
    );
    assert_eq!(bbr.pacing_rate_bps(), measured);

    // Custom progress_percent (150%) and stall_rounds (2) exit STARTUP when growth is only +30%/round.
    let mut stall = Bbr3::from_snapshot(&snap);
    stall.configure_startup(Startup::Normal, overrides);
    let mut bytes = 40_000u64;
    for round in 0..4u64 {
        let t = t0 + Duration::from_millis(round * 50);
        stall.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: bytes * 20,
            is_app_limited: false,
            delivered: bytes,
            interval_us: 50_000,
        });
        stall.on_ack(bytes, 0, 0, 40_000, 40_000, 0, t);
        bytes = bytes * 130 / 100;
    }
    assert!(
        !stall.in_startup,
        "expected custom stall_rounds/progress_percent to exit STARTUP"
    );

    // Warm-start overrides cap pacing rate and flight window independently.
    let mut warm = Bbr3::from_snapshot(&snap);
    warm.configure_startup(Startup::Normal, overrides);
    let path = RetxPath {
        reverse: false,
        rate: 100_000_000,
        rtt_us: 40_000,
        observed: t0,
    };
    assert!(warm.resume(path));
    let r = warm.resume.as_ref().unwrap();
    assert_eq!(r.pace, 50_000_000);
    assert_eq!(r.flight, 256 * 1024);
}

/// The 20-packet initial flight outruns the peer's per-packet ACKs, so its tail is acknowledged
/// by the 5 ms delayed-ACK timer. That wait is not the bottleneck's packet spacing.
#[test]
fn delayed_ack_does_not_lower_the_startup_ceiling() {
    let ceiling = |ack_delay_us: u64| {
        let mut bbr = Bbr3::from_snapshot(&CcStateSnapshot::default());
        let start = Instant::now();
        bbr.on_packet_sent(INITIAL_CWND_BYTES, start);
        // 100 Mbit/s spacing: 1.4 kB every 112 us, the last 9.8 kB held back by the peer.
        for (bytes, at_us, held) in [(1_400, 0, 0), (8_400, 672, 0), (9_800, 1_456, ack_delay_us)] {
            bbr.note_ack_delay(Duration::from_micros(held));
            let now = start + Duration::from_micros(120_000 + at_us + held);
            bbr.on_ack(bytes, 0, 0, 120_000, 120_000, 0, now);
        }
        bbr.train.limit.unwrap()
    };
    assert_eq!(ceiling(3_000), ceiling(0));
    assert!(ceiling(3_000) > 12_000_000, "{}", ceiling(3_000));
}

#[test]
fn rate_cap_is_shared_and_never_raises_a_rate() {
    let start = Instant::now();
    let cap = RateCap::new(1_000_000);
    let mut pacers = [
        CappedPacer::new(24 * 1024, cap.clone()),
        CappedPacer::new(24 * 1024, cap),
    ];
    let mut sent = [0u64; 2];
    for tick in 0..2_000u64 {
        let now = start + Duration::from_millis(tick);
        for (i, p) in pacers.iter_mut().enumerate() {
            let rate = p.rate(50_000_000);
            assert_eq!(rate, 1_000_000);
            assert_eq!(p.rate(20_000), 20_000);
            while p.peek_wait(now).is_zero() {
                p.charge(1_400, rate, now);
                sent[i] += 1_400;
            }
        }
    }
    let total = sent[0] + sent[1];
    assert!((1_990_000..=2_010_000).contains(&total), "{sent:?}");
    assert!(RateCap::new(0).is_none());
    assert_eq!(CappedPacer::new(1500, None).rate(7), 7);
}

/// Sends at the controller's pace over a 100 ms path with room for 100 ms of queue, and loses
/// each packet with chance `loss`. Returns the mean delivery rate of the last quarter.
fn drive(secs: u64, capacity: f64, loss: f64, seed: u64) -> f64 {
    const STEP: f64 = 0.01;
    const PACKET: f64 = 1_300.0;
    let mut cc = Bbr3::from_snapshot(&Default::default());
    let mut now = Instant::now();
    let mut state = seed;
    let mut flight = std::collections::VecDeque::from(vec![(0u64, 0u64, 0u64); 10]);
    let (mut queue, mut carry, mut inflight, mut good) = (0.0f64, 0.0, 0.0, 0.0);
    let steps = secs * 100;
    for step in 0..steps {
        carry += (cc.pacing_rate as f64 * STEP).min((cc.cwnd as f64 - inflight).max(0.0));
        let sent = (carry / PACKET).floor() * PACKET;
        carry -= sent;
        inflight += sent;
        let over = (queue + sent - capacity * (0.1 + STEP)).max(0.0);
        queue += sent - over;
        let out = queue.min(capacity * STEP);
        queue -= out;
        let mut lost = 0.0;
        for _ in 0..(out / PACKET) as u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            if ((state >> 33) as f64) < loss * (1u64 << 31) as f64 {
                lost += PACKET;
            }
        }
        let delay = (queue / capacity * 1e6) as u64;
        flight.push_back(((out - lost) as u64, (lost + over) as u64, delay));
        let (got, lost, delay) = flight.pop_front().unwrap();
        inflight -= (got + lost) as f64;
        now += Duration::from_millis(10);
        if step >= steps * 3 / 4 {
            good += got as f64;
        }
        if got + lost > 0 {
            cc.on_ack(got, 0, lost, 100_000 + delay, 100_000, delay, now);
        }
    }
    good / (secs as f64 / 4.0)
}

#[test]
fn high_random_loss_does_not_collapse_the_rate() {
    const CAPACITY: f64 = 12_500_000.0;
    for loss in [0.0, 0.05, 0.12, 0.2, 0.3] {
        for seed in 1..=5 {
            let share = drive(20, CAPACITY, loss, seed) / (CAPACITY * (1.0 - loss));
            assert!(share > 0.8, "loss {loss} seed {seed}: {share}");
        }
    }
}

/// A policer drops what exceeds its rate at once. That loss goes away below the rate, so it
/// must not pass for the path's own.
#[test]
fn policer_loss_is_not_taken_for_path_loss() {
    let mut path = PathLoss::default();
    let start = Instant::now();
    let rtt = Duration::from_millis(100);
    let mut round = |at: u64, percent: u64| {
        let start = start + Duration::from_millis(at);
        path.on_ack(0, 0, Some(start), rtt, start);
        path.on_ack(
            100_000 * (100 - percent) / 100,
            100_000 * percent / 100,
            None,
            rtt,
            start + rtt * 2,
        );
        path.on_ack(0, 0, None, rtt, start + rtt * 3);
        path.bps
    };
    assert_eq!(round(0, 2), 0);
    assert_eq!(round(1_000, 20), 2_000);
    assert_eq!(round(2_000, 40), 2_500);
    assert_eq!(round(3_000, 0), 0);
}
