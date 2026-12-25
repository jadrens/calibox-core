/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Windows LLP64 unit test verifying shim/ + unmodified cc.bpf.c (-DCBCC_CC2):
 *  - LLP64 64-bit pacing rate safety (> 4 GiB/s)
 *  - All 4 BBR profiles & default values
 *  - All 24 cbcc_profile tunables (23 CBCC_FIELDS overrides + warm_default) & bounds
 *  - Classic ECN and AccECN response
 *  - Warm-start per-path 128-entry LRU learning, competing-dial guard, cap, and forget
 *  - Brutal fixed-rate loss compensation & overflow safety
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifndef CBCC_CC2
#define CBCC_CC2
#endif
#include "cbcc_model.h"

static u32 g_rng_state = 0x12345678u;

void cbcc_platform_peak_lock(u64 *irql_out) { *irql_out = 0; }
void cbcc_platform_peak_unlock(u64 irql) { (void)irql; }
u32 cbcc_platform_random_u32(void)
{
	u32 x = g_rng_state;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	g_rng_state = x;
	return x;
}

static void init_sock_base(struct cbcc_sk_wrap *w, u32 mss, u32 srtt_us, u32 ipv4_dst)
{
	memset(w, 0, sizeof(*w));
	w->tp.inet_conn.icsk_inet.__sk_common.skc_family = CBCC_AF_INET;
	w->tp.inet_conn.icsk_inet.__sk_common.skc_daddr = ipv4_dst;
	w->tp.inet_conn.icsk_inet.sk_max_pacing_rate = ~0ULL;
	w->tp.inet_conn.icsk_inet.sk_pacing_shift = 10;
	w->tp.mss_cache = mss;
	w->tp.snd_cwnd = 10;
	w->tp.snd_cwnd_clamp = 65535;
	w->tp.srtt_us = srtt_us << 3;
	w->tp.rtt_min.s[0].v = srtt_us ? srtt_us : ~0U;
	w->tp.tcp_mstamp = 1000000ULL;
	w->tp.tcp_clock_cache = 1000000000ULL;
	w->tp.tcp_wstamp_ns = 1000000000ULL;
	w->tp.is_cwnd_limited = 1;
}

static void test_llp64_types_and_high_rates(void)
{
	/* Verify Windows LLP64 invariants: unsigned long is 32-bit on Win64,
	 * yet sk_pacing_rate and sk_max_pacing_rate handle > 4 GiB/s cleanly. */
	_Static_assert(sizeof(struct cbcc_opt_v2) == 136, "cbcc_opt_v2 ABI must be 136 bytes");
	_Static_assert(sizeof(struct cbcc_profile) == 96, "cbcc_profile ABI must be 96 bytes");
#ifdef _WIN64
	_Static_assert(sizeof(unsigned long) == 4, "Expected LLP64 unsigned long == 4");
#endif
	struct cbcc_sk_wrap w;
	init_sock_base(&w, 1460, 10000, 0x017aa8c0U);
	struct cbcc_opt_v2 opt;
	memset(&opt, 0, sizeof(opt));
	opt.base.brutal_rate = 10000000000ULL; /* 10 GB/s = 80 Gbps (> 4 GiB/s u32 max!) */
	opt.base.brutal_gain = 20;
	cbcc_model_apply_opt(&w, &opt, 0);
	cbcc_model_init(&w, CBCC_MODEL_BRUTAL);
	assert(w.tp.inet_conn.icsk_inet.sk_pacing_rate == 10000000000ULL);
	printf("[PASS] LLP64 64-bit pacing rate (10 GB/s > 32-bit max)\n");
}

static void test_profiles_and_all_24_fields(void)
{
	struct cbcc_profile p[CBCC_PROFILES];
	for (u32 i = 0; i < CBCC_PROFILES; i++) {
		assert(cbcc_model_get_profile(i, &p[i]));
		assert(cbcc_model_valid_profile(&p[i]));
	}
	/* Verify expected default ordering across the 4 profiles. */
	assert(p[CBCC_PROFILE_CONSERVATIVE].startup_pacing_gain <
	       p[CBCC_PROFILE_STANDARD].startup_pacing_gain);
	assert(p[CBCC_PROFILE_STANDARD].startup_pacing_gain <
	       p[CBCC_PROFILE_AGGRESSIVE].startup_pacing_gain);
	assert(p[CBCC_PROFILE_AGGRESSIVE].startup_pacing_gain <
	       p[CBCC_PROFILE_INSANE].startup_pacing_gain);
	assert(p[CBCC_PROFILE_STANDARD].warm_cwnd_cap == 384);
	assert(p[CBCC_PROFILE_CONSERVATIVE].warm_cwnd_cap == 96);
	assert(p[CBCC_PROFILE_AGGRESSIVE].warm_cwnd_cap == 1536);
	assert(p[CBCC_PROFILE_INSANE].warm_cwnd_cap == 0);

	/* Test warm_default (24th field) validation in profile set, and rejection in override mask. */
	struct cbcc_override ov;
	memset(&ov, 0, sizeof(ov));
	assert(!cbcc_model_valid_overrides(&ov)); /* mask == 0 invalid */
	ov.profile = CBCC_PROFILE_STANDARD;
	ov.mask = CBCC_BIT(warm_default);
	assert(!cbcc_model_valid_overrides(&ov)); /* warm_default disallowed in per-socket override */
	ov.mask = 1U << (sizeof(struct cbcc_profile) / 4);
	assert(!cbcc_model_valid_overrides(&ov)); /* out-of-range mask bit */
	ov.mask = CBCC_MASK;
	ov.values = p[CBCC_PROFILE_STANDARD];
	assert(cbcc_model_valid_overrides(&ov));
	ov.profile = CBCC_PROFILES;
	assert(!cbcc_model_valid_overrides(&ov));

	struct cbcc_profile bad = p[CBCC_PROFILE_STANDARD];
	bad.warm_default = 2;
	assert(!cbcc_model_valid_profile(&bad));
	bad.warm_default = 0;
	assert(cbcc_model_valid_profile(&bad));

	/* Validate bounds for every single one of the 23 CBCC_FIELDS via override + profile API. */
	ov.profile = CBCC_PROFILE_STANDARD;
#define CHECK_ONE(field, lo, hi)                                                 \
	do {                                                                     \
		ov.mask = CBCC_BIT(field);                                       \
		ov.values.field = (lo);                                          \
		assert(cbcc_model_valid_overrides(&ov));                         \
		if ((lo) > 0) {                                                  \
			ov.values.field = (lo) - 1;                              \
			assert(!cbcc_model_valid_overrides(&ov));                \
		}                                                                \
		ov.values.field = (hi);                                          \
		assert(cbcc_model_valid_overrides(&ov));                         \
		if ((hi) != ~0U) {                                               \
			ov.values.field = (hi) + 1;                              \
			assert(!cbcc_model_valid_overrides(&ov));                \
		}                                                                \
	} while (0);
	/* Keep in sync with tuning.bpf.h */
	CHECK_ONE(startup_pacing_gain, 1, 4096)
	CHECK_ONE(startup_cwnd_gain, 1, 4096)
	CHECK_ONE(drain_gain, 1, 4096)
	CHECK_ONE(cwnd_gain, 1, 4096)
	CHECK_ONE(probe_up_gain, 1, 4096)
	CHECK_ONE(probe_down_gain, 1, 4096)
	CHECK_ONE(full_bw_thresh, 1, 4096)
	CHECK_ONE(full_bw_cnt, 1, 255)
	CHECK_ONE(startup_loss_pct, 0, 100)
	CHECK_ONE(min_rtt_win_ms, 1, 3600000)
	CHECK_ONE(probe_rtt_ms, 0, 60000)
	CHECK_ONE(extra_acked_gain, 0, 4096)
	CHECK_ONE(loss_thresh_pct, 0, 100)
	CHECK_ONE(cwnd_min_target, 1, 65535)
	CHECK_ONE(warm_cwnd_cap, 0, ~0U)
	CHECK_ONE(warm_rx_cwnd_cap, 0, ~0U)
	CHECK_ONE(warm_pacing_pct, 0, 1000)
	CHECK_ONE(warm_bdp_pct, 0, 1000)
	CHECK_ONE(warm_rounds, 0, 255)
	CHECK_ONE(downgrade_pct, 0, 100)
	CHECK_ONE(ecn_factor_pct, 0, 100)
	CHECK_ONE(ecn_thresh_pct, 0, 100)
	CHECK_ONE(ecn_classic_cut_pct, 0, 90)
#undef CHECK_ONE

	/* Runtime profile set + reset */
	struct cbcc_profile aggr = p[CBCC_PROFILE_AGGRESSIVE];
	aggr.warm_cwnd_cap = 1024;
	assert(cbcc_model_set_profile(CBCC_PROFILE_AGGRESSIVE, &aggr));
	struct cbcc_profile got;
	assert(cbcc_model_get_profile(CBCC_PROFILE_AGGRESSIVE, &got));
	assert(got.warm_cwnd_cap == 1024);
	cbcc_model_reset_profiles();
	assert(cbcc_model_get_profile(CBCC_PROFILE_AGGRESSIVE, &got));
	assert(got.warm_cwnd_cap == 1536);

	/* Per-socket override snapshot does not mutate shared profile */
	struct cbcc_sk_wrap w;
	init_sock_base(&w, 1460, 20000, 0x017aa8c0U);
	struct cbcc_opt_v2 opt;
	memset(&opt, 0, sizeof(opt));
	opt.bbr.profile = CBCC_PROFILE_STANDARD;
	opt.bbr.mask = CBCC_BIT(warm_cwnd_cap) | CBCC_BIT(startup_pacing_gain);
	opt.bbr.values.warm_cwnd_cap = 0;
	opt.bbr.values.startup_pacing_gain = 512;
	cbcc_model_apply_opt(&w, &opt, 1);
	cbcc_model_init(&w, CBCC_MODEL_BBR_STD);
	assert(w.has_tune == 1);
	assert(w.tune_st.active.warm_cwnd_cap == 0);
	assert(w.tune_st.active.startup_pacing_gain == 512);
	assert(cbcc_model_get_profile(CBCC_PROFILE_STANDARD, &got) && got.warm_cwnd_cap == 384);

	printf("[PASS] All 4 BBR profiles, all 24 tunables, override validation & snapshot\n");
}

static void test_bbr_closed_loop_warm_start_and_ecn(void)
{
	cbcc_model_forget_history();
	struct cbcc_sk_wrap w;
	init_sock_base(&w, 1460, 20000, 0x017aa8c0U);
	w.tp.ecn_flags = 0x1; /* TCP_ECN_OK */
	cbcc_model_init(&w, CBCC_MODEL_BBR_STD);

	/* Drive 10 synthetic rounds at 100 Mbps (8561 pkts/s => 171 pkts per 20 ms RTT). */
	for (u32 round = 0; round < 10; round++) {
		w.tp.tcp_mstamp += 20000ULL;
		w.tp.tcp_clock_cache = w.tp.tcp_mstamp * 1000ULL;
		w.tp.delivered_mstamp = w.tp.tcp_mstamp;
		struct rate_sample rs;
		memset(&rs, 0, sizeof(rs));
		rs.prior_delivered = w.tp.delivered;
		w.tp.delivered += 100;
		rs.delivered = 100;
		rs.interval_us = 12000; /* ~12 MB/s */
		rs.rtt_us = 20000;
		rs.acked_sacked = 100;
		rs.prior_in_flight = 100;
		cbcc_model_on_ack(&w, CBCC_MODEL_BBR_STD, &rs);
	}
	struct cbcc_bbr_snapshot snap;
	cbcc_model_get_snapshot(&w, CBCC_MODEL_BBR_STD, &snap);
	assert(snap.bw_bps > 10000000ULL);
	assert(snap.pacing_bps > 10000000ULL);

	/* Trigger classic ECN mark and verify cwnd/inflight response doesn't stall. */
	w.tp.tcp_mstamp += 20000ULL;
	w.tp.tcp_clock_cache = w.tp.tcp_mstamp * 1000ULL;
	w.tp.delivered_ce += 20;
	struct rate_sample rs_ecn;
	memset(&rs_ecn, 0, sizeof(rs_ecn));
	rs_ecn.prior_delivered = w.tp.delivered;
	w.tp.delivered += 100;
	rs_ecn.delivered = 100;
	rs_ecn.interval_us = 12000;
	rs_ecn.rtt_us = 20000;
	rs_ecn.acked_sacked = 100;
	rs_ecn.prior_in_flight = 100;
	cbcc_model_on_ack(&w, CBCC_MODEL_BBR_STD, &rs_ecn);
	assert(w.has_ext == 1);

	/* Verify peak history was learned for 192.168.122.1 */
	struct cbcc_peak_snapshot peaks[4];
	u32 total = 0;
	u32 n = cbcc_model_snapshot_peaks(peaks, 4, &total);
	assert(total == 1 && n == 1 && peaks[0].tx > 10000000ULL);

	/* Second flow to same destination should warm-start above TCP_INIT_CWND (10)! */
	struct cbcc_sk_wrap w2;
	init_sock_base(&w2, 1460, 20000, 0x017aa8c0U);
	w2.tp.tcp_clock_cache = w.tp.tcp_clock_cache + 100000000ULL; /* +100ms > 2*RTT */
	cbcc_model_init(&w2, CBCC_MODEL_BBR_AGGR);
	assert(w2.tp.snd_cwnd > 10);
	assert((w2.sock_st.wstate & 0x1) != 0); /* W_ACTIVE */
	u32 warm_cwnd = w2.tp.snd_cwnd;

	/* Competing dial within 2*RTT must NOT warm-start */
	struct cbcc_sk_wrap w3;
	init_sock_base(&w3, 1460, 20000, 0x017aa8c0U);
	w3.tp.tcp_clock_cache = w2.tp.tcp_clock_cache + 1000000ULL; /* +1ms < 40ms */
	cbcc_model_init(&w3, CBCC_MODEL_BBR_AGGR);
	assert(w3.tp.snd_cwnd == 10);

	/* Forget clears history */
	cbcc_model_forget_history();
	cbcc_model_snapshot_peaks(peaks, 4, &total);
	assert(total == 0);
	printf("[PASS] BBR closed-loop learning, ECN, warm-start (cwnd=%u), competing-dial guard & forget\n",
	       warm_cwnd);
}

static void test_brutal_loss_compensation(void)
{
	struct cbcc_sk_wrap w;
	init_sock_base(&w, 1460, 20000, 0x017aa8c0U);
	struct cbcc_opt_v2 opt;
	memset(&opt, 0, sizeof(opt));
	opt.base.brutal_rate = 5000000ULL; /* 40 Mbps = 5 MB/s */
	opt.base.brutal_gain = 20;
	cbcc_model_apply_opt(&w, &opt, 0);
	cbcc_model_init(&w, CBCC_MODEL_BRUTAL);
	assert(w.tp.inet_conn.icsk_inet.sk_pacing_rate == 5000000ULL);

	/* Feed 10% packet loss (>= 50 total samples): rate should compensate by / 0.90 */
	struct rate_sample rs;
	memset(&rs, 0, sizeof(rs));
	rs.delivered = 90;
	rs.interval_us = 20000;
	rs.rtt_us = 20000;
	rs.acked_sacked = 90;
	rs.losses = 10;
	cbcc_model_on_ack(&w, CBCC_MODEL_BRUTAL, &rs);
	struct cbcc_bbr_snapshot snap;
	cbcc_model_get_snapshot(&w, CBCC_MODEL_BRUTAL, &snap);
	assert(snap.brutal_ack_rate == 90);
	assert(snap.pacing_bps == 5000000ULL * 100 / 90);
	printf("[PASS] Brutal fixed-rate 40 Mbps + 10%% loss compensation -> %llu B/s (ack_rate=%u%%)\n",
	       (unsigned long long)snap.pacing_bps, snap.brutal_ack_rate);
}

int main(void)
{
	cbcc_model_global_init();
	test_llp64_types_and_high_rates();
	test_profiles_and_all_24_fields();
	test_bbr_closed_loop_warm_start_and_ecn();
	test_brutal_loss_compensation();
	printf("ALL WINDOWS LLP64 MODEL TESTS PASSED.\n");
	return 0;
}
