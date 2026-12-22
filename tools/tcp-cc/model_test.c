// SPDX-License-Identifier: GPL-2.0
/* Exercise the actual model with synthetic packet rounds, without root. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "cbcc.h"
#include "tuning.bpf.h"
static struct cbcc_sock storage;
static struct cbcc_peak peak;
static struct cbcc_tuning tuning;
#define bpf_sk_storage_get(map, sk, val, flags) \
	((void *)(map) == (void *)&cbcc_tune ? (void *)&tuning : (void *)&storage)
#define bpf_map_lookup_elem(map, key) (&peak)
#define bpf_get_prandom_u32() 0U
#include "cc.bpf.c"
#include <assert.h>

static void check_overrides(void)
{
	struct tcp_sock tp = {};
	struct sock *sk = (struct sock *)&tp;
	struct cbcc_override *o = &tuning.pending;
	const struct cbcc_profile *base = &cbcc_profiles[CBCC_PROFILE_STANDARD];
	tp.mss_cache = 1448;
	tp.snd_cwnd = 10;
	tp.snd_cwnd_clamp = 65535;
	sk->sk_max_pacing_rate = ~0ULL;
	assert(!valid_overrides(o));
	o->mask = CBCC_BIT(warm_default);
	assert(!valid_overrides(o));
	o->mask = CBCC_BIT(reserved);
	assert(!valid_overrides(o));
	o->mask = CBCC_MASK;
	o->values = *base;
	assert(valid_overrides(o));
	o->profile = CBCC_PROFILES;
	assert(!valid_overrides(o));
	o->profile = CBCC_PROFILE_STANDARD;

	/* Exercise all accepted words independently, including explicit zero. */
#define TEST_FIELD(field, lo, hi) do {                                      \
		o->mask = CBCC_BIT(field);                                  \
		o->values.field = lo;                                       \
		assert(valid_overrides(o));                                 \
		resolve_profile(&tuning, base);                              \
		assert(tuning.active.field == (lo));                        \
		o->values.field = hi;                                       \
		assert(valid_overrides(o));                                 \
		if ((hi) != ~0U) {                                          \
			o->values.field++;                                  \
			assert(!valid_overrides(o));                         \
		}                                                           \
	} while (0);
	CBCC_FIELDS(TEST_FIELD)
#undef TEST_FIELD

	o->mask = CBCC_BIT(warm_cwnd_cap) | CBCC_BIT(startup_pacing_gain);
	o->values.warm_cwnd_cap = 0;
	o->values.startup_pacing_gain = 2 * BBR_UNIT;
	bbr_init(sk, CBCC_PROFILE_STANDARD);
	const struct cbcc_profile *active = active_profile(sk, CBCC_PROFILE_STANDARD);
	assert(active == &tuning.active && active->warm_cwnd_cap == 0);
	assert(active->startup_pacing_gain == 2 * BBR_UNIT);
	assert(active->cwnd_gain == base->cwnd_gain);
	assert(base->warm_cwnd_cap == 384);
	o->values.startup_pacing_gain = 3 * BBR_UNIT;
	assert(active->startup_pacing_gain == 2 * BBR_UNIT);
	bbr_init(sk, CBCC_PROFILE_AGGRESSIVE);
	assert(active_profile(sk, CBCC_PROFILE_AGGRESSIVE) == &cbcc_profiles[CBCC_PROFILE_AGGRESSIVE]);
	o->mask = 0;
	bbr_init(sk, CBCC_PROFILE_STANDARD);
	assert(active_profile(sk, CBCC_PROFILE_STANDARD) == base);
}

int main(void)
{
	check_overrides();
	struct tcp_sock tp = {};
	struct sock *sk = (struct sock *)&tp;
	struct cbbr b = {
		.mode = BBR_PROBE_BW, .cycle_idx = PROBE_CRUISE,
		.bw_cur = BW_UNIT / 1024, .min_rtt_us = 102400,
		.bw_lo = ~0U, .inflight_lo = ~0U, .inflight_hi = ~0U,
		.flags = F_ROUND_START | F_FULL_BW_REACHED,
	};
	struct rate_sample rs = {};
	struct cbcc_profile *p = &cbcc_profiles[CBCC_PROFILE_STANDARD];
	tp.mss_cache = 1448;
	tp.snd_cwnd = 200;
	tp.snd_cwnd_clamp = 65535;
	assert(probe_rtt_cwnd(&b, p) == 50);

	/* Sparse loss on an unqueued path leaves bounds untouched. */
	tp.srtt_us = b.min_rtt_us << 3;
	tp.lost = 1;
	tp.delivered = 99;
	finish_round(sk, &b, p);
	assert(b.bw_lo == ~0U && b.inflight_lo == ~0U);

	/* Loss with a queue cuts the short-term bounds once per round. */
	tp.srtt_us = 130000 << 3;
	tp.lost++;
	tp.delivered += 99;
	b.bw_latest = 12500;
	b.inflight_latest = 80;
	finish_round(sk, &b, p);
	assert(bbr_bw(&b) == 12500 && b.inflight_lo == 140);
	assert(b.inflight_hi == ~0U);
	b.rounds_since_probe = 62;
	update_cycle_phase(sk, &b, &rs, p);
	assert(b.cycle_idx == PROBE_REFILL && b.bw_lo == ~0U && b.inflight_lo == ~0U);
	update_cycle_phase(sk, &b, &rs, p);
	assert(b.cycle_idx == PROBE_UP);

	/* 3% loss when probing caps inflight and rotates the BW filter. */
	tp.lost += 3;
	tp.delivered += 97;
	b.inflight_latest = 90;
	finish_round(sk, &b, p);
	assert(b.cycle_idx == PROBE_DOWN && b.inflight_hi == 90);
	assert(!b.bw_cur && b.bw_prev == BW_UNIT / 1024);
	update_cycle_phase(sk, &b, &rs, p);
	assert(b.cycle_idx == PROBE_CRUISE);
	set_cwnd(sk, &b, p, &rs, 0, bbr_bw(&b), BBR_UNIT);
	assert(tp.snd_cwnd == 76);
	b.mode = BBR_PROBE_RTT;
	set_cwnd(sk, &b, p, &rs, 0, bbr_bw(&b), BBR_UNIT);
	assert(tp.snd_cwnd == 50);

	/* Startup congestion detection also works with warm-start disabled. */
	b.mode = BBR_STARTUP;
	b.flags = 0;
	tp.lost += 10;
	tp.delivered += 90;
	b.loss_events = 1;
	finish_round(sk, &b, p);
	assert(!full_bw_reached(&b));
	tp.lost += 10;
	tp.delivered += 90;
	b.loss_events = 8;
	finish_round(sk, &b, p);
	assert(full_bw_reached(&b));
	/* 30 MB/s x 100 ms with 1500-byte MSS gives 2000 packets. */
	sk->__sk_common.skc_family = AF_INET;
	sk->sk_max_pacing_rate = ~0ULL;
	tp.mss_cache = 1500;
	tp.srtt_us = 100000 << 3;
	peak.tx = 30000000;
	const u32 expected[] = { 384, 96, 1536, 2500 };
	for (int i = 0; i < CBCC_PROFILES; i++) {
		tp.tcp_clock_cache += 300000000;
		tp.snd_cwnd = 10;
		warm_init(sk, &b, &cbcc_profiles[i]);
		assert(tp.snd_cwnd == expected[i]);
		tp.snd_cwnd = 10;
		warm_init(sk, &b, &cbcc_profiles[i]);
		assert(tp.snd_cwnd == 10); /* competing dial */
	}
	tp.tcp_clock_cache += 300000000;
	tp.snd_cwnd_clamp = 700;
	warm_init(sk, &b, &cbcc_profiles[CBCC_PROFILE_INSANE]);
	assert(tp.snd_cwnd == 700);
	tp.tcp_clock_cache += 300000000;
	tp.snd_cwnd = 10;
	peak.rx = peak.tx * 4;
	peak.tx = 0;
	warm_init(sk, &b, &cbcc_profiles[CBCC_PROFILE_INSANE]);
	assert(tp.snd_cwnd == 96);

	/* M11 regression: tso_segs_goal handles mss_cache == 0 without div-by-zero. */
	tp.mss_cache = 0;
	sk->sk_pacing_rate = 1000000;
	assert(tso_segs_goal(sk) >= 1);

	/* M11 regression: warm_init guards against now < last unsigned underflow. */
	tp.mss_cache = 1500;
	tp.snd_cwnd = 10;
	peak.tx = 30000000;
	peak.last_trial = 1000000000ULL;
	tp.tcp_clock_cache = 500000000ULL;
	warm_init(sk, &b, &cbcc_profiles[CBCC_PROFILE_STANDARD]);
	assert(tp.snd_cwnd == 10 && peak.last_trial == 1000000000ULL);

	/* M11 regression: brutal_update_rate window, u64 counters, and overflow safety. */
	struct tcp_sock btp = {};
	struct sock *bsk = (struct sock *)&btp;
	struct cbrutal *br = ca_priv(bsk);
	bsk->sk_max_pacing_rate = ~0ULL;
	btp.mss_cache = 1448;
	btp.snd_cwnd_clamp = 65535;
	storage.brutal_rate = 1000000;
	storage.brutal_gain = 20;
	/* Early boot sec=1 must not underflow min_sec, and must ignore future sec=2. */
	btp.tcp_mstamp = 1 * USEC_PER_SEC;
	br->slots[0] = (typeof(br->slots[0])){ .sec = 0, .acked = 40, .losses = 10 };
	br->slots[1] = (typeof(br->slots[1])){ .sec = 1, .acked = 40, .losses = 10 };
	br->slots[2] = (typeof(br->slots[2])){ .sec = 2, .acked = 0, .losses = 1000 };
	br->slots[3] = (typeof(br->slots[3])){ .sec = 0, .acked = 0, .losses = 0 };
	brutal_update_rate(bsk);
	assert(br->ack_rate == 80);
	/* sec=10 window is [7, 10]; slot with sec=6 must be excluded. */
	btp.tcp_mstamp = 10 * USEC_PER_SEC;
	br->slots[0] = (typeof(br->slots[0])){ .sec = 6, .acked = 0, .losses = 500 };
	br->slots[1] = (typeof(br->slots[1])){ .sec = 7, .acked = 100, .losses = 0 };
	br->slots[2] = (typeof(br->slots[2])){ .sec = 8, .acked = 0, .losses = 0 };
	br->slots[3] = (typeof(br->slots[3])){ .sec = 9, .acked = 0, .losses = 0 };
	brutal_update_rate(bsk);
	assert(br->ack_rate == 100);
	/* Large u32 slot sums exceeding u32::MAX must not wrap. */
	br->slots[0] = (typeof(br->slots[0])){ .sec = 7, .acked = 3000000000U, .losses = 0 };
	br->slots[1] = (typeof(br->slots[1])){ .sec = 8, .acked = 3000000000U, .losses = 0 };
	br->slots[2] = (typeof(br->slots[2])){ .sec = 9, .acked = 0, .losses = 1000000000U };
	br->slots[3] = (typeof(br->slots[3])){ .sec = 10, .acked = 0, .losses = 0 };
	brutal_update_rate(bsk);
	assert(br->ack_rate == 85);
	/* Huge rate * rtt must not overflow u64. */
	storage.brutal_rate = BRUTAL_MAX_RATE;
	storage.brutal_gain = BRUTAL_MAX_GAIN;
	btp.srtt_us = 500000000U << 3;
	brutal_update_rate(bsk);
	assert(btp.snd_cwnd == 65535);
	return 0;
}
