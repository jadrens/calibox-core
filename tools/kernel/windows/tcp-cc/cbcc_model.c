/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Isolated translation unit compiling unmodified tools/kernel/ebpf/tcp-cc/cc.bpf.c
 * (-DCBCC_CC2) for Windows x64 (LLP64) kernel mode and user-mode tests.
 */
#ifndef CBCC_CC2
#define CBCC_CC2
#endif

#include <stddef.h>
#include <stdint.h>

/* Include the unmodified BPF model via our Windows LLP64 shim headers. */
#include "../../ebpf/tcp-cc/cc.bpf.c"

/* Verify ABI compatibility between cbcc_model.h wrappers and cc.bpf.c internals. */
struct cbcc_model_tuning {
	struct cbcc_profile active;
	struct cbcc_override pending;
};
_Static_assert(sizeof(struct cbcc_model_tuning) == sizeof(struct cbcc_tuning),
	       "cbcc_model_tuning size mismatch");

struct cbcc_model_ext {
	u32 ce_start;
	u32 ce;
	u16 ecn_alpha;
	u8 ecn_rounds;
	u8 ecn_hold;
};
_Static_assert(sizeof(struct cbcc_model_ext) == sizeof(struct cbcc_ext),
	       "cbcc_model_ext size mismatch");

struct cbcc_sk_wrap {
	struct tcp_sock tp;
	struct cbcc_sock sock_st;
	struct cbcc_model_tuning tune_st;
	struct cbcc_model_ext ext_st;
	u8 has_tune;
	u8 has_ext;
	u8 pad[6];
};
_Static_assert(__builtin_offsetof(struct cbcc_sk_wrap, tp) == 0,
	       "tp must be at offset 0 of cbcc_sk_wrap");

struct cbcc_bbr_snapshot {
	u8 mode;
	u8 cycle_idx;
	u8 flags;
	u8 wstate;
	u32 min_rtt_us;
	u32 cwnd;
	u64 bw_bps;
	u64 pacing_bps;
	u64 warm_target;
	u32 brutal_ack_rate;
};

struct cbcc_peak_snapshot {
	u64 scope;
	u64 generation;
	u32 family;
	u32 pad;
	u32 addr[4];
	u64 tx;
	u64 rx;
};

/* Platform hooks implemented by calibox_cc.c (kernel) or model_win_test.c (user). */
extern void cbcc_platform_peak_lock(u64 *irql_out);
extern void cbcc_platform_peak_unlock(u64 irql);
extern u32 cbcc_platform_random_u32(void);

/* Freestanding byte comparison/zero/copy helpers to avoid CRT dependencies. */
static int cbcc_memeq(const void *a, const void *b, size_t n)
{
	const u8 *pa = (const u8 *)a;
	const u8 *pb = (const u8 *)b;
	for (size_t i = 0; i < n; i++) {
		if (pa[i] != pb[i])
			return 0;
	}
	return 1;
}

static void cbcc_memzero(void *dst, size_t n)
{
	u8 *p = (u8 *)dst;
	for (size_t i = 0; i < n; i++)
		p[i] = 0;
}

/* --------------------------------------------------- per-flow storage ---- */

static void *cbcc_win_storage_get(const void *map, struct sock *sk, u64 flags)
{
	struct cbcc_sk_wrap *w = (struct cbcc_sk_wrap *)sk;

	if (!w)
		return NULL;
	if (map == (const void *)&cbcc_sock)
		return &w->sock_st;
	if (map == (const void *)&cbcc_tune) {
		if (flags & BPF_SK_STORAGE_GET_F_CREATE)
			w->has_tune = 1;
		return w->has_tune ? (void *)&w->tune_st : NULL;
	}
	if (map == (const void *)&cbcc_ext) {
		if (flags & BPF_SK_STORAGE_GET_F_CREATE)
			w->has_ext = 1;
		return w->has_ext ? (void *)&w->ext_st : NULL;
	}
	return NULL;
}

/* ---------------------------------------------------- 128-entry LRU ---- */

static struct {
	struct cbcc_path key;
	struct cbcc_peak val;
	u64 used; /* 0 = free */
} g_peaks[PEAK_CAPACITY];

static u64 g_peak_clock;
static struct cbcc_profile g_default_profiles[CBCC_PROFILES];
static int g_defaults_saved;

static int peak_index_locked(const struct cbcc_path *key)
{
	for (int i = 0; i < PEAK_CAPACITY; i++) {
		if (g_peaks[i].used && cbcc_memeq(&g_peaks[i].key, key, sizeof(*key)))
			return i;
	}
	return -1;
}

static u64 peak_rank_locked(int i)
{
	return g_peaks[i].used | (g_peaks[i].used && g_peaks[i].key.scope ? (1ULL << 63) : 0ULL);
}

static void *cbcc_win_peak_lookup(const void *key)
{
	u64 irql = 0;
	void *val = NULL;

	cbcc_platform_peak_lock(&irql);
	int idx = peak_index_locked((const struct cbcc_path *)key);
	if (idx >= 0) {
		g_peaks[idx].used = ++g_peak_clock;
		val = &g_peaks[idx].val;
	}
	cbcc_platform_peak_unlock(irql);
	return val;
}

static void cbcc_win_peak_insert(const void *key)
{
	u64 irql = 0;

	cbcc_platform_peak_lock(&irql);
	if (peak_index_locked((const struct cbcc_path *)key) < 0) {
		int victim = 0;
		for (int i = 1; i < PEAK_CAPACITY; i++) {
			if (peak_rank_locked(i) < peak_rank_locked(victim))
				victim = i;
		}
		g_peaks[victim].key = *(const struct cbcc_path *)key;
		cbcc_memzero(&g_peaks[victim].val, sizeof(g_peaks[victim].val));
		g_peaks[victim].used = ++g_peak_clock;
	}
	cbcc_platform_peak_unlock(irql);
}

static u32 cbcc_win_prandom_u32(void)
{
	return cbcc_platform_random_u32();
}

/* ----------------------------------------------------- public wrapper ---- */

void cbcc_model_global_init(void)
{
	u64 irql = 0;

	if (!g_defaults_saved) {
		for (int i = 0; i < CBCC_PROFILES; i++)
			g_default_profiles[i] = cbcc_profiles[i];
		g_defaults_saved = 1;
	}
	cbcc_platform_peak_lock(&irql);
	cbcc_memzero(g_peaks, sizeof(g_peaks));
	g_peak_clock = 0;
	cbcc_platform_peak_unlock(irql);
}

int cbcc_model_valid_overrides(const struct cbcc_override *o)
{
	return valid_overrides(o) ? 1 : 0;
}

int cbcc_model_valid_profile(const struct cbcc_profile *p)
{
	if (!p)
		return 0;
	if (p->warm_default > 1)
		return 0;
#define CHECK_PROF_FIELD(field, lo, hi) \
	if (p->field < (lo) || p->field > (hi)) \
		return 0;
	CBCC_FIELDS(CHECK_PROF_FIELD)
#undef CHECK_PROF_FIELD
	return 1;
}

int cbcc_model_get_profile(u32 idx, struct cbcc_profile *out)
{
	if (idx >= CBCC_PROFILES || !out)
		return 0;
	*out = cbcc_profiles[idx];
	return 1;
}

int cbcc_model_set_profile(u32 idx, const struct cbcc_profile *in)
{
	if (idx >= CBCC_PROFILES || !cbcc_model_valid_profile(in))
		return 0;
	cbcc_profiles[idx] = *in;
	return 1;
}

void cbcc_model_reset_profiles(void)
{
	if (!g_defaults_saved)
		return;
	for (int i = 0; i < CBCC_PROFILES; i++)
		cbcc_profiles[i] = g_default_profiles[i];
}

void cbcc_model_forget_history(void)
{
	u64 irql = 0;

	cbcc_platform_peak_lock(&irql);
	cbcc_memzero(g_peaks, sizeof(g_peaks));
	g_peak_clock = 0;
	cbcc_platform_peak_unlock(irql);
}

u32 cbcc_model_snapshot_peaks(struct cbcc_peak_snapshot *out, u32 max_out, u32 *total_count)
{
	u64 irql = 0;
	u32 n = 0, total = 0;

	cbcc_platform_peak_lock(&irql);
	for (int i = 0; i < PEAK_CAPACITY; i++) {
		if (!g_peaks[i].used)
			continue;
		total++;
		if (out && n < max_out) {
			out[n].scope = g_peaks[i].key.scope;
			out[n].generation = g_peaks[i].key.generation;
			out[n].family = g_peaks[i].key.family;
			out[n].pad = 0;
			for (int k = 0; k < 4; k++)
				out[n].addr[k] = g_peaks[i].key.addr[k];
			out[n].tx = g_peaks[i].val.tx;
			out[n].rx = g_peaks[i].val.rx;
			n++;
		}
	}
	cbcc_platform_peak_unlock(irql);
	if (total_count)
		*total_count = total;
	return n;
}

void cbcc_model_apply_opt(struct cbcc_sk_wrap *w, const struct cbcc_opt_v2 *opt, int has_opt_v2)
{
	if (!w || !opt)
		return;
	w->sock_st.scope = opt->base.scope;
	w->sock_st.generation = opt->base.generation;
	if (opt->base.brutal_rate)
		w->sock_st.brutal_rate = opt->base.brutal_rate;
	if (opt->base.brutal_gain)
		w->sock_st.brutal_gain = opt->base.brutal_gain;
	w->sock_st.flags = opt->base.flags | CBCC_F_HAS_OPT;
	if (has_opt_v2 && opt->bbr.mask) {
		w->tune_st.pending = opt->bbr;
		w->has_tune = 1;
	} else {
		w->has_tune = 0;
		cbcc_memzero(&w->tune_st, sizeof(w->tune_st));
	}
}

void cbcc_model_init(struct cbcc_sk_wrap *w, u32 algo)
{
	struct sock *sk = (struct sock *)&w->tp;

	cbcc_memzero(w->tp.inet_conn.icsk_ca_priv, sizeof(w->tp.inet_conn.icsk_ca_priv));
	if (algo < CBCC_PROFILES) {
		bbr_init(sk, algo);
	} else {
		cbrutal_init(sk);
	}
}

void cbcc_model_on_ack(struct cbcc_sk_wrap *w, u32 algo, const struct rate_sample *rs)
{
	struct sock *sk = (struct sock *)&w->tp;

	if (algo < CBCC_PROFILES) {
		bbr_main(sk, rs, active_profile(sk, algo));
	} else {
		brutal_main(sk, rs);
	}
}

void cbcc_model_on_tx_start(struct cbcc_sk_wrap *w, u32 algo)
{
	struct sock *sk = (struct sock *)&w->tp;

	if (algo < CBCC_PROFILES) {
		bbr_tx_start(sk, active_profile(sk, algo));
	}
}

void cbcc_model_on_loss_state(struct cbcc_sk_wrap *w, u32 algo)
{
	struct sock *sk = (struct sock *)&w->tp;

	if (algo < CBCC_PROFILES) {
		bbr_set_state(sk, TCP_CA_Loss, active_profile(sk, algo));
	}
}

void cbcc_model_release(struct cbcc_sk_wrap *w, u32 algo)
{
	struct sock *sk = (struct sock *)&w->tp;

	if (algo < CBCC_PROFILES) {
		cbbr_release(sk);
	}
}

void cbcc_model_get_snapshot(struct cbcc_sk_wrap *w, u32 algo, struct cbcc_bbr_snapshot *out)
{
	struct sock *sk = (struct sock *)&w->tp;

	cbcc_memzero(out, sizeof(*out));
	out->cwnd = w->tp.snd_cwnd;
	out->pacing_bps = sk->sk_pacing_rate;
	out->wstate = (u8)w->sock_st.wstate;
	out->warm_target = w->sock_st.warm_target;
	if (algo < CBCC_PROFILES) {
		const struct cbbr *b = (const struct cbbr *)ca_priv(sk);
		out->mode = b->mode;
		out->cycle_idx = b->cycle_idx;
		out->flags = b->flags;
		out->min_rtt_us = b->min_rtt_us;
		out->bw_bps = bw_bytes(sk, bbr_bw(b));
	} else {
		const struct cbrutal *br = (const struct cbrutal *)ca_priv(sk);
		out->brutal_ack_rate = br->ack_rate;
		out->bw_bps = sk->sk_pacing_rate;
		out->min_rtt_us = w->tp.srtt_us >> 3;
	}
}
