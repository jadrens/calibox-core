// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef CBCC_TUNING_BPF_H
#define CBCC_TUNING_BPF_H

/* Keep cbcc_sock and cbcc_peak compatible with existing pinned maps.
 * Only sockets with explicit overrides allocate this storage. */
struct cbcc_tuning {
	struct cbcc_profile active; /* offset 0 for nullable sk_storage lookups */
	struct cbcc_override pending;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct cbcc_tuning);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cbcc_tune SEC(".maps");

/* Keep validation and merging on the same field list. Gains are Q8. */
#define CBCC_FIELDS(X) \
	X(startup_pacing_gain, 1, 4096) \
	X(startup_cwnd_gain, 1, 4096) \
	X(drain_gain, 1, 4096) \
	X(cwnd_gain, 1, 4096) \
	X(probe_up_gain, 1, 4096) \
	X(probe_down_gain, 1, 4096) \
	X(full_bw_thresh, 1, 4096) \
	X(full_bw_cnt, 1, 255) \
	X(startup_loss_pct, 0, 100) \
	X(min_rtt_win_ms, 1, 3600000) \
	X(probe_rtt_ms, 0, 60000) \
	X(extra_acked_gain, 0, 4096) \
	X(loss_thresh_pct, 0, 100) \
	X(cwnd_min_target, 1, 65535) \
	X(warm_cwnd_cap, 0, ~0U) \
	X(warm_rx_cwnd_cap, 0, ~0U) \
	X(warm_pacing_pct, 0, 1000) \
	X(warm_bdp_pct, 0, 1000) \
	X(warm_rounds, 0, 255) \
	X(downgrade_pct, 0, 100) \
	X(ecn_factor_pct, 0, 100) \
	X(ecn_thresh_pct, 0, 100) \
	X(ecn_classic_cut_pct, 0, 90)

static __always_inline bool valid_overrides(const struct cbcc_override *o)
{
	if (o->profile >= CBCC_PROFILES || !o->mask || (o->mask & ~CBCC_MASK))
		return false;
#define CHECK_FIELD(field, lo, hi) \
	if ((o->mask & CBCC_BIT(field)) && (o->values.field < (lo) || o->values.field > (hi))) \
		return false;
	CBCC_FIELDS(CHECK_FIELD)
#undef CHECK_FIELD
	return true;
}

static __always_inline void resolve_profile(struct cbcc_tuning *t, const struct cbcc_profile *p)
{
	/* Snapshot at TCP_CONGESTION init, never mutate the shared profile. */
	t->active = *p;
#define APPLY_FIELD(field, lo, hi) \
	if (t->pending.mask & CBCC_BIT(field)) \
		t->active.field = t->pending.values.field;
	CBCC_FIELDS(APPLY_FIELD)
#undef APPLY_FIELD
}
#endif
