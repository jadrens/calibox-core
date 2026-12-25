/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Clean C interface between the Windows WFP driver (which includes WDK headers)
 * and cbcc_model.c (which compiles unmodified tools/kernel/ebpf/tcp-cc/cc.bpf.c
 * in an isolated translation unit without Windows/Linux macro collisions).
 */
#ifndef CBCC_WIN_MODEL_H
#define CBCC_WIN_MODEL_H

#include <stdint.h>
#include <stddef.h>
#include "shim/vmlinux.h"
#include "../../ebpf/tcp-cc/cbcc.h"

/* Linux AF constants expected by cc.bpf.c build_key() */
#define CBCC_AF_INET  2
#define CBCC_AF_INET6 10

/* Algorithm IDs (matching include/cbcc_win_ioctl.h) */
#define CBCC_MODEL_BBR_STD    0
#define CBCC_MODEL_BBR_CONS   1
#define CBCC_MODEL_BBR_AGGR   2
#define CBCC_MODEL_BBR_INSANE 3
#define CBCC_MODEL_BRUTAL     4

/* Per-flow storage wrapper.
 * `tp` MUST be at offset 0 so `(struct sock *)&wrap->tp == (void *)wrap`. */
struct cbcc_model_tuning {
	struct cbcc_profile active;
	struct cbcc_override pending;
};

struct cbcc_model_ext {
	u32 ce_start;
	u32 ce;
	u16 ecn_alpha;
	u8 ecn_rounds;
	u8 ecn_hold;
};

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

/* Platform lock/PRNG callbacks implemented by calibox_cc.c (or test harness). */
void cbcc_platform_peak_lock(u64 *irql_out);
void cbcc_platform_peak_unlock(u64 irql);
u32 cbcc_platform_random_u32(void);

/* Model lifecycle */
void cbcc_model_global_init(void);
void cbcc_model_apply_opt(struct cbcc_sk_wrap *w, const struct cbcc_opt_v2 *opt, int has_opt_v2);
void cbcc_model_init(struct cbcc_sk_wrap *w, u32 algo);
void cbcc_model_on_ack(struct cbcc_sk_wrap *w, u32 algo, const struct rate_sample *rs);
void cbcc_model_on_tx_start(struct cbcc_sk_wrap *w, u32 algo);
void cbcc_model_on_loss_state(struct cbcc_sk_wrap *w, u32 algo);
void cbcc_model_release(struct cbcc_sk_wrap *w, u32 algo);

/* Validation & profile management */
int cbcc_model_valid_overrides(const struct cbcc_override *o);
int cbcc_model_valid_profile(const struct cbcc_profile *p);
int cbcc_model_get_profile(u32 idx, struct cbcc_profile *out);
int cbcc_model_set_profile(u32 idx, const struct cbcc_profile *in);
void cbcc_model_reset_profiles(void);

/* Warm-start history management */
void cbcc_model_forget_history(void);
u32 cbcc_model_snapshot_peaks(struct cbcc_peak_snapshot *out, u32 max_out, u32 *total_count);
void cbcc_model_get_snapshot(struct cbcc_sk_wrap *w, u32 algo, struct cbcc_bbr_snapshot *out);

#endif /* CBCC_WIN_MODEL_H */
