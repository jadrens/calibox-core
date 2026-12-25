/* SPDX-License-Identifier: GPL-2.0-or-later */
/* ABI shared by cc.bpf.c, hook.bpf.c, ctl.py and calibox (crates/core/src/net/tcp_cc.rs). */
#ifndef CBCC_H
#define CBCC_H

/* Private TCP-level setsockopt consumed by hook.bpf.c. Value: struct cbcc_opt
 * (an all-zero legacy struct deletes cbcc_sock and cbcc_tune sk_storage) or
 * struct cbcc_opt_v2. Set it before TCP_CONGESTION so the congestion control
 * sees it in init. */
#define CBCC_OPT 0x4342
/* tcp-brutal compatible params: struct { u64 rate; u32 cwnd_gain; [u64 group_id] }. */
#define TCP_BRUTAL_PARAMS 23301

#define CBCC_F_WARM 0x1     /* reuse and learn per-path history */
#define CBCC_F_HAS_OPT 0x80000000u /* set by the hook, not by callers */

#define CBCC_PROFILE_STANDARD 0
#define CBCC_PROFILE_CONSERVATIVE 1
#define CBCC_PROFILE_AGGRESSIVE 2
#define CBCC_PROFILE_INSANE 3
#define CBCC_PROFILES 4

#define BRUTAL_MIN_RATE 62500ULL           /* 500 Kbps */
#define BRUTAL_MAX_RATE 125000000000ULL    /* 1 Tbps */
#define BRUTAL_MIN_GAIN 5
#define BRUTAL_MAX_GAIN 80
#define BRUTAL_INIT_RATE 125000ULL         /* 1 Mbps */
#define BRUTAL_INIT_GAIN 20

struct cbcc_opt {
	__u64 scope;      /* hash of the calibox node, separates inbound/outbound history */
	__u64 generation; /* identifies the network, history resets when it changes */
	__u64 brutal_rate; /* bytes per second, 0 keeps the current value */
	__u32 brutal_gain; /* tenths, 0 keeps the current value */
	__u32 flags;      /* CBCC_F_* */
};

/* Runtime tunables, one per profile, in the object's .data map (see ctl.py).
 * Gains use BBR_UNIT = 256. */
struct cbcc_profile {
	__u32 startup_pacing_gain;
	__u32 startup_cwnd_gain;
	__u32 drain_gain;
	__u32 cwnd_gain;        /* ProbeBW */
	__u32 probe_up_gain;    /* ProbeBW cycle phase 0 */
	__u32 probe_down_gain;  /* ProbeBW cycle phase 1 */
	__u32 full_bw_thresh;   /* growth that counts as "still growing" */
	__u32 full_bw_cnt;      /* rounds without growth before leaving Startup */
	__u32 startup_loss_pct; /* leave Startup when a round loses more, 0 = off */
	__u32 min_rtt_win_ms;
	__u32 probe_rtt_ms;
	__u32 extra_acked_gain; /* ACK aggregation allowance */
	__u32 loss_thresh_pct;  /* ProbeBW loss threshold, percent */
	__u32 cwnd_min_target;
	__u32 warm_default;     /* warm start when the socket carries no CBCC_OPT */
	__u32 warm_cwnd_cap;    /* packets from send history, 0 = no profile cap */
	__u32 warm_rx_cwnd_cap; /* packets, from receive history only */
	__u32 warm_pacing_pct;  /* initial pacing as percent of the history peak */
	__u32 warm_bdp_pct;     /* initial cwnd as percent of peak x srtt */
	__u32 warm_rounds;      /* rounds the history pacing floor may last */
	__u32 downgrade_pct;    /* plateau below this percent of the peak may lower it */
	__u32 ecn_factor_pct;   /* AccECN: cut inflight by this share of the CE ratio, 0 = off */
	__u32 ecn_thresh_pct;   /* AccECN: CE ratio that ends Startup or a probe, 0 = off */
	__u32 ecn_classic_cut_pct; /* RFC 3168: inflight cut per marked round, 0 = off */
};

/* Optional CBCC_OPT extension. A bit selects the u32 at that position
 * in cbcc_profile, so an explicit zero differs from an omitted field. */
struct cbcc_override {
	__u32 profile;
	__u32 mask;
	struct cbcc_profile values;
};

struct cbcc_opt_v2 {
	struct cbcc_opt base;
	struct cbcc_override bbr;
};

#define CBCC_BIT(field) (1U << (__builtin_offsetof(struct cbcc_profile, field) / 4))
#define CBCC_MASK (((1U << (sizeof(struct cbcc_profile) / 4)) - 1) & ~CBCC_BIT(warm_default))
_Static_assert(sizeof(struct cbcc_opt_v2) == 136, "CBCC_OPT ABI changed");

struct cbcc_path {
	__u64 scope, generation;
	__u32 family, pad;
	__u32 addr[4];
};

struct cbcc_peak {
	__u64 tx;         /* bytes per second, measured delivery */
	__u64 rx;         /* bytes per second, receive side hint */
	__u64 last_trial; /* ns, one warm trial per path at a time */
};

/* Per-socket state in the pinned cbcc_sock sk_storage map. hook.bpf.c owns the
 * first block, the congestion control owns the rest. */
struct cbcc_sock {
	__u64 scope, generation, brutal_rate;
	__u32 brutal_gain, flags;
	struct cbcc_path key;
	__u64 warm_target; /* bytes/s */
	__u64 reported_tx; /* last value raised into the peak map */
	__u32 start_lost, warm_rounds;
	__u32 round_lost, round_delivered;
	__u32 wstate, pad;
};

#endif
