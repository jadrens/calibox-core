// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * calibox TCP congestion control as BPF struct_ops (Linux 5.15+).
 *
 *   cb_bbr{,_cons,_aggr,_insane}       BBRv3-based, per-path warm start
 *   cb_brutal                           fixed rate with loss compensation,
 *                                       algorithm of apernet/tcp-brutal (per socket)
 *
 * Model based on https://github.com/google/bbr/blob/v3/net/ipv4/tcp_bbr.c
 * Stock Linux lacks Google's per-skb loss snapshots. Use packet-timed
 * rounds and tcp_sock counters instead. All timestamps below are TCP time.
 *
 * One object per kernel interface, load.sh picks it:
 *   CBCC_TX_START_OP  7.x, cong_control(sk, ack, flag, rs) + cwnd_event_tx_start
 *   (none)            6.10+, TX_START arrives through cwnd_event
 *   CBCC_CC2          6.0-6.9, cong_control(sk, rs), app_limited is read-only
 *   CBCC_NO_CC        5.15-5.19, sk_pacing_rate is read-only, see "Linux 5.15"
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "cbcc.h"
#include "tuning.bpf.h"

#ifdef CBCC_NO_CC
#define CBCC_CC2
#endif
#ifndef PEAK_CAPACITY
#define PEAK_CAPACITY 128
#endif
#ifndef BRUTAL_NAME
#define BRUTAL_NAME "cb_brutal"
#endif

#define AF_INET 2
#define AF_INET6 10
#define TCP_CONG_NON_RESTRICTED 0x1
#define TCP_INFINITE_SSTHRESH 0x7fffffff
#define TCP_INIT_CWND 10
#define TCP_ECN_OK 0x1
#define TCP_ECN_ACCECN 0x10 /* accurate CE feedback, Linux 6.18+ */
#define SOL_SOCKET 1
#define SO_MAX_PACING_RATE 47
#define SOL_TCP 6
#define TCP_CONGESTION 13
#define USEC_PER_SEC 1000000ULL
#define USEC_PER_MSEC 1000ULL
#define NSEC_PER_USEC 1000ULL
#define GSO_LEGACY_MAX_SIZE 65536
#define MAX_TCP_HEADER 320

#define BW_SCALE 24
#define BW_UNIT (1 << BW_SCALE)
#define BBR_SCALE 8
#define BBR_UNIT (1 << BBR_SCALE)
enum { PROBE_UP, PROBE_DOWN, PROBE_CRUISE, PROBE_REFILL };
#define MAX_RATE 125000000000ULL

enum { BBR_STARTUP, BBR_DRAIN, BBR_PROBE_BW, BBR_PROBE_RTT };

#define F_PACKET_CONSERVATION 0x01
#define F_ROUND_START 0x02
#define F_IDLE_RESTART 0x04
#define F_PROBE_RTT_ROUND_DONE 0x08
#define F_TUNED 0x10
#define F_ECN 0x20 /* negotiated, cbcc_ext holds the ECN state */
#define F_FULL_BW_REACHED 0x40
#define F_HAS_SEEN_RTT 0x80

/* Must fit the 104-byte icsk_ca_priv of mainline kernels. */
struct cbbr {
	u32 min_rtt_us;
	u32 min_rtt_stamp; /* ms */
	u32 probe_rtt_done_stamp; /* ms, 0 = unset */
	u32 next_rtt_delivered;
	u32 bw_prev, bw_cur, bw_lo;
	u32 inflight_hi, inflight_lo;
	u32 bw_latest, inflight_latest; /* delivery maxima in current round */
	u32 round_lost, round_delivered;
	u32 up_acks, probe_deadline;
	u32 prior_cwnd;
	u32 full_bw;
	u16 pacing_gain;
	u16 cwnd_gain;
	u32 ack_epoch_us; /* low half of the TCP clock */
	u32 probe_rtt_min_us; /* lowest RTT since probe_rtt_stamp */
	u16 extra_acked[2];
	u32 ack_epoch_acked;
	u8 mode, prev_ca_state, cycle_idx, full_bw_cnt;
	u8 rounds_since_probe, extra_acked_win_rtts, extra_acked_win_idx, flags;
	u8 up_rounds, loss_events, loss_pct;
	u32 probe_rtt_stamp;
};
_Static_assert(sizeof(struct cbbr) <= 104, "cbbr exceeds icsk_ca_priv");

#define W_ACTIVE 0x1  /* history pacing floor in effect */
#define W_KEY 0x2     /* path key valid, learning enabled */
#define W_TARGET 0x4  /* warm start used send history, eligible for downgrade */

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct cbcc_sock);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cbcc_sock SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, PEAK_CAPACITY);
	__type(key, struct cbcc_path);
	__type(value, struct cbcc_peak);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cbcc_peak SEC(".maps");

/* Per-socket state that does not fit icsk_ca_priv. Not pinned: its layout may
 * change between releases. Allocated for ECN sockets, on 5.15 for all. */
struct cbcc_ext {
	u32 ce_start, ce; /* tp->delivered_ce at init and at the last round start */
	u16 ecn_alpha;    /* EWMA of the CE ratio, Q8 */
	u8 ecn_rounds;    /* consecutive Startup rounds above the threshold */
	u8 ecn_hold;      /* classic ECN: rounds that may still echo an old mark */
#ifdef CBCC_NO_CC
	u32 cwnd;         /* window chosen by the model */
	u32 delivered, lost; /* counters consumed so far */
	u32 round_start, round_end, round_lost;
	u32 rate_delivered, rate_interval_us;
	s32 rtt_us;
	u32 pacing;       /* last SO_MAX_PACING_RATE written here */
	u64 user_max;     /* the socket's own pacing limit */
#endif
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct cbcc_ext);
} cbcc_ext SEC(".maps");

#ifdef CBCC_NO_CC
/* Same fields as the kernel's rate_sample, filled from tcp_sock. */
struct cbcc_rs {
	s32 delivered, interval_us, rtt_us, losses;
	u32 acked_sacked, prior_in_flight, prior_delivered;
	bool is_app_limited, is_ack_delayed;
};
#define rate_sample cbcc_rs
#endif

/* Only the members used here, so any kernel's vmlinux.h can build every object. */
struct tcp_congestion_ops___cbcc {
	u32 (*ssthresh)(struct sock *sk);
	void (*cong_avoid)(struct sock *sk, u32 ack, u32 acked);
	void (*set_state)(struct sock *sk, u8 new_state);
	void (*cwnd_event)(struct sock *sk, enum tcp_ca_event ev);
	void (*cwnd_event_tx_start)(struct sock *sk);
	void (*in_ack_event)(struct sock *sk, u32 flags);
	void (*pkts_acked)(struct sock *sk, const struct ack_sample *sample);
	u32 (*min_tso_segs)(struct sock *sk);
	void (*cong_control)(struct sock *sk, u32 ack, int flag, const struct rate_sample *rs);
	u32 (*undo_cwnd)(struct sock *sk);
	u32 (*sndbuf_expand)(struct sock *sk);
	char name[16];
	u32 flags;
	void (*init)(struct sock *sk);
	void (*release)(struct sock *sk);
};

#define G(x) ((u32)(BBR_UNIT * (x) / 1000))
/* Runtime tunable through the object's .data map (ctl.py). */
struct cbcc_profile cbcc_profiles[CBCC_PROFILES] = {
	[CBCC_PROFILE_STANDARD] = {
		.startup_pacing_gain = G(2770) + 1, .startup_cwnd_gain = G(2000),
		.drain_gain = BBR_UNIT * 1000 / 2885, .cwnd_gain = G(2000),
		.probe_up_gain = G(1250), .probe_down_gain = G(910),
		.full_bw_thresh = G(1250), .full_bw_cnt = 3, .startup_loss_pct = 2,
		.min_rtt_win_ms = 10000, .probe_rtt_ms = 200, .extra_acked_gain = BBR_UNIT,
		.loss_thresh_pct = 2, .cwnd_min_target = 4,
		.warm_default = 1, .warm_cwnd_cap = 384, .warm_rx_cwnd_cap = 32,
		.warm_pacing_pct = 100, .warm_bdp_pct = 100, .warm_rounds = 4, .downgrade_pct = 75,
		.ecn_factor_pct = 33, .ecn_thresh_pct = 50, .ecn_classic_cut_pct = 15,
	},
	[CBCC_PROFILE_CONSERVATIVE] = {
		.startup_pacing_gain = G(2250), .startup_cwnd_gain = G(2000),
		.drain_gain = BBR_UNIT * 1000 / 2250, .cwnd_gain = G(1750),
		.probe_up_gain = G(1250), .probe_down_gain = G(910),
		.full_bw_thresh = G(1250), .full_bw_cnt = 2, .startup_loss_pct = 2,
		.min_rtt_win_ms = 10000, .probe_rtt_ms = 200, .extra_acked_gain = BBR_UNIT / 2,
		.loss_thresh_pct = 2, .cwnd_min_target = 4,
		.warm_default = 1, .warm_cwnd_cap = 96, .warm_rx_cwnd_cap = 16,
		.warm_pacing_pct = 75, .warm_bdp_pct = 75, .warm_rounds = 3, .downgrade_pct = 75,
		.ecn_factor_pct = 40, .ecn_thresh_pct = 40, .ecn_classic_cut_pct = 20,
	},
	[CBCC_PROFILE_AGGRESSIVE] = {
		.startup_pacing_gain = G(3500), .startup_cwnd_gain = G(2500),
		.drain_gain = BBR_UNIT * 1000 / 3500, .cwnd_gain = G(2500),
		.probe_up_gain = G(1250), .probe_down_gain = G(910),
		.full_bw_thresh = G(1250), .full_bw_cnt = 4, .startup_loss_pct = 2,
		.min_rtt_win_ms = 10000, .probe_rtt_ms = 200, .extra_acked_gain = BBR_UNIT,
		.loss_thresh_pct = 2, .cwnd_min_target = 4,
		.warm_default = 1, .warm_cwnd_cap = 1536, .warm_rx_cwnd_cap = 64,
		.warm_pacing_pct = 100, .warm_bdp_pct = 100, .warm_rounds = 6, .downgrade_pct = 75,
		.ecn_factor_pct = 25, .ecn_thresh_pct = 60, .ecn_classic_cut_pct = 10,
	},
	[CBCC_PROFILE_INSANE] = {
		.startup_pacing_gain = G(5000), .startup_cwnd_gain = G(3000),
		.drain_gain = BBR_UNIT * 1000 / 5000, .cwnd_gain = G(3000),
		.probe_up_gain = G(1500), .probe_down_gain = G(910),
		.full_bw_thresh = G(1250), .full_bw_cnt = 5, .startup_loss_pct = 2,
		.min_rtt_win_ms = 10000, .probe_rtt_ms = 200, .extra_acked_gain = BBR_UNIT,
		.loss_thresh_pct = 2, .cwnd_min_target = 4,
		.warm_default = 1, .warm_cwnd_cap = 0, .warm_rx_cwnd_cap = 96,
		.warm_pacing_pct = 125, .warm_bdp_pct = 125, .warm_rounds = 8, .downgrade_pct = 75,
		.ecn_factor_pct = 20, .ecn_thresh_pct = 75, .ecn_classic_cut_pct = 7,
	},
};

#define inline_fn static __always_inline

inline_fn struct tcp_sock *tcp_sk(const struct sock *sk) { return (struct tcp_sock *)sk; }
inline_fn struct inet_connection_sock *inet_csk(const struct sock *sk)
{
	return (struct inet_connection_sock *)sk;
}
/* The size of icsk_ca_priv differs between kernels. A load that contains the
 * offset of the array would be relocated together with that size, so compute
 * the address in an instruction of its own. */
inline_fn void *ca_priv(const struct sock *sk)
{
	void *priv = (void *)inet_csk(sk)->icsk_ca_priv;

	asm volatile("" : "+r"(priv));
	return priv;
}
inline_fn bool before(u32 a, u32 b) { return (s32)(a - b) < 0; }
inline_fn bool after(u32 a, u32 b) { return before(b, a); }
inline_fn u32 min_u32(u32 a, u32 b) { return a < b ? a : b; }
inline_fn u32 max_u32(u32 a, u32 b) { return a > b ? a : b; }
inline_fn u64 min_u64(u64 a, u64 b) { return a < b ? a : b; }
inline_fn u64 max_u64(u64 a, u64 b) { return a > b ? a : b; }
inline_fn u32 now_ms(const struct tcp_sock *tp) { return (u32)(tp->tcp_mstamp / USEC_PER_MSEC); }
inline_fn u32 in_flight(const struct tcp_sock *tp)
{
	return tp->packets_out - (tp->sacked_out + tp->lost_out) + tp->retrans_out;
}
inline_fn struct cbcc_ext *ext_get(struct sock *sk)
{
	return bpf_sk_storage_get(&cbcc_ext, sk, 0, 0);
}

/* Pacing access. 5.15 cannot write sk_pacing_rate, but the kernel recomputes it
 * after every ACK as min(1.2 or 2 x cwnd / srtt, sk_max_pacing_rate), so the model
 * rate goes into the socket limit and the user's own limit is kept aside. */
#ifdef CBCC_NO_CC
inline_fn u64 pacing_max(struct sock *sk)
{
	struct cbcc_ext *e = ext_get(sk);
	return e ? e->user_max : ~0ULL;
}
inline_fn u64 pacing_get(struct sock *sk)
{
	struct cbcc_ext *e = ext_get(sk);
	return e ? e->pacing : 0;
}
inline_fn void pacing_set(struct sock *sk, u64 rate)
{
	struct cbcc_ext *e = ext_get(sk);
	/* The option is 32 bits wide and ~0 means unlimited. */
	u32 val = rate > 0xfffffffeULL ? 0xfffffffe : rate < 1000 ? 1000 : rate;

	if (e && val != e->pacing &&
	    !bpf_setsockopt(sk, SOL_SOCKET, SO_MAX_PACING_RATE, &val, sizeof(val)))
		e->pacing = val;
}
#else
inline_fn u64 pacing_max(struct sock *sk) { return sk->sk_max_pacing_rate; }
inline_fn u64 pacing_get(struct sock *sk) { return sk->sk_pacing_rate; }
inline_fn void pacing_set(struct sock *sk, u64 rate) { sk->sk_pacing_rate = rate; }
#endif

inline_fn void pacing_enable(struct sock *sk)
{
#ifndef CBCC_NO_CC /* SO_MAX_PACING_RATE already did */
	if (sk->sk_pacing_status == SK_PACING_NONE)
		sk->sk_pacing_status = SK_PACING_NEEDED;
#endif
}

/* ---------------------------------------------------------------- BBR ---- */

inline_fn bool full_bw_reached(const struct cbbr *b) { return b->flags & F_FULL_BW_REACHED; }
inline_fn u32 max_bw(const struct cbbr *b) { return max_u32(b->bw_prev, b->bw_cur); }
inline_fn u32 bbr_bw(const struct cbbr *b) { return min_u32(max_bw(b), b->bw_lo); }
inline_fn u16 extra_acked(const struct cbbr *b)
{
	return b->extra_acked[0] > b->extra_acked[1] ? b->extra_acked[0] : b->extra_acked[1];
}

inline_fn u64 rate_bytes_per_sec(const struct sock *sk, u64 rate, u32 gain)
{
	rate *= tcp_sk(sk)->mss_cache;
	rate *= gain;
	rate >>= BBR_SCALE;
	rate *= USEC_PER_SEC / 100 * 99; /* 1% pacing margin */
	return rate >> BW_SCALE;
}

/* bw (packets/us << BW_SCALE) to bytes/s without gain or margin */
inline_fn u64 bw_bytes(const struct sock *sk, u32 bw)
{
	return ((u64)bw * tcp_sk(sk)->mss_cache * USEC_PER_SEC) >> BW_SCALE;
}

inline_fn u64 bw_to_pacing_rate(struct sock *sk, u32 bw, u32 gain)
{
	return min_u64(rate_bytes_per_sec(sk, bw, gain), pacing_max(sk));
}

inline_fn void init_pacing_rate_from_rtt(struct sock *sk, struct cbbr *b,
					 const struct cbcc_profile *p)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 rtt_us;

	if (tp->srtt_us) {
		rtt_us = max_u32(tp->srtt_us >> 3, 1);
		b->flags |= F_HAS_SEEN_RTT;
	} else {
		rtt_us = USEC_PER_MSEC;
	}
	u64 bw = (u64)tp->snd_cwnd * BW_UNIT / rtt_us;
	pacing_set(sk, bw_to_pacing_rate(sk, bw, p->startup_pacing_gain));
}

inline_fn void set_pacing_rate(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			       u32 bw, u32 gain)
{
	u64 rate = bw_to_pacing_rate(sk, bw, gain);

	if (!(b->flags & F_HAS_SEEN_RTT) && tcp_sk(sk)->srtt_us)
		init_pacing_rate_from_rtt(sk, b, p);
	if (rate && (full_bw_reached(b) || rate > pacing_get(sk)))
		pacing_set(sk, rate);
}

inline_fn u32 min_tso_segs(const struct sock *sk)
{
	return sk->sk_pacing_rate < (1200000 >> 3) ? 1 : 2;
}

inline_fn u32 tso_segs_goal(const struct sock *sk)
{
	u64 bytes = min_u64(sk->sk_pacing_rate >> sk->sk_pacing_shift,
			    GSO_LEGACY_MAX_SIZE - 1 - MAX_TCP_HEADER);
	u32 mss = max_u32(tcp_sk(sk)->mss_cache, 1);
	u32 segs = max_u32(bytes / mss, min_tso_segs(sk));
	return min_u32(segs, 0x7f);
}

inline_fn void save_cwnd(struct sock *sk, struct cbbr *b)
{
	u32 cwnd = tcp_sk(sk)->snd_cwnd;

	if (b->prev_ca_state < TCP_CA_Recovery && b->mode != BBR_PROBE_RTT)
		b->prior_cwnd = cwnd;
	else
		b->prior_cwnd = max_u32(b->prior_cwnd, cwnd);
}

inline_fn u32 bdp(const struct cbbr *b, u32 bw, u32 gain)
{
	if (b->min_rtt_us == ~0U)
		return TCP_INIT_CWND;
	u64 w = (u64)bw * b->min_rtt_us;
	return (((w * gain) >> BBR_SCALE) + BW_UNIT - 1) / BW_UNIT;
}

inline_fn u32 quantization_budget(const struct sock *sk, const struct cbbr *b, u32 cwnd)
{
	cwnd += 3 * tso_segs_goal(sk);
	cwnd = (cwnd + 1) & ~1U;
	if (b->mode == BBR_PROBE_BW && b->cycle_idx == PROBE_UP)
		cwnd += 2;
	return cwnd;
}

inline_fn u32 inflight(const struct sock *sk, const struct cbbr *b, u32 bw, u32 gain)
{
	return quantization_budget(sk, b, bdp(b, bw, gain));
}

inline_fn u32 packets_in_net_at_edt(const struct sock *sk, const struct cbbr *b, u32 inflight_now)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	u64 now_ns = tp->tcp_clock_cache;
	u64 edt_ns = max_u64(tp->tcp_wstamp_ns, now_ns);
	u64 interval_us = (edt_ns - now_ns) / NSEC_PER_USEC;
	u32 interval_delivered = ((u64)bbr_bw(b) * interval_us) >> BW_SCALE;
	u32 inflight_at_edt = inflight_now;

	if (b->pacing_gain > BBR_UNIT)
		inflight_at_edt += tso_segs_goal(sk);
	if (interval_delivered >= inflight_at_edt)
		return 0;
	return inflight_at_edt - interval_delivered;
}

inline_fn u32 ack_aggregation_cwnd(const struct cbbr *b, const struct cbcc_profile *p)
{
	if (!p->extra_acked_gain || !full_bw_reached(b))
		return 0;
	u32 max_aggr = ((u64)bbr_bw(b) * 100000) / BW_UNIT; /* 100 ms */
	u32 aggr = (p->extra_acked_gain * extra_acked(b)) >> BBR_SCALE;
	return min_u32(aggr, max_aggr);
}

inline_fn u32 probe_rtt_cwnd(const struct cbbr *b, const struct cbcc_profile *p)
{
	return max_u32(p->cwnd_min_target, bdp(b, bbr_bw(b), BBR_UNIT / 2));
}

inline_fn u32 headroom(const struct cbbr *b)
{
	return b->inflight_hi == ~0U ? ~0U : (u64)b->inflight_hi * 85 / 100;
}

inline_fn void set_cwnd(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			const struct rate_sample *rs, u32 acked, u32 bw, u32 gain)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 cwnd = tp->snd_cwnd, target, cap;

	if (!acked)
		goto done;

	/* bbr_set_cwnd_to_recover_or_restore */
	u8 prev = b->prev_ca_state, state = inet_csk(sk)->icsk_ca_state;
	if (rs->losses > 0)
		cwnd = (s32)(cwnd - rs->losses) > 1 ? cwnd - rs->losses : 1;
	if (state == TCP_CA_Recovery && prev != TCP_CA_Recovery) {
		b->flags |= F_PACKET_CONSERVATION;
		b->next_rtt_delivered = tp->delivered;
		cwnd = in_flight(tp) + acked;
	} else if (prev >= TCP_CA_Recovery && state < TCP_CA_Recovery) {
		cwnd = max_u32(cwnd, b->prior_cwnd);
		b->flags &= ~F_PACKET_CONSERVATION;
	}
	b->prev_ca_state = state;
	if (b->flags & F_PACKET_CONSERVATION) {
		cwnd = max_u32(cwnd, in_flight(tp) + acked);
		goto done;
	}

	target = bdp(b, bw, gain);
	target += ack_aggregation_cwnd(b, p);
	target = quantization_budget(sk, b, target);
	if (full_bw_reached(b))
		cwnd = min_u32(cwnd + acked, target);
	else if (cwnd < target || tp->delivered < TCP_INIT_CWND)
		cwnd = cwnd + acked;
	cwnd = max_u32(cwnd, p->cwnd_min_target);
done:
	cap = b->inflight_hi;
	if (b->mode == BBR_PROBE_RTT) {
		cwnd = min_u32(cwnd, probe_rtt_cwnd(b, p));
		cap = headroom(b);
	} else if (b->mode == BBR_PROBE_BW && b->cycle_idx == PROBE_CRUISE) {
		cap = headroom(b);
	}
	cap = max_u32(p->cwnd_min_target, min_u32(cap, b->inflight_lo));
	tp->snd_cwnd = min_u32(min_u32(cwnd, cap), tp->snd_cwnd_clamp);
}

inline_fn u32 cycle_gain(const struct cbcc_profile *p, u32 idx)
{
	return idx == PROBE_UP ? p->probe_up_gain :
	       idx == PROBE_DOWN ? p->probe_down_gain : BBR_UNIT;
}

inline_fn void start_down(struct sock *sk, struct cbbr *b)
{
	u32 rnd = bpf_get_prandom_u32();
	b->cycle_idx = PROBE_DOWN;
	b->probe_deadline = now_ms(tcp_sk(sk)) + 2000 + rnd % 1000;
	b->rounds_since_probe = rnd & 1;
	b->up_acks = b->up_rounds = 0;
	if (b->bw_cur) {
		b->bw_prev = b->bw_cur;
		b->bw_cur = 0;
	}
}

inline_fn void reset_probe_bw_mode(struct sock *sk, struct cbbr *b)
{
	b->mode = BBR_PROBE_BW;
	start_down(sk, b);
}

inline_fn void reset_mode(struct sock *sk, struct cbbr *b)
{
	b->bw_lo = b->inflight_lo = ~0U;
	if (!full_bw_reached(b))
		b->mode = BBR_STARTUP;
	else
		reset_probe_bw_mode(sk, b);
}

inline_fn u32 probe_ceiling(const struct sock *sk, const struct cbbr *b, u32 flight)
{
	u32 target = min_u32(tcp_sk(sk)->snd_cwnd, bdp(b, max_bw(b), BBR_UNIT));
	return max_u32(flight, (u64)target * 7 / 10);
}

enum { ECN_NONE, ECN_SEEN, ECN_CUT, ECN_PROBE_DONE };
/* A single round contributes at most 8 points. Never boost a probe by more
 * than 1.5x, even when a very small window loses most of its packets. */
enum { LOSS_RECOVERY_PCT = 10, LOSS_SAMPLE_CAP = 33 };

/* ECN response, once per round. BBRv3 weighs the share of CE-marked packets,
 * which needs accurate feedback and a shallow marking threshold: use that with
 * AccECN on paths up to 5 ms. An RFC 3168 receiver instead repeats ECE until it
 * sees CWR, so the share is meaningless. There a marked round is one congestion
 * event with a fixed cut, and the following round only carries its echo. After a
 * probe it takes two, the first of them still drains the queue it built. */
inline_fn u32 ecn_round(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			u32 delivered, u32 flight)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbcc_ext *e;

	if (!(b->flags & F_ECN) || !(e = ext_get(sk)))
		return ECN_NONE;
	u32 ce = tp->delivered_ce - e->ce, cut, need;
	bool marked, high;
	e->ce = tp->delivered_ce;
	if (!delivered || !max_bw(b))
		return ECN_NONE;
	if ((tp->ecn_flags & TCP_ECN_ACCECN) && b->min_rtt_us <= 5000) {
		u32 ratio = ((u64)min_u32(ce, delivered) << BBR_SCALE) / delivered;
		e->ecn_alpha = (e->ecn_alpha * 15 + ratio) / 16;
		cut = e->ecn_alpha * p->ecn_factor_pct / 100;
		marked = ce && p->ecn_factor_pct;
		high = marked && p->ecn_thresh_pct && ratio * 100 >= p->ecn_thresh_pct * BBR_UNIT;
		need = 2;
	} else {
		cut = BBR_UNIT * p->ecn_classic_cut_pct / 100;
		marked = high = ce && cut && !e->ecn_hold;
		if (e->ecn_hold)
			e->ecn_hold--;
		else if (marked)
			e->ecn_hold = full_bw_reached(b) && b->cycle_idx != PROBE_UP ? 1 : 2;
		need = 1;
	}
	if (b->mode == BBR_STARTUP && !full_bw_reached(b)) {
		e->ecn_rounds = high ? e->ecn_rounds + 1 : 0;
		if (e->ecn_rounds < need)
			return ECN_NONE;
		b->flags |= F_FULL_BW_REACHED;
		b->full_bw = max_bw(b);
		b->inflight_hi = max_u32(flight, inflight(sk, b, max_bw(b), BBR_UNIT));
		return ECN_PROBE_DONE;
	}
	/* A CE echo or a mark below the probe exit threshold rules out loss
	 * compensation without counting as another window reduction. */
	u32 feedback = ce && (cut || marked) ? ECN_SEEN : ECN_NONE;
	if (b->mode != BBR_PROBE_BW || b->cycle_idx == PROBE_REFILL)
		return feedback;
	if (b->cycle_idx == PROBE_UP) {
		if (!high)
			return feedback;
		b->inflight_hi = probe_ceiling(sk, b, flight);
		start_down(sk, b);
		return ECN_PROBE_DONE;
	}
	if (!marked)
		return feedback;
	/* Like BBRv3, ECN bounds only the volume in flight, not the rate. */
	u32 limit = b->inflight_lo == ~0U ? tp->snd_cwnd : b->inflight_lo;
	b->inflight_lo = max_u32(p->cwnd_min_target, (u64)limit * (BBR_UNIT - cut) >> BBR_SCALE);
	return ECN_CUT;
}

/* On stock kernels count loss-bearing ACKs and lost packets separately.
 * Finish the old round before folding in the next delivery sample. */
inline_fn void finish_round(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 lost = tp->lost - b->round_lost;
	u32 delivered = tp->delivered - b->round_delivered;
	u32 events = b->loss_events;
	b->round_lost = tp->lost;
	b->round_delivered = tp->delivered;
	b->loss_events = 0;
	u32 latest = b->bw_latest, flight = b->inflight_latest;
	b->bw_latest = b->inflight_latest = 0;
	u32 old_lo = b->inflight_lo;
	u32 ecn = ecn_round(sk, b, p, delivered, flight);
	/* Delivery samples omit lost packets. Repeated cuts on a path without
	 * queue growth can make even PROBE_UP slower than the last send rate. */
	u32 srtt = tp->srtt_us >> 3;
	bool low_delay = srtt && b->min_rtt_us != ~0U && srtt <= b->min_rtt_us + b->min_rtt_us / 8;
	if (b->mode == BBR_PROBE_BW && ecn == ECN_NONE && delivered && low_delay) {
		u32 pct = (u64)lost * 100 / ((u64)lost + delivered);
		b->loss_pct = (3 * b->loss_pct + min_u32(pct, LOSS_SAMPLE_CAP)) / 4;
		if (b->loss_pct >= LOSS_RECOVERY_PCT)
			return;
	} else {
		b->loss_pct = 0;
	}
	if (ecn == ECN_PROBE_DONE || !lost || !max_bw(b))
		return;
	bool startup = b->mode == BBR_STARTUP;
	bool up = b->mode == BBR_PROBE_BW && b->cycle_idx == PROBE_UP;
	u32 pct = startup ? p->startup_loss_pct : p->loss_thresh_pct;
	if (startup || up) {
		if ((startup && (!pct || events < 8)) ||
		    (u64)lost * 100 <= ((u64)lost + delivered) * pct)
			return;
		b->inflight_hi = probe_ceiling(sk, b, flight);
		if (startup) {
			b->flags |= F_FULL_BW_REACHED;
			b->full_bw = max_bw(b);
		} else {
			start_down(sk, b);
		}
	} else if (b->mode == BBR_PROBE_BW && b->cycle_idx != PROBE_REFILL) {
		/* Without per-packet loss snapshots, avoid repeatedly cutting
		 * both bounds on sparse loss with no sustained RTT inflation. */
		if (low_delay && (u64)lost * 100 <= ((u64)lost + delivered) * pct)
			return;
		u32 limit = old_lo == ~0U ? tp->snd_cwnd : old_lo;
		b->bw_lo = max_u32(1, max_u32(latest, (u64)bbr_bw(b) * 7 / 10));
		limit = max_u32(flight, (u64)limit * 7 / 10);
		/* Loss and ECN in one round: take the lower level, not both cuts. */
		b->inflight_lo = ecn == ECN_CUT ? min_u32(b->inflight_lo, limit) : limit;
	}
}

inline_fn void update_cycle_phase(struct sock *sk, struct cbbr *b, const struct rate_sample *rs,
				  const struct cbcc_profile *p)
{
	if (b->mode != BBR_PROBE_BW)
		return;
	struct tcp_sock *tp = tcp_sk(sk);
	bool round = b->flags & F_ROUND_START;
	u32 target = bdp(b, max_bw(b), BBR_UNIT);
	u32 net = packets_in_net_at_edt(sk, b, rs->prior_in_flight);
	switch (b->cycle_idx) {
	case PROBE_DOWN:
	case PROBE_CRUISE:
		if (round)
			b->rounds_since_probe++;
		if (after(now_ms(tp), b->probe_deadline) ||
		    b->rounds_since_probe >= min_u32(63, max_u32(target, 2))) {
			b->bw_lo = b->inflight_lo = ~0U;
			b->cycle_idx = PROBE_REFILL;
			b->next_rtt_delivered = tp->delivered;
		} else if (net <= min_u32(headroom(b), quantization_budget(sk, b, target))) {
			b->cycle_idx = PROBE_CRUISE;
		}
		break;
	case PROBE_REFILL:
		if (round) {
			b->cycle_idx = PROBE_UP;
			b->full_bw = b->bw_latest;
			b->full_bw_cnt = 0;
		}
		break;
	case PROBE_UP: {
		/* Grow a binding upper bound by 1, 2, 4, ... packets per RTT. */
		bool limited = b->inflight_hi != ~0U && tp->snd_cwnd >= b->inflight_hi &&
			       tp->is_cwnd_limited && !rs->is_app_limited;
		if (limited) {
			u32 step = max_u32(1, tp->snd_cwnd >> (b->up_rounds & 31));
			b->up_acks += rs->acked_sacked;
			b->inflight_hi += b->up_acks / step;
			b->up_acks %= step;
		}
		/* Stop when delivery plateaus, unless the bound is still opening. */
		if (limited || b->bw_latest >= ((u64)b->full_bw * p->full_bw_thresh >> BBR_SCALE)) {
			b->full_bw_cnt = 0;
			b->full_bw = b->bw_latest;
		} else if (round && !rs->is_app_limited) {
			b->full_bw_cnt++;
		}
		if (round) {
			b->up_rounds = min_u32(30, b->up_rounds + 1);
			if (net >= inflight(sk, b, max_bw(b), b->pacing_gain) ||
			    b->full_bw_cnt >= p->full_bw_cnt || rs->is_app_limited)
				start_down(sk, b);
		}
		break;
	}
	}
}

inline_fn void update_bw(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			 const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);

	b->flags &= ~F_ROUND_START;
	if (rs->losses > 0 && b->loss_events < 255)
		b->loss_events++;
	if (rs->delivered < 0 || rs->interval_us <= 0)
		return;
	if (!before(rs->prior_delivered, b->next_rtt_delivered)) {
		b->next_rtt_delivered = tp->delivered;
		finish_round(sk, b, p);
		b->flags |= F_ROUND_START;
		b->flags &= ~F_PACKET_CONSERVATION;
	}
	u64 bw = (u64)rs->delivered * BW_UNIT / (u64)rs->interval_us;
	if (!rs->is_app_limited || bw >= max_bw(b))
		b->bw_cur = max_u32(b->bw_cur, bw);
	b->bw_latest = max_u32(b->bw_latest, bw);
	b->inflight_latest = max_u32(b->inflight_latest, rs->delivered);
}

inline_fn void update_ack_aggregation(struct sock *sk, struct cbbr *b,
				      const struct cbcc_profile *p, const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);

	if (!p->extra_acked_gain || rs->acked_sacked <= 0 || rs->delivered < 0 ||
	    rs->interval_us <= 0)
		return;
	if (b->flags & F_ROUND_START) {
		b->extra_acked_win_rtts = min_u32(0x1f, b->extra_acked_win_rtts + 1);
		if (b->extra_acked_win_rtts >= 5) {
			b->extra_acked_win_rtts = 0;
			b->extra_acked_win_idx = b->extra_acked_win_idx ? 0 : 1;
			if (b->extra_acked_win_idx)
				b->extra_acked[1] = 0;
			else
				b->extra_acked[0] = 0;
		}
	}
	s32 epoch = (u32)tp->delivered_mstamp - b->ack_epoch_us;
	u32 epoch_us = epoch > 0 ? epoch : 0;
	u32 expected = ((u64)bbr_bw(b) * epoch_us) / BW_UNIT;
	if (b->ack_epoch_acked <= expected || b->ack_epoch_acked + rs->acked_sacked >= (1U << 20)) {
		b->ack_epoch_acked = 0;
		b->ack_epoch_us = tp->delivered_mstamp;
		expected = 0;
	}
	b->ack_epoch_acked = min_u32(0xfffff, b->ack_epoch_acked + rs->acked_sacked);
	u32 extra = b->ack_epoch_acked - expected;
	extra = min_u32(extra, tp->snd_cwnd);
	if (extra > 0xffff)
		extra = 0xffff;
	/* No variable offsets into icsk_ca_priv: the verifier rejects them. */
	if (b->extra_acked_win_idx) {
		if (extra > b->extra_acked[1])
			b->extra_acked[1] = extra;
	} else if (extra > b->extra_acked[0]) {
		b->extra_acked[0] = extra;
	}
}

inline_fn void check_drain(struct sock *sk, struct cbbr *b)
{
	if (b->mode == BBR_STARTUP && full_bw_reached(b)) {
		b->mode = BBR_DRAIN;
		tcp_sk(sk)->snd_ssthresh = inflight(sk, b, max_bw(b), BBR_UNIT);
	}
	if (b->mode == BBR_DRAIN &&
	    packets_in_net_at_edt(sk, b, in_flight(tcp_sk(sk))) <= inflight(sk, b, max_bw(b), BBR_UNIT))
		reset_probe_bw_mode(sk, b);
}

inline_fn void check_probe_rtt_done(struct sock *sk, struct cbbr *b)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 now = now_ms(tp);

	if (!(b->probe_rtt_done_stamp && after(now, b->probe_rtt_done_stamp)))
		return;
	b->probe_rtt_stamp = now;
	tp->snd_cwnd = max_u32(tp->snd_cwnd, b->prior_cwnd);
	reset_mode(sk, b);
}

inline_fn void update_min_rtt(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			      const struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 now = now_ms(tp);
	bool expired = after(now, b->probe_rtt_stamp + p->min_rtt_win_ms / 2);

	/* Two filters as in BBRv3. The short one times ProbeRTT, and its first sample after
	 * an idle period makes a probe unnecessary. The long one only takes over what the
	 * short one found, so it never expires into a sample with a queue. */
	if (rs->rtt_us >= 0 &&
	    ((u32)rs->rtt_us < b->probe_rtt_min_us || (expired && !rs->is_ack_delayed))) {
		b->probe_rtt_min_us = rs->rtt_us;
		b->probe_rtt_stamp = now;
	}
	if (b->probe_rtt_min_us <= b->min_rtt_us ||
	    after(now, b->min_rtt_stamp + p->min_rtt_win_ms)) {
		b->min_rtt_us = b->probe_rtt_min_us;
		b->min_rtt_stamp = b->probe_rtt_stamp;
	}
	if (p->probe_rtt_ms && expired &&
	    !(b->flags & F_IDLE_RESTART) && b->mode != BBR_PROBE_RTT) {
		b->mode = BBR_PROBE_RTT;
		save_cwnd(sk, b);
		b->probe_rtt_done_stamp = 0;
	}
	if (b->mode == BBR_PROBE_RTT) {
#ifndef CBCC_CC2 /* read-only before 6.4, the max filters ignore these samples anyway */
		u32 limited = tp->delivered + in_flight(tp);
		tp->app_limited = limited ? limited : 1;
#endif
		if (!b->probe_rtt_done_stamp && in_flight(tp) <= probe_rtt_cwnd(b, p)) {
			b->probe_rtt_done_stamp = (now + p->probe_rtt_ms) | 1;
			b->flags &= ~F_PROBE_RTT_ROUND_DONE;
			b->next_rtt_delivered = tp->delivered;
		} else if (b->probe_rtt_done_stamp) {
			if (b->flags & F_ROUND_START)
				b->flags |= F_PROBE_RTT_ROUND_DONE;
			if (b->flags & F_PROBE_RTT_ROUND_DONE)
				check_probe_rtt_done(sk, b);
		}
	}
	if (rs->delivered > 0)
		b->flags &= ~F_IDLE_RESTART;
}

inline_fn void update_gains(struct cbbr *b, const struct cbcc_profile *p)
{
	switch (b->mode) {
	case BBR_STARTUP:
		b->pacing_gain = p->startup_pacing_gain;
		b->cwnd_gain = p->startup_cwnd_gain;
		break;
	case BBR_DRAIN:
		b->pacing_gain = p->drain_gain;
		b->cwnd_gain = p->startup_cwnd_gain;
		break;
	case BBR_PROBE_BW:
		b->pacing_gain = cycle_gain(p, b->cycle_idx);
		if (b->loss_pct >= LOSS_RECOVERY_PCT && b->cycle_idx == PROBE_UP)
			b->pacing_gain = b->pacing_gain * 100U / (100U - min_u32(b->loss_pct, LOSS_SAMPLE_CAP));
		b->cwnd_gain = p->cwnd_gain;
		break;
	default:
		b->pacing_gain = BBR_UNIT;
		b->cwnd_gain = BBR_UNIT;
	}
}

/* ------------------------------------------------------- warm start ---- */

inline_fn bool build_key(const struct sock *sk, struct cbcc_sock *s)
{
	u16 family = sk->__sk_common.skc_family;

	s->key.scope = s->scope;
	s->key.generation = s->generation;
	s->key.family = family;
	s->key.pad = 0;
	if (family == AF_INET) {
		s->key.addr[0] = sk->__sk_common.skc_daddr;
		s->key.addr[1] = s->key.addr[2] = s->key.addr[3] = 0;
	} else if (family == AF_INET6) {
		s->key.addr[0] = sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32[0];
		s->key.addr[1] = sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32[1];
		s->key.addr[2] = sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32[2];
		s->key.addr[3] = sk->__sk_common.skc_v6_daddr.in6_u.u6_addr32[3];
	} else {
		return false;
	}
	return true;
}

inline_fn struct cbcc_peak *peak_entry(struct cbcc_sock *s)
{
	struct cbcc_peak *pk = bpf_map_lookup_elem(&cbcc_peak, &s->key);
	if (pk)
		return pk;
	struct cbcc_peak empty = {};
	bpf_map_update_elem(&cbcc_peak, &s->key, &empty, BPF_NOEXIST);
	return bpf_map_lookup_elem(&cbcc_peak, &s->key);
}

inline_fn void raise_u64(u64 *dst, u64 v)
{
	u64 old = *dst;
	if (v > old && v <= MAX_RATE)
		__sync_val_compare_and_swap(dst, old, v);
}

inline_fn void warm_init(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);

	if (!s)
		return;
	s->wstate = 0;
	s->warm_target = 0;
	s->reported_tx = 0;
	s->start_lost = tp->lost;
	bool warm = (s->flags & CBCC_F_HAS_OPT) ? (s->flags & CBCC_F_WARM) : p->warm_default;
	if (!warm || !build_key(sk, s))
		return;
	s->wstate = W_KEY;

	struct cbcc_peak *pk = bpf_map_lookup_elem(&cbcc_peak, &s->key);
	u32 rtt = tp->srtt_us >> 3, mss = tp->mss_cache;
	if (!pk || !mss || rtt < 2000 || rtt > 500000)
		return;
	u64 tx = pk->tx, rate = tx ? tx : pk->rx / 4;
	u32 cap = tx ? p->warm_cwnd_cap : p->warm_rx_cwnd_cap;
	if (!rate || rate > MAX_RATE)
		return;
	/* One trial per path every two RTTs keeps parallel dials from bursting together. */
	u64 now = tp->tcp_clock_cache, last = pk->last_trial;
	if (now < last || now - last < (u64)rtt * 2000 ||
	    __sync_val_compare_and_swap(&pk->last_trial, last, now) != last)
		return;

	/* Scale pacing and BDP independently. Respect a socket rate limit
	 * before deriving the window, including for the uncapped profile. */
	rate = min_u64(rate, pacing_max(sk));
	u64 pacing = rate * min_u32(p->warm_pacing_pct, 1000) / 100;
	u64 cwnd = rate * rtt / USEC_PER_SEC * min_u32(p->warm_bdp_pct, 1000) / 100 / mss;
	if (cap || !tx)
		cwnd = min_u64(cwnd, cap);
	if (cwnd > tp->snd_cwnd)
		tp->snd_cwnd = min_u64(cwnd, tp->snd_cwnd_clamp);
	pacing = min_u64(pacing, pacing_max(sk));
	if (pacing > pacing_get(sk))
		pacing_set(sk, pacing);
	s->wstate |= W_ACTIVE | (tx ? W_TARGET : 0);
	s->warm_target = tx;
	s->warm_rounds = p->warm_rounds;
}

/* Drop the history pacing floor, hand pacing back to the model. */
inline_fn void warm_end(struct sock *sk, struct cbbr *b, struct cbcc_sock *s)
{
	s->wstate &= ~W_ACTIVE;
	u32 bw = bbr_bw(b);
	if (bw)
		pacing_set(sk, bw_to_pacing_rate(sk, bw, b->pacing_gain));
}

/* Runs after the model update. Cheap unless a round starts. */
inline_fn void warm_update(struct sock *sk, struct cbbr *b, const struct cbcc_profile *p,
			   const struct rate_sample *rs, bool was_full)
{
	struct tcp_sock *tp = tcp_sk(sk);

	if (!(b->flags & F_ROUND_START) && !(rs->losses > 0) && was_full == full_bw_reached(b))
		return;
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, 0);
	if (!s || !(s->wstate & W_KEY))
		return;

	u32 srtt = tp->srtt_us >> 3;
	bool queued = b->min_rtt_us != ~0U && srtt > b->min_rtt_us + b->min_rtt_us / 4 + 2000;
	if (s->wstate & W_ACTIVE) {
		if (queued || rs->losses > 0 || full_bw_reached(b) ||
		    ((b->flags & F_ROUND_START) && (!s->warm_rounds || !--s->warm_rounds)))
			warm_end(sk, b, s);
	}

	/* Learn: raise the peak to measured delivery, never lower it here. */
	if ((b->flags & F_ROUND_START) && !rs->is_app_limited && tp->delivered >= 32) {
		u64 rate = bw_bytes(sk, max_bw(b));
		if (rate > s->reported_tx + (s->reported_tx >> 3)) {
			struct cbcc_peak *pk = peak_entry(s);
			if (pk) {
				raise_u64(&pk->tx, rate);
				s->reported_tx = rate;
			}
		}
	}

	/* Downgrade: Startup ended below the history target with losses, so the
	 * target was actually tried and the path no longer carries it. */
	if (!was_full && full_bw_reached(b) && (s->wstate & W_TARGET)) {
		s->wstate &= ~W_TARGET;
		u64 plateau = bw_bytes(sk, b->full_bw ? b->full_bw : max_bw(b));
		u64 target = s->warm_target;
		/* Congestion evidence: losses, CE marks, or a standing queue at the plateau. */
		struct cbcc_ext *e = (b->flags & F_ECN) ? ext_get(sk) : 0;
		bool congested = tp->lost != s->start_lost || queued ||
				 (e && tp->delivered_ce != e->ce_start);
		if (plateau && congested && plateau * 100 < target * p->downgrade_pct) {
			struct cbcc_peak *pk = bpf_map_lookup_elem(&cbcc_peak, &s->key);
			if (pk)
				__sync_val_compare_and_swap(&pk->tx, target, plateau);
			s->reported_tx = plateau;
		}
	}
}

inline_fn void learn_rx(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, 0);

	if (!s || !(s->wstate & W_KEY))
		return;
	u32 space = tp->rcvq_space.space, rtt8 = tp->rcv_rtt_est.rtt_us;
	if (space < 64 * 1024 || !rtt8)
		return;
	u64 rx = (u64)space * 8 * USEC_PER_SEC / rtt8;
	struct cbcc_peak *pk = peak_entry(s);
	if (pk)
		raise_u64(&pk->rx, rx);
}

/* ------------------------------------------------------- Linux 5.15 ---- */

#ifdef CBCC_NO_CC
/* Without cong_control the kernel runs PRR in CWR and Recovery and calls
 * cong_avoid only outside them. The model runs from cong_avoid, and from the next
 * in_ack_event for ACKs that never got there. It owns snd_cwnd in every state:
 * min_tso_segs, called at the start of each transmit pass, puts the model window
 * back over PRR and idle decay. Leaving Recovery or CWR sets cwnd to
 * snd_ssthresh, which therefore carries the same value meanwhile. */
inline_fn void own_cwnd(struct sock *sk)
{
	struct cbcc_ext *e = ext_get(sk);
	if (e)
		e->cwnd = tcp_sk(sk)->snd_cwnd;
}

inline_fn void restore_cwnd(struct sock *sk)
{
	struct cbcc_ext *e = ext_get(sk);
	if (e && e->cwnd && tcp_sk(sk)->snd_cwnd != e->cwnd)
		tcp_sk(sk)->snd_cwnd = e->cwnd;
}

inline_fn void compat_init(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbcc_ext *e = bpf_sk_storage_get(&cbcc_ext, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);

	if (!e) {
		/* No memory for the model state: leave the socket to Reno. */
		char reno[] = "reno";
		bpf_setsockopt(sk, SOL_TCP, TCP_CONGESTION, reno, sizeof(reno));
		return;
	}
	/* release() may not call setsockopt, so our limit survives a switch away. */
	if (!e->pacing || sk->sk_max_pacing_rate != e->pacing)
		e->user_max = sk->sk_max_pacing_rate;
	e->pacing = 0;
	e->cwnd = tp->snd_cwnd;
	e->delivered = tp->delivered;
	e->lost = e->round_lost = tp->lost;
	e->round_start = tp->delivered;
	e->round_end = tp->delivered + in_flight(tp);
	e->rate_delivered = tp->rate_delivered;
	e->rate_interval_us = tp->rate_interval_us;
	e->rtt_us = -1;
}

/* Collect what changed since the last run, false when nothing did. */
inline_fn bool compat_sample(struct sock *sk, struct cbcc_ext *e, struct rate_sample *rs)
{
	struct tcp_sock *tp = tcp_sk(sk);

	rs->acked_sacked = tp->delivered - e->delivered;
	rs->losses = tp->lost - e->lost;
	if (!rs->acked_sacked && !rs->losses)
		return false;
	e->delivered = tp->delivered;
	e->lost = tp->lost;
	if (e->pacing && sk->sk_max_pacing_rate != e->pacing) {
		e->user_max = sk->sk_max_pacing_rate; /* the application changed it */
		e->pacing = 0;
	}
	rs->rtt_us = e->rtt_us;
	e->rtt_us = -1;
	rs->is_ack_delayed = false;
	rs->prior_in_flight = in_flight(tp) + rs->acked_sacked;
	rs->prior_delivered = 0;
	/* tcp_rate_gen() keeps its last sample in tcp_sock, but not app-limited ones
	 * below it. An unchanged pair is a repeat on a busy flow (a plateau looks
	 * like that) and otherwise old: count the ACK but feed no bandwidth. */
	if (tp->rate_interval_us && (!tp->app_limited ||
				     tp->rate_delivered != e->rate_delivered ||
				     tp->rate_interval_us != e->rate_interval_us)) {
		rs->delivered = tp->rate_delivered;
		rs->interval_us = tp->rate_interval_us;
		rs->is_app_limited = tp->rate_app_limited;
		e->rate_delivered = tp->rate_delivered;
		e->rate_interval_us = tp->rate_interval_us;
	} else {
		rs->delivered = 0;
		rs->interval_us = 1;
		rs->is_app_limited = true;
	}
	return true;
}

inline_fn void compat_finish(struct sock *sk, struct cbcc_ext *e)
{
	struct tcp_sock *tp = tcp_sk(sk);

	e->cwnd = tp->snd_cwnd;
	tp->snd_ssthresh = inet_csk(sk)->icsk_ca_state == TCP_CA_CWR ||
			   inet_csk(sk)->icsk_ca_state == TCP_CA_Recovery ?
				   e->cwnd : TCP_INFINITE_SSTHRESH;
}

#else
inline_fn void own_cwnd(struct sock *sk) {}
inline_fn void compat_init(struct sock *sk) {}
#endif

/* -------------------------------------------------- BBR entry points ---- */

inline_fn const struct cbcc_profile *active_profile(struct sock *sk, u32 idx)
{
	struct cbbr *b = ca_priv(sk);
	if (b->flags & F_TUNED) {
		struct cbcc_tuning *t = bpf_sk_storage_get(&cbcc_tune, sk, 0, 0);
		if (t)
			return &t->active;
	}
	return &cbcc_profiles[idx];
}

inline_fn void bbr_init(struct sock *sk, u32 idx)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbbr *b = ca_priv(sk);

	compat_init(sk);
	b->prior_cwnd = 0;
	tp->snd_ssthresh = TCP_INFINITE_SSTHRESH;
	b->round_lost = tp->lost;
	b->round_delivered = tp->delivered;
	b->bw_prev = b->bw_cur = b->bw_latest = b->inflight_latest = 0;
	b->bw_lo = b->inflight_lo = b->inflight_hi = ~0U;
	b->loss_events = b->loss_pct = 0;
	b->next_rtt_delivered = tp->delivered;
	b->prev_ca_state = TCP_CA_Open;
	b->flags = 0;
	const struct cbcc_profile *p = &cbcc_profiles[idx];
	struct cbcc_tuning *t = bpf_sk_storage_get(&cbcc_tune, sk, 0, 0);
	if (t && t->pending.mask && t->pending.profile == idx) {
		resolve_profile(t, p);
		p = &t->active;
		b->flags |= F_TUNED;
	}
	if (tp->ecn_flags & (TCP_ECN_OK | TCP_ECN_ACCECN)) {
		struct cbcc_ext *e = bpf_sk_storage_get(&cbcc_ext, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (e) {
			e->ce_start = e->ce = tp->delivered_ce;
			e->ecn_alpha = BBR_UNIT;
			e->ecn_rounds = e->ecn_hold = 0;
			b->flags |= F_ECN;
		}
	}
	b->probe_rtt_done_stamp = 0;
	b->min_rtt_us = b->probe_rtt_min_us = tp->rtt_min.s[0].v;
	b->min_rtt_stamp = now_ms(tp);
	b->probe_rtt_stamp = b->min_rtt_stamp;
	init_pacing_rate_from_rtt(sk, b, p);
	b->full_bw = 0;
	b->full_bw_cnt = 0;
	b->probe_deadline = 0;
	b->cycle_idx = 0;
	b->mode = BBR_STARTUP;
	b->pacing_gain = p->startup_pacing_gain;
	b->cwnd_gain = p->startup_cwnd_gain;
	b->ack_epoch_us = tp->tcp_mstamp;
	b->ack_epoch_acked = 0;
	b->extra_acked_win_rtts = 0;
	b->extra_acked_win_idx = 0;
	b->extra_acked[0] = 0;
	b->extra_acked[1] = 0;
	pacing_enable(sk);
	warm_init(sk, b, p);
	own_cwnd(sk);
}

inline_fn void bbr_main(struct sock *sk, const struct rate_sample *rs, const struct cbcc_profile *p)
{
	struct cbbr *b = ca_priv(sk);
	bool was_full = full_bw_reached(b);

	update_bw(sk, b, p, rs);
	update_ack_aggregation(sk, b, p, rs);
	update_cycle_phase(sk, b, rs, p);
	/* bbr_check_full_bw_reached */
	if (!full_bw_reached(b) && (b->flags & F_ROUND_START) && !rs->is_app_limited) {
		u32 thresh = (u64)b->full_bw * p->full_bw_thresh >> BBR_SCALE;
		if (max_bw(b) >= thresh) {
			b->full_bw = max_bw(b);
			b->full_bw_cnt = 0;
		} else if (++b->full_bw_cnt >= p->full_bw_cnt) {
			b->flags |= F_FULL_BW_REACHED;
		}
	}
	warm_update(sk, b, p, rs, was_full);
	check_drain(sk, b);
	update_min_rtt(sk, b, p, rs);
	update_gains(b, p);

	u32 bw = bbr_bw(b);
	set_pacing_rate(sk, b, p, bw, b->pacing_gain);
	set_cwnd(sk, b, p, rs, rs->acked_sacked, bw, b->cwnd_gain);
}

inline_fn void bbr_tx_start(struct sock *sk, const struct cbcc_profile *p)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbbr *b = ca_priv(sk);

#ifdef CBCC_NO_CC
	restore_cwnd(sk);
#endif
	if (!tp->app_limited)
		return;
	b->flags |= F_IDLE_RESTART;
	b->ack_epoch_us = tp->tcp_mstamp;
	b->ack_epoch_acked = 0;
	if (b->mode == BBR_PROBE_BW)
		set_pacing_rate(sk, b, p, bbr_bw(b), BBR_UNIT);
	else if (b->mode == BBR_PROBE_RTT)
		check_probe_rtt_done(sk, b);
	own_cwnd(sk);
}

inline_fn void bbr_set_state(struct sock *sk, u8 new_state, const struct cbcc_profile *p)
{
	struct cbbr *b = ca_priv(sk);

	if (new_state != TCP_CA_Loss)
		return;
	own_cwnd(sk); /* one packet above what is in flight */
	b->prev_ca_state = TCP_CA_Loss;
	b->loss_pct = 0;
	b->full_bw = 0;
	b->flags |= F_ROUND_START;
	/* A timeout ends historical pacing even without a valid rate sample. */
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, 0);
	if (s && (s->wstate & W_ACTIVE))
		warm_end(sk, b, s);
}

#define P(i) active_profile(sk, i)

#ifdef CBCC_NO_CC
inline_fn void bbr_compat(struct sock *sk, const struct cbcc_profile *p)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbbr *b = ca_priv(sk);
	struct cbcc_ext *e = ext_get(sk);
	struct rate_sample rs;

	if (!e || !compat_sample(sk, e, &rs))
		return;
	restore_cwnd(sk);
	/* The skb's delivery snapshot is out of reach. A round has passed when a
	 * packet sent after its start is delivered, that is one more than all those
	 * in flight at the start. Ending at the last of them would count a second
	 * round within the initial window. */
	rs.prior_delivered = b->next_rtt_delivered;
	if (!after(tp->delivered + (tp->lost - e->round_lost), e->round_end))
		rs.prior_delivered--;
	bbr_main(sk, &rs, p);
	if (e->round_start != b->next_rtt_delivered) {
		e->round_start = b->next_rtt_delivered;
		e->round_end = tp->delivered + in_flight(tp);
		e->round_lost = tp->lost;
	}
	compat_finish(sk, e);
}

SEC("struct_ops")
void BPF_PROG(compat_pkts_acked, struct sock *sk, const struct ack_sample *sample)
{
	struct cbcc_ext *e = ext_get(sk);
	if (e && sample->rtt_us >= 0)
		e->rtt_us = sample->rtt_us;
}

SEC("struct_ops")
u32 BPF_PROG(compat_min_tso_segs, struct sock *sk)
{
	restore_cwnd(sk);
	return 2; /* sysctl_tcp_min_tso_segs default */
}
#endif

#ifdef CBCC_TX_START_OP
#define TX_START_PROGS(sfx, idx)                                                     \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_tx_start_##sfx, struct sock *sk) { bbr_tx_start(sk, P(idx)); }
#define TX_START_MEMBER(sfx) .cwnd_event_tx_start = (void *)cbbr_tx_start_##sfx,
#else
#define TX_START_PROGS(sfx, idx)                                                     \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_event_##sfx, struct sock *sk, enum tcp_ca_event ev)       \
	{                                                                            \
		if (ev == CA_EVENT_TX_START)                                         \
			bbr_tx_start(sk, P(idx));                                    \
	}
#define TX_START_MEMBER(sfx) .cwnd_event = (void *)cbbr_event_##sfx,
#endif

#if defined(CBCC_NO_CC)
#define MAIN_PROGS(sfx, idx)                                                         \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_avoid_##sfx, struct sock *sk, u32 ack, u32 acked)         \
	{ bbr_compat(sk, P(idx)); }                                                  \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_ack_##sfx, struct sock *sk, u32 flags) { bbr_compat(sk, P(idx)); }
#define MAIN_MEMBERS(sfx)                                                            \
	.cong_avoid = (void *)cbbr_avoid_##sfx,                                      \
	.in_ack_event = (void *)cbbr_ack_##sfx,                                      \
	.pkts_acked = (void *)compat_pkts_acked,                                     \
	.min_tso_segs = (void *)compat_min_tso_segs,
#elif defined(CBCC_CC2)
#define MAIN_PROGS(sfx, idx)                                                         \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_main_##sfx, struct sock *sk, const struct rate_sample *rs) \
	{ bbr_main(sk, rs, P(idx)); }
#define MAIN_MEMBERS(sfx) .cong_control = (void *)cbbr_main_##sfx,
#else
#define MAIN_PROGS(sfx, idx)                                                         \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_main_##sfx, struct sock *sk, u32 ack, int flag,           \
		      const struct rate_sample *rs) { bbr_main(sk, rs, P(idx)); }
#define MAIN_MEMBERS(sfx) .cong_control = (void *)cbbr_main_##sfx,
#endif

/* bpf_link for struct_ops needs 6.4. */
#ifdef CBCC_CC2
#define OPS_SEC ".struct_ops"
#else
#define OPS_SEC ".struct_ops.link"
#endif

#define BBR_OPS(sfx, idx, cc_name)                                                   \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_init_##sfx, struct sock *sk) { bbr_init(sk, idx); }    \
	MAIN_PROGS(sfx, idx)                                                         \
	SEC("struct_ops")                                                            \
	void BPF_PROG(cbbr_state_##sfx, struct sock *sk, u8 st) { bbr_set_state(sk, st, P(idx)); } \
	TX_START_PROGS(sfx, idx)                                                     \
	SEC(OPS_SEC)                                                                 \
	struct tcp_congestion_ops___cbcc cbcc_##sfx = {                                     \
		.flags = TCP_CONG_NON_RESTRICTED,                                    \
		.init = (void *)cbbr_init_##sfx,                                     \
		MAIN_MEMBERS(sfx)                                                    \
		.sndbuf_expand = (void *)cbbr_sndbuf_expand,                         \
		.undo_cwnd = (void *)cbbr_undo_cwnd,                                 \
		.ssthresh = (void *)cbbr_ssthresh,                                   \
		.set_state = (void *)cbbr_state_##sfx,                               \
		.release = (void *)cbbr_release,                                     \
		TX_START_MEMBER(sfx)                                                 \
		.name = cc_name,                                                     \
	};

SEC("struct_ops")
u32 BPF_PROG(cbbr_sndbuf_expand, struct sock *sk) { return 3; }

SEC("struct_ops")
u32 BPF_PROG(cbbr_undo_cwnd, struct sock *sk)
{
	struct cbbr *b = ca_priv(sk);

	b->full_bw = 0;
	b->full_bw_cnt = 0;
	b->bw_lo = b->inflight_lo = ~0U;
#ifdef CBCC_NO_CC
	restore_cwnd(sk);
#endif
	return tcp_sk(sk)->snd_cwnd;
}

SEC("struct_ops")
u32 BPF_PROG(cbbr_ssthresh, struct sock *sk)
{
	save_cwnd(sk, ca_priv(sk));
#ifdef CBCC_NO_CC
	return max_u32(tcp_sk(sk)->snd_cwnd, 2);
#else
	return tcp_sk(sk)->snd_ssthresh;
#endif
}

SEC("struct_ops")
void BPF_PROG(cbbr_release, struct sock *sk) { learn_rx(sk); }

BBR_OPS(std, CBCC_PROFILE_STANDARD, "cb_bbr")
BBR_OPS(cons, CBCC_PROFILE_CONSERVATIVE, "cb_bbr_cons")
BBR_OPS(aggr, CBCC_PROFILE_AGGRESSIVE, "cb_bbr_aggr")
BBR_OPS(insane, CBCC_PROFILE_INSANE, "cb_bbr_insane")

/* ------------------------------------------------------------- Brutal ---- */

#define BRUTAL_SLOTS 4
#define BRUTAL_MIN_SAMPLES 50
#define BRUTAL_MIN_ACK_RATE 80

struct cbrutal {
	u32 ack_rate; /* percent */
	u32 pad;
	struct {
		u32 sec, acked, losses;
	} slots[BRUTAL_SLOTS];
};
_Static_assert(sizeof(struct cbrutal) <= 104, "cbrutal exceeds icsk_ca_priv");

inline_fn void brutal_update_rate(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct cbrutal *br = ca_priv(sk);
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, 0);
	u64 rate = s && s->brutal_rate ? s->brutal_rate : BRUTAL_INIT_RATE;
	u32 gain = s && s->brutal_gain ? s->brutal_gain : BRUTAL_INIT_GAIN;
	u32 sec = tp->tcp_mstamp / USEC_PER_SEC;
	u32 min_sec = sec >= (BRUTAL_SLOTS - 1) ? sec - (BRUTAL_SLOTS - 1) : 0;
	u64 acked = 0, losses = 0, total;
	u32 ack_rate;

#pragma unroll
	for (int i = 0; i < BRUTAL_SLOTS; i++) {
		if (br->slots[i].sec >= min_sec && br->slots[i].sec <= sec) {
			acked += br->slots[i].acked;
			losses += br->slots[i].losses;
		}
	}
	total = acked + losses;
	if (total < BRUTAL_MIN_SAMPLES) {
		ack_rate = 100;
	} else {
		ack_rate = (u32)(acked * 100 / total);
		if (ack_rate < BRUTAL_MIN_ACK_RATE)
			ack_rate = BRUTAL_MIN_ACK_RATE;
	}
	br->ack_rate = ack_rate;
	rate = rate * 100 / ack_rate;
	u64 rtt = max_u32(tp->srtt_us >> 3, USEC_PER_MSEC);
	u64 bdp_bytes;
	if (rate > ~0ULL / rtt) {
		u64 q = rate / USEC_PER_SEC;
		if (q > ~0ULL / rtt) {
			bdp_bytes = ~0ULL;
		} else {
			u64 hi = q * rtt;
			u64 lo = (rate % USEC_PER_SEC) * rtt / USEC_PER_SEC;
			bdp_bytes = hi > ~0ULL - lo ? ~0ULL : hi + lo;
		}
	} else {
		bdp_bytes = rate * rtt / USEC_PER_SEC;
	}
	u64 denom = 10 * (u64)max_u32(tp->mss_cache, 1);
	u32 clamp = min_u32(tp->snd_cwnd_clamp, 0x7fffffff);
	u64 cwnd;
	/* Prevent Clang 23+ InstCombine from lowering (x > ~0ULL / y) + (x * y)
	 * into llvm.umul.with.overflow.i64 / __multi3, which has no BPF helper. */
	u64 gain_lim = ~0ULL / gain;
	__asm__ volatile("" : "+r"(gain_lim));
	if (bdp_bytes > gain_lim) {
		u64 q = bdp_bytes / denom;
		cwnd = (q > (u64)clamp / gain) ? clamp : q * gain;
	} else {
		cwnd = bdp_bytes * gain / denom;
	}
	cwnd = max_u64(cwnd, 4);
	cwnd = min_u64(cwnd, clamp);
	tp->snd_cwnd = cwnd;
	own_cwnd(sk);
	pacing_set(sk, min_u64(rate, pacing_max(sk)));
}

SEC("struct_ops")
void BPF_PROG(cbrutal_init, struct sock *sk)
{
	struct cbrutal *br = ca_priv(sk);

	compat_init(sk);
	tcp_sk(sk)->snd_ssthresh = TCP_INFINITE_SSTHRESH;
	br->ack_rate = 100;
#pragma unroll
	for (int i = 0; i < BRUTAL_SLOTS; i++) {
		br->slots[i].sec = 0;
		br->slots[i].acked = 0;
		br->slots[i].losses = 0;
	}
	pacing_enable(sk);
	brutal_update_rate(sk);
}

inline_fn void brutal_main(struct sock *sk, const struct rate_sample *rs)
{
	struct cbrutal *br = ca_priv(sk);

	if (rs->delivered < 0 || rs->interval_us <= 0)
		return;
	u32 sec = tcp_sk(sk)->tcp_mstamp / USEC_PER_SEC, slot = sec % BRUTAL_SLOTS;
	/* Constant indexes only, see update_ack_aggregation(). */
#pragma unroll
	for (int i = 0; i < BRUTAL_SLOTS; i++) {
		if (i != slot)
			continue;
		if (br->slots[i].sec == sec) {
			br->slots[i].acked += rs->acked_sacked;
			br->slots[i].losses += rs->losses;
		} else {
			br->slots[i].sec = sec;
			br->slots[i].acked = rs->acked_sacked;
			br->slots[i].losses = rs->losses;
		}
	}
	brutal_update_rate(sk);
}

#if defined(CBCC_NO_CC)
inline_fn void brutal_compat(struct sock *sk)
{
	struct cbcc_ext *e = ext_get(sk);
	struct rate_sample rs;

	if (!e || !compat_sample(sk, e, &rs))
		return;
	brutal_main(sk, &rs);
	compat_finish(sk, e);
}

SEC("struct_ops")
void BPF_PROG(cbrutal_avoid, struct sock *sk, u32 ack, u32 acked) { brutal_compat(sk); }

SEC("struct_ops")
void BPF_PROG(cbrutal_ack, struct sock *sk, u32 flags) { brutal_compat(sk); }
#elif defined(CBCC_CC2)
SEC("struct_ops")
void BPF_PROG(cbrutal_main, struct sock *sk, const struct rate_sample *rs) { brutal_main(sk, rs); }
#else
SEC("struct_ops")
void BPF_PROG(cbrutal_main, struct sock *sk, u32 ack, int flag, const struct rate_sample *rs)
{
	brutal_main(sk, rs);
}
#endif

SEC("struct_ops")
u32 BPF_PROG(cbrutal_undo_cwnd, struct sock *sk) { return tcp_sk(sk)->snd_cwnd; }

SEC("struct_ops")
u32 BPF_PROG(cbrutal_ssthresh, struct sock *sk)
{
#ifdef CBCC_NO_CC
	return max_u32(tcp_sk(sk)->snd_cwnd, 2);
#else
	return tcp_sk(sk)->snd_ssthresh;
#endif
}

SEC(OPS_SEC)
struct tcp_congestion_ops___cbcc cbcc_brutal = {
	.flags = TCP_CONG_NON_RESTRICTED,
	.init = (void *)cbrutal_init,
#ifdef CBCC_NO_CC
	.cong_avoid = (void *)cbrutal_avoid,
	.in_ack_event = (void *)cbrutal_ack,
	.pkts_acked = (void *)compat_pkts_acked,
	.min_tso_segs = (void *)compat_min_tso_segs,
#else
	.cong_control = (void *)cbrutal_main,
#endif
	.undo_cwnd = (void *)cbrutal_undo_cwnd,
	.ssthresh = (void *)cbrutal_ssthresh,
	.name = BRUTAL_NAME,
};

char LICENSE[] SEC("license") = "GPL";
