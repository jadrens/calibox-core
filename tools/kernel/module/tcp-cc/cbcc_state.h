/* SPDX-License-Identifier: GPL-2.0 */
/* getsockopt(IPPROTO_IP, CBCC_OPT) on a cb_bbr* socket. For tests and debugging. */
#ifndef CBCC_STATE_H
#define CBCC_STATE_H
struct cbcc_state {
	__u32 mode;     /* 0 Startup, 1 Drain, 2 ProbeBW, 3 ProbeRTT */
	__u32 flags;    /* F_* of cc.bpf.c: 0x10 tuned, 0x20 ECN, 0x40 full bandwidth */
	__u32 wstate;   /* W_*: 1 warm pacing active, 2 learning, 4 from send history */
	__u32 min_rtt_us;
	__u32 cwnd;
	__u32 delivered_ce; /* CE-marked packets seen since init */
	__u64 bw;       /* bytes per second */
	__u64 pacing;   /* bytes per second */
	__u64 warm_target; /* bytes per second */
	struct cbcc_profile active;
};
#endif
