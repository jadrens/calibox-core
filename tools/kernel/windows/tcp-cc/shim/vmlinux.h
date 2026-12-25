/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Freestanding Windows LLP64 shim for compiling tools/kernel/ebpf/tcp-cc/cc.bpf.c
 * unmodified with -DCBCC_CC2 under x86_64-w64-mingw32-gcc.
 *
 * CRITICAL LLP64 NOTE:
 * On Windows x64, `unsigned long` is 32-bit. All 64-bit kernel fields
 * (especially sk_pacing_rate and sk_max_pacing_rate) MUST be u64 (unsigned long long).
 */
#ifndef CBCC_WIN_SHIM_VMLINUX_H
#define CBCC_WIN_SHIM_VMLINUX_H

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef signed short s16;
typedef signed int s32;
typedef signed long long s64;

typedef u8 __u8;
typedef u16 __u16;
typedef u32 __u32;
typedef u64 __u64;
typedef s8 __s8;
typedef s16 __s16;
typedef s32 __s32;
typedef s64 __s64;

#ifndef __cplusplus
#if !defined(__bool_true_false_are_defined) && !defined(bool)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
/* C23 has built-in bool/true/false */
#else
typedef _Bool bool;
#define true 1
#define false 0
#define __bool_true_false_are_defined 1
#endif
#endif
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif

_Static_assert(sizeof(u8) == 1, "u8 must be 1 byte");
_Static_assert(sizeof(u16) == 2, "u16 must be 2 bytes");
_Static_assert(sizeof(u32) == 4, "u32 must be 4 bytes");
_Static_assert(sizeof(u64) == 8, "u64 must be 8 bytes");

enum {
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_SK_STORAGE = 24,
};

enum {
	BPF_ANY = 0,
	BPF_NOEXIST = 1,
	BPF_F_NO_PREALLOC = 1,
	BPF_SK_STORAGE_GET_F_CREATE = 1,
};

enum sk_pacing {
	SK_PACING_NONE = 0,
	SK_PACING_NEEDED = 1,
	SK_PACING_FQ = 2,
};

enum tcp_ca_state {
	TCP_CA_Open = 0,
	TCP_CA_Disorder = 1,
	TCP_CA_CWR = 2,
	TCP_CA_Recovery = 3,
	TCP_CA_Loss = 4,
};

enum tcp_ca_event {
	CA_EVENT_TX_START = 0,
	CA_EVENT_CWND_RESTART = 1,
	CA_EVENT_COMPLETE_CWR = 2,
	CA_EVENT_LOSS = 3,
	CA_EVENT_ECN_NO_CE = 4,
	CA_EVENT_ECN_IS_CE = 5,
};

struct cbcc_in6_addr {
	union {
		u8 u6_addr8[16];
		u16 u6_addr16[8];
		u32 u6_addr32[4];
	} in6_u;
};

struct sock_common {
	u16 skc_family;
	u16 skc_pad;
	u32 skc_daddr;
	struct cbcc_in6_addr skc_v6_daddr;
};

struct sock {
	struct sock_common __sk_common;
	u64 sk_pacing_rate;     /* LLP64: MUST be u64, never unsigned long */
	u64 sk_max_pacing_rate; /* LLP64: MUST be u64, never unsigned long */
	u32 sk_pacing_status;
	u8 sk_pacing_shift;
	u8 sk_pad[3];
};

_Static_assert(sizeof(((struct sock *)0)->sk_pacing_rate) == 8, "sk_pacing_rate must be 64-bit");
_Static_assert(sizeof(((struct sock *)0)->sk_max_pacing_rate) == 8, "sk_max_pacing_rate must be 64-bit");

struct inet_connection_sock {
	struct sock icsk_inet;
	u8 icsk_ca_state;
	u8 icsk_pad[7];
	u64 icsk_ca_priv[13]; /* 104 bytes, 8-byte aligned */
};

_Static_assert(__builtin_offsetof(struct inet_connection_sock, icsk_inet) == 0,
	       "sock must be at offset 0 of inet_connection_sock");
_Static_assert(sizeof(((struct inet_connection_sock *)0)->icsk_ca_priv) == 104,
	       "icsk_ca_priv must be 104 bytes");

struct minmax_sample {
	u32 t;
	u32 v;
};

struct minmax {
	struct minmax_sample s[3];
};

struct cbcc_rcvq_space {
	u32 space;
};

struct cbcc_rcv_rtt_est {
	u32 rtt_us;
};

struct tcp_sock {
	struct inet_connection_sock inet_conn;
	u32 mss_cache;
	u32 snd_cwnd;
	u32 snd_cwnd_clamp;
	u32 snd_ssthresh;
	u32 srtt_us;
	u32 packets_out;
	u32 sacked_out;
	u32 lost_out;
	u32 retrans_out;
	u32 delivered;
	u32 delivered_ce;
	u32 lost;
	u32 app_limited;
	u32 is_cwnd_limited;
	u32 ecn_flags;
	u32 prior_cwnd;
	u32 prr_delivered;
	u32 prr_out;
	u32 rate_delivered;
	u32 rate_interval_us;
	u8 rate_app_limited;
	u8 pad_u8[3];
	u64 tcp_mstamp;
	u64 tcp_clock_cache;
	u64 tcp_wstamp_ns;
	u64 delivered_mstamp;
	struct minmax rtt_min;
	struct cbcc_rcvq_space rcvq_space;
	struct cbcc_rcv_rtt_est rcv_rtt_est;
};

_Static_assert(__builtin_offsetof(struct tcp_sock, inet_conn) == 0,
	       "inet_connection_sock must be at offset 0 of tcp_sock");

struct rate_sample {
	s32 delivered;
	s32 interval_us;
	s32 rtt_us;
	s32 losses;
	u32 acked_sacked;
	u32 prior_in_flight;
	u32 prior_delivered;
	bool is_app_limited;
	bool is_ack_delayed;
};

struct ack_sample {
	u32 pkts_acked;
	s32 rtt_us;
	u32 in_flight;
};

#endif /* CBCC_WIN_SHIM_VMLINUX_H */
