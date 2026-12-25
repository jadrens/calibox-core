/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared user/kernel IOCTL ABI for the standalone Windows WFP TCP congestion
 * control driver (tcp-cc-win.sys) on \\.\CaliboxCc.
 */
#ifndef CBCC_WIN_IOCTL_H
#define CBCC_WIN_IOCTL_H

#include <stdint.h>

#ifndef __u8
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#include "../../../ebpf/tcp-cc/cbcc.h"

#define CBCC_WIN_ABI_VERSION     1U

#define CBCC_NT_DEVICE_NAME      L"\\Device\\CaliboxCc"
#define CBCC_DOS_DEVICE_NAME     L"\\DosDevices\\CaliboxCc"
#define CBCC_WIN32_DEVICE_NAME_W L"\\\\.\\CaliboxCc"
#define CBCC_WIN32_DEVICE_NAME_A "\\\\.\\CaliboxCc"

/* Congestion control algorithms */
#define CBCC_ALGO_BBR        0U /* cb_bbr        (CBCC_PROFILE_STANDARD) */
#define CBCC_ALGO_BBR_CONS   1U /* cb_bbr_cons   (CBCC_PROFILE_CONSERVATIVE) */
#define CBCC_ALGO_BBR_AGGR   2U /* cb_bbr_aggr   (CBCC_PROFILE_AGGRESSIVE) */
#define CBCC_ALGO_BBR_INSANE 3U /* cb_bbr_insane (CBCC_PROFILE_INSANE) */
#define CBCC_ALGO_BRUTAL     4U /* cb_brutal */
#define CBCC_ALGO_COUNT      5U

/* Family values accepted by IOCTLs (driver normalizes 23 -> 10 for cc.bpf.c) */
#define CBCC_WIN_AF_ANY      0U
#define CBCC_WIN_AF_INET     2U
#define CBCC_WIN_AF_INET6_LN 10U
#define CBCC_WIN_AF_INET6    23U

/* Socket registration flags */
#define CBCC_SOCK_F_HAS_OPT_V2 0x0001U /* opt.bbr override mask is valid */
#define CBCC_SOCK_F_ONESHOT    0x0002U /* consume registration on first matching SYN */
#define CBCC_SOCK_F_CLEAR      0x0004U /* delete matching registration instead of adding */

/* Rule flags */
#define CBCC_RULE_F_HAS_OPT_V2 0x0001U /* opt.bbr override mask is valid */
#define CBCC_RULE_F_HAS_OPT    0x0002U /* apply opt.base flags/scope/gen/brutal */

/* CTL_CODE(FILE_DEVICE_NETWORK=0x12, func, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0) */
#define CBCC_CTL_CODE(func) (((uint32_t)0x00000012U << 16) | ((uint32_t)(func) << 2))

#define IOCTL_CBCC_SET_SOCKET     CBCC_CTL_CODE(0x800U)
#define IOCTL_CBCC_ADD_RULE       CBCC_CTL_CODE(0x801U)
#define IOCTL_CBCC_DEL_RULE       CBCC_CTL_CODE(0x802U)
#define IOCTL_CBCC_CLEAR_RULES    CBCC_CTL_CODE(0x803U)
#define IOCTL_CBCC_GET_PROFILE    CBCC_CTL_CODE(0x804U)
#define IOCTL_CBCC_SET_PROFILE    CBCC_CTL_CODE(0x805U)
#define IOCTL_CBCC_RESET_PROFILES CBCC_CTL_CODE(0x806U)
#define IOCTL_CBCC_GET_STATS      CBCC_CTL_CODE(0x807U)
#define IOCTL_CBCC_FORGET_HISTORY CBCC_CTL_CODE(0x808U)
#define IOCTL_CBCC_RELEASE_FLOWS  CBCC_CTL_CODE(0x809U)

struct cbcc_win_socket_req {
	uint32_t version;         /* CBCC_WIN_ABI_VERSION */
	uint32_t algo;            /* CBCC_ALGO_* */
	uint16_t family;          /* 2 = IPv4, 10 or 23 = IPv6 */
	uint16_t local_port;      /* host byte order, 0 = wildcard */
	uint16_t remote_port;     /* host byte order, 0 = wildcard */
	uint16_t flags;           /* CBCC_SOCK_F_* */
	uint8_t local_addr[16];   /* network byte order (v4 in [0..3]), all-zero = wildcard */
	uint8_t remote_addr[16];  /* network byte order (v4 in [0..3]), all-zero = wildcard */
	uint64_t max_pacing_rate; /* bytes/s, 0 = unlimited */
	struct cbcc_opt_v2 opt;   /* 136-byte ABI from ebpf/tcp-cc/cbcc.h */
};

struct cbcc_win_rule {
	uint32_t version;         /* CBCC_WIN_ABI_VERSION */
	uint32_t rule_id;         /* output on ADD, input on DEL */
	uint32_t algo;            /* CBCC_ALGO_* */
	uint32_t flags;           /* CBCC_RULE_F_* */
	uint16_t family;          /* 0 = any, 2 = IPv4, 10/23 = IPv6 */
	uint16_t remote_port;     /* host byte order, 0 = any */
	uint16_t local_port;      /* host byte order, 0 = any */
	uint16_t reserved;
	uint8_t remote_addr[16];  /* network byte order */
	uint8_t remote_prefix;    /* CIDR prefix len: 0 = any, 1..32 (v4), 1..128 (v6) */
	uint8_t pad[7];
	uint64_t max_pacing_rate; /* bytes/s, 0 = unlimited */
	struct cbcc_opt_v2 opt;   /* 136-byte ABI */
};

struct cbcc_win_del_rule_req {
	uint32_t rule_id;
};

struct cbcc_win_profile_req {
	uint32_t profile_idx; /* CBCC_PROFILE_* (0..3) */
	uint32_t reserved;
	struct cbcc_profile profile;
};

#define CBCC_MAX_FLOW_SNAPSHOTS 16U
#define CBCC_MAX_PEAK_SNAPSHOTS 16U

struct cbcc_win_flow_info {
	uint16_t family; /* 2 = IPv4, 23 = IPv6 */
	uint16_t local_port;
	uint16_t remote_port;
	uint8_t algo;
	uint8_t state;
	uint8_t local_addr[16];
	uint8_t remote_addr[16];
	uint32_t mss;
	uint32_t cwnd;
	uint32_t min_rtt_us;
	uint32_t srtt_us;
	uint32_t wire_inflight;
	uint32_t buf_used;
	uint32_t delivered;
	uint32_t lost;
	uint32_t retrans;
	uint32_t brutal_ack_rate;
	uint64_t bw_bps;
	uint64_t pacing_bps;
	uint64_t max_pacing_rate;
	uint64_t warm_target;
	uint8_t bbr_mode;
	uint8_t bbr_cycle;
	uint8_t bbr_flags;
	uint8_t wstate;
	uint32_t pad;
};

struct cbcc_win_peak_info {
	uint64_t scope;
	uint64_t generation;
	uint32_t family; /* 2 = IPv4, 10 = IPv6 */
	uint32_t pad;
	uint8_t addr[16];
	uint64_t tx;
	uint64_t rx;
};

struct cbcc_win_stats {
	uint32_t version;
	uint32_t active_flows;
	uint32_t total_flows;
	uint32_t rule_count;
	uint32_t sock_reg_count;
	uint32_t peak_count;
	uint32_t flow_snap_count;
	uint32_t peak_snap_count;
	uint64_t tx_packets_intercepted;
	uint64_t tx_packets_injected;
	uint64_t tx_retransmits;
	uint64_t rx_packets_intercepted;
	uint64_t rx_acks_absorbed;
	uint64_t credit_acks_injected;
	uint64_t passthrough_packets;
	uint64_t bytes_buffered;
	uint64_t bytes_acked;
	uint64_t ecn_ce_events;
	uint64_t drop_errors;
	int32_t inflight_injections;
	uint32_t pad;
	struct cbcc_win_flow_info flows[CBCC_MAX_FLOW_SNAPSHOTS];
	struct cbcc_win_peak_info peaks[CBCC_MAX_PEAK_SNAPSHOTS];
};

_Static_assert(sizeof(struct cbcc_opt_v2) == 136, "cbcc_opt_v2 must be 136 bytes");
_Static_assert(sizeof(struct cbcc_profile) == 96, "cbcc_profile must be 96 bytes");

#endif /* CBCC_WIN_IOCTL_H */
