// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * cgroup/setsockopt hook: per-socket parameters for cc.bpf.c.
 *
 *   CBCC_OPT           calibox scope, network generation, Brutal rate, flags
 *   TCP_BRUTAL_PARAMS  tcp-brutal ABI, only for sockets running our Brutal;
 *                      other sockets (e.g. the tcp-brutal module) pass through
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "cbcc.h"
#include "tuning.bpf.h"

#ifndef BRUTAL_NAME
#define BRUTAL_NAME "cb_brutal"
#endif
#ifndef HOST_PAGE_SIZE
#define HOST_PAGE_SIZE 4096
#endif
#define SOL_TCP 6
#define TCP_CONGESTION 13

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct cbcc_sock);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} cbcc_sock SEC(".maps");

static __always_inline bool runs_our_brutal(struct bpf_sock *sk)
{
	static const char want[] = BRUTAL_NAME;
	char name[16] = {};

	if (bpf_getsockopt(sk, SOL_TCP, TCP_CONGESTION, name, sizeof(name)))
		return false;
#pragma unroll
	for (int i = 0; i < sizeof(want); i++)
		if (name[i] != want[i])
			return false;
	return true;
}

SEC("cgroup/setsockopt")
int cbcc_setsockopt(struct bpf_sockopt *ctx)
{
	struct bpf_sock *sk = ctx->sk;
	void *val = ctx->optval, *end = ctx->optval_end;

	if (ctx->level != SOL_TCP || !sk ||
	    (ctx->optname != CBCC_OPT && ctx->optname != TCP_BRUTAL_PARAMS))
		goto pass;

	if (ctx->optname == CBCC_OPT) {
		struct cbcc_opt *o = val;
		bool extended = ctx->optlen == sizeof(struct cbcc_opt_v2);
		if ((!extended && ctx->optlen != sizeof(*o)) || (void *)(o + 1) > end)
			return 0; /* EPERM: malformed */
		if (!extended && o->scope == 0 && o->generation == 0 &&
		    o->brutal_rate == 0 && o->brutal_gain == 0 && o->flags == 0) {
			bpf_sk_storage_delete(&cbcc_sock, sk);
			bpf_sk_storage_delete(&cbcc_tune, sk);
			ctx->optlen = -1; /* consumed, setsockopt returns 0 */
			return 1;
		}
		if (o->brutal_rate &&
		    (o->brutal_rate < BRUTAL_MIN_RATE || o->brutal_rate > BRUTAL_MAX_RATE))
			return 0;
		if (o->brutal_gain &&
		    (o->brutal_gain < BRUTAL_MIN_GAIN || o->brutal_gain > BRUTAL_MAX_GAIN))
			return 0;
		if (extended) {
			struct cbcc_opt_v2 *v2 = val;
			if ((void *)(v2 + 1) > end || !valid_overrides(&v2->bbr))
				return 0;
			struct cbcc_sock *s =
				bpf_sk_storage_get(&cbcc_sock, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
			if (!s)
				return 0;
			struct cbcc_tuning *t =
				bpf_sk_storage_get(&cbcc_tune, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
			if (!t)
				return 0;
			t->pending = v2->bbr;
			s->scope = o->scope;
			s->generation = o->generation;
			if (o->brutal_rate)
				s->brutal_rate = o->brutal_rate;
			if (o->brutal_gain)
				s->brutal_gain = o->brutal_gain;
			s->flags = (o->flags & ~CBCC_F_HAS_OPT) | CBCC_F_HAS_OPT;
			ctx->optlen = -1; /* consumed, setsockopt returns 0 */
			return 1;
		}
		struct cbcc_sock *s =
			bpf_sk_storage_get(&cbcc_sock, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (!s)
			return 0;
		/* Reapplying the legacy option clears all pending override fields. */
		struct cbcc_tuning *t = bpf_sk_storage_get(&cbcc_tune, sk, 0, 0);
		if (t)
			__builtin_memset(&t->pending, 0, sizeof(t->pending));
		s->scope = o->scope;
		s->generation = o->generation;
		if (o->brutal_rate)
			s->brutal_rate = o->brutal_rate;
		if (o->brutal_gain)
			s->brutal_gain = o->brutal_gain;
		s->flags = (o->flags & ~CBCC_F_HAS_OPT) | CBCC_F_HAS_OPT;
		ctx->optlen = -1; /* consumed, setsockopt returns 0 */
		return 1;
	}

	/* TCP_BRUTAL_PARAMS: { u64 rate; u32 cwnd_gain; } or v2 with u64 group_id */
	if (!runs_our_brutal(sk))
		goto pass;
	if ((ctx->optlen != 12 && ctx->optlen != 20) || val + 20 > end) {
		if (ctx->optlen != 12 || val + 12 > end)
			return 0;
	}
	__u64 rate = *(__u64 *)val;
	__u32 gain = *(__u32 *)(val + 8);
	if (ctx->optlen == 20 && val + 20 <= end && *(__u64 *)(val + 12))
		return 0; /* rate groups need the kernel module */
	if (rate < BRUTAL_MIN_RATE || rate > BRUTAL_MAX_RATE || gain < BRUTAL_MIN_GAIN ||
	    gain > BRUTAL_MAX_GAIN)
		return 0;
	struct cbcc_sock *s = bpf_sk_storage_get(&cbcc_sock, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (!s)
		return 0;
	s->brutal_rate = rate;
	s->brutal_gain = gain;
	ctx->optlen = -1;
	return 1;

pass:
	/* Large unrelated options: do not let the kernel copy a truncated buffer. */
	if (ctx->optlen > HOST_PAGE_SIZE)
		ctx->optlen = 0;
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
