/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * tcp-cc-win.sys — Standalone Windows x64 WFP multi-option TCP congestion
 * control kernel driver (BBRv3 4 profiles + 24 tunables + 136B cbcc_opt_v2
 * overrides + warm-start + ECN + Brutal).
 *
 * Uses unmodified tools/kernel/ebpf/tcp-cc/cc.bpf.c via cbcc_model.c.
 */
#include "wfp_shim.h"
#include "cbcc_pkt.h"
#include "cbcc_model.h"
#include "include/cbcc_win_ioctl.h"

#define CBCC_POOL_TAG 0x43434243U /* 'CBCC' */

#define CBCC_FLOW_BUCKETS     64U
#define CBCC_MAX_FLOWS        128U
#define CBCC_MAX_RULES        64U
#define CBCC_MAX_SOCK_REGS    64U

#define CBCC_BUF_CHUNK_SHIFT  16U
#define CBCC_BUF_CHUNK_SIZE   (1U << CBCC_BUF_CHUNK_SHIFT) /* 64 KiB */
#define CBCC_BUF_CHUNKS       64U                          /* 4 MiB max per flow */
#define CBCC_FLOW_BUF_SIZE    (CBCC_BUF_CHUNKS * CBCC_BUF_CHUNK_SIZE)

#define CBCC_MAX_SEGS         4096U
#define CBCC_SEG_MASK         (CBCC_MAX_SEGS - 1U)
#define CBCC_MAX_BATCH        64U

#define CBCC_FLOW_IDLE_US     (120ULL * 1000000ULL)
#define CBCC_FLOW_CLOSED_US   (5ULL * 1000000ULL)

/* Unique GUIDs for our WFP sublayer and 4 callouts */
static const GUID CBCC_SUBLAYER_GUID = {
	0x7d4c2190, 0x8b44, 0x4e7a, { 0x9c, 0x11, 0x43, 0x42, 0x43, 0x43, 0x00, 0x01 }
};
static const GUID CBCC_CALLOUT_OUT_V4_GUID = {
	0x7d4c2190, 0x8b44, 0x4e7a, { 0x9c, 0x11, 0x43, 0x42, 0x43, 0x43, 0x00, 0x10 }
};
static const GUID CBCC_CALLOUT_IN_V4_GUID = {
	0x7d4c2190, 0x8b44, 0x4e7a, { 0x9c, 0x11, 0x43, 0x42, 0x43, 0x43, 0x00, 0x11 }
};
static const GUID CBCC_CALLOUT_OUT_V6_GUID = {
	0x7d4c2190, 0x8b44, 0x4e7a, { 0x9c, 0x11, 0x43, 0x42, 0x43, 0x43, 0x00, 0x12 }
};
static const GUID CBCC_CALLOUT_IN_V6_GUID = {
	0x7d4c2190, 0x8b44, 0x4e7a, { 0x9c, 0x11, 0x43, 0x42, 0x43, 0x43, 0x00, 0x13 }
};

/* Sequence comparison helpers */
static __inline BOOLEAN seq_lt(UINT32 a, UINT32 b) { return (INT32)(a - b) < 0; }
static __inline BOOLEAN seq_le(UINT32 a, UINT32 b) { return (INT32)(a - b) <= 0; }
static __inline BOOLEAN seq_gt(UINT32 a, UINT32 b) { return (INT32)(a - b) > 0; }
static __inline BOOLEAN seq_ge(UINT32 a, UINT32 b) { return (INT32)(a - b) >= 0; }

/* ----------------------------------------------------- Data Structures ---- */

enum cbcc_flow_state {
	FLOW_SYN_SENT = 1,
	FLOW_ESTABLISHED = 2,
	FLOW_FIN_WAIT = 3,
	FLOW_CLOSING = 4,
};

enum cbcc_seg_state {
	SEG_INFLIGHT = 0,
	SEG_SACKED = 1,
	SEG_LOST = 2,
	SEG_RETRANS = 3,
};

#define SEG_F_APP_LIMITED   0x01U
#define SEG_F_RETRANSMITTED 0x02U
#define SEG_F_FIN           0x04U

struct cbcc_seg {
	UINT32 seq;
	UINT16 len;
	UINT8 state;
	UINT8 flags;
	UINT32 prior_delivered;
	UINT32 tx_count;
	UINT64 tx_us;
	UINT64 first_tx_us;
	UINT64 prior_delivered_mstamp;
};

struct cbcc_flow {
	struct cbcc_flow *next;
	UINT16 family;          /* WIN_AF_INET or WIN_AF_INET6 */
	UINT16 local_port;
	UINT16 remote_port;
	UINT16 mss;
	UINT8 local_addr[16];
	UINT8 remote_addr[16];

	UINT8 algo;             /* CBCC_ALGO_* */
	UINT8 state;            /* enum cbcc_flow_state */
	UINT8 local_wscale;
	UINT8 peer_wscale;
	UINT8 local_sack_ok;
	UINT8 peer_sack_ok;
	UINT8 local_ecn;
	UINT8 use_ts;

	UINT8 fin_pending;
	UINT8 wire_fin_sent;
	UINT8 wire_fin_acked;
	UINT8 peer_fin_seen;
	UINT8 pending_cwr;
	UINT8 ip_ttl;
	UINT16 ip_id;

	COMPARTMENT_ID compartment_id;
	IF_INDEX if_index;
	IF_INDEX sub_if_index;

	UINT32 iss;
	UINT32 irs;
	UINT32 buf_base_seq;
	UINT32 buf_head_seq;
	UINT32 wire_snd_una;
	UINT32 wire_snd_nxt;
	UINT32 stack_acked_seq;
	UINT32 fin_seq;
	UINT32 rcv_nxt;
	UINT32 last_local_ack;
	UINT32 wire_last_ack_sent;
	UINT16 last_local_win;
	UINT16 pad0;

	UINT32 peer_rwnd;
	UINT32 last_credit_win;
	UINT32 local_last_tsval;
	UINT32 peer_last_tsval;
	UINT32 dup_acks;
	UINT32 recovery_end_seq;
	UINT32 rttvar_us;
	UINT32 rto_backoff;
	UINT32 retrans_count;

	UINT64 max_pacing_rate;
	UINT64 syn_sent_us;
	UINT64 last_activity_us;
	UINT64 last_ack_us;
	UINT64 last_pace_us;
	UINT64 last_credit_us;
	UINT64 first_tx_us;
	UINT64 wire_fin_tx_us;
	UINT64 closed_us;
	INT64 pace_tokens;
	UINT64 pace_rem;

	/* Receive-side rate tracking for learn_rx() */
	UINT64 rx_win_start_us;
	UINT32 rx_win_bytes;
	UINT32 pad1;

	/* Circular send buffer (chunked 64 x 64 KiB = 4 MiB) */
	UINT8 *buf_chunks[CBCC_BUF_CHUNKS];

	/* Per-segment scoreboard ring */
	struct cbcc_seg *segs;
	UINT32 seg_head;
	UINT32 seg_tail;

	/* Unmodified cc.bpf.c per-socket state */
	struct cbcc_sk_wrap sk_wrap;
};

struct cbcc_rule_entry {
	BOOLEAN active;
	UINT32 rule_id;
	UINT32 algo;
	UINT32 flags;
	UINT16 family;          /* 0 = any, WIN_AF_INET, WIN_AF_INET6 */
	UINT16 remote_port;
	UINT16 local_port;
	UINT8 remote_addr[16];
	UINT8 remote_prefix;
	UINT64 max_pacing_rate;
	struct cbcc_opt_v2 opt;
};

struct cbcc_sock_reg_entry {
	BOOLEAN active;
	UINT32 algo;
	UINT16 family;          /* WIN_AF_INET or WIN_AF_INET6 */
	UINT16 local_port;
	UINT16 remote_port;
	UINT16 flags;
	UINT8 local_addr[16];
	UINT8 remote_addr[16];
	UINT64 max_pacing_rate;
	struct cbcc_opt_v2 opt;
	UINT64 created_us;
};

struct cbcc_inj_ctx {
	PMDL mdl;
	UINT32 total_len;
	UINT16 family;
	UINT8 is_receive;
	UINT8 pad;
	COMPARTMENT_ID compartment_id;
	IF_INDEX if_index;
	IF_INDEX sub_if_index;
	/* Packet bytes immediately follow this header */
};

struct cbcc_inj_batch {
	struct cbcc_inj_ctx *items[CBCC_MAX_BATCH];
	UINT32 count;
};

/* ----------------------------------------------------- Global State ---- */

static PDEVICE_OBJECT g_dev_obj;
static HANDLE g_engine;
static HANDLE g_inj_v4;
static HANDLE g_inj_v6;
static NDIS_HANDLE g_nbl_pool;
static UINT32 g_callout_out_v4;
static UINT32 g_callout_in_v4;
static UINT32 g_callout_out_v6;
static UINT32 g_callout_in_v6;
static BOOLEAN g_timer_res_set;

static KTIMER g_pace_timer;
static KDPC g_pace_dpc;
static BOOLEAN g_timer_started;

static KSPIN_LOCK g_lock;
static KSPIN_LOCK g_peak_lock;
static LARGE_INTEGER g_qpc_freq;
static ULONG g_rng_seed = 0x9E3779B9U;

static volatile LONG g_unloading;
static volatile LONG g_releasing;
static volatile LONG g_inflight_injections;

static struct cbcc_flow *g_buckets[CBCC_FLOW_BUCKETS];
static UINT32 g_active_flows;
static UINT32 g_total_flows;

static struct cbcc_rule_entry g_rules[CBCC_MAX_RULES];
static UINT32 g_next_rule_id = 1;
static struct cbcc_sock_reg_entry g_sock_regs[CBCC_MAX_SOCK_REGS];

/* Global telemetry counters (updated under g_lock or interlocked) */
static UINT64 g_tx_intercepted;
static UINT64 g_tx_injected;
static UINT64 g_tx_retransmits;
static UINT64 g_rx_intercepted;
static UINT64 g_rx_acks_absorbed;
static UINT64 g_credit_acks_injected;
static UINT64 g_passthrough_packets;
static UINT64 g_bytes_buffered;
static UINT64 g_bytes_acked;
static UINT64 g_ecn_ce_events;
static UINT64 g_drop_errors;

/* ----------------------------------------------------- Platform Hooks ---- */

void cbcc_platform_peak_lock(u64 *irql_out)
{
	KIRQL irql;
	KeAcquireSpinLock(&g_peak_lock, &irql);
	*irql_out = (u64)irql;
}

void cbcc_platform_peak_unlock(u64 irql)
{
	KeReleaseSpinLock(&g_peak_lock, (KIRQL)irql);
}

u32 cbcc_platform_random_u32(void)
{
	return (u32)RtlRandomEx(&g_rng_seed);
}

static UINT64 cbcc_now_us(VOID)
{
	LARGE_INTEGER now = KeQueryPerformanceCounter(NULL);
	UINT64 q = (UINT64)now.QuadPart;
	UINT64 f = (UINT64)g_qpc_freq.QuadPart;
	if (!f)
		return 0;
	return (q / f) * 1000000ULL + ((q % f) * 1000000ULL) / f;
}

/* ----------------------------------------------------- Memory Helpers ---- */

static VOID cbcc_flow_free(struct cbcc_flow *f)
{
	if (!f)
		return;
	for (UINT32 i = 0; i < CBCC_BUF_CHUNKS; i++) {
		if (f->buf_chunks[i]) {
			ExFreePoolWithTag(f->buf_chunks[i], CBCC_POOL_TAG);
			f->buf_chunks[i] = NULL;
		}
	}
	if (f->segs) {
		ExFreePoolWithTag(f->segs, CBCC_POOL_TAG);
		f->segs = NULL;
	}
	ExFreePoolWithTag(f, CBCC_POOL_TAG);
}

static BOOLEAN cbcc_buf_write_from_nb(struct cbcc_flow *f, UINT32 seq, PNET_BUFFER nb,
				      ULONG nb_off, UINT32 len)
{
	UINT32 done = 0;
	while (done < len) {
		UINT32 pos = (seq + done) & (CBCC_FLOW_BUF_SIZE - 1U);
		UINT32 cidx = pos >> CBCC_BUF_CHUNK_SHIFT;
		UINT32 coff = pos & (CBCC_BUF_CHUNK_SIZE - 1U);
		UINT32 take = CBCC_BUF_CHUNK_SIZE - coff;
		if (take > len - done)
			take = len - done;
		if (!f->buf_chunks[cidx]) {
			f->buf_chunks[cidx] = (UINT8 *)ExAllocatePoolWithTag(
				NonPagedPoolNx, CBCC_BUF_CHUNK_SIZE, CBCC_POOL_TAG);
			if (!f->buf_chunks[cidx])
				return FALSE;
		}
		if (!cbcc_nb_copy_out(nb, nb_off + done, f->buf_chunks[cidx] + coff, take))
			return FALSE;
		done += take;
	}
	return TRUE;
}

static VOID cbcc_buf_read(const struct cbcc_flow *f, UINT32 seq, UINT8 *dst, UINT32 len)
{
	UINT32 done = 0;
	while (done < len) {
		UINT32 pos = (seq + done) & (CBCC_FLOW_BUF_SIZE - 1U);
		UINT32 cidx = pos >> CBCC_BUF_CHUNK_SHIFT;
		UINT32 coff = pos & (CBCC_BUF_CHUNK_SIZE - 1U);
		UINT32 take = CBCC_BUF_CHUNK_SIZE - coff;
		if (take > len - done)
			take = len - done;
		if (f->buf_chunks[cidx])
			RtlCopyMemory(dst + done, f->buf_chunks[cidx] + coff, take);
		else
			RtlZeroMemory(dst + done, take);
		done += take;
	}
}

/* ----------------------------------------------------- Injection Helpers ---- */

static struct cbcc_inj_ctx *cbcc_alloc_inj_ctx(UINT32 total_len, UINT16 family, BOOLEAN is_recv,
					       COMPARTMENT_ID comp_id, IF_INDEX if_idx,
					       IF_INDEX sub_if_idx)
{
	SIZE_T alloc_sz = sizeof(struct cbcc_inj_ctx) + total_len;
	struct cbcc_inj_ctx *ctx = (struct cbcc_inj_ctx *)ExAllocatePoolWithTag(
		NonPagedPoolNx, alloc_sz, CBCC_POOL_TAG);
	if (!ctx)
		return NULL;
	ctx->mdl = NULL;
	ctx->total_len = total_len;
	ctx->family = family;
	ctx->is_receive = is_recv ? 1 : 0;
	ctx->pad = 0;
	ctx->compartment_id = comp_id;
	ctx->if_index = if_idx;
	ctx->sub_if_index = sub_if_idx;
	return ctx;
}

static VOID cbcc_batch_push(struct cbcc_inj_batch *b, struct cbcc_inj_ctx *ctx)
{
	if (!ctx)
		return;
	if (b->count < CBCC_MAX_BATCH) {
		b->items[b->count++] = ctx;
	} else {
		ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
		g_drop_errors++;
	}
}

static VOID NTAPI cbcc_inject_complete(VOID *context, NET_BUFFER_LIST *nbl, BOOLEAN dispatchLevel)
{
	UNREFERENCED_PARAMETER(dispatchLevel);
	struct cbcc_inj_ctx *ctx = (struct cbcc_inj_ctx *)context;
	if (nbl)
		FwpsFreeNetBufferList0(nbl);
	if (ctx) {
		if (ctx->mdl)
			IoFreeMdl(ctx->mdl);
		ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
	}
	InterlockedDecrement(&g_inflight_injections);
}

static VOID cbcc_flush_batch(struct cbcc_inj_batch *b)
{
	for (UINT32 i = 0; i < b->count; i++) {
		struct cbcc_inj_ctx *ctx = b->items[i];
		b->items[i] = NULL;
		if (!ctx)
			continue;
		if (g_unloading) {
			ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			continue;
		}
		HANDLE inj = (ctx->family == WIN_AF_INET) ? g_inj_v4 : g_inj_v6;
		if (!inj || !g_nbl_pool) {
			ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			continue;
		}
		UINT8 *pkt = (UINT8 *)(ctx + 1);
		PMDL mdl = IoAllocateMdl(pkt, ctx->total_len, FALSE, FALSE, NULL);
		if (!mdl) {
			ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			continue;
		}
		MmBuildMdlForNonPagedPool(mdl);
		ctx->mdl = mdl;

		NET_BUFFER_LIST *nbl = NULL;
		NTSTATUS st = FwpsAllocateNetBufferAndNetBufferList0(
			g_nbl_pool, 0, 0, mdl, 0, ctx->total_len, &nbl);
		if (!NT_SUCCESS(st) || !nbl) {
			IoFreeMdl(mdl);
			ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			continue;
		}

		InterlockedIncrement(&g_inflight_injections);
		if (ctx->is_receive) {
			st = FwpsInjectNetworkReceiveAsync0(
				inj, NULL, 0, ctx->compartment_id, ctx->if_index,
				ctx->sub_if_index, nbl, cbcc_inject_complete, ctx);
		} else {
			st = FwpsInjectNetworkSendAsync0(
				inj, NULL, 0, ctx->compartment_id, nbl,
				cbcc_inject_complete, ctx);
		}
		if (!NT_SUCCESS(st)) {
			FwpsFreeNetBufferList0(nbl);
			IoFreeMdl(mdl);
			ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			InterlockedDecrement(&g_inflight_injections);
			g_drop_errors++;
		}
	}
	b->count = 0;
}

/* ----------------------------------------------------- Tuple & Rule Match */

static UINT16 cbcc_norm_family(UINT16 fam)
{
	if (fam == CBCC_WIN_AF_INET)
		return WIN_AF_INET;
	if (fam == CBCC_WIN_AF_INET6 || fam == CBCC_WIN_AF_INET6_LN)
		return WIN_AF_INET6;
	return 0;
}

static BOOLEAN cbcc_addr_is_zero(const UINT8 addr[16], UINT16 family)
{
	UINT32 n = (family == WIN_AF_INET) ? 4U : 16U;
	for (UINT32 i = 0; i < n; i++) {
		if (addr[i] != 0)
			return FALSE;
	}
	return TRUE;
}

static BOOLEAN cbcc_addr_eq(const UINT8 a[16], const UINT8 b[16], UINT16 family)
{
	UINT32 n = (family == WIN_AF_INET) ? 4U : 16U;
	for (UINT32 i = 0; i < n; i++) {
		if (a[i] != b[i])
			return FALSE;
	}
	return TRUE;
}

static BOOLEAN cbcc_prefix_match(const UINT8 addr[16], const UINT8 net[16], UINT8 prefix,
				 UINT16 family)
{
	if (prefix == 0)
		return TRUE;
	UINT8 max_bits = (family == WIN_AF_INET) ? 32 : 128;
	if (prefix > max_bits)
		prefix = max_bits;
	UINT32 full_bytes = prefix / 8U;
	UINT32 rem_bits = prefix % 8U;
	for (UINT32 i = 0; i < full_bytes; i++) {
		if (addr[i] != net[i])
			return FALSE;
	}
	if (rem_bits > 0) {
		UINT8 mask = (UINT8)(0xFFU << (8U - rem_bits));
		if ((addr[full_bytes] & mask) != (net[full_bytes] & mask))
			return FALSE;
	}
	return TRUE;
}

static UINT32 cbcc_flow_hash(UINT16 family, const UINT8 laddr[16], UINT16 lport,
			     const UINT8 raddr[16], UINT16 rport)
{
	UINT32 h = (UINT32)family ^ ((UINT32)lport << 16) ^ (UINT32)rport;
	UINT32 n = (family == WIN_AF_INET) ? 4U : 16U;
	for (UINT32 i = 0; i < n; i++)
		h = (h * 16777619U) ^ laddr[i] ^ ((UINT32)raddr[i] << 8);
	return h & (CBCC_FLOW_BUCKETS - 1U);
}

static struct cbcc_flow *cbcc_flow_find_locked(UINT16 family, const UINT8 laddr[16], UINT16 lport,
					       const UINT8 raddr[16], UINT16 rport)
{
	UINT32 b = cbcc_flow_hash(family, laddr, lport, raddr, rport);
	for (struct cbcc_flow *f = g_buckets[b]; f; f = f->next) {
		if (f->family == family && f->local_port == lport && f->remote_port == rport &&
		    cbcc_addr_eq(f->local_addr, laddr, family) &&
		    cbcc_addr_eq(f->remote_addr, raddr, family))
			return f;
	}
	return NULL;
}

static VOID cbcc_flow_unlink_locked(struct cbcc_flow *target)
{
	UINT32 b = cbcc_flow_hash(target->family, target->local_addr, target->local_port,
				  target->remote_addr, target->remote_port);
	struct cbcc_flow **pp = &g_buckets[b];
	while (*pp) {
		if (*pp == target) {
			*pp = target->next;
			target->next = NULL;
			if (g_active_flows > 0)
				g_active_flows--;
			return;
		}
		pp = &(*pp)->next;
	}
}

struct cbcc_match_cfg {
	UINT32 algo;
	UINT64 max_pacing_rate;
	struct cbcc_opt_v2 opt;
	BOOLEAN has_opt;
	BOOLEAN has_opt_v2;
};

static BOOLEAN cbcc_match_policy_locked(UINT16 family, const UINT8 laddr[16], UINT16 lport,
					const UINT8 raddr[16], UINT16 rport,
					struct cbcc_match_cfg *out)
{
	/* 1. Per-socket tuple registrations have highest priority */
	for (UINT32 i = 0; i < CBCC_MAX_SOCK_REGS; i++) {
		struct cbcc_sock_reg_entry *s = &g_sock_regs[i];
		if (!s->active || s->family != family)
			continue;
		if (s->local_port && s->local_port != lport)
			continue;
		if (s->remote_port && s->remote_port != rport)
			continue;
		if (!cbcc_addr_is_zero(s->local_addr, family) &&
		    !cbcc_addr_eq(s->local_addr, laddr, family))
			continue;
		if (!cbcc_addr_is_zero(s->remote_addr, family) &&
		    !cbcc_addr_eq(s->remote_addr, raddr, family))
			continue;
		out->algo = s->algo;
		out->max_pacing_rate = s->max_pacing_rate;
		out->opt = s->opt;
		out->has_opt = TRUE;
		out->has_opt_v2 = (s->flags & CBCC_SOCK_F_HAS_OPT_V2) != 0;
		if (s->flags & CBCC_SOCK_F_ONESHOT)
			s->active = FALSE;
		return TRUE;
	}

	/* 2. Static rules */
	for (UINT32 i = 0; i < CBCC_MAX_RULES; i++) {
		struct cbcc_rule_entry *r = &g_rules[i];
		if (!r->active)
			continue;
		if (r->family && r->family != family)
			continue;
		if (r->remote_port && r->remote_port != rport)
			continue;
		if (r->local_port && r->local_port != lport)
			continue;
		if (r->remote_prefix && !cbcc_prefix_match(raddr, r->remote_addr, r->remote_prefix, family))
			continue;
		out->algo = r->algo;
		out->max_pacing_rate = r->max_pacing_rate;
		out->opt = r->opt;
		out->has_opt = (r->flags & CBCC_RULE_F_HAS_OPT) != 0 ||
			       (r->opt.base.brutal_rate != 0) || (r->opt.base.flags != 0);
		out->has_opt_v2 = (r->flags & CBCC_RULE_F_HAS_OPT_V2) != 0;
		return TRUE;
	}

	return FALSE;
}

/* ----------------------------------------------------- PEP TX & Credit ---- */

static UINT32 cbcc_flow_inflight(const struct cbcc_flow *f)
{
	const struct tcp_sock *tp = &f->sk_wrap.tp;
	INT32 v = (INT32)tp->packets_out - (INT32)(tp->sacked_out + tp->lost_out) +
		  (INT32)tp->retrans_out;
	return v > 0 ? (UINT32)v : 0U;
}

static UINT32 cbcc_flow_credit_avail(const struct cbcc_flow *f)
{
	UINT32 buf_used = f->buf_head_seq - f->buf_base_seq;
	UINT32 cwnd = f->sk_wrap.tp.snd_cwnd;
	if (cwnd < 10)
		cwnd = 10;
	UINT64 target64 = (UINT64)cwnd * (UINT64)f->mss * 2ULL;
	UINT32 target = (target64 > CBCC_FLOW_BUF_SIZE) ? CBCC_FLOW_BUF_SIZE : (UINT32)target64;
	if (target < 65536U)
		target = 65536U;
	UINT32 free_sp = (buf_used < CBCC_FLOW_BUF_SIZE) ? (CBCC_FLOW_BUF_SIZE - buf_used) : 0U;
	UINT32 avail = (buf_used < target) ? (target - buf_used) : 0U;
	return (avail < free_sp) ? avail : free_sp;
}

static VOID cbcc_queue_credit_ack_locked(struct cbcc_flow *f, UINT64 now_us, BOOLEAN force,
					 struct cbcc_inj_batch *batch)
{
	UINT32 desired_ack = f->wire_fin_acked ? (f->fin_seq + 1U) : f->buf_head_seq;
	UINT32 credit = cbcc_flow_credit_avail(f);
	UINT32 unacked = seq_gt(desired_ack, f->stack_acked_seq)
				 ? (desired_ack - f->stack_acked_seq)
				 : 0U;

	BOOLEAN should_send = force;
	if (f->wire_fin_acked && seq_lt(f->stack_acked_seq, f->fin_seq + 1U))
		should_send = TRUE;
	else if (unacked >= (UINT32)f->mss * 2U)
		should_send = TRUE;
	else if (unacked > 0 && (f->fin_pending || (f->buf_head_seq - f->buf_base_seq) <= (UINT32)f->mss * 4U))
		should_send = TRUE;
	else if (unacked > 0 && now_us > f->last_credit_us + 5000ULL)
		should_send = TRUE;
	else if (credit >= (UINT32)f->mss * 2U &&
		 (f->last_credit_win < (UINT32)f->mss * 2U ||
		  credit >= f->last_credit_win + (UINT32)f->mss * 8U))
		should_send = TRUE;

	if (!should_send)
		return;

	UINT32 scaled = credit >> f->peer_wscale;
	if (scaled > 65535U)
		scaled = 65535U;
	if (scaled == 0 && credit >= f->mss)
		scaled = 1U;
	UINT16 hdr_win = (UINT16)scaled;

	UINT16 ip_len = (f->family == WIN_AF_INET) ? 20U : 40U;
	UINT16 tcp_len = f->use_ts ? 32U : 20U;
	UINT32 tot = (UINT32)ip_len + tcp_len;
	struct cbcc_inj_ctx *ctx = cbcc_alloc_inj_ctx(
		tot, f->family, TRUE, f->compartment_id, f->if_index, f->sub_if_index);
	if (!ctx)
		return;

	UINT8 *pkt = (UINT8 *)(ctx + 1);
	UINT16 out_ip_len = 0;
	cbcc_build_headers(pkt, f->family, f->remote_addr, f->local_addr,
			   f->remote_port, f->local_port,
			   f->rcv_nxt, desired_ack, CBCC_TH_ACK, hdr_win,
			   ++f->ip_id, 0, 64,
			   f->use_ts ? TRUE : FALSE, f->peer_last_tsval, f->local_last_tsval,
			   0, &out_ip_len);
	cbcc_finalize_checksums(pkt, tot, f->family, out_ip_len);
	cbcc_batch_push(batch, ctx);

	f->stack_acked_seq = desired_ack;
	f->last_credit_win = credit;
	f->last_credit_us = now_us;
	g_credit_acks_injected++;
}

static VOID cbcc_queue_wire_seg_locked(struct cbcc_flow *f, UINT32 seq, UINT16 payload_len,
				       UINT8 extra_flags, UINT64 now_us,
				       struct cbcc_inj_batch *batch)
{
	UINT16 ip_len = (f->family == WIN_AF_INET) ? 20U : 40U;
	UINT16 tcp_len = f->use_ts ? 32U : 20U;
	UINT32 tot = (UINT32)ip_len + tcp_len + payload_len;

	struct cbcc_inj_ctx *ctx = cbcc_alloc_inj_ctx(
		tot, f->family, FALSE, f->compartment_id, f->if_index, f->sub_if_index);
	if (!ctx)
		return;

	UINT8 tcp_flags = (UINT8)(CBCC_TH_ACK | extra_flags);
	if (payload_len > 0 && seq + payload_len == f->buf_head_seq)
		tcp_flags |= CBCC_TH_PSH;
	if (f->pending_cwr && payload_len > 0) {
		tcp_flags |= CBCC_TH_CWR;
		f->pending_cwr = 0;
	}
	UINT8 tos_ecn = ((f->sk_wrap.tp.ecn_flags & 0x1U) && payload_len > 0) ? 0x02U : 0x00U;
	UINT32 tsval = (UINT32)(now_us / 1000ULL);
	if (f->local_last_tsval && seq_gt(f->local_last_tsval, tsval))
		tsval = f->local_last_tsval;

	UINT8 *pkt = (UINT8 *)(ctx + 1);
	UINT16 out_ip_len = 0;
	UINT16 hdr_len = cbcc_build_headers(
		pkt, f->family, f->local_addr, f->remote_addr,
		f->local_port, f->remote_port,
		seq, f->last_local_ack, tcp_flags, f->last_local_win,
		++f->ip_id, tos_ecn, f->ip_ttl ? f->ip_ttl : 64,
		f->use_ts ? TRUE : FALSE, tsval, f->peer_last_tsval,
		payload_len, &out_ip_len);
	if (payload_len > 0)
		cbcc_buf_read(f, seq, pkt + hdr_len, payload_len);
	cbcc_finalize_checksums(pkt, tot, f->family, out_ip_len);
	cbcc_batch_push(batch, ctx);

	f->wire_last_ack_sent = f->last_local_ack;
	g_tx_injected++;
}

static VOID cbcc_flow_pump_tx_locked(struct cbcc_flow *f, UINT64 now_us,
				     struct cbcc_inj_batch *batch)
{
	if (f->state != FLOW_ESTABLISHED && f->state != FLOW_FIN_WAIT)
		return;
	struct tcp_sock *tp = &f->sk_wrap.tp;
	struct sock *sk = (struct sock *)tp;

	tp->tcp_mstamp = now_us;
	tp->tcp_clock_cache = now_us * 1000ULL;

	/* Replenish pacing token bucket */
	UINT64 rate = sk->sk_pacing_rate;
	if (f->max_pacing_rate && (rate == 0 || rate > f->max_pacing_rate))
		rate = f->max_pacing_rate;
	if (rate == 0 || rate > 125000000000ULL)
		rate = 125000000000ULL;
	if (rate < 4096ULL)
		rate = 4096ULL;

	UINT64 dt_us = (now_us > f->last_pace_us) ? (now_us - f->last_pace_us) : 0ULL;
	if (dt_us > 50000ULL)
		dt_us = 50000ULL;
	f->last_pace_us = now_us;

	UINT64 scaled_tok = rate * dt_us + f->pace_rem;
	UINT64 add_bytes = scaled_tok / 1000000ULL;
	f->pace_rem = scaled_tok % 1000000ULL;
	f->pace_tokens += (INT64)add_bytes;

	/* Never clamp below tokens earned in the elapsed tick (handles 1-15.6ms VM ticks). */
	UINT64 burst_win_us = (dt_us > 5000ULL) ? dt_us : 5000ULL;
	if (burst_win_us > 25000ULL)
		burst_win_us = 25000ULL;
	UINT64 max_burst = (rate * burst_win_us) / 1000000ULL;
	UINT64 min_burst = (UINT64)f->mss * 2ULL;
	UINT64 hard_burst = (UINT64)f->mss * 256ULL;
	if (max_burst < min_burst)
		max_burst = min_burst;
	if (max_burst > hard_burst)
		max_burst = hard_burst;
	if (f->pace_tokens > (INT64)max_burst)
		f->pace_tokens = (INT64)max_burst;

	UINT32 cwnd = tp->snd_cwnd ? tp->snd_cwnd : 4U;
	if (cwnd < 2U)
		cwnd = 2U;
	UINT32 min_burst_segs = (rate >= 150000ULL && cwnd >= 2U) ? 2U : 1U;
	UINT32 sent_in_pass = 0;

	/* 1. Priority 1: Retransmit SEG_LOST segments (oldest first) */
	for (UINT32 idx = f->seg_head; idx != f->seg_tail && batch->count < CBCC_MAX_BATCH; idx++) {
		struct cbcc_seg *seg = &f->segs[idx & CBCC_SEG_MASK];
		if (seg->state != SEG_LOST)
			continue;
		UINT32 inflight = cbcc_flow_inflight(f);
		if (inflight >= cwnd)
			break;
		if (f->pace_tokens < 0)
			break;
		if (inflight == 0) {
			f->first_tx_us = now_us;
			tp->delivered_mstamp = now_us;
			cbcc_model_on_tx_start(&f->sk_wrap, f->algo);
		}
		UINT8 ef = (seg->flags & SEG_F_FIN) ? CBCC_TH_FIN : 0;
		cbcc_queue_wire_seg_locked(f, seg->seq, seg->len, ef, now_us, batch);
		seg->state = SEG_RETRANS;
		seg->flags |= SEG_F_RETRANSMITTED;
		seg->tx_count++;
		seg->tx_us = now_us;
		seg->first_tx_us = f->first_tx_us;
		seg->prior_delivered = tp->delivered;
		seg->prior_delivered_mstamp = tp->delivered_mstamp ? tp->delivered_mstamp : now_us;
		tp->retrans_out++;
		f->retrans_count++;
		g_tx_retransmits++;
		f->pace_tokens -= (INT64)(seg->len ? seg->len : 40U);
		f->last_activity_us = now_us;
		sent_in_pass++;
	}

	/* 2. Priority 2: Send fresh unsent bytes [wire_snd_nxt .. buf_head_seq) */
	while (seq_lt(f->wire_snd_nxt, f->buf_head_seq) && batch->count < CBCC_MAX_BATCH) {
		UINT32 seg_count = f->seg_tail - f->seg_head;
		if (seg_count >= CBCC_MAX_SEGS - 2U)
			break;
		UINT32 inflight = cbcc_flow_inflight(f);
		if (inflight >= cwnd)
			break;
		/* Always honor pacing tokens; once a burst starts at pace_tokens >= 0,
		 * allow min_burst_segs (2 MSS when rate >= 1.2 Mbps, matching Linux
		 * BBR min_tso_segs) so the receiver never stalls on 40 ms Delayed ACK. */
		if (f->pace_tokens < 0 && !(sent_in_pass > 0 && sent_in_pass < min_burst_segs))
			break;

		UINT32 avail = f->buf_head_seq - f->wire_snd_nxt;
		UINT32 send_len = (avail > f->mss) ? f->mss : avail;

		/* Enforce remote peer's advertised receive window */
		UINT32 wire_out = f->wire_snd_nxt - f->wire_snd_una;
		if (f->peer_rwnd == 0)
			break;
		if (wire_out >= f->peer_rwnd)
			break;
		if (send_len > f->peer_rwnd - wire_out)
			send_len = f->peer_rwnd - wire_out;
		if (send_len == 0)
			break;

		if (inflight == 0) {
			f->first_tx_us = now_us;
			tp->delivered_mstamp = now_us;
			cbcc_model_on_tx_start(&f->sk_wrap, f->algo);
		}

		UINT8 ef = 0;
		BOOLEAN attach_fin = (f->fin_pending && !f->wire_fin_sent &&
				      f->wire_snd_nxt + send_len == f->fin_seq);
		if (attach_fin)
			ef |= CBCC_TH_FIN;

		struct cbcc_seg *seg = &f->segs[f->seg_tail & CBCC_SEG_MASK];
		seg->seq = f->wire_snd_nxt;
		seg->len = (UINT16)send_len;
		seg->state = SEG_INFLIGHT;
		seg->flags = (tp->app_limited ? SEG_F_APP_LIMITED : 0U) |
			     (attach_fin ? SEG_F_FIN : 0U);
		seg->tx_count = 1;
		seg->tx_us = now_us;
		seg->first_tx_us = f->first_tx_us;
		seg->prior_delivered = tp->delivered;
		seg->prior_delivered_mstamp = tp->delivered_mstamp ? tp->delivered_mstamp : now_us;
		f->seg_tail++;
		tp->packets_out++;

		cbcc_queue_wire_seg_locked(f, f->wire_snd_nxt, (UINT16)send_len, ef, now_us, batch);
		f->wire_snd_nxt += send_len;
		if (attach_fin) {
			f->wire_fin_sent = 1;
			f->wire_fin_tx_us = now_us;
			f->wire_snd_nxt += 1U;
			f->state = FLOW_FIN_WAIT;
		}
		f->pace_tokens -= (INT64)send_len;
		f->last_activity_us = now_us;
		sent_in_pass++;
	}

	/* 3. Priority 3: Standalone FIN when all payload bytes have been sent */
	if (f->fin_pending && !f->wire_fin_sent && f->wire_snd_nxt == f->fin_seq &&
	    batch->count < CBCC_MAX_BATCH && (f->seg_tail - f->seg_head) < CBCC_MAX_SEGS - 1U) {
		struct cbcc_seg *seg = &f->segs[f->seg_tail & CBCC_SEG_MASK];
		seg->seq = f->fin_seq;
		seg->len = 0;
		seg->state = SEG_INFLIGHT;
		seg->flags = SEG_F_FIN;
		seg->tx_count = 1;
		seg->tx_us = now_us;
		seg->first_tx_us = f->first_tx_us ? f->first_tx_us : now_us;
		seg->prior_delivered = tp->delivered;
		seg->prior_delivered_mstamp = tp->delivered_mstamp ? tp->delivered_mstamp : now_us;
		f->seg_tail++;
		tp->packets_out++;

		cbcc_queue_wire_seg_locked(f, f->fin_seq, 0, CBCC_TH_FIN, now_us, batch);
		f->wire_fin_sent = 1;
		f->wire_fin_tx_us = now_us;
		f->wire_snd_nxt = f->fin_seq + 1U;
		f->state = FLOW_FIN_WAIT;
		f->last_activity_us = now_us;
	}

	/* Update app_limited / cwnd_limited and tcp_wstamp_ns for BBR */
	UINT32 cur_inflight = cbcc_flow_inflight(f);
	BOOLEAN has_more = seq_lt(f->wire_snd_nxt, f->buf_head_seq) || (tp->lost_out > tp->retrans_out);
	if (!has_more && cur_inflight < cwnd) {
		UINT32 lim = tp->delivered + cur_inflight;
		tp->app_limited = lim ? lim : 1U;
		tp->is_cwnd_limited = 0;
	} else {
		tp->is_cwnd_limited = (cur_inflight >= cwnd) ? 1U : 0U;
	}

	if (f->pace_tokens < 0) {
		UINT64 deficit = (UINT64)(-f->pace_tokens);
		UINT64 wait_ns = (deficit * 1000000000ULL) / rate;
		tp->tcp_wstamp_ns = now_us * 1000ULL + wait_ns;
	} else {
		tp->tcp_wstamp_ns = now_us * 1000ULL;
	}
}

/* RTO & Tail-Loss-Probe check called from the 1 ms pacing timer DPC */
static VOID cbcc_flow_check_timers_locked(struct cbcc_flow *f, UINT64 now_us,
					  struct cbcc_inj_batch *batch)
{
	struct tcp_sock *tp = &f->sk_wrap.tp;
	UINT32 srtt = tp->srtt_us ? (tp->srtt_us >> 3) : 50000U;
	UINT32 rto = srtt + (f->rttvar_us * 4U > 50000U ? f->rttvar_us * 4U : 50000U);
	if (rto < 200000U)
		rto = 200000U;
	UINT32 shift = f->rto_backoff > 4U ? 4U : f->rto_backoff;
	rto <<= shift;
	if (rto > 3000000U)
		rto = 3000000U;

	/* Flush delayed credit ACK if stack_acked_seq lags buf_head_seq, or if
	 * advertised window was previously small and has now reopened. */
	if (seq_gt(f->buf_head_seq, f->stack_acked_seq) && now_us > f->last_credit_us + 5000ULL) {
		cbcc_queue_credit_ack_locked(f, now_us, TRUE, batch);
	} else if (f->state == FLOW_ESTABLISHED && f->last_credit_win < (UINT32)f->mss * 4U &&
		   cbcc_flow_credit_avail(f) >= (UINT32)f->mss * 8U &&
		   now_us > f->last_credit_us + 50000ULL) {
		cbcc_queue_credit_ack_locked(f, now_us, TRUE, batch);
	}

	if (f->seg_head == f->seg_tail)
		return;

	struct cbcc_seg *head = &f->segs[f->seg_head & CBCC_SEG_MASK];

	/* 1. RTO expiration */
	if (now_us > head->tx_us + rto) {
		UINT32 newly_lost = 0;
		for (UINT32 idx = f->seg_head; idx != f->seg_tail; idx++) {
			struct cbcc_seg *s = &f->segs[idx & CBCC_SEG_MASK];
			if (s->state == SEG_SACKED || s->state == SEG_LOST)
				continue;
			if (now_us <= s->tx_us + rto)
				break;
			if (s->state == SEG_RETRANS) {
				tp->retrans_out--;
				s->state = SEG_LOST;
				tp->lost++;
				newly_lost++;
			} else if (s->state == SEG_INFLIGHT) {
				s->state = SEG_LOST;
				tp->lost_out++;
				tp->lost++;
				newly_lost++;
			}
		}
		if (newly_lost > 0) {
			f->rto_backoff++;
			tp->inet_conn.icsk_ca_state = TCP_CA_Loss;
			tp->tcp_mstamp = now_us;
			tp->tcp_clock_cache = now_us * 1000ULL;
			cbcc_model_on_loss_state(&f->sk_wrap, f->algo);
			if (f->pace_tokens < (INT64)f->mss)
				f->pace_tokens = (INT64)f->mss;
		}
		return;
	}

	/* 2. Tail Loss Probe (TLP): if flight is idle for > max(2*srtt, 15ms) with no fresh data */
	UINT32 tlp_us = srtt * 2U;
	if (tlp_us < 15000U)
		tlp_us = 15000U;
	UINT64 last_event = (f->last_ack_us > head->tx_us) ? f->last_ack_us : head->tx_us;
	if (f->seg_head != f->seg_tail && !seq_lt(f->wire_snd_nxt, f->buf_head_seq) &&
	    tp->lost_out == tp->retrans_out && now_us > last_event + tlp_us &&
	    batch->count < CBCC_MAX_BATCH) {
		/* Retransmit oldest unacked segment as TLP probe without prematurely cutting BBR */
		if (head->state == SEG_INFLIGHT || head->state == SEG_RETRANS) {
			UINT8 ef = (head->flags & SEG_F_FIN) ? CBCC_TH_FIN : 0;
			cbcc_queue_wire_seg_locked(f, head->seq, head->len, ef, now_us, batch);
			head->flags |= SEG_F_RETRANSMITTED;
			head->tx_us = now_us;
			head->tx_count++;
			f->retrans_count++;
			g_tx_retransmits++;
		}
	}
}

/* ----------------------------------------------------- WFP Callouts ---- */

static VOID cbcc_handle_outbound_nb(const FWPS_INCOMING_VALUES0 *inFixedValues,
				    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
				    PNET_BUFFER nb, UINT16 family,
				    BOOLEAN *absorb_out, struct cbcc_inj_batch *batch)
{
	struct cbcc_parsed_pkt pkt;
	if (!cbcc_parse_ip_tcp(nb, family, &pkt)) {
		g_passthrough_packets++;
		return;
	}

	COMPARTMENT_ID comp_id = UNSPECIFIED_COMPARTMENT_ID;
	if (inMetaValues &&
	    (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_COMPARTMENT_ID))
		comp_id = (COMPARTMENT_ID)inMetaValues->compartmentId;

	IF_INDEX if_idx = 0, sub_if_idx = 0;
	if (inFixedValues && inFixedValues->valueCount > FWPS_FIELD_OUTBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX) {
		if_idx = inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V4_INTERFACE_INDEX].value.uint32;
		sub_if_idx = inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX].value.uint32;
	}

	UINT64 now_us = cbcc_now_us();
	KIRQL irql;
	KeAcquireSpinLock(&g_lock, &irql);

	struct cbcc_flow *f = cbcc_flow_find_locked(
		family, pkt.src_addr, pkt.src_port, pkt.dst_addr, pkt.dst_port);

	/* New outbound SYN: check socket regs and rules */
	if (!f && (pkt.tcp_flags & CBCC_TH_SYN) && !(pkt.tcp_flags & CBCC_TH_ACK)) {
		if (g_unloading || g_releasing || g_active_flows >= CBCC_MAX_FLOWS) {
			g_passthrough_packets++;
			KeReleaseSpinLock(&g_lock, irql);
			return;
		}
		struct cbcc_match_cfg cfg;
		RtlZeroMemory(&cfg, sizeof(cfg));
		if (!cbcc_match_policy_locked(family, pkt.src_addr, pkt.src_port,
					      pkt.dst_addr, pkt.dst_port, &cfg)) {
			g_passthrough_packets++;
			KeReleaseSpinLock(&g_lock, irql);
			return;
		}
		f = (struct cbcc_flow *)ExAllocatePoolWithTag(
			NonPagedPoolNx, sizeof(*f), CBCC_POOL_TAG);
		if (!f) {
			g_drop_errors++;
			KeReleaseSpinLock(&g_lock, irql);
			return;
		}
		RtlZeroMemory(f, sizeof(*f));
		f->segs = (struct cbcc_seg *)ExAllocatePoolWithTag(
			NonPagedPoolNx, CBCC_MAX_SEGS * sizeof(struct cbcc_seg), CBCC_POOL_TAG);
		if (!f->segs) {
			ExFreePoolWithTag(f, CBCC_POOL_TAG);
			g_drop_errors++;
			KeReleaseSpinLock(&g_lock, irql);
			return;
		}
		f->family = family;
		f->local_port = pkt.src_port;
		f->remote_port = pkt.dst_port;
		RtlCopyMemory(f->local_addr, pkt.src_addr, 16);
		RtlCopyMemory(f->remote_addr, pkt.dst_addr, 16);
		f->algo = (UINT8)cfg.algo;
		f->state = FLOW_SYN_SENT;
		f->max_pacing_rate = cfg.max_pacing_rate;
		f->compartment_id = comp_id;
		f->if_index = if_idx;
		f->sub_if_index = sub_if_idx;
		f->ip_ttl = pkt.ip_ttl ? pkt.ip_ttl : 64;
		f->ip_id = (UINT16)(now_us & 0xFFFFU);

		UINT16 max_mss = (family == WIN_AF_INET) ? 1460U : 1440U;
		UINT16 syn_mss = pkt.mss ? pkt.mss : max_mss;
		if (syn_mss < 536U)
			syn_mss = 536U;
		if (syn_mss > max_mss)
			syn_mss = max_mss;
		f->mss = syn_mss;
		f->local_wscale = (pkt.wscale == 0xFF) ? 0 : pkt.wscale;
		f->local_sack_ok = pkt.sack_perm;
		f->local_ecn = ((pkt.tcp_flags & (CBCC_TH_ECE | CBCC_TH_CWR)) ==
				(CBCC_TH_ECE | CBCC_TH_CWR)) ? 1 : 0;
		f->use_ts = pkt.has_ts;
		f->local_last_tsval = pkt.tsval;

		f->iss = pkt.seq;
		f->buf_base_seq = pkt.seq + 1U;
		f->buf_head_seq = pkt.seq + 1U;
		f->wire_snd_una = pkt.seq + 1U;
		f->wire_snd_nxt = pkt.seq + 1U;
		f->stack_acked_seq = pkt.seq + 1U;
		f->last_local_win = pkt.window;
		f->peer_rwnd = 65535U;
		f->syn_sent_us = now_us;
		f->last_activity_us = now_us;
		f->last_pace_us = now_us;
		f->last_credit_us = now_us;

		if (cfg.has_opt || cfg.has_opt_v2)
			cbcc_model_apply_opt(&f->sk_wrap, &cfg.opt, cfg.has_opt_v2 ? 1 : 0);

		UINT32 b = cbcc_flow_hash(family, f->local_addr, f->local_port,
					  f->remote_addr, f->remote_port);
		f->next = g_buckets[b];
		g_buckets[b] = f;
		g_active_flows++;
		g_total_flows++;
		g_tx_intercepted++;
		KeReleaseSpinLock(&g_lock, irql);
		/* Pass SYN through untouched */
		return;
	}

	if (!f) {
		g_passthrough_packets++;
		KeReleaseSpinLock(&g_lock, irql);
		return;
	}

	g_tx_intercepted++;
	f->last_activity_us = now_us;
	if (if_idx) {
		f->if_index = if_idx;
		f->sub_if_index = sub_if_idx;
	}
	if (comp_id != UNSPECIFIED_COMPARTMENT_ID)
		f->compartment_id = comp_id;

	/* Outbound RST: tear down flow and pass through */
	if (pkt.tcp_flags & CBCC_TH_RST) {
		cbcc_model_release(&f->sk_wrap, f->algo);
		cbcc_flow_unlink_locked(f);
		KeReleaseSpinLock(&g_lock, irql);
		cbcc_flow_free(f);
		return;
	}

	/* SYN retransmit while SYN_SENT */
	if (f->state == FLOW_SYN_SENT) {
		f->syn_sent_us = now_us;
		KeReleaseSpinLock(&g_lock, irql);
		return;
	}

	f->last_local_ack = pkt.ack;
	f->last_local_win = pkt.window;
	if (pkt.has_ts)
		f->local_last_tsval = pkt.tsval;

	/* Pure ACK (no payload, no FIN) */
	if (pkt.payload_len == 0 && !(pkt.tcp_flags & CBCC_TH_FIN)) {
		/* Pass straight through if seq matches wire_snd_nxt */
		if (pkt.seq == f->wire_snd_nxt) {
			f->wire_last_ack_sent = pkt.ack;
			KeReleaseSpinLock(&g_lock, irql);
			return;
		}
		/* Otherwise tcpip.sys sent an ACK at credit-advanced seq; absorb and emit
		 * a wire ACK at wire_snd_nxt if the receive ACK number actually advanced. */
		*absorb_out = TRUE;
		if (seq_gt(pkt.ack, f->wire_last_ack_sent))
			cbcc_queue_wire_seg_locked(f, f->wire_snd_nxt, 0, 0, now_us, batch);
		KeReleaseSpinLock(&g_lock, irql);
		return;
	}

	/* Outbound payload or FIN: absorb from tcpip.sys and buffer in PEP */
	*absorb_out = TRUE;

	UINT32 seg_seq = pkt.seq;
	UINT32 seg_end = seg_seq + pkt.payload_len;

	if (pkt.payload_len > 0 && seq_le(seg_seq, f->buf_head_seq) && seq_gt(seg_end, f->buf_head_seq)) {
		UINT32 skip = f->buf_head_seq - seg_seq;
		UINT32 new_bytes = seg_end - f->buf_head_seq;
		UINT32 buf_used = f->buf_head_seq - f->buf_base_seq;
		UINT32 free_sp = (buf_used < CBCC_FLOW_BUF_SIZE) ? (CBCC_FLOW_BUF_SIZE - buf_used) : 0U;
		if (new_bytes > free_sp)
			new_bytes = free_sp;
		if (new_bytes > 0) {
			ULONG pay_off = (ULONG)pkt.ip_hdr_len + (ULONG)pkt.tcp_hdr_len + skip;
			if (cbcc_buf_write_from_nb(f, f->buf_head_seq, nb, pay_off, new_bytes)) {
				f->buf_head_seq += new_bytes;
				g_bytes_buffered += new_bytes;
			} else {
				g_drop_errors++;
			}
		}
	}

	/* Record FIN only once all preceding payload has been buffered */
	if ((pkt.tcp_flags & CBCC_TH_FIN) && seg_end == f->buf_head_seq && !f->fin_pending) {
		f->fin_pending = 1;
		f->fin_seq = f->buf_head_seq;
	}

	/* Send credit ACK to tcpip.sys (never early-ACKing FIN!).
	 * Force immediate ACK if tcpip.sys sent an out-of-order gap so it retransmits fast. */
	BOOLEAN ooo_gap = (pkt.payload_len > 0 && seq_gt(seg_seq, f->buf_head_seq));
	cbcc_queue_credit_ack_locked(f, now_us, ooo_gap, batch);

	/* Immediately pump paced wire segments */
	cbcc_flow_pump_tx_locked(f, now_us, batch);

	KeReleaseSpinLock(&g_lock, irql);
}

static VOID cbcc_handle_inbound_nb(const FWPS_INCOMING_VALUES0 *inFixedValues,
				   const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
				   PNET_BUFFER nb, UINT16 family,
				   BOOLEAN *absorb_out, struct cbcc_inj_batch *batch)
{
	struct cbcc_parsed_pkt pkt;
	if (!cbcc_parse_ip_tcp(nb, family, &pkt)) {
		g_passthrough_packets++;
		return;
	}

	COMPARTMENT_ID comp_id = UNSPECIFIED_COMPARTMENT_ID;
	if (inMetaValues &&
	    (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_COMPARTMENT_ID))
		comp_id = (COMPARTMENT_ID)inMetaValues->compartmentId;

	IF_INDEX if_idx = 0, sub_if_idx = 0;
	if (inFixedValues && inFixedValues->valueCount > FWPS_FIELD_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX) {
		if_idx = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_IPPACKET_V4_INTERFACE_INDEX].value.uint32;
		sub_if_idx = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX].value.uint32;
	}

	UINT64 now_us = cbcc_now_us();
	KIRQL irql;
	KeAcquireSpinLock(&g_lock, &irql);

	/* On inbound, dst is local and src is remote */
	struct cbcc_flow *f = cbcc_flow_find_locked(
		family, pkt.dst_addr, pkt.dst_port, pkt.src_addr, pkt.src_port);
	if (!f) {
		g_passthrough_packets++;
		KeReleaseSpinLock(&g_lock, irql);
		return;
	}

	g_rx_intercepted++;
	f->last_activity_us = now_us;
	if (if_idx) {
		f->if_index = if_idx;
		f->sub_if_index = sub_if_idx;
	}
	if (comp_id != UNSPECIFIED_COMPARTMENT_ID)
		f->compartment_id = comp_id;

	/* Inbound RST */
	if (pkt.tcp_flags & CBCC_TH_RST) {
		cbcc_model_release(&f->sk_wrap, f->algo);
		cbcc_flow_unlink_locked(f);
		KeReleaseSpinLock(&g_lock, irql);
		cbcc_flow_free(f);
		return;
	}

	/* Handshake completion on SYN-ACK */
	if (f->state == FLOW_SYN_SENT &&
	    (pkt.tcp_flags & (CBCC_TH_SYN | CBCC_TH_ACK)) == (CBCC_TH_SYN | CBCC_TH_ACK)) {
		UINT16 max_mss = (family == WIN_AF_INET) ? 1460U : 1440U;
		if (pkt.mss >= 536U && pkt.mss < f->mss)
			f->mss = pkt.mss;
		if (f->mss > max_mss)
			f->mss = max_mss;
		f->use_ts = (f->use_ts && pkt.has_ts) ? 1 : 0;
		if (f->use_ts && f->mss > (UINT16)(max_mss - 12U))
			f->mss = (UINT16)(max_mss - 12U);
		if (pkt.has_ts)
			f->peer_last_tsval = pkt.tsval;
		f->peer_wscale = (pkt.wscale == 0xFF) ? 0 : pkt.wscale;
		f->peer_sack_ok = pkt.sack_perm;
		f->irs = pkt.seq;
		f->rcv_nxt = pkt.seq + 1U;
		f->last_local_ack = f->rcv_nxt;
		f->wire_last_ack_sent = f->rcv_nxt;
		f->peer_rwnd = pkt.window ? (UINT32)pkt.window : 65535U;

		UINT64 rtt64 = (now_us > f->syn_sent_us) ? (now_us - f->syn_sent_us) : 1000ULL;
		if (rtt64 < 1000ULL)
			rtt64 = 1000ULL;
		if (rtt64 > 5000000ULL)
			rtt64 = 5000000ULL;
		UINT32 init_rtt = (UINT32)rtt64;
		f->rttvar_us = init_rtt / 2U;

		/* Initialize unmodified cc.bpf.c model */
		struct tcp_sock *tp = &f->sk_wrap.tp;
		struct sock *sk = (struct sock *)tp;
		sk->__sk_common.skc_family = (family == WIN_AF_INET) ? CBCC_AF_INET : CBCC_AF_INET6;
		if (family == WIN_AF_INET) {
			RtlCopyMemory(&sk->__sk_common.skc_daddr, f->remote_addr, 4);
		} else {
			RtlCopyMemory(sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8, f->remote_addr, 16);
		}
		sk->sk_max_pacing_rate = f->max_pacing_rate ? f->max_pacing_rate : ~0ULL;
		sk->sk_pacing_shift = 10;
		tp->mss_cache = f->mss;
		tp->snd_cwnd = 10;
		tp->snd_cwnd_clamp = 65535;
		tp->srtt_us = init_rtt << 3;
		tp->rtt_min.s[0].v = init_rtt;
		tp->tcp_mstamp = now_us;
		tp->tcp_clock_cache = now_us * 1000ULL;
		tp->tcp_wstamp_ns = now_us * 1000ULL;
		tp->delivered_mstamp = now_us;
		tp->is_cwnd_limited = 1;
		if (f->local_ecn && (pkt.tcp_flags & CBCC_TH_ECE) && !(pkt.tcp_flags & CBCC_TH_CWR))
			tp->ecn_flags = 0x1U; /* TCP_ECN_OK */

		cbcc_model_init(&f->sk_wrap, f->algo);

		f->state = FLOW_ESTABLISHED;
		f->last_pace_us = now_us;
		f->last_ack_us = now_us;
		f->rx_win_start_us = now_us;
		KeReleaseSpinLock(&g_lock, irql);
		/* Pass SYN-ACK through untouched */
		return;
	}

	if (f->state == FLOW_SYN_SENT) {
		KeReleaseSpinLock(&g_lock, irql);
		return;
	}

	/* Track receive-side sequence and rate for learn_rx */
	if (pkt.has_ts)
		f->peer_last_tsval = pkt.tsval;
	if (pkt.payload_len > 0 || (pkt.tcp_flags & CBCC_TH_FIN)) {
		UINT32 end_seq = pkt.seq + pkt.payload_len + ((pkt.tcp_flags & CBCC_TH_FIN) ? 1U : 0U);
		if (pkt.seq == f->rcv_nxt || (seq_le(pkt.seq, f->rcv_nxt) && seq_gt(end_seq, f->rcv_nxt))) {
			UINT32 new_rx = end_seq - f->rcv_nxt;
			f->rcv_nxt = end_seq;
			f->rx_win_bytes += new_rx;
			if (now_us > f->rx_win_start_us + 20000ULL && f->rx_win_bytes >= 65536U) {
				struct tcp_sock *tp = &f->sk_wrap.tp;
				UINT32 dt = (UINT32)(now_us - f->rx_win_start_us);
				tp->rcvq_space.space = f->rx_win_bytes;
				tp->rcv_rtt_est.rtt_us = dt << 3;
				f->rx_win_start_us = now_us;
				f->rx_win_bytes = 0;
			}
		}
		if (pkt.tcp_flags & CBCC_TH_FIN)
			f->peer_fin_seen = 1;
	}

	BOOLEAN fin_just_acked = FALSE;

	/* Process ACK / SACK / ECE against our scoreboard and feed cc.bpf.c */
	if (pkt.tcp_flags & CBCC_TH_ACK) {
		struct tcp_sock *tp = &f->sk_wrap.tp;
		f->peer_rwnd = ((UINT32)pkt.window) << f->peer_wscale;
		f->last_ack_us = now_us;

		UINT32 prior_inflight = cbcc_flow_inflight(f);
		UINT32 newly_acked = 0;
		UINT32 newly_sacked = 0;
		UINT32 newly_lost = 0;
		INT32 rtt_us = -1;
		struct cbcc_seg best_deliv;
		RtlZeroMemory(&best_deliv, sizeof(best_deliv));
		BOOLEAN have_deliv = FALSE;
		UINT64 rack_xmit_us = 0;
		UINT32 max_sacked_seq = pkt.ack;

		/* Cumulative ACK */
		if (seq_gt(pkt.ack, f->wire_snd_una) && seq_le(pkt.ack, f->wire_snd_nxt)) {
			f->dup_acks = 0;
			f->rto_backoff = 0;
			UINT32 bytes_acked = pkt.ack - f->wire_snd_una;
			f->wire_snd_una = pkt.ack;
			UINT32 new_base = seq_le(pkt.ack, f->buf_head_seq) ? pkt.ack : f->buf_head_seq;
			if (seq_gt(new_base, f->buf_base_seq)) {
				g_bytes_acked += (new_base - f->buf_base_seq);
				f->buf_base_seq = new_base;
			}
			(void)bytes_acked;

			while (f->seg_head != f->seg_tail) {
				struct cbcc_seg *s = &f->segs[f->seg_head & CBCC_SEG_MASK];
				UINT32 s_end = s->seq + s->len + ((s->flags & SEG_F_FIN) ? 1U : 0U);
				if (seq_gt(s_end, pkt.ack))
					break;
				if (s->state == SEG_SACKED) {
					tp->sacked_out--;
				} else {
					newly_acked++;
					if (s->state == SEG_RETRANS) {
						tp->retrans_out--;
						tp->lost_out--;
					} else if (s->state == SEG_LOST) {
						tp->lost_out--;
					}
					if (!(s->flags & SEG_F_RETRANSMITTED)) {
						UINT64 dr = (now_us > s->tx_us) ? (now_us - s->tx_us) : 1ULL;
						if (dr < 5000000ULL && (rtt_us < 0 || (INT32)dr < rtt_us))
							rtt_us = (INT32)dr;
					}
					if (!have_deliv || seq_ge(s->prior_delivered, best_deliv.prior_delivered)) {
						best_deliv = *s;
						have_deliv = TRUE;
					}
					if (s->tx_us > rack_xmit_us)
						rack_xmit_us = s->tx_us;
				}
				if (s->flags & SEG_F_FIN) {
					if (!f->wire_fin_acked)
						fin_just_acked = TRUE;
					f->wire_fin_acked = 1;
				}
				tp->packets_out--;
				f->seg_head++;
			}
		}

		/* SACK blocks */
		for (UINT8 si = 0; si < pkt.num_sacks; si++) {
			UINT32 left = pkt.sacks[si].left;
			UINT32 right = pkt.sacks[si].right;
			if (seq_le(right, left) || seq_le(right, f->wire_snd_una) || seq_gt(right, f->wire_snd_nxt))
				continue;
			if (seq_gt(right, max_sacked_seq))
				max_sacked_seq = right;
			for (UINT32 idx = f->seg_head; idx != f->seg_tail; idx++) {
				struct cbcc_seg *s = &f->segs[idx & CBCC_SEG_MASK];
				UINT32 s_end = s->seq + s->len;
				if (seq_ge(s->seq, right))
					break;
				if (seq_ge(s->seq, left) && seq_le(s_end, right)) {
					if (s->state != SEG_SACKED) {
						if (s->state == SEG_RETRANS) {
							tp->retrans_out--;
							tp->lost_out--;
						} else if (s->state == SEG_LOST) {
							tp->lost_out--;
						}
						s->state = SEG_SACKED;
						tp->sacked_out++;
						newly_sacked++;
						if (!(s->flags & SEG_F_RETRANSMITTED)) {
							UINT64 dr = (now_us > s->tx_us) ? (now_us - s->tx_us) : 1ULL;
							if (dr < 5000000ULL && (rtt_us < 0 || (INT32)dr < rtt_us))
								rtt_us = (INT32)dr;
						}
						if (!have_deliv || seq_ge(s->prior_delivered, best_deliv.prior_delivered)) {
							best_deliv = *s;
							have_deliv = TRUE;
						}
						if (s->tx_us > rack_xmit_us)
							rack_xmit_us = s->tx_us;
					}
				}
			}
		}

		/* RACK + 3-SACK loss detection */
		if (seq_gt(max_sacked_seq, f->wire_snd_una) && f->seg_head != f->seg_tail) {
			UINT32 min_rtt = tp->rtt_min.s[0].v;
			UINT32 reo_wnd = (min_rtt != ~0U && min_rtt / 4U < 2000U) ? (min_rtt / 4U) : 2000U;
			UINT32 srtt = tp->srtt_us ? (tp->srtt_us >> 3) : 20000U;
			UINT32 sacks_after = 0;

			/* Count SACKed segments from tail backwards for fast 3-SACK detection */
			for (UINT32 idx = f->seg_tail; idx != f->seg_head; ) {
				idx--;
				struct cbcc_seg *s = &f->segs[idx & CBCC_SEG_MASK];
				if (s->state == SEG_SACKED) {
					sacks_after++;
					continue;
				}
				if (seq_ge(s->seq, max_sacked_seq))
					continue;
				BOOLEAN rack_lost = (rack_xmit_us > s->tx_us + reo_wnd);
				if (s->state == SEG_INFLIGHT && (sacks_after >= 3U || rack_lost)) {
					s->state = SEG_LOST;
					tp->lost_out++;
					tp->lost++;
					newly_lost++;
				} else if (s->state == SEG_RETRANS &&
					   now_us > s->tx_us + (srtt > 10000U ? srtt : 10000U)) {
					s->state = SEG_LOST;
					tp->retrans_out--;
					tp->lost++;
					newly_lost++;
				}
			}
		} else if (pkt.ack == f->wire_snd_una && pkt.payload_len == 0 &&
			   newly_sacked == 0 && f->seg_head != f->seg_tail) {
			f->dup_acks++;
			if (f->dup_acks == 3U) {
				struct cbcc_seg *head = &f->segs[f->seg_head & CBCC_SEG_MASK];
				if (head->state == SEG_INFLIGHT) {
					head->state = SEG_LOST;
					tp->lost_out++;
					tp->lost++;
					newly_lost++;
				}
			}
		}

		UINT32 acked_sacked = newly_acked + newly_sacked;
		if (acked_sacked > 0 || newly_lost > 0 || (pkt.tcp_flags & CBCC_TH_ECE)) {
			tp->delivered += acked_sacked;
			if (tp->app_limited && seq_gt(tp->delivered, tp->app_limited))
				tp->app_limited = 0;

			if ((pkt.tcp_flags & CBCC_TH_ECE) && (tp->ecn_flags & 0x1U)) {
				tp->delivered_ce += acked_sacked ? acked_sacked : 1U;
				f->pending_cwr = 1;
				g_ecn_ce_events++;
			}

			if (rtt_us > 0) {
				UINT32 r = (UINT32)rtt_us;
				if (tp->srtt_us) {
					UINT32 sr = tp->srtt_us >> 3;
					UINT32 diff = (r > sr) ? (r - sr) : (sr - r);
					f->rttvar_us = f->rttvar_us - (f->rttvar_us >> 2) + (diff >> 2);
					tp->srtt_us = tp->srtt_us - sr + r;
				} else {
					tp->srtt_us = r << 3;
					f->rttvar_us = r / 2U;
				}
				if (r < tp->rtt_min.s[0].v)
					tp->rtt_min.s[0].v = r;
			}

			if (newly_lost > 0 || tp->lost_out > 0) {
				if (tp->inet_conn.icsk_ca_state < TCP_CA_Recovery) {
					f->recovery_end_seq = f->wire_snd_nxt;
					tp->inet_conn.icsk_ca_state = TCP_CA_Recovery;
				}
			} else if (tp->inet_conn.icsk_ca_state >= TCP_CA_Recovery &&
				   seq_ge(f->wire_snd_una, f->recovery_end_seq)) {
				tp->inet_conn.icsk_ca_state = TCP_CA_Open;
			}

			struct rate_sample rs;
			RtlZeroMemory(&rs, sizeof(rs));
			rs.delivered = -1;
			rs.interval_us = -1;
			rs.rtt_us = rtt_us;
			rs.acked_sacked = acked_sacked;
			rs.losses = (INT32)newly_lost;
			rs.prior_in_flight = prior_inflight;

			if (have_deliv && acked_sacked > 0) {
				tp->delivered_mstamp = now_us;
				f->first_tx_us = best_deliv.tx_us;
				UINT64 snd_us = (best_deliv.tx_us > best_deliv.first_tx_us)
							? (best_deliv.tx_us - best_deliv.first_tx_us)
							: 0ULL;
				UINT64 ack_us = (now_us > best_deliv.prior_delivered_mstamp)
							? (now_us - best_deliv.prior_delivered_mstamp)
							: 0ULL;
				UINT64 iv = (snd_us > ack_us) ? snd_us : ack_us;
				if (iv == 0)
					iv = (rtt_us > 0) ? (UINT64)rtt_us : 1ULL;
				rs.prior_delivered = best_deliv.prior_delivered;
				rs.delivered = (INT32)(tp->delivered - best_deliv.prior_delivered);
				rs.interval_us = (iv > 0x7FFFFFFFULL) ? 0x7FFFFFFF : (INT32)iv;
				rs.is_app_limited = (best_deliv.flags & SEG_F_APP_LIMITED) != 0;
				rs.is_ack_delayed = (newly_acked == 1U && newly_sacked == 0U &&
						     rtt_us > 35000 && tp->rtt_min.s[0].v < 15000U)
							    ? TRUE
							    : FALSE;
			}

			tp->tcp_mstamp = now_us;
			tp->tcp_clock_cache = now_us * 1000ULL;
			cbcc_model_on_ack(&f->sk_wrap, f->algo, &rs);
		}
	}

	/* Decide what to deliver to tcpip.sys */
	if (pkt.payload_len == 0 && !(pkt.tcp_flags & (CBCC_TH_FIN | CBCC_TH_SYN | CBCC_TH_RST))) {
		/* Pure wire ACK: absorb to shield tcpip.sys from wire loss/SACK,
		 * and send a clean cumulative credit ACK if credit/FIN-ACK changed. */
		*absorb_out = TRUE;
		g_rx_acks_absorbed++;
		cbcc_queue_credit_ack_locked(f, now_us, fin_just_acked, batch);
	} else {
		/* Inbound payload or FIN: clamp ack_seq >= stack_acked_seq and strip SACK
		 * if PEP has credit-ACKed ahead of the wire. */
		UINT32 clamped_ack = seq_gt(f->stack_acked_seq, pkt.ack) ? f->stack_acked_seq : pkt.ack;
		if (f->wire_fin_acked && seq_gt(f->fin_seq + 1U, clamped_ack))
			clamped_ack = f->fin_seq + 1U;
		BOOLEAN need_rewrite = (clamped_ack != pkt.ack) || (pkt.num_sacks > 0) ||
				       (f->buf_head_seq != f->buf_base_seq);
		if (need_rewrite) {
			struct cbcc_inj_ctx *ctx = cbcc_alloc_inj_ctx(
				pkt.total_len, family, TRUE, f->compartment_id,
				f->if_index, f->sub_if_index);
			if (ctx) {
				UINT8 *copy = (UINT8 *)(ctx + 1);
				if (cbcc_nb_copy_out(nb, 0, copy, pkt.total_len)) {
					UINT8 *tcp = copy + pkt.ip_hdr_len;
					cbcc_wr32_be(tcp + 8, clamped_ack);
					if (pkt.num_sacks > 0)
						cbcc_strip_sack_opts_inplace(tcp, pkt.tcp_hdr_len);
					UINT32 credit = cbcc_flow_credit_avail(f);
					UINT32 scaled = credit >> f->peer_wscale;
					if (scaled > 65535U)
						scaled = 65535U;
					if (scaled == 0 && credit >= f->mss)
						scaled = 1U;
					cbcc_wr16_be(tcp + 14, (UINT16)scaled);
					cbcc_finalize_checksums(copy, pkt.total_len, family, pkt.ip_hdr_len);
					cbcc_batch_push(batch, ctx);
					*absorb_out = TRUE;
					f->stack_acked_seq = clamped_ack;
					f->last_credit_win = credit;
					f->last_credit_us = now_us;
				} else {
					ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
				}
			}
		}
	}

	/* Immediately pump wire TX (retransmits & fresh paced segments) */
	cbcc_flow_pump_tx_locked(f, now_us, batch);

	if (f->wire_fin_acked && f->peer_fin_seen && f->state != FLOW_CLOSING) {
		f->state = FLOW_CLOSING;
		f->closed_us = now_us;
		cbcc_model_release(&f->sk_wrap, f->algo);
	}

	KeReleaseSpinLock(&g_lock, irql);
}

static VOID cbcc_classify_outbound(const FWPS_INCOMING_VALUES0 *inFixedValues,
				   const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
				   VOID *layerData, const FWPS_FILTER0 *filter,
				   UINT64 flowContext, FWPS_CLASSIFY_OUT0 *classifyOut,
				   UINT16 family)
{
	UNREFERENCED_PARAMETER(filter);
	UNREFERENCED_PARAMETER(flowContext);

	if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE))
		return;
	classifyOut->actionType = FWP_ACTION_PERMIT;

	if (g_unloading || !layerData)
		return;

	if (inFixedValues && inFixedValues->valueCount > FWPS_FIELD_OUTBOUND_IPPACKET_V4_FLAGS) {
		UINT32 fl = inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V4_FLAGS].value.uint32;
		if (fl & (FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_FRAGMENT |
			  FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP | FWP_CONDITION_FLAG_IS_IPSEC_SECURED))
			return;
	}

	NET_BUFFER_LIST *nbl = (NET_BUFFER_LIST *)layerData;
	HANDLE inj = (family == WIN_AF_INET) ? g_inj_v4 : g_inj_v6;
	if (inj) {
		FWPS_PACKET_INJECTION_STATE st = FwpsQueryPacketInjectionState0(inj, nbl, NULL);
		if (st == FWPS_PACKET_INJECTED_BY_SELF || st == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF)
			return;
	}

	PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
	if (!nb)
		return;

	struct cbcc_inj_batch batch;
	batch.count = 0;

	/* Fast path: single NB per NBL (standard when RSC/offload callout flags are off) */
	if (!NET_BUFFER_NEXT_NB(nb)) {
		BOOLEAN absorb = FALSE;
		cbcc_handle_outbound_nb(inFixedValues, inMetaValues, nb, family, &absorb, &batch);
		if (absorb) {
			classifyOut->actionType = FWP_ACTION_BLOCK;
			classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
			classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
		}
		if (batch.count > 0)
			cbcc_flush_batch(&batch);
		return;
	}

	/* Multi-NB path: process EVERY NB in the NBL (tcpip.sys batches >16 NBs per NBL!). */
	BOOLEAN any_absorbed = FALSE;
	UINT64 absorbed_bits[8];
	RtlZeroMemory(absorbed_bits, sizeof(absorbed_bits));
	UINT32 nb_idx = 0;
	for (PNET_BUFFER cur = nb; cur; cur = NET_BUFFER_NEXT_NB(cur), nb_idx++) {
		BOOLEAN abs = FALSE;
		cbcc_handle_outbound_nb(inFixedValues, inMetaValues, cur, family, &abs, &batch);
		if (abs) {
			any_absorbed = TRUE;
			if (nb_idx < 512U)
				absorbed_bits[nb_idx >> 6] |= (1ULL << (nb_idx & 63U));
		}
		if (batch.count >= CBCC_MAX_BATCH / 2U)
			cbcc_flush_batch(&batch);
	}
	if (any_absorbed) {
		COMPARTMENT_ID comp_id = UNSPECIFIED_COMPARTMENT_ID;
		if (inMetaValues &&
		    (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_COMPARTMENT_ID))
			comp_id = (COMPARTMENT_ID)inMetaValues->compartmentId;
		UINT32 idx = 0;
		for (PNET_BUFFER cur = nb; cur; cur = NET_BUFFER_NEXT_NB(cur), idx++) {
			BOOLEAN was_abs = (idx < 512U) &&
					  ((absorbed_bits[idx >> 6] & (1ULL << (idx & 63U))) != 0);
			if (was_abs)
				continue;
			ULONG len = NET_BUFFER_DATA_LENGTH(cur);
			struct cbcc_inj_ctx *ctx = cbcc_alloc_inj_ctx(len, family, FALSE, comp_id, 0, 0);
			if (ctx && cbcc_nb_copy_out(cur, 0, (UINT8 *)(ctx + 1), len))
				cbcc_batch_push(&batch, ctx);
			else if (ctx)
				ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			if (batch.count >= CBCC_MAX_BATCH / 2U)
				cbcc_flush_batch(&batch);
		}
		classifyOut->actionType = FWP_ACTION_BLOCK;
		classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
		classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
	}
	if (batch.count > 0)
		cbcc_flush_batch(&batch);
}

static VOID cbcc_classify_inbound(const FWPS_INCOMING_VALUES0 *inFixedValues,
				  const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
				  VOID *layerData, const FWPS_FILTER0 *filter,
				  UINT64 flowContext, FWPS_CLASSIFY_OUT0 *classifyOut,
				  UINT16 family)
{
	UNREFERENCED_PARAMETER(filter);
	UNREFERENCED_PARAMETER(flowContext);

	if (!(classifyOut->rights & FWPS_RIGHT_ACTION_WRITE))
		return;
	classifyOut->actionType = FWP_ACTION_PERMIT;

	if (g_unloading || !layerData || !inMetaValues)
		return;

	if (inFixedValues && inFixedValues->valueCount > FWPS_FIELD_INBOUND_IPPACKET_V4_FLAGS) {
		UINT32 fl = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_IPPACKET_V4_FLAGS].value.uint32;
		if (fl & (FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_FRAGMENT |
			  FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP | FWP_CONDITION_FLAG_IS_IPSEC_SECURED))
			return;
	}

	if (!(inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_IP_HEADER_SIZE))
		return;
	UINT32 ip_hdr_sz = inMetaValues->ipHeaderSize;
	if (family == WIN_AF_INET) {
		if (ip_hdr_sz < 20U || ip_hdr_sz > 60U)
			return;
	} else {
		if (ip_hdr_sz < 40U || ip_hdr_sz > 256U)
			return;
	}

	NET_BUFFER_LIST *nbl = (NET_BUFFER_LIST *)layerData;
	HANDLE inj = (family == WIN_AF_INET) ? g_inj_v4 : g_inj_v6;
	if (inj) {
		FWPS_PACKET_INJECTION_STATE st = FwpsQueryPacketInjectionState0(inj, nbl, NULL);
		if (st == FWPS_PACKET_INJECTED_BY_SELF || st == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF)
			return;
	}

	PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
	if (!nb)
		return;

	/* Retreat data start so byte 0 is the IP header, then ALWAYS advance back before returning! */
	if (!NET_BUFFER_NEXT_NB(nb)) {
		NDIS_STATUS ns = NdisRetreatNetBufferDataStart(nb, ip_hdr_sz, 0, NULL);
		if (ns != NDIS_STATUS_SUCCESS)
			return;

		struct cbcc_inj_batch batch;
		batch.count = 0;
		BOOLEAN absorb = FALSE;
		cbcc_handle_inbound_nb(inFixedValues, inMetaValues, nb, family, &absorb, &batch);

		/* MANDATORY: restore data start before returning from INBOUND_IPPACKET callout! */
		NdisAdvanceNetBufferDataStart(nb, ip_hdr_sz, FALSE, NULL);

		if (absorb) {
			classifyOut->actionType = FWP_ACTION_BLOCK;
			classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
			classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
		}
		if (batch.count > 0)
			cbcc_flush_batch(&batch);
		return;
	}

	/* Multi-NB inbound path: process EVERY NB in the NBL */
	struct cbcc_inj_batch batch;
	batch.count = 0;
	BOOLEAN any_absorbed = FALSE;
	UINT64 absorbed_bits[8];
	RtlZeroMemory(absorbed_bits, sizeof(absorbed_bits));
	UINT32 nb_idx = 0;
	for (PNET_BUFFER cur = nb; cur; cur = NET_BUFFER_NEXT_NB(cur), nb_idx++) {
		if (NdisRetreatNetBufferDataStart(cur, ip_hdr_sz, 0, NULL) != NDIS_STATUS_SUCCESS)
			continue;
		BOOLEAN abs = FALSE;
		cbcc_handle_inbound_nb(inFixedValues, inMetaValues, cur, family, &abs, &batch);
		NdisAdvanceNetBufferDataStart(cur, ip_hdr_sz, FALSE, NULL);
		if (abs) {
			any_absorbed = TRUE;
			if (nb_idx < 512U)
				absorbed_bits[nb_idx >> 6] |= (1ULL << (nb_idx & 63U));
		}
		if (batch.count >= CBCC_MAX_BATCH / 2U)
			cbcc_flush_batch(&batch);
	}
	if (any_absorbed) {
		COMPARTMENT_ID comp_id = (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_COMPARTMENT_ID)
						 ? (COMPARTMENT_ID)inMetaValues->compartmentId
						 : UNSPECIFIED_COMPARTMENT_ID;
		IF_INDEX if_idx = 0, sub_if_idx = 0;
		if (inFixedValues && inFixedValues->valueCount > FWPS_FIELD_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX) {
			if_idx = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_IPPACKET_V4_INTERFACE_INDEX].value.uint32;
			sub_if_idx = inFixedValues->incomingValue[FWPS_FIELD_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX].value.uint32;
		}
		UINT32 idx = 0;
		for (PNET_BUFFER cur = nb; cur; cur = NET_BUFFER_NEXT_NB(cur), idx++) {
			BOOLEAN was_abs = (idx < 512U) &&
					  ((absorbed_bits[idx >> 6] & (1ULL << (idx & 63U))) != 0);
			if (was_abs)
				continue;
			if (NdisRetreatNetBufferDataStart(cur, ip_hdr_sz, 0, NULL) != NDIS_STATUS_SUCCESS)
				continue;
			ULONG len = NET_BUFFER_DATA_LENGTH(cur);
			struct cbcc_inj_ctx *ctx = cbcc_alloc_inj_ctx(
				len, family, TRUE, comp_id, if_idx, sub_if_idx);
			if (ctx && cbcc_nb_copy_out(cur, 0, (UINT8 *)(ctx + 1), len))
				cbcc_batch_push(&batch, ctx);
			else if (ctx)
				ExFreePoolWithTag(ctx, CBCC_POOL_TAG);
			NdisAdvanceNetBufferDataStart(cur, ip_hdr_sz, FALSE, NULL);
			if (batch.count >= CBCC_MAX_BATCH / 2U)
				cbcc_flush_batch(&batch);
		}
		classifyOut->actionType = FWP_ACTION_BLOCK;
		classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
		classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
	}
	if (batch.count > 0)
		cbcc_flush_batch(&batch);
}

static VOID NTAPI cbcc_classify_out_v4(const FWPS_INCOMING_VALUES0 *inFixed,
				       const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
				       VOID *layerData, const FWPS_FILTER0 *filter,
				       UINT64 flowCtx, FWPS_CLASSIFY_OUT0 *out)
{
	cbcc_classify_outbound(inFixed, inMeta, layerData, filter, flowCtx, out, WIN_AF_INET);
}

static VOID NTAPI cbcc_classify_in_v4(const FWPS_INCOMING_VALUES0 *inFixed,
				      const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
				      VOID *layerData, const FWPS_FILTER0 *filter,
				      UINT64 flowCtx, FWPS_CLASSIFY_OUT0 *out)
{
	cbcc_classify_inbound(inFixed, inMeta, layerData, filter, flowCtx, out, WIN_AF_INET);
}

static VOID NTAPI cbcc_classify_out_v6(const FWPS_INCOMING_VALUES0 *inFixed,
				       const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
				       VOID *layerData, const FWPS_FILTER0 *filter,
				       UINT64 flowCtx, FWPS_CLASSIFY_OUT0 *out)
{
	cbcc_classify_outbound(inFixed, inMeta, layerData, filter, flowCtx, out, WIN_AF_INET6);
}

static VOID NTAPI cbcc_classify_in_v6(const FWPS_INCOMING_VALUES0 *inFixed,
				      const FWPS_INCOMING_METADATA_VALUES0 *inMeta,
				      VOID *layerData, const FWPS_FILTER0 *filter,
				      UINT64 flowCtx, FWPS_CLASSIFY_OUT0 *out)
{
	cbcc_classify_inbound(inFixed, inMeta, layerData, filter, flowCtx, out, WIN_AF_INET6);
}

static NTSTATUS NTAPI cbcc_callout_notify(FWPS_CALLOUT_NOTIFY_TYPE notifyType,
					  const GUID *filterKey, FWPS_FILTER0 *filter)
{
	UNREFERENCED_PARAMETER(notifyType);
	UNREFERENCED_PARAMETER(filterKey);
	UNREFERENCED_PARAMETER(filter);
	return STATUS_SUCCESS;
}

/* ----------------------------------------------------- 1 ms Pacing DPC ---- */

static VOID NTAPI cbcc_pace_dpc_fn(PKDPC dpc, PVOID deferredCtx, PVOID arg1, PVOID arg2)
{
	UNREFERENCED_PARAMETER(dpc);
	UNREFERENCED_PARAMETER(deferredCtx);
	UNREFERENCED_PARAMETER(arg1);
	UNREFERENCED_PARAMETER(arg2);

	if (g_unloading)
		return;

	UINT64 now_us = cbcc_now_us();
	struct cbcc_inj_batch batch;
	batch.count = 0;

	struct cbcc_flow *reap_list = NULL;

	/* Up to 4 batch flushes per DPC tick so 100+ Mbps flows never stall on 15.6ms VM ticks */
	for (UINT32 pass = 0; pass < 4U; pass++) {
		batch.count = 0;
		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		for (UINT32 b = 0; b < CBCC_FLOW_BUCKETS; b++) {
			struct cbcc_flow **pp = &g_buckets[b];
			while (*pp) {
				struct cbcc_flow *f = *pp;
				if (pass == 0) {
					BOOLEAN expired = FALSE;
					if (f->state == FLOW_CLOSING &&
					    now_us > f->closed_us + CBCC_FLOW_CLOSED_US)
						expired = TRUE;
					else if (now_us > f->last_activity_us + CBCC_FLOW_IDLE_US)
						expired = TRUE;

					if (expired) {
						if (f->state != FLOW_CLOSING)
							cbcc_model_release(&f->sk_wrap, f->algo);
						*pp = f->next;
						f->next = reap_list;
						reap_list = f;
						if (g_active_flows > 0)
							g_active_flows--;
						continue;
					}
				}

				if (f->state == FLOW_ESTABLISHED || f->state == FLOW_FIN_WAIT) {
					if (pass == 0)
						cbcc_flow_check_timers_locked(f, now_us, &batch);
					cbcc_flow_pump_tx_locked(f, now_us, &batch);
				}
				pp = &f->next;
			}
		}
		KeReleaseSpinLock(&g_lock, irql);

		BOOLEAN full = (batch.count >= CBCC_MAX_BATCH);
		if (batch.count > 0)
			cbcc_flush_batch(&batch);
		if (!full)
			break;
	}

	while (reap_list) {
		struct cbcc_flow *next = reap_list->next;
		cbcc_flow_free(reap_list);
		reap_list = next;
	}
}

/* ----------------------------------------------------- IOCTL Handlers ---- */

static BOOLEAN cbcc_validate_opt(const struct cbcc_opt_v2 *opt, BOOLEAN check_v2)
{
	if (opt->base.brutal_rate &&
	    (opt->base.brutal_rate < BRUTAL_MIN_RATE || opt->base.brutal_rate > BRUTAL_MAX_RATE))
		return FALSE;
	if (opt->base.brutal_gain &&
	    (opt->base.brutal_gain < BRUTAL_MIN_GAIN || opt->base.brutal_gain > BRUTAL_MAX_GAIN))
		return FALSE;
	if (check_v2 || opt->bbr.mask != 0) {
		if (!cbcc_model_valid_overrides(&opt->bbr))
			return FALSE;
	}
	return TRUE;
}

static VOID cbcc_release_all_flows(VOID)
{
	InterlockedExchange(&g_releasing, 1);

	/* Give active flows up to 500 ms to finish draining buffered bytes */
	LARGE_INTEGER delay;
	delay.QuadPart = -100000LL; /* 10 ms */
	for (UINT32 w = 0; w < 50; w++) {
		KIRQL irql;
		BOOLEAN any_busy = FALSE;
		KeAcquireSpinLock(&g_lock, &irql);
		for (UINT32 b = 0; b < CBCC_FLOW_BUCKETS && !any_busy; b++) {
			for (struct cbcc_flow *f = g_buckets[b]; f; f = f->next) {
				if (f->state != FLOW_CLOSING &&
				    (seq_lt(f->wire_snd_una, f->buf_head_seq) ||
				     (f->fin_pending && !f->wire_fin_acked))) {
					any_busy = TRUE;
					break;
				}
			}
		}
		KeReleaseSpinLock(&g_lock, irql);
		if (!any_busy)
			break;
		KeDelayExecutionThread(KernelMode, FALSE, &delay);
	}

	/* Force-release all remaining flows */
	struct cbcc_flow *reap = NULL;
	KIRQL irql;
	KeAcquireSpinLock(&g_lock, &irql);
	for (UINT32 b = 0; b < CBCC_FLOW_BUCKETS; b++) {
		while (g_buckets[b]) {
			struct cbcc_flow *f = g_buckets[b];
			g_buckets[b] = f->next;
			if (f->state != FLOW_CLOSING)
				cbcc_model_release(&f->sk_wrap, f->algo);
			f->next = reap;
			reap = f;
		}
	}
	g_active_flows = 0;
	KeReleaseSpinLock(&g_lock, irql);

	while (reap) {
		struct cbcc_flow *next = reap->next;
		cbcc_flow_free(reap);
		reap = next;
	}

	InterlockedExchange(&g_releasing, 0);
}

/* Whoever may shape the TCP connections of the whole system has to be an administrator. The
 * default security descriptor of the device lets every user open it. */
static NTSTATUS NTAPI cbcc_dispatch_create(PDEVICE_OBJECT dev, PIRP irp)
{
	UNREFERENCED_PARAMETER(dev);
	PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
	PIO_SECURITY_CONTEXT security = sp->Parameters.Create.SecurityContext;
	BOOLEAN admin = FALSE;

	if (security != NULL && security->AccessState != NULL) {
		PSECURITY_SUBJECT_CONTEXT subject =
			&security->AccessState->SubjectSecurityContext;
		SeLockSubjectContext(subject);
		PACCESS_TOKEN token = subject->ClientToken != NULL ? subject->ClientToken
								   : subject->PrimaryToken;
		admin = token != NULL && SeTokenIsAdmin(token);
		SeUnlockSubjectContext(subject);
	}
	NTSTATUS status = admin ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
	irp->IoStatus.Status = status;
	irp->IoStatus.Information = 0;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return status;
}

static NTSTATUS NTAPI cbcc_dispatch_close(PDEVICE_OBJECT dev, PIRP irp)
{
	UNREFERENCED_PARAMETER(dev);
	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cbcc_dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp)
{
	UNREFERENCED_PARAMETER(dev);
	PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
	ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
	ULONG in_len = sp->Parameters.DeviceIoControl.InputBufferLength;
	ULONG out_len = sp->Parameters.DeviceIoControl.OutputBufferLength;
	PVOID buf = irp->AssociatedIrp.SystemBuffer;

	NTSTATUS status = STATUS_SUCCESS;
	ULONG_PTR info = 0;

	switch (code) {
	case IOCTL_CBCC_SET_SOCKET: {
		if (in_len < sizeof(struct cbcc_win_socket_req) || !buf) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		const struct cbcc_win_socket_req *req = (const struct cbcc_win_socket_req *)buf;
		UINT16 fam = cbcc_norm_family(req->family);
		if (req->version != CBCC_WIN_ABI_VERSION || fam == 0) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		if (req->flags & CBCC_SOCK_F_CLEAR) {
			KIRQL irql;
			KeAcquireSpinLock(&g_lock, &irql);
			for (UINT32 i = 0; i < CBCC_MAX_SOCK_REGS; i++) {
				struct cbcc_sock_reg_entry *s = &g_sock_regs[i];
				if (!s->active || s->family != fam)
					continue;
				if (s->local_port == req->local_port &&
				    s->remote_port == req->remote_port &&
				    cbcc_addr_eq(s->remote_addr, req->remote_addr, fam))
					s->active = FALSE;
			}
			KeReleaseSpinLock(&g_lock, irql);
			break;
		}
		if (req->algo >= CBCC_ALGO_COUNT ||
		    !cbcc_validate_opt(&req->opt, (req->flags & CBCC_SOCK_F_HAS_OPT_V2) != 0)) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}

		UINT64 now_us = cbcc_now_us();
		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		INT32 slot = -1;
		INT32 oldest = 0;
		for (UINT32 i = 0; i < CBCC_MAX_SOCK_REGS; i++) {
			if (!g_sock_regs[i].active) {
				slot = (INT32)i;
				break;
			}
			if (g_sock_regs[i].family == fam &&
			    g_sock_regs[i].local_port == req->local_port &&
			    g_sock_regs[i].remote_port == req->remote_port &&
			    cbcc_addr_eq(g_sock_regs[i].remote_addr, req->remote_addr, fam)) {
				slot = (INT32)i;
				break;
			}
			if (g_sock_regs[i].created_us < g_sock_regs[oldest].created_us)
				oldest = (INT32)i;
		}
		if (slot < 0)
			slot = oldest;
		struct cbcc_sock_reg_entry *s = &g_sock_regs[slot];
		s->active = TRUE;
		s->algo = req->algo;
		s->family = fam;
		s->local_port = req->local_port;
		s->remote_port = req->remote_port;
		s->flags = req->flags;
		RtlCopyMemory(s->local_addr, req->local_addr, 16);
		RtlCopyMemory(s->remote_addr, req->remote_addr, 16);
		s->max_pacing_rate = req->max_pacing_rate;
		s->opt = req->opt;
		s->created_us = now_us;
		KeReleaseSpinLock(&g_lock, irql);
		break;
	}

	case IOCTL_CBCC_ADD_RULE: {
		if (in_len < sizeof(struct cbcc_win_rule) || out_len < sizeof(struct cbcc_win_rule) || !buf) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		struct cbcc_win_rule *req = (struct cbcc_win_rule *)buf;
		UINT16 fam = req->family ? cbcc_norm_family(req->family) : 0;
		if (req->version != CBCC_WIN_ABI_VERSION || req->algo >= CBCC_ALGO_COUNT ||
		    (req->family && fam == 0) ||
		    !cbcc_validate_opt(&req->opt, (req->flags & CBCC_RULE_F_HAS_OPT_V2) != 0)) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		INT32 slot = -1;
		for (UINT32 i = 0; i < CBCC_MAX_RULES; i++) {
			if (!g_rules[i].active) {
				slot = (INT32)i;
				break;
			}
		}
		if (slot < 0) {
			KeReleaseSpinLock(&g_lock, irql);
			status = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		struct cbcc_rule_entry *r = &g_rules[slot];
		r->active = TRUE;
		r->rule_id = g_next_rule_id++;
		r->algo = req->algo;
		r->flags = req->flags;
		r->family = fam;
		r->remote_port = req->remote_port;
		r->local_port = req->local_port;
		RtlCopyMemory(r->remote_addr, req->remote_addr, 16);
		r->remote_prefix = req->remote_prefix;
		r->max_pacing_rate = req->max_pacing_rate;
		r->opt = req->opt;
		req->rule_id = r->rule_id;
		KeReleaseSpinLock(&g_lock, irql);
		info = sizeof(struct cbcc_win_rule);
		break;
	}

	case IOCTL_CBCC_DEL_RULE: {
		if (in_len < sizeof(struct cbcc_win_del_rule_req) || !buf) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		UINT32 id = ((const struct cbcc_win_del_rule_req *)buf)->rule_id;
		BOOLEAN found = FALSE;
		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		for (UINT32 i = 0; i < CBCC_MAX_RULES; i++) {
			if (g_rules[i].active && g_rules[i].rule_id == id) {
				g_rules[i].active = FALSE;
				found = TRUE;
				break;
			}
		}
		KeReleaseSpinLock(&g_lock, irql);
		if (!found)
			status = STATUS_NOT_FOUND;
		break;
	}

	case IOCTL_CBCC_CLEAR_RULES: {
		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		RtlZeroMemory(g_rules, sizeof(g_rules));
		RtlZeroMemory(g_sock_regs, sizeof(g_sock_regs));
		KeReleaseSpinLock(&g_lock, irql);
		break;
	}

	case IOCTL_CBCC_GET_PROFILE: {
		if (in_len < sizeof(struct cbcc_win_profile_req) ||
		    out_len < sizeof(struct cbcc_win_profile_req) || !buf) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		struct cbcc_win_profile_req *req = (struct cbcc_win_profile_req *)buf;
		if (!cbcc_model_get_profile(req->profile_idx, &req->profile)) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		info = sizeof(struct cbcc_win_profile_req);
		break;
	}

	case IOCTL_CBCC_SET_PROFILE: {
		if (in_len < sizeof(struct cbcc_win_profile_req) || !buf) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		const struct cbcc_win_profile_req *req = (const struct cbcc_win_profile_req *)buf;
		if (!cbcc_model_set_profile(req->profile_idx, &req->profile)) {
			status = STATUS_INVALID_PARAMETER;
			break;
		}
		break;
	}

	case IOCTL_CBCC_RESET_PROFILES:
		cbcc_model_reset_profiles();
		break;

	case IOCTL_CBCC_FORGET_HISTORY:
		cbcc_model_forget_history();
		break;

	case IOCTL_CBCC_RELEASE_FLOWS:
		cbcc_release_all_flows();
		break;

	case IOCTL_CBCC_GET_STATS: {
		if (out_len < sizeof(struct cbcc_win_stats) || !buf) {
			status = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		struct cbcc_win_stats *st = (struct cbcc_win_stats *)buf;
		RtlZeroMemory(st, sizeof(*st));
		st->version = CBCC_WIN_ABI_VERSION;

		KIRQL irql;
		KeAcquireSpinLock(&g_lock, &irql);
		st->active_flows = g_active_flows;
		st->total_flows = g_total_flows;
		for (UINT32 i = 0; i < CBCC_MAX_RULES; i++)
			if (g_rules[i].active)
				st->rule_count++;
		for (UINT32 i = 0; i < CBCC_MAX_SOCK_REGS; i++)
			if (g_sock_regs[i].active)
				st->sock_reg_count++;
		st->tx_packets_intercepted = g_tx_intercepted;
		st->tx_packets_injected = g_tx_injected;
		st->tx_retransmits = g_tx_retransmits;
		st->rx_packets_intercepted = g_rx_intercepted;
		st->rx_acks_absorbed = g_rx_acks_absorbed;
		st->credit_acks_injected = g_credit_acks_injected;
		st->passthrough_packets = g_passthrough_packets;
		st->bytes_buffered = g_bytes_buffered;
		st->bytes_acked = g_bytes_acked;
		st->ecn_ce_events = g_ecn_ce_events;
		st->drop_errors = g_drop_errors;
		st->inflight_injections = g_inflight_injections;

		UINT32 fn = 0;
		for (UINT32 b = 0; b < CBCC_FLOW_BUCKETS && fn < CBCC_MAX_FLOW_SNAPSHOTS; b++) {
			for (struct cbcc_flow *f = g_buckets[b];
			     f && fn < CBCC_MAX_FLOW_SNAPSHOTS; f = f->next) {
				struct cbcc_win_flow_info *fi = &st->flows[fn++];
				struct cbcc_bbr_snapshot snap;
				cbcc_model_get_snapshot(&f->sk_wrap, f->algo, &snap);
				fi->family = f->family;
				fi->local_port = f->local_port;
				fi->remote_port = f->remote_port;
				fi->algo = f->algo;
				fi->state = f->state;
				RtlCopyMemory(fi->local_addr, f->local_addr, 16);
				RtlCopyMemory(fi->remote_addr, f->remote_addr, 16);
				fi->mss = f->mss;
				fi->cwnd = snap.cwnd;
				fi->min_rtt_us = snap.min_rtt_us;
				fi->srtt_us = f->sk_wrap.tp.srtt_us >> 3;
				fi->wire_inflight = cbcc_flow_inflight(f);
				fi->buf_used = f->buf_head_seq - f->buf_base_seq;
				fi->delivered = f->sk_wrap.tp.delivered;
				fi->lost = f->sk_wrap.tp.lost;
				fi->retrans = f->retrans_count;
				fi->brutal_ack_rate = snap.brutal_ack_rate;
				fi->bw_bps = snap.bw_bps;
				fi->pacing_bps = snap.pacing_bps;
				fi->max_pacing_rate = f->max_pacing_rate;
				fi->warm_target = snap.warm_target;
				fi->bbr_mode = snap.mode;
				fi->bbr_cycle = snap.cycle_idx;
				fi->bbr_flags = snap.flags;
				fi->wstate = snap.wstate;
			}
		}
		st->flow_snap_count = fn;
		KeReleaseSpinLock(&g_lock, irql);

		/* Snapshot warm-start peak table */
		struct cbcc_peak_snapshot pk_snaps[CBCC_MAX_PEAK_SNAPSHOTS];
		UINT32 total_peaks = 0;
		UINT32 pn = cbcc_model_snapshot_peaks(pk_snaps, CBCC_MAX_PEAK_SNAPSHOTS, &total_peaks);
		st->peak_count = total_peaks;
		st->peak_snap_count = pn;
		for (UINT32 i = 0; i < pn; i++) {
			st->peaks[i].scope = pk_snaps[i].scope;
			st->peaks[i].generation = pk_snaps[i].generation;
			st->peaks[i].family = pk_snaps[i].family;
			RtlCopyMemory(st->peaks[i].addr, pk_snaps[i].addr, 16);
			st->peaks[i].tx = pk_snaps[i].tx;
			st->peaks[i].rx = pk_snaps[i].rx;
		}
		info = sizeof(struct cbcc_win_stats);
		break;
	}

	default:
		status = STATUS_INVALID_DEVICE_REQUEST;
		break;
	}

	irp->IoStatus.Status = status;
	irp->IoStatus.Information = info;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return status;
}

/* ----------------------------------------------------- WFP Registration ---- */

static NTSTATUS cbcc_register_layer(PDEVICE_OBJECT dev, const GUID *callout_key,
				    const GUID *layer_key, FWPS_CALLOUT_CLASSIFY_FN0 fn,
				    wchar_t *name, UINT32 *callout_id_out)
{
	FWPS_CALLOUT0 sc;
	RtlZeroMemory(&sc, sizeof(sc));
	sc.calloutKey = *callout_key;
	sc.flags = 0;
	sc.classifyFn = fn;
	sc.notifyFn = cbcc_callout_notify;
	sc.flowDeleteFn = NULL;

	NTSTATUS st = FwpsCalloutRegister0(dev, &sc, callout_id_out);
	if (!NT_SUCCESS(st))
		return st;

	FWPM_CALLOUT0 mc;
	RtlZeroMemory(&mc, sizeof(mc));
	mc.calloutKey = *callout_key;
	mc.displayData.name = name;
	mc.displayData.description = name;
	mc.applicableLayer = *layer_key;

	st = FwpmCalloutAdd0(g_engine, &mc, NULL, NULL);
	if (!NT_SUCCESS(st))
		return st;

	FWPM_FILTER0 flt;
	RtlZeroMemory(&flt, sizeof(flt));
	flt.displayData.name = name;
	flt.displayData.description = name;
	flt.layerKey = *layer_key;
	flt.subLayerKey = CBCC_SUBLAYER_GUID;
	flt.weight.type = FWP_EMPTY;
	flt.numFilterConditions = 0;
	flt.filterCondition = NULL;
	flt.action.type = FWP_ACTION_CALLOUT_TERMINATING;
	flt.action.calloutKey = *callout_key;

	return FwpmFilterAdd0(g_engine, &flt, NULL, NULL);
}

static VOID cbcc_cleanup_all(VOID)
{
	InterlockedExchange(&g_unloading, 1);

	/* 1. Stop pacing timer and wait for any running DPC */
	if (g_timer_started) {
		KeCancelTimer(&g_pace_timer);
		KeFlushQueuedDpcs();
		g_timer_started = FALSE;
	}

	/* 2. Close dynamic WFP session (auto-removes filters, callouts, sublayer) */
	if (g_engine) {
		FwpmEngineClose0(g_engine);
		g_engine = NULL;
	}

	/* 3. Unregister kernel callouts */
	if (g_callout_out_v4) {
		FwpsCalloutUnregisterById0(g_callout_out_v4);
		g_callout_out_v4 = 0;
	}
	if (g_callout_in_v4) {
		FwpsCalloutUnregisterById0(g_callout_in_v4);
		g_callout_in_v4 = 0;
	}
	if (g_callout_out_v6) {
		FwpsCalloutUnregisterById0(g_callout_out_v6);
		g_callout_out_v6 = 0;
	}
	if (g_callout_in_v6) {
		FwpsCalloutUnregisterById0(g_callout_in_v6);
		g_callout_in_v6 = 0;
	}

	/* 4. Drain in-flight asynchronous packet injections */
	LARGE_INTEGER delay;
	delay.QuadPart = -50000LL; /* 5 ms */
	for (UINT32 w = 0; w < 1000 && g_inflight_injections > 0; w++)
		KeDelayExecutionThread(KernelMode, FALSE, &delay);

	/* 5. Destroy injection handles and NBL pool */
	if (g_inj_v4) {
		FwpsInjectionHandleDestroy0(g_inj_v4);
		g_inj_v4 = NULL;
	}
	if (g_inj_v6) {
		FwpsInjectionHandleDestroy0(g_inj_v6);
		g_inj_v6 = NULL;
	}
	if (g_nbl_pool) {
		NdisFreeNetBufferListPool(g_nbl_pool);
		g_nbl_pool = NULL;
	}

	/* 6. Restore system timer resolution */
	if (g_timer_res_set) {
		ExSetTimerResolution(10000, FALSE);
		g_timer_res_set = FALSE;
	}

	/* 7. Free all remaining flows */
	struct cbcc_flow *reap = NULL;
	KIRQL irql;
	KeAcquireSpinLock(&g_lock, &irql);
	for (UINT32 b = 0; b < CBCC_FLOW_BUCKETS; b++) {
		while (g_buckets[b]) {
			struct cbcc_flow *f = g_buckets[b];
			g_buckets[b] = f->next;
			f->next = reap;
			reap = f;
		}
	}
	g_active_flows = 0;
	KeReleaseSpinLock(&g_lock, irql);

	while (reap) {
		struct cbcc_flow *next = reap->next;
		cbcc_flow_free(reap);
		reap = next;
	}

	/* 8. Delete DosDevices symlink and device object */
	UNICODE_STRING dos_name;
	RtlInitUnicodeString(&dos_name, CBCC_DOS_DEVICE_NAME);
	IoDeleteSymbolicLink(&dos_name);
	if (g_dev_obj) {
		IoDeleteDevice(g_dev_obj);
		g_dev_obj = NULL;
	}
}

static VOID NTAPI cbcc_driver_unload(PDRIVER_OBJECT driverObject)
{
	UNREFERENCED_PARAMETER(driverObject);
	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "calibox_cc: unloading\n");
	cbcc_cleanup_all();
	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "calibox_cc: unloaded cleanly\n");
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING registryPath)
{
	UNREFERENCED_PARAMETER(registryPath);

	KeInitializeSpinLock(&g_lock);
	KeInitializeSpinLock(&g_peak_lock);
	KeQueryPerformanceCounter(&g_qpc_freq);
	g_rng_seed ^= (ULONG)KeQueryPerformanceCounter(NULL).LowPart;
	cbcc_model_global_init();

	UNICODE_STRING dev_name, dos_name;
	RtlInitUnicodeString(&dev_name, CBCC_NT_DEVICE_NAME);
	RtlInitUnicodeString(&dos_name, CBCC_DOS_DEVICE_NAME);

	NTSTATUS st = IoCreateDevice(driverObject, 0, &dev_name, FILE_DEVICE_NETWORK,
				     FILE_DEVICE_SECURE_OPEN, FALSE, &g_dev_obj);
	if (!NT_SUCCESS(st))
		return st;

	st = IoCreateSymbolicLink(&dos_name, &dev_name);
	if (!NT_SUCCESS(st)) {
		IoDeleteDevice(g_dev_obj);
		g_dev_obj = NULL;
		return st;
	}

	driverObject->MajorFunction[IRP_MJ_CREATE] = cbcc_dispatch_create;
	driverObject->MajorFunction[IRP_MJ_CLOSE] = cbcc_dispatch_close;
	driverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = cbcc_dispatch_ioctl;
	driverObject->DriverUnload = cbcc_driver_unload;

	/* Allocate NDIS NBL pool for packet injection */
	NET_BUFFER_LIST_POOL_PARAMETERS pool_params;
	RtlZeroMemory(&pool_params, sizeof(pool_params));
	pool_params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
	pool_params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
	pool_params.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
	pool_params.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
	pool_params.fAllocateNetBuffer = TRUE;
	pool_params.ContextSize = 0;
	pool_params.PoolTag = CBCC_POOL_TAG;
	pool_params.DataSize = 0;

	g_nbl_pool = NdisAllocateNetBufferListPool(NULL, &pool_params);
	if (!g_nbl_pool) {
		cbcc_cleanup_all();
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	st = FwpsInjectionHandleCreate0(WIN_AF_INET, FWPS_INJECTION_TYPE_NETWORK, &g_inj_v4);
	if (!NT_SUCCESS(st)) {
		cbcc_cleanup_all();
		return st;
	}
	st = FwpsInjectionHandleCreate0(WIN_AF_INET6, FWPS_INJECTION_TYPE_NETWORK, &g_inj_v6);
	if (!NT_SUCCESS(st)) {
		cbcc_cleanup_all();
		return st;
	}

	/* Open dynamic WFP BFE session (auto-cleans on close/crash) */
	FWPM_SESSION0 sess;
	RtlZeroMemory(&sess, sizeof(sess));
	sess.flags = FWPM_SESSION_FLAG_DYNAMIC;
	sess.displayData.name = L"CaliboxCcSession";
	sess.displayData.description = L"Calibox TCP Congestion Control WFP Session";

	st = FwpmEngineOpen0(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, &sess, &g_engine);
	if (!NT_SUCCESS(st)) {
		cbcc_cleanup_all();
		return st;
	}

	st = FwpmTransactionBegin0(g_engine, 0);
	if (!NT_SUCCESS(st)) {
		cbcc_cleanup_all();
		return st;
	}

	FWPM_SUBLAYER0 sub;
	RtlZeroMemory(&sub, sizeof(sub));
	sub.subLayerKey = CBCC_SUBLAYER_GUID;
	sub.displayData.name = L"CaliboxCcSubLayer";
	sub.displayData.description = L"Calibox TCP CC Sublayer";
	sub.weight = 0x8000;

	st = FwpmSubLayerAdd0(g_engine, &sub, NULL);
	if (NT_SUCCESS(st))
		st = cbcc_register_layer(g_dev_obj, &CBCC_CALLOUT_OUT_V4_GUID,
					 &CBCC_FWPM_LAYER_OUTBOUND_IPPACKET_V4,
					 cbcc_classify_out_v4, L"CaliboxCcOutV4",
					 &g_callout_out_v4);
	if (NT_SUCCESS(st))
		st = cbcc_register_layer(g_dev_obj, &CBCC_CALLOUT_IN_V4_GUID,
					 &CBCC_FWPM_LAYER_INBOUND_IPPACKET_V4,
					 cbcc_classify_in_v4, L"CaliboxCcInV4",
					 &g_callout_in_v4);
	if (NT_SUCCESS(st))
		st = cbcc_register_layer(g_dev_obj, &CBCC_CALLOUT_OUT_V6_GUID,
					 &CBCC_FWPM_LAYER_OUTBOUND_IPPACKET_V6,
					 cbcc_classify_out_v6, L"CaliboxCcOutV6",
					 &g_callout_out_v6);
	if (NT_SUCCESS(st))
		st = cbcc_register_layer(g_dev_obj, &CBCC_CALLOUT_IN_V6_GUID,
					 &CBCC_FWPM_LAYER_INBOUND_IPPACKET_V6,
					 cbcc_classify_in_v6, L"CaliboxCcInV6",
					 &g_callout_in_v6);

	if (!NT_SUCCESS(st)) {
		FwpmTransactionAbort0(g_engine);
		cbcc_cleanup_all();
		return st;
	}

	st = FwpmTransactionCommit0(g_engine);
	if (!NT_SUCCESS(st)) {
		cbcc_cleanup_all();
		return st;
	}

	/* Request 1 ms system timer resolution and start 1 ms pacing timer DPC */
	ExSetTimerResolution(10000, TRUE);
	g_timer_res_set = TRUE;

	KeInitializeDpc(&g_pace_dpc, cbcc_pace_dpc_fn, NULL);
	KeInitializeTimerEx(&g_pace_timer, NotificationTimer);
	LARGE_INTEGER due;
	due.QuadPart = -10000LL; /* 1 ms */
	KeSetTimerEx(&g_pace_timer, due, 1 /* 1 ms period */, &g_pace_dpc);
	g_timer_started = TRUE;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
		   "calibox_cc: loaded successfully (qpc_freq=%llu)\n",
		   (unsigned long long)g_qpc_freq.QuadPart);
	return STATUS_SUCCESS;
}
