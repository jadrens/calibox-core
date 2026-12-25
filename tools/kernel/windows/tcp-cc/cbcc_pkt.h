/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * IPv4/IPv6 + TCP packet parsing, option handling (MSS, WScale, SACK, TSopt),
 * checksum calculation, and wire/credit-ACK packet synthesis.
 */
#ifndef CBCC_WIN_PKT_H
#define CBCC_WIN_PKT_H

#include "wfp_shim.h"

#define CBCC_IPPROTO_TCP 6

#define CBCC_TH_FIN 0x01U
#define CBCC_TH_SYN 0x02U
#define CBCC_TH_RST 0x04U
#define CBCC_TH_PSH 0x08U
#define CBCC_TH_ACK 0x10U
#define CBCC_TH_URG 0x20U
#define CBCC_TH_ECE 0x40U
#define CBCC_TH_CWR 0x80U

#define CBCC_TCPOPT_EOL         0
#define CBCC_TCPOPT_NOP         1
#define CBCC_TCPOPT_MSS         2
#define CBCC_TCPOPT_WSCALE      3
#define CBCC_TCPOPT_SACK_PERM   4
#define CBCC_TCPOPT_SACK        5
#define CBCC_TCPOPT_TIMESTAMP   8

#define CBCC_MAX_SACK_BLOCKS    4

static __inline UINT16 cbcc_rd16_be(const UINT8 *p)
{
	return (UINT16)(((UINT16)p[0] << 8) | (UINT16)p[1]);
}

static __inline UINT32 cbcc_rd32_be(const UINT8 *p)
{
	return ((UINT32)p[0] << 24) | ((UINT32)p[1] << 16) |
	       ((UINT32)p[2] << 8) | (UINT32)p[3];
}

static __inline VOID cbcc_wr16_be(UINT8 *p, UINT16 v)
{
	p[0] = (UINT8)(v >> 8);
	p[1] = (UINT8)(v & 0xFFU);
}

static __inline VOID cbcc_wr32_be(UINT8 *p, UINT32 v)
{
	p[0] = (UINT8)(v >> 24);
	p[1] = (UINT8)((v >> 16) & 0xFFU);
	p[2] = (UINT8)((v >> 8) & 0xFFU);
	p[3] = (UINT8)(v & 0xFFU);
}

struct cbcc_sack_block {
	UINT32 left;
	UINT32 right;
};

struct cbcc_parsed_pkt {
	UINT16 family;       /* WIN_AF_INET or WIN_AF_INET6 */
	UINT16 ip_hdr_len;
	UINT16 tcp_hdr_len;
	UINT16 src_port;     /* host byte order */
	UINT16 dst_port;     /* host byte order */
	UINT16 window;       /* host byte order */
	UINT16 mss;          /* 0 if absent */
	UINT32 seq;          /* host byte order */
	UINT32 ack;          /* host byte order */
	UINT32 payload_len;
	UINT32 total_len;
	UINT32 tsval;
	UINT32 tsecr;
	UINT8 src_addr[16];  /* network byte order (v4 in [0..3]) */
	UINT8 dst_addr[16];  /* network byte order (v4 in [0..3]) */
	UINT8 tcp_flags;
	UINT8 ip_tos;        /* IPv4 TOS or IPv6 traffic class */
	UINT8 ip_ttl;
	UINT8 wscale;        /* 0xFF if absent */
	UINT8 sack_perm;
	UINT8 has_ts;
	UINT8 num_sacks;
	UINT8 pad;
	struct cbcc_sack_block sacks[CBCC_MAX_SACK_BLOCKS];
};

/* Safely copy `len` bytes from a NET_BUFFER starting at byte offset `off`.
 * Handles arbitrary chained MDLs (including LSO/TSO segments) without stack bloat. */
static __inline BOOLEAN cbcc_nb_copy_out(PNET_BUFFER nb, ULONG off, UINT8 *dst, ULONG len)
{
	if (len == 0)
		return TRUE;
	if (!nb || off + len > NET_BUFFER_DATA_LENGTH(nb))
		return FALSE;

	PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
	ULONG mdl_off = NET_BUFFER_CURRENT_MDL_OFFSET(nb) + off;
	ULONG remaining = len;
	UINT8 *out = dst;

	while (mdl && remaining > 0) {
		ULONG mdl_len = MmGetMdlByteCount(mdl);
		if (mdl_off >= mdl_len) {
			mdl_off -= mdl_len;
			mdl = mdl->Next;
			continue;
		}
		UINT8 *base = (UINT8 *)MmGetSystemAddressForMdlSafe(
			mdl, NormalPagePriority | 0x40000000U /* MdlMappingNoExecute */);
		if (!base)
			return FALSE;
		ULONG avail = mdl_len - mdl_off;
		ULONG chunk = (avail < remaining) ? avail : remaining;
		RtlCopyMemory(out, base + mdl_off, chunk);
		out += chunk;
		remaining -= chunk;
		mdl_off = 0;
		mdl = mdl->Next;
	}
	return remaining == 0;
}

static __inline VOID cbcc_parse_tcp_opts(const UINT8 *opts, UINT16 opt_len,
					 struct cbcc_parsed_pkt *out)
{
	UINT16 i = 0;
	while (i < opt_len) {
		UINT8 kind = opts[i];
		if (kind == CBCC_TCPOPT_EOL)
			break;
		if (kind == CBCC_TCPOPT_NOP) {
			i++;
			continue;
		}
		if (i + 1 >= opt_len)
			break;
		UINT8 len = opts[i + 1];
		if (len < 2 || i + len > opt_len)
			break;
		if (kind == CBCC_TCPOPT_MSS && len == 4) {
			out->mss = cbcc_rd16_be(opts + i + 2);
		} else if (kind == CBCC_TCPOPT_WSCALE && len == 3) {
			UINT8 ws = opts[i + 2];
			out->wscale = (ws <= 14) ? ws : 14;
		} else if (kind == CBCC_TCPOPT_SACK_PERM && len == 2) {
			out->sack_perm = 1;
		} else if (kind == CBCC_TCPOPT_TIMESTAMP && len == 10) {
			out->has_ts = 1;
			out->tsval = cbcc_rd32_be(opts + i + 2);
			out->tsecr = cbcc_rd32_be(opts + i + 6);
		} else if (kind == CBCC_TCPOPT_SACK && len >= 10 && ((len - 2) % 8) == 0) {
			UINT16 n = (UINT16)((len - 2) / 8);
			for (UINT16 k = 0; k < n && out->num_sacks < CBCC_MAX_SACK_BLOCKS; k++) {
				UINT16 boff = (UINT16)(i + 2 + k * 8);
				out->sacks[out->num_sacks].left = cbcc_rd32_be(opts + boff);
				out->sacks[out->num_sacks].right = cbcc_rd32_be(opts + boff + 4);
				out->num_sacks++;
			}
		}
		i = (UINT16)(i + len);
	}
}

/* Parse IPv4 or IPv6 + TCP headers from a NET_BUFFER whose current data offset
 * points at byte 0 of the IP header. */
static __inline BOOLEAN cbcc_parse_ip_tcp(PNET_BUFFER nb, UINT16 expected_family,
					  struct cbcc_parsed_pkt *out)
{
	UINT8 hdr[128];
	ULONG total = NET_BUFFER_DATA_LENGTH(nb);

	RtlZeroMemory(out, sizeof(*out));
	out->wscale = 0xFF;
	out->family = expected_family;
	out->total_len = total;

	if (expected_family == WIN_AF_INET) {
		if (total < 40)
			return FALSE;
		ULONG peek = (total < sizeof(hdr)) ? total : sizeof(hdr);
		if (!cbcc_nb_copy_out(nb, 0, hdr, peek))
			return FALSE;
		if ((hdr[0] >> 4) != 4)
			return FALSE;
		UINT16 ihl = (UINT16)((hdr[0] & 0x0FU) * 4U);
		if (ihl < 20 || ihl > 60 || total < (ULONG)ihl + 20U)
			return FALSE;
		/* Reject fragmented IPv4 packets */
		UINT16 frag = cbcc_rd16_be(hdr + 6);
		if ((frag & 0x3FFFU) != 0)
			return FALSE;
		if (hdr[9] != CBCC_IPPROTO_TCP)
			return FALSE;
		UINT16 ip_tot = cbcc_rd16_be(hdr + 2);
		/* LSOv2 outbound packets (>65535 bytes) wrap or zero 16-bit ip_tot;
		 * only trim trailing L2 padding on small frames (<1600B). */
		ULONG eff_tot = (total < 1600U && ip_tot >= (UINT16)(ihl + 20U) && ip_tot <= total)
					? (ULONG)ip_tot
					: total;
		out->ip_hdr_len = ihl;
		out->ip_tos = hdr[1];
		out->ip_ttl = hdr[8];
		RtlCopyMemory(out->src_addr, hdr + 12, 4);
		RtlCopyMemory(out->dst_addr, hdr + 16, 4);
		out->total_len = eff_tot;
	} else if (expected_family == WIN_AF_INET6) {
		if (total < 60)
			return FALSE;
		ULONG peek = (total < sizeof(hdr)) ? total : sizeof(hdr);
		if (!cbcc_nb_copy_out(nb, 0, hdr, peek))
			return FALSE;
		if ((hdr[0] >> 4) != 6)
			return FALSE;
		/* Only handle direct TCP next-header (no extension headers) */
		if (hdr[6] != CBCC_IPPROTO_TCP)
			return FALSE;
		UINT16 ip6_pay = cbcc_rd16_be(hdr + 4);
		ULONG eff_tot = (total < 1600U && ip6_pay >= 20U && (ULONG)ip6_pay + 40U <= total)
					? ((ULONG)ip6_pay + 40U)
					: total;
		out->ip_hdr_len = 40;
		out->ip_tos = (UINT8)(((hdr[0] & 0x0FU) << 4) | (hdr[1] >> 4));
		out->ip_ttl = hdr[7];
		RtlCopyMemory(out->src_addr, hdr + 8, 16);
		RtlCopyMemory(out->dst_addr, hdr + 24, 16);
		out->total_len = eff_tot;
	} else {
		return FALSE;
	}

	UINT8 tcp_buf[60];
	if (out->ip_hdr_len + 20U > out->total_len)
		return FALSE;
	ULONG tcp_peek = out->total_len - out->ip_hdr_len;
	if (tcp_peek > sizeof(tcp_buf))
		tcp_peek = sizeof(tcp_buf);
	if (!cbcc_nb_copy_out(nb, out->ip_hdr_len, tcp_buf, tcp_peek))
		return FALSE;

	UINT16 thl = (UINT16)((tcp_buf[12] >> 4) * 4U);
	if (thl < 20 || thl > 60 || (ULONG)out->ip_hdr_len + thl > out->total_len)
		return FALSE;

	out->tcp_hdr_len = thl;
	out->src_port = cbcc_rd16_be(tcp_buf + 0);
	out->dst_port = cbcc_rd16_be(tcp_buf + 2);
	out->seq = cbcc_rd32_be(tcp_buf + 4);
	out->ack = cbcc_rd32_be(tcp_buf + 8);
	out->tcp_flags = tcp_buf[13];
	out->window = cbcc_rd16_be(tcp_buf + 14);
	out->payload_len = out->total_len - out->ip_hdr_len - thl;

	if (thl > 20)
		cbcc_parse_tcp_opts(tcp_buf + 20, (UINT16)(thl - 20), out);

	return TRUE;
}

/* ----------------------------------------------------- RFC 1071 Checksums */

static __inline UINT32 cbcc_csum_add(UINT32 sum, const UINT8 *buf, ULONG len)
{
	ULONG i = 0;
	while (i + 1 < len) {
		sum += ((UINT32)buf[i] << 8) | (UINT32)buf[i + 1];
		i += 2;
	}
	if (i < len)
		sum += ((UINT32)buf[i] << 8);
	return sum;
}

static __inline UINT16 cbcc_csum_finish(UINT32 sum)
{
	while (sum >> 16)
		sum = (sum & 0xFFFFU) + (sum >> 16);
	return (UINT16)(~sum & 0xFFFFU);
}

static __inline VOID cbcc_finalize_checksums(UINT8 *pkt, ULONG total_len, UINT16 family,
					     UINT16 ip_hdr_len)
{
	ULONG tcp_len = total_len - ip_hdr_len;
	UINT8 *tcp = pkt + ip_hdr_len;

	/* Zero TCP checksum field first */
	tcp[16] = 0;
	tcp[17] = 0;

	UINT32 sum = 0;
	if (family == WIN_AF_INET) {
		/* IPv4 header checksum */
		pkt[10] = 0;
		pkt[11] = 0;
		UINT16 ip_ck = cbcc_csum_finish(cbcc_csum_add(0, pkt, ip_hdr_len));
		cbcc_wr16_be(pkt + 10, ip_ck);

		/* IPv4 TCP pseudo-header */
		sum = cbcc_csum_add(sum, pkt + 12, 8);
		sum += CBCC_IPPROTO_TCP;
		sum += (UINT32)tcp_len;
	} else {
		/* IPv6 TCP pseudo-header */
		sum = cbcc_csum_add(sum, pkt + 8, 32);
		sum += (UINT32)(tcp_len >> 16);
		sum += (UINT32)(tcp_len & 0xFFFFU);
		sum += CBCC_IPPROTO_TCP;
	}

	sum = cbcc_csum_add(sum, tcp, tcp_len);
	UINT16 tcp_ck = cbcc_csum_finish(sum);
	cbcc_wr16_be(tcp + 16, tcp_ck);
}

/* Strip SACK options in-place from a copied TCP header by replacing them with NOPs. */
static __inline VOID cbcc_strip_sack_opts_inplace(UINT8 *tcp, UINT16 tcp_hdr_len)
{
	if (tcp_hdr_len <= 20)
		return;
	UINT8 *opts = tcp + 20;
	UINT16 opt_len = (UINT16)(tcp_hdr_len - 20);
	UINT16 i = 0;
	while (i < opt_len) {
		UINT8 kind = opts[i];
		if (kind == CBCC_TCPOPT_EOL)
			break;
		if (kind == CBCC_TCPOPT_NOP) {
			i++;
			continue;
		}
		if (i + 1 >= opt_len)
			break;
		UINT8 len = opts[i + 1];
		if (len < 2 || i + len > opt_len)
			break;
		if (kind == CBCC_TCPOPT_SACK) {
			for (UINT16 k = 0; k < len; k++)
				opts[i + k] = CBCC_TCPOPT_NOP;
		}
		i = (UINT16)(i + len);
	}
}

/* Build an IPv4/IPv6 + TCP header into `buf` (returns header length = ip_len + tcp_len).
 * Caller copies `payload_len` bytes right after the returned offset, then calls
 * `cbcc_finalize_checksums(buf, hdr_len + payload_len, family, ip_len)`. */
static __inline UINT16 cbcc_build_headers(
	UINT8 *buf,
	UINT16 family,
	const UINT8 src_addr[16],
	const UINT8 dst_addr[16],
	UINT16 src_port,
	UINT16 dst_port,
	UINT32 seq,
	UINT32 ack,
	UINT8 tcp_flags,
	UINT16 window,
	UINT16 ip_id,
	UINT8 tos_ecn,
	UINT8 ttl,
	BOOLEAN include_ts,
	UINT32 tsval,
	UINT32 tsecr,
	UINT32 payload_len,
	UINT16 *out_ip_len)
{
	UINT16 ip_len = (family == WIN_AF_INET) ? 20U : 40U;
	UINT16 tcp_len = include_ts ? 32U : 20U;
	UINT32 total_len = (UINT32)ip_len + (UINT32)tcp_len + payload_len;

	if (family == WIN_AF_INET) {
		buf[0] = 0x45;
		buf[1] = tos_ecn;
		cbcc_wr16_be(buf + 2, (UINT16)total_len);
		cbcc_wr16_be(buf + 4, ip_id);
		cbcc_wr16_be(buf + 6, 0x4000U); /* DF */
		buf[8] = ttl ? ttl : 64;
		buf[9] = CBCC_IPPROTO_TCP;
		buf[10] = 0;
		buf[11] = 0;
		RtlCopyMemory(buf + 12, src_addr, 4);
		RtlCopyMemory(buf + 16, dst_addr, 4);
	} else {
		UINT32 vtf = 0x60000000U | (((UINT32)tos_ecn) << 20);
		cbcc_wr32_be(buf + 0, vtf);
		cbcc_wr16_be(buf + 4, (UINT16)(tcp_len + payload_len));
		buf[6] = CBCC_IPPROTO_TCP;
		buf[7] = ttl ? ttl : 64;
		RtlCopyMemory(buf + 8, src_addr, 16);
		RtlCopyMemory(buf + 24, dst_addr, 16);
	}

	UINT8 *tcp = buf + ip_len;
	cbcc_wr16_be(tcp + 0, src_port);
	cbcc_wr16_be(tcp + 2, dst_port);
	cbcc_wr32_be(tcp + 4, seq);
	cbcc_wr32_be(tcp + 8, ack);
	tcp[12] = (UINT8)((tcp_len / 4U) << 4);
	tcp[13] = tcp_flags;
	cbcc_wr16_be(tcp + 14, window);
	tcp[16] = 0;
	tcp[17] = 0;
	tcp[18] = 0;
	tcp[19] = 0;

	if (include_ts) {
		tcp[20] = CBCC_TCPOPT_NOP;
		tcp[21] = CBCC_TCPOPT_NOP;
		tcp[22] = CBCC_TCPOPT_TIMESTAMP;
		tcp[23] = 10;
		cbcc_wr32_be(tcp + 24, tsval);
		cbcc_wr32_be(tcp + 28, tsecr);
	}

	*out_ip_len = ip_len;
	return (UINT16)(ip_len + tcp_len);
}

#endif /* CBCC_WIN_PKT_H */
