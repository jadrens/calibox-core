/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Calibox Windows x86_64 WFP Fake-TCP kernel callout driver (ftcp-win.sys).
 *
 * Wire & user-space envelope contract (100% compatible with Linux adtp_mimic.c):
 * - Outbound UDP on a registered local source port whose payload begins with:
 *     [0..2]  = "MM"
 *     [2]     = 0x80 | header_len (20..=60, multiple of 4)
 *     [3]     = tcp_flags
 *     [4..8]  = seq (big-endian)
 *     [8..12] = ack_seq (big-endian)
 *     [12..]  = TCP options (header_len - 20 bytes) + payload
 *   is rewritten into a valid IPv4/IPv6 TCP packet in a fresh NonPagedPoolNx
 *   buffer with exact RFC 793/8200 TCP checksum and injected via
 *   FwpsInjectNetworkSendAsync0; the original UDP NBL is blocked + absorbed.
 *   Plain UDP (non-"MM" or without 0x80) on a registered port passes through
 *   untouched (supporting allow-udp-fallback).
 * - Loopback packets where both sport and dport have CBFTCP_F_LOOPBACK also
 *   undergo symmetric TCP -> UDP("MM", no 0x80, valid nonzero UDP checksum)
 *   conversion before reinjection so 127.0.0.1 / [::1] self-tests run without
 *   kernel TCP RSTs.
 * - Inbound TCP on a registered local destination port is intercepted at
 *   FWPM_LAYER_INBOUND_IPPACKET_V4/V6 (before tcpip.sys TCP state processing,
 *   guaranteeing 0 kernel TCP RSTs), rewritten into a UDP("MM", doff_bytes
 *   without 0x80) packet with valid nonzero RFC 768/8200 UDP checksum in a
 *   fresh NonPagedPoolNx buffer, and injected via FwpsInjectNetworkReceiveAsync0;
 *   the original TCP NBL is blocked + absorbed.
 */

#include "wfp_shim.h"
#include "cbftcp_ioctl.h"

#define CBFTCP_POOL_TAG     0x46544243UL /* 'CBTF' */
#define CBFTCP_MAX_PKT_LEN  65535u
#define CBFTCP_BITMAP_WORDS 1024u        /* 65536 / 64 */

/* =========================================================================
 * Driver-unique WFP GUIDs
 * ========================================================================= */

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a101} */
static const GUID CBFTCP_PROVIDER_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x01}
};

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a102} */
static const GUID CBFTCP_SUBLAYER_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x02}
};

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a111} */
static const GUID CBFTCP_CALLOUT_OUT_V4_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x11}
};

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a112} */
static const GUID CBFTCP_CALLOUT_OUT_V6_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x12}
};

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a113} */
static const GUID CBFTCP_CALLOUT_IN_V4_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x13}
};

/* {6d8c4d1a-4b22-4c9a-9a35-10f4c2b8a114} */
static const GUID CBFTCP_CALLOUT_IN_V6_GUID = {
    0x6d8c4d1a, 0x4b22, 0x4c9a, {0x9a, 0x35, 0x10, 0xf4, 0xc2, 0xb8, 0xa1, 0x14}
};

/* =========================================================================
 * Global driver state
 * ========================================================================= */

typedef struct _CBFTCP_PORT_SLOT {
    BOOLEAN      in_use;
    UINT16       port;
    UINT16       flags;
    PFILE_OBJECT owner; /* NULL if CBFTCP_F_PERSIST */
} CBFTCP_PORT_SLOT;

typedef struct _CBFTCP_INJECT_CTX {
    PMDL  mdl;
    UINT8 data[]; /* Packet bytes immediately follow */
} CBFTCP_INJECT_CTX;

static PDEVICE_OBJECT g_device_obj = NULL;
static BOOLEAN        g_symlink_created = FALSE;
static HANDLE         g_engine_handle = NULL;
static HANDLE         g_inj_v4 = NULL;
static HANDLE         g_inj_v6 = NULL;
static NDIS_HANDLE    g_nbl_pool = NULL;

static UINT32 g_callout_out_v4_id = 0;
static UINT32 g_callout_out_v6_id = 0;
static UINT32 g_callout_in_v4_id = 0;
static UINT32 g_callout_in_v6_id = 0;

static volatile LONG g_stopping = 0;
static volatile LONG g_inflight_injections = 0;
static KEVENT        g_drain_event;
static BOOLEAN       g_drain_event_init = FALSE;

static KSPIN_LOCK       g_port_lock;
static CBFTCP_PORT_SLOT g_ports[CBFTCP_MAX_PORTS];
static volatile LONG    g_active_port_count = 0;

/* Lock-free O(1) bitmaps indexed by host-order port (0..65535) */
static volatile LONG64 g_bitmap_v4[CBFTCP_BITMAP_WORDS];
static volatile LONG64 g_bitmap_v6[CBFTCP_BITMAP_WORDS];
static volatile LONG64 g_bitmap_lo[CBFTCP_BITMAP_WORDS];

/* Atomic 64-bit statistics */
static volatile LONG64 g_stat_tx_converted_v4 = 0;
static volatile LONG64 g_stat_tx_converted_v6 = 0;
static volatile LONG64 g_stat_tx_udp_passthrough = 0;
static volatile LONG64 g_stat_rx_converted_v4 = 0;
static volatile LONG64 g_stat_rx_converted_v6 = 0;
static volatile LONG64 g_stat_rx_dropped_bad = 0;
static volatile LONG64 g_stat_inject_errors = 0;
static volatile LONG64 g_stat_loopback_converted = 0;

/* =========================================================================
 * Lock-free bitmap & byte-order helpers
 * ========================================================================= */

static inline UINT16 rd_be16(const UINT8 *p)
{
    return (UINT16)(((UINT16)p[0] << 8) | (UINT16)p[1]);
}

static inline VOID wr_be16(UINT8 *p, UINT16 v)
{
    p[0] = (UINT8)(v >> 8);
    p[1] = (UINT8)(v & 0xFFu);
}

static inline UINT16 cbftcp_htons(UINT16 v)
{
    return (UINT16)((v << 8) | (v >> 8));
}

static inline VOID bitmap_set(volatile LONG64 *bm, UINT16 port)
{
    InterlockedOr64(&bm[port >> 6], (LONG64)(1ULL << (port & 63u)));
}

static inline VOID bitmap_clear(volatile LONG64 *bm, UINT16 port)
{
    InterlockedAnd64(&bm[port >> 6], ~(LONG64)(1ULL << (port & 63u)));
}

static inline BOOLEAN bitmap_test(const volatile LONG64 *bm, UINT16 port)
{
    UINT64 word = (UINT64)bm[port >> 6];
    return (word & (1ULL << (port & 63u))) != 0;
}

static VOID port_slot_apply_bitmaps(UINT16 port, UINT16 flags, BOOLEAN enable)
{
    if (enable) {
        if (flags & CBFTCP_F_IPV4)     bitmap_set(g_bitmap_v4, port);
        if (flags & CBFTCP_F_IPV6)     bitmap_set(g_bitmap_v6, port);
        if (flags & CBFTCP_F_LOOPBACK) bitmap_set(g_bitmap_lo, port);
    } else {
        bitmap_clear(g_bitmap_v4, port);
        bitmap_clear(g_bitmap_v6, port);
        bitmap_clear(g_bitmap_lo, port);
    }
}

/* =========================================================================
 * RFC 1071 / 768 / 793 / 8200 checksum helpers (little-endian raw word sum)
 * ========================================================================= */

static UINT64 csum_add_bytes(UINT64 sum, const UINT8 *buf, UINT32 len)
{
    UINT32 i = 0;
    while (i + 1u < len) {
        sum += (UINT16)((UINT16)buf[i] | ((UINT16)buf[i + 1u] << 8));
        i += 2u;
    }
    if (i < len) {
        sum += (UINT16)buf[i];
    }
    return sum;
}

static UINT16 csum_fold(UINT64 sum)
{
    while (sum >> 16) {
        sum = (sum & 0xFFFFULL) + (sum >> 16);
    }
    return (UINT16)(~(UINT16)sum);
}

static VOID write_csum_le16(UINT8 *dst, UINT16 csum)
{
    dst[0] = (UINT8)(csum & 0xFFu);
    dst[1] = (UINT8)(csum >> 8);
}

static VOID update_ipv4_hdr_csum(UINT8 *ip, UINT32 ip_hdr_len)
{
    ip[10] = 0;
    ip[11] = 0;
    UINT64 sum = csum_add_bytes(0, ip, ip_hdr_len);
    write_csum_le16(ip + 10, csum_fold(sum));
}

static UINT64 compute_pseudo_sum(const UINT8 *ip, BOOLEAN is_v6, UINT8 proto, UINT16 l4_len)
{
    UINT64 sum = 0;
    if (is_v6) {
        /* IPv6 saddr [8..24], daddr [24..40] */
        sum = csum_add_bytes(sum, ip + 8, 32);
    } else {
        /* IPv4 saddr [12..16], daddr [16..20] */
        sum = csum_add_bytes(sum, ip + 12, 8);
    }
    sum += cbftcp_htons((UINT16)proto);
    sum += cbftcp_htons(l4_len);
    return sum;
}

/* =========================================================================
 * In-buffer packet rewriters (UDP("MM",0x80|hlen) <-> TCP)
 * ========================================================================= */

static VOID rewrite_udp_to_tcp(UINT8 *pkt, BOOLEAN is_v6, UINT32 ip_hdr_len, UINT16 l4_len)
{
    UINT8 *l4 = pkt + ip_hdr_len;
    UINT8  header_len = (UINT8)(l4[10] & 0x7Fu);
    UINT8  tcp_flags  = (UINT8)(l4[11] & 0x3Fu);
    UINT8  seq_bytes[4];
    UINT8  ack_bytes[4];

    RtlCopyMemory(seq_bytes, l4 + 12, 4);
    RtlCopyMemory(ack_bytes, l4 + 16, 4);

    if (is_v6) {
        pkt[6] = IPPROTO_TCP;
    } else {
        pkt[9] = IPPROTO_TCP;
        update_ipv4_hdr_csum(pkt, ip_hdr_len);
    }

    /* l4[0..2] = sport_be, l4[2..4] = dport_be remain in place */
    RtlCopyMemory(l4 + 4, seq_bytes, 4);
    RtlCopyMemory(l4 + 8, ack_bytes, 4);
    l4[12] = (UINT8)((header_len / 4u) << 4);
    l4[13] = tcp_flags;
    l4[14] = 0xFFu; /* window = htons(65535) */
    l4[15] = 0xFFu;
    l4[16] = 0;     /* checksum placeholder */
    l4[17] = 0;
    l4[18] = 0;     /* urgent pointer */
    l4[19] = 0;

    UINT64 sum = compute_pseudo_sum(pkt, is_v6, IPPROTO_TCP, l4_len);
    sum = csum_add_bytes(sum, l4, l4_len);
    write_csum_le16(l4 + 16, csum_fold(sum));
}

static VOID rewrite_tcp_to_udp(UINT8 *pkt, BOOLEAN is_v6, UINT32 ip_hdr_len, UINT16 l4_len)
{
    UINT8 *l4 = pkt + ip_hdr_len;
    UINT8  doff_bytes = (UINT8)((l4[12] >> 4) * 4u);
    UINT8  tcp_flags  = l4[13];
    UINT8  seq_bytes[4];
    UINT8  ack_bytes[4];

    RtlCopyMemory(seq_bytes, l4 + 4, 4);
    RtlCopyMemory(ack_bytes, l4 + 8, 4);

    if (is_v6) {
        pkt[6] = IPPROTO_UDP;
    } else {
        pkt[9] = IPPROTO_UDP;
        update_ipv4_hdr_csum(pkt, ip_hdr_len);
    }

    /* l4[0..2] = sport_be, l4[2..4] = dport_be remain in place */
    wr_be16(l4 + 4, l4_len);
    l4[6] = 0; /* UDP checksum placeholder */
    l4[7] = 0;
    l4[8] = 'M';
    l4[9] = 'M';
    l4[10] = doff_bytes; /* bit 7 = 0 */
    l4[11] = tcp_flags;
    RtlCopyMemory(l4 + 12, seq_bytes, 4);
    RtlCopyMemory(l4 + 16, ack_bytes, 4);

    UINT64 sum = compute_pseudo_sum(pkt, is_v6, IPPROTO_UDP, l4_len);
    sum = csum_add_bytes(sum, l4, l4_len);
    UINT16 csum = csum_fold(sum);
    if (csum == 0) {
        csum = 0xFFFFu; /* RFC 768 / RFC 8200 mandatory nonzero UDP checksum */
    }
    write_csum_le16(l4 + 6, csum);
}

/* =========================================================================
 * Async injection helper & completion callback
 * ========================================================================= */

static VOID NTAPI cbftcp_inject_complete(
    VOID            *context,
    NET_BUFFER_LIST *netBufferList,
    BOOLEAN          dispatchLevel
)
{
    CBFTCP_INJECT_CTX *ctx = (CBFTCP_INJECT_CTX *)context;

    if (netBufferList != NULL) {
        if (!NT_SUCCESS(netBufferList->Status)) {
            InterlockedIncrement64(&g_stat_inject_errors);
        }
        FwpsFreeNetBufferList0(netBufferList);
    }

    if (ctx != NULL) {
        if (ctx->mdl != NULL) {
            IoFreeMdl(ctx->mdl);
        }
        ExFreePoolWithTag(ctx, CBFTCP_POOL_TAG);
    }

    if (InterlockedDecrement(&g_inflight_injections) == 0) {
        KeSetEvent(&g_drain_event, IO_NO_INCREMENT, FALSE);
    }
}

static CBFTCP_INJECT_CTX *alloc_packet_copy(PNET_BUFFER nb, UINT32 copy_len)
{
    CBFTCP_INJECT_CTX *ctx = (CBFTCP_INJECT_CTX *)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        sizeof(CBFTCP_INJECT_CTX) + copy_len,
        CBFTCP_POOL_TAG
    );
    if (ctx == NULL) {
        return NULL;
    }
    ctx->mdl = NULL;

    PVOID ptr = NdisGetDataBuffer(nb, copy_len, ctx->data, 1, 0);
    if (ptr == NULL) {
        ExFreePoolWithTag(ctx, CBFTCP_POOL_TAG);
        return NULL;
    }
    if (ptr != ctx->data) {
        RtlCopyMemory(ctx->data, ptr, copy_len);
    }
    return ctx;
}

static NTSTATUS inject_ctx_packet(
    CBFTCP_INJECT_CTX *ctx,
    UINT32             pkt_len,
    BOOLEAN            is_v6,
    BOOLEAN            is_inbound,
    COMPARTMENT_ID     comp_id,
    IF_INDEX           if_idx,
    IF_INDEX           sub_if_idx
)
{
    HANDLE           inj_handle = is_v6 ? g_inj_v6 : g_inj_v4;
    NET_BUFFER_LIST *new_nbl = NULL;
    NTSTATUS         status;

    ctx->mdl = IoAllocateMdl(ctx->data, pkt_len, FALSE, FALSE, NULL);
    if (ctx->mdl == NULL) {
        ExFreePoolWithTag(ctx, CBFTCP_POOL_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(ctx->mdl);

    status = FwpsAllocateNetBufferAndNetBufferList0(
        g_nbl_pool,
        0,
        0,
        ctx->mdl,
        0,
        pkt_len,
        &new_nbl
    );
    if (!NT_SUCCESS(status)) {
        IoFreeMdl(ctx->mdl);
        ExFreePoolWithTag(ctx, CBFTCP_POOL_TAG);
        return status;
    }

    InterlockedIncrement(&g_inflight_injections);
    if (is_inbound) {
        status = FwpsInjectNetworkReceiveAsync0(
            inj_handle,
            NULL,
            0,
            comp_id,
            if_idx,
            sub_if_idx,
            new_nbl,
            cbftcp_inject_complete,
            ctx
        );
    } else {
        status = FwpsInjectNetworkSendAsync0(
            inj_handle,
            NULL,
            0,
            comp_id,
            new_nbl,
            cbftcp_inject_complete,
            ctx
        );
    }

    if (!NT_SUCCESS(status)) {
        InterlockedIncrement64(&g_stat_inject_errors);
        FwpsFreeNetBufferList0(new_nbl);
        IoFreeMdl(ctx->mdl);
        ExFreePoolWithTag(ctx, CBFTCP_POOL_TAG);
        if (InterlockedDecrement(&g_inflight_injections) == 0) {
            KeSetEvent(&g_drain_event, IO_NO_INCREMENT, FALSE);
        }
    }

    return status;
}

/* =========================================================================
 * Helper to extract fixed/metadata fields safely with bounds checks
 * ========================================================================= */

static UINT32 get_fixed_u32(
    const FWPS_INCOMING_VALUES0 *inFixedValues,
    UINT32                       idx,
    UINT32                       fallback
)
{
    if (inFixedValues != NULL &&
        inFixedValues->incomingValue != NULL &&
        idx < inFixedValues->valueCount &&
        inFixedValues->incomingValue[idx].value.type == FWP_UINT32) {
        return inFixedValues->incomingValue[idx].value.uint32;
    }
    return fallback;
}

static COMPARTMENT_ID get_compartment_id(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    UINT32                                fixed_idx
)
{
    if (inMetaValues != NULL &&
        (inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_COMPARTMENT_ID) != 0) {
        return (COMPARTMENT_ID)inMetaValues->compartmentId;
    }
    return (COMPARTMENT_ID)get_fixed_u32(inFixedValues, fixed_idx, UNSPECIFIED_COMPARTMENT_ID);
}

static VOID set_absorb_block(FWPS_CLASSIFY_OUT0 *classifyOut)
{
    classifyOut->actionType = FWP_ACTION_BLOCK;
    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
}

/* =========================================================================
 * Outbound IP Packet Classify (V4 & V6)
 * ========================================================================= */

static BOOLEAN inspect_outbound_nb(
    PNET_BUFFER nb,
    BOOLEAN     is_v6,
    UINT32     *out_ip_hdr_len,
    UINT16     *out_l4_len,
    UINT16     *out_sport,
    UINT16     *out_dport,
    BOOLEAN    *out_is_udp_passthrough
)
{
    UINT8  peek_buf[80];
    UINT32 pkt_len = NET_BUFFER_DATA_LENGTH(nb);
    UINT32 min_len = is_v6 ? 60u : 40u;

    *out_is_udp_passthrough = FALSE;
    if (pkt_len < min_len || pkt_len > CBFTCP_MAX_PKT_LEN) {
        return FALSE;
    }

    UINT32 peek_len = is_v6 ? 60u : (pkt_len < 80u ? pkt_len : 80u);
    const UINT8 *hdr = (const UINT8 *)NdisGetDataBuffer(nb, peek_len, peek_buf, 1, 0);
    if (hdr == NULL) {
        return FALSE;
    }

    UINT32 ip_hdr_len;
    UINT16 l4_len;
    if (is_v6) {
        if ((hdr[0] >> 4) != 6u || hdr[6] != IPPROTO_UDP) {
            return FALSE;
        }
        ip_hdr_len = 40u;
        l4_len = rd_be16(hdr + 4);
        if (l4_len < 20u || (UINT32)l4_len + 40u > pkt_len) {
            return FALSE;
        }
    } else {
        if ((hdr[0] >> 4) != 4u) {
            return FALSE;
        }
        ip_hdr_len = (UINT32)(hdr[0] & 0x0Fu) * 4u;
        if (ip_hdr_len < 20u || ip_hdr_len > 60u || peek_len < ip_hdr_len + 20u) {
            return FALSE;
        }
        if (hdr[9] != IPPROTO_UDP) {
            return FALSE;
        }
        if ((rd_be16(hdr + 6) & 0x3FFFu) != 0) {
            return FALSE; /* IPv4 fragment */
        }
        UINT16 tot_len = rd_be16(hdr + 2);
        if (tot_len < ip_hdr_len + 20u || tot_len > pkt_len) {
            return FALSE;
        }
        l4_len = (UINT16)(tot_len - ip_hdr_len);
    }

    const UINT8 *l4 = hdr + ip_hdr_len;
    UINT16 sport = rd_be16(l4);
    UINT16 dport = rd_be16(l4 + 2);

    if (!bitmap_test(is_v6 ? g_bitmap_v6 : g_bitmap_v4, sport)) {
        return FALSE;
    }

    if (l4[8] != 'M' || l4[9] != 'M' || (l4[10] & 0x80u) == 0) {
        *out_is_udp_passthrough = TRUE;
        return FALSE;
    }

    UINT8 header_len = (UINT8)(l4[10] & 0x7Fu);
    if (header_len < 20u || header_len > 60u || (header_len & 3u) != 0 || header_len > l4_len) {
        *out_is_udp_passthrough = TRUE;
        return FALSE;
    }

    *out_ip_hdr_len = ip_hdr_len;
    *out_l4_len     = l4_len;
    *out_sport      = sport;
    *out_dport      = dport;
    return TRUE;
}

static VOID classify_outbound_common(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    FWPS_CLASSIFY_OUT0                   *classifyOut,
    BOOLEAN                               is_v6
)
{
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }

    if (g_stopping != 0 || g_active_port_count == 0 || layerData == NULL) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT32 flags = get_fixed_u32(
        inFixedValues,
        FWPS_FIELDS_OUTBOUND_IPPACKET_V4_FLAGS,
        0
    );
    if ((flags & (FWP_CONDITION_FLAG_IS_FRAGMENT | FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP)) != 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }
    BOOLEAN is_loopback = (flags & FWP_CONDITION_FLAG_IS_LOOPBACK) != 0;

    NET_BUFFER_LIST *nbl = (NET_BUFFER_LIST *)layerData;
    HANDLE inj_handle = is_v6 ? g_inj_v6 : g_inj_v4;
    FWPS_PACKET_INJECTION_STATE inj_state = FwpsQueryPacketInjectionState0(inj_handle, nbl, NULL);
    if (inj_state == FWPS_PACKET_INJECTED_BY_SELF ||
        inj_state == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    PNET_BUFFER first_nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (first_nb == NULL) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    /* Fast path: check if ANY NB in this NBL needs conversion */
    BOOLEAN any_match = FALSE;
    UINT32  first_ip_hdr_len = 0;
    UINT16  first_l4_len = 0;
    UINT16  first_sport = 0;
    UINT16  first_dport = 0;

    if (NET_BUFFER_NEXT_NB(first_nb) == NULL) {
        BOOLEAN udp_pt = FALSE;
        if (!inspect_outbound_nb(first_nb, is_v6, &first_ip_hdr_len, &first_l4_len,
                                 &first_sport, &first_dport, &udp_pt)) {
            if (udp_pt) {
                InterlockedIncrement64(&g_stat_tx_udp_passthrough);
            }
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
        any_match = TRUE;
    } else {
        for (PNET_BUFFER nb = first_nb; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
            UINT32  ihl = 0;
            UINT16  l4l = 0, sp = 0, dp = 0;
            BOOLEAN udp_pt = FALSE;
            if (inspect_outbound_nb(nb, is_v6, &ihl, &l4l, &sp, &dp, &udp_pt)) {
                any_match = TRUE;
                break;
            }
        }
        if (!any_match) {
            /* Count plain UDP passthrough on registered ports for batched NBL */
            for (PNET_BUFFER nb = first_nb; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
                UINT32  ihl = 0;
                UINT16  l4l = 0, sp = 0, dp = 0;
                BOOLEAN udp_pt = FALSE;
                (VOID)inspect_outbound_nb(nb, is_v6, &ihl, &l4l, &sp, &dp, &udp_pt);
                if (udp_pt) {
                    InterlockedIncrement64(&g_stat_tx_udp_passthrough);
                }
            }
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
    }

    COMPARTMENT_ID comp_id = get_compartment_id(
        inFixedValues,
        inMetaValues,
        FWPS_FIELDS_OUTBOUND_IPPACKET_V4_COMPARTMENT_ID
    );

    /* Convert & reinject each NB in fresh NonPagedPoolNx buffers */
    for (PNET_BUFFER nb = first_nb; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        UINT32  ip_hdr_len = 0;
        UINT16  l4_len = 0, sport = 0, dport = 0;
        BOOLEAN udp_pt = FALSE;
        BOOLEAN do_convert;

        if (nb == first_nb && NET_BUFFER_NEXT_NB(first_nb) == NULL) {
            do_convert = TRUE;
            ip_hdr_len = first_ip_hdr_len;
            l4_len     = first_l4_len;
            sport      = first_sport;
            dport      = first_dport;
        } else {
            do_convert = inspect_outbound_nb(nb, is_v6, &ip_hdr_len, &l4_len,
                                             &sport, &dport, &udp_pt);
        }

        UINT32 copy_len = do_convert ? (ip_hdr_len + (UINT32)l4_len) : NET_BUFFER_DATA_LENGTH(nb);
        if (copy_len == 0 || copy_len > CBFTCP_MAX_PKT_LEN) {
            continue;
        }

        CBFTCP_INJECT_CTX *ctx = alloc_packet_copy(nb, copy_len);
        if (ctx == NULL) {
            InterlockedIncrement64(&g_stat_inject_errors);
            continue;
        }

        BOOLEAN did_loopback_sym = FALSE;
        if (do_convert) {
            rewrite_udp_to_tcp(ctx->data, is_v6, ip_hdr_len, l4_len);

            if (is_loopback &&
                bitmap_test(g_bitmap_lo, sport) &&
                bitmap_test(g_bitmap_lo, dport)) {
                rewrite_tcp_to_udp(ctx->data, is_v6, ip_hdr_len, l4_len);
                did_loopback_sym = TRUE;
            }
        } else if (udp_pt) {
            InterlockedIncrement64(&g_stat_tx_udp_passthrough);
        }

        NTSTATUS st = inject_ctx_packet(ctx, copy_len, is_v6, FALSE, comp_id, 0, 0);
        if (NT_SUCCESS(st) && do_convert) {
            if (is_v6) {
                InterlockedIncrement64(&g_stat_tx_converted_v6);
            } else {
                InterlockedIncrement64(&g_stat_tx_converted_v4);
            }
            if (did_loopback_sym) {
                InterlockedIncrement64(&g_stat_loopback_converted);
            }
        }
    }

    set_absorb_block(classifyOut);
}

static VOID NTAPI classify_outbound_v4(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    const FWPS_FILTER0                   *filter,
    UINT64                                flowContext,
    FWPS_CLASSIFY_OUT0                   *classifyOut
)
{
    classify_outbound_common(inFixedValues, inMetaValues, layerData, classifyOut, FALSE);
}

static VOID NTAPI classify_outbound_v6(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    const FWPS_FILTER0                   *filter,
    UINT64                                flowContext,
    FWPS_CLASSIFY_OUT0                   *classifyOut
)
{
    classify_outbound_common(inFixedValues, inMetaValues, layerData, classifyOut, TRUE);
}

/* =========================================================================
 * Inbound IP Packet Classify (V4 & V6)
 * ========================================================================= */

typedef enum _CBFTCP_RX_VERDICT {
    RX_VERDICT_IGNORE = 0,
    RX_VERDICT_CONVERT = 1,
    RX_VERDICT_DROP_BAD = 2
} CBFTCP_RX_VERDICT;

static CBFTCP_RX_VERDICT inspect_inbound_nb_retreated(
    PNET_BUFFER nb,
    BOOLEAN     is_v6,
    UINT32      ip_hdr_size,
    UINT16     *out_l4_len
)
{
    UINT8  peek_buf[80];
    UINT32 pkt_len = NET_BUFFER_DATA_LENGTH(nb);

    if (pkt_len < ip_hdr_size + 20u || pkt_len > CBFTCP_MAX_PKT_LEN) {
        return RX_VERDICT_IGNORE;
    }

    UINT32 peek_len = ip_hdr_size + 20u;
    const UINT8 *hdr = (const UINT8 *)NdisGetDataBuffer(nb, peek_len, peek_buf, 1, 0);
    if (hdr == NULL) {
        return RX_VERDICT_IGNORE;
    }

    if (is_v6) {
        if ((hdr[0] >> 4) != 6u || hdr[6] != IPPROTO_TCP) {
            return RX_VERDICT_IGNORE;
        }
    } else {
        if ((hdr[0] >> 4) != 4u) {
            return RX_VERDICT_IGNORE;
        }
        UINT32 ihl_bytes = (UINT32)(hdr[0] & 0x0Fu) * 4u;
        if (ihl_bytes != ip_hdr_size || hdr[9] != IPPROTO_TCP) {
            return RX_VERDICT_IGNORE;
        }
        if ((rd_be16(hdr + 6) & 0x3FFFu) != 0) {
            return RX_VERDICT_IGNORE; /* IPv4 fragment */
        }
    }

    const UINT8 *tcph = hdr + ip_hdr_size;
    UINT16 dport = rd_be16(tcph + 2);
    if (!bitmap_test(is_v6 ? g_bitmap_v6 : g_bitmap_v4, dport)) {
        return RX_VERDICT_IGNORE;
    }

    UINT16 l4_len;
    if (is_v6) {
        l4_len = rd_be16(hdr + 4);
        if (l4_len < 20u || (UINT32)l4_len + 40u > pkt_len) {
            return RX_VERDICT_DROP_BAD;
        }
    } else {
        UINT16 tot_len = rd_be16(hdr + 2);
        if (tot_len < ip_hdr_size + 20u || tot_len > pkt_len) {
            return RX_VERDICT_DROP_BAD;
        }
        l4_len = (UINT16)(tot_len - ip_hdr_size);
    }

    UINT8 doff = (UINT8)(tcph[12] >> 4);
    if (doff < 5u || (UINT32)doff * 4u > l4_len) {
        return RX_VERDICT_DROP_BAD;
    }

    *out_l4_len = l4_len;
    return RX_VERDICT_CONVERT;
}

static VOID classify_inbound_common(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    FWPS_CLASSIFY_OUT0                   *classifyOut,
    BOOLEAN                               is_v6
)
{
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }

    if (g_stopping != 0 || g_active_port_count == 0 || layerData == NULL || inMetaValues == NULL) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT32 flags = get_fixed_u32(
        inFixedValues,
        FWPS_FIELDS_INBOUND_IPPACKET_V4_FLAGS,
        0
    );
    if ((flags & (FWP_CONDITION_FLAG_IS_FRAGMENT | FWP_CONDITION_FLAG_IS_FRAGMENT_GROUP)) != 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    if ((inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_IP_HEADER_SIZE) == 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT32 ip_hdr_size = inMetaValues->ipHeaderSize;
    if (is_v6) {
        if (ip_hdr_size != 40u) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
    } else {
        if (ip_hdr_size < 20u || ip_hdr_size > 60u || (ip_hdr_size & 3u) != 0) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }
    }

    NET_BUFFER_LIST *nbl = (NET_BUFFER_LIST *)layerData;
    HANDLE inj_handle = is_v6 ? g_inj_v6 : g_inj_v4;
    FWPS_PACKET_INJECTION_STATE inj_state = FwpsQueryPacketInjectionState0(inj_handle, nbl, NULL);
    if (inj_state == FWPS_PACKET_INJECTED_BY_SELF ||
        inj_state == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    PNET_BUFFER first_nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (first_nb == NULL) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    /* Fast single-NB path (standard for inbound IP packets) */
    if (NET_BUFFER_NEXT_NB(first_nb) == NULL) {
        if (NdisRetreatNetBufferDataStart(first_nb, ip_hdr_size, 0, NULL) != NDIS_STATUS_SUCCESS) {
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }

        UINT16 l4_len = 0;
        CBFTCP_RX_VERDICT verdict = inspect_inbound_nb_retreated(
            first_nb, is_v6, ip_hdr_size, &l4_len
        );

        if (verdict == RX_VERDICT_IGNORE) {
            NdisAdvanceNetBufferDataStart(first_nb, ip_hdr_size, FALSE, NULL);
            classifyOut->actionType = FWP_ACTION_PERMIT;
            return;
        }

        if (verdict == RX_VERDICT_DROP_BAD) {
            NdisAdvanceNetBufferDataStart(first_nb, ip_hdr_size, FALSE, NULL);
            InterlockedIncrement64(&g_stat_rx_dropped_bad);
            set_absorb_block(classifyOut);
            return;
        }

        UINT32 copy_len = ip_hdr_size + (UINT32)l4_len;
        CBFTCP_INJECT_CTX *ctx = alloc_packet_copy(first_nb, copy_len);

        /* Immediately restore original NB data start before anything else */
        NdisAdvanceNetBufferDataStart(first_nb, ip_hdr_size, FALSE, NULL);

        if (ctx == NULL) {
            InterlockedIncrement64(&g_stat_inject_errors);
            set_absorb_block(classifyOut);
            return;
        }

        rewrite_tcp_to_udp(ctx->data, is_v6, ip_hdr_size, l4_len);

        COMPARTMENT_ID comp_id = get_compartment_id(
            inFixedValues,
            inMetaValues,
            FWPS_FIELDS_INBOUND_IPPACKET_V4_COMPARTMENT_ID
        );
        IF_INDEX if_idx = get_fixed_u32(
            inFixedValues,
            FWPS_FIELDS_INBOUND_IPPACKET_V4_INTERFACE_INDEX,
            0
        );
        IF_INDEX sub_if_idx = get_fixed_u32(
            inFixedValues,
            FWPS_FIELDS_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX,
            0
        );

        NTSTATUS st = inject_ctx_packet(
            ctx, copy_len, is_v6, TRUE, comp_id, if_idx, sub_if_idx
        );
        if (NT_SUCCESS(st)) {
            if (is_v6) {
                InterlockedIncrement64(&g_stat_rx_converted_v6);
            } else {
                InterlockedIncrement64(&g_stat_rx_converted_v4);
            }
        }
        set_absorb_block(classifyOut);
        return;
    }

    /* Multi-NB NBL fallback: check whether any NB matches our registered ports */
    BOOLEAN any_match = FALSE;
    for (PNET_BUFFER nb = first_nb; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        if (NdisRetreatNetBufferDataStart(nb, ip_hdr_size, 0, NULL) != NDIS_STATUS_SUCCESS) {
            continue;
        }
        UINT16 l4_len = 0;
        CBFTCP_RX_VERDICT v = inspect_inbound_nb_retreated(nb, is_v6, ip_hdr_size, &l4_len);
        NdisAdvanceNetBufferDataStart(nb, ip_hdr_size, FALSE, NULL);
        if (v != RX_VERDICT_IGNORE) {
            any_match = TRUE;
            break;
        }
    }

    if (!any_match) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    COMPARTMENT_ID comp_id = get_compartment_id(
        inFixedValues,
        inMetaValues,
        FWPS_FIELDS_INBOUND_IPPACKET_V4_COMPARTMENT_ID
    );
    IF_INDEX if_idx = get_fixed_u32(
        inFixedValues,
        FWPS_FIELDS_INBOUND_IPPACKET_V4_INTERFACE_INDEX,
        0
    );
    IF_INDEX sub_if_idx = get_fixed_u32(
        inFixedValues,
        FWPS_FIELDS_INBOUND_IPPACKET_V4_SUB_INTERFACE_INDEX,
        0
    );

    for (PNET_BUFFER nb = first_nb; nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        if (NdisRetreatNetBufferDataStart(nb, ip_hdr_size, 0, NULL) != NDIS_STATUS_SUCCESS) {
            continue;
        }
        UINT16 l4_len = 0;
        CBFTCP_RX_VERDICT v = inspect_inbound_nb_retreated(nb, is_v6, ip_hdr_size, &l4_len);
        if (v == RX_VERDICT_DROP_BAD) {
            NdisAdvanceNetBufferDataStart(nb, ip_hdr_size, FALSE, NULL);
            InterlockedIncrement64(&g_stat_rx_dropped_bad);
            continue;
        }
        UINT32 copy_len = (v == RX_VERDICT_CONVERT)
                              ? (ip_hdr_size + (UINT32)l4_len)
                              : NET_BUFFER_DATA_LENGTH(nb);
        CBFTCP_INJECT_CTX *ctx = (copy_len > 0 && copy_len <= CBFTCP_MAX_PKT_LEN)
                                     ? alloc_packet_copy(nb, copy_len)
                                     : NULL;
        NdisAdvanceNetBufferDataStart(nb, ip_hdr_size, FALSE, NULL);

        if (ctx == NULL) {
            InterlockedIncrement64(&g_stat_inject_errors);
            continue;
        }
        if (v == RX_VERDICT_CONVERT) {
            rewrite_tcp_to_udp(ctx->data, is_v6, ip_hdr_size, l4_len);
        }
        NTSTATUS st = inject_ctx_packet(
            ctx, copy_len, is_v6, TRUE, comp_id, if_idx, sub_if_idx
        );
        if (NT_SUCCESS(st) && v == RX_VERDICT_CONVERT) {
            if (is_v6) {
                InterlockedIncrement64(&g_stat_rx_converted_v6);
            } else {
                InterlockedIncrement64(&g_stat_rx_converted_v4);
            }
        }
    }

    set_absorb_block(classifyOut);
}

static VOID NTAPI classify_inbound_v4(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    const FWPS_FILTER0                   *filter,
    UINT64                                flowContext,
    FWPS_CLASSIFY_OUT0                   *classifyOut
)
{
    classify_inbound_common(inFixedValues, inMetaValues, layerData, classifyOut, FALSE);
}

static VOID NTAPI classify_inbound_v6(
    const FWPS_INCOMING_VALUES0          *inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    VOID                                 *layerData,
    const FWPS_FILTER0                   *filter,
    UINT64                                flowContext,
    FWPS_CLASSIFY_OUT0                   *classifyOut
)
{
    classify_inbound_common(inFixedValues, inMetaValues, layerData, classifyOut, TRUE);
}

static NTSTATUS NTAPI cbftcp_notify_fn(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID              *filterKey,
    FWPS_FILTER0            *filter
)
{
    return STATUS_SUCCESS;
}

/* =========================================================================
 * Port table management & IRP handlers
 * ========================================================================= */

static NTSTATUS handle_add_port(const CBFTCP_PORT_REQ *req, PFILE_OBJECT file_obj)
{
    if (req->port == 0 ||
        (req->flags & ~CBFTCP_F_VALID_MASK) != 0 ||
        (req->flags & (CBFTCP_F_IPV4 | CBFTCP_F_IPV6)) == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_port_lock, &irql);

    INT32 free_idx = -1;
    for (UINT32 i = 0; i < CBFTCP_MAX_PORTS; i++) {
        if (g_ports[i].in_use) {
            if (g_ports[i].port == req->port) {
                KeReleaseSpinLock(&g_port_lock, irql);
                return STATUS_ADDRESS_ALREADY_EXISTS;
            }
        } else if (free_idx < 0) {
            free_idx = (INT32)i;
        }
    }

    if (free_idx < 0) {
        KeReleaseSpinLock(&g_port_lock, irql);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_ports[free_idx].in_use = TRUE;
    g_ports[free_idx].port   = req->port;
    g_ports[free_idx].flags  = req->flags;
    g_ports[free_idx].owner  = (req->flags & CBFTCP_F_PERSIST) ? NULL : file_obj;

    port_slot_apply_bitmaps(req->port, req->flags, TRUE);
    InterlockedIncrement(&g_active_port_count);

    KeReleaseSpinLock(&g_port_lock, irql);
    return STATUS_SUCCESS;
}

static NTSTATUS handle_remove_port(const CBFTCP_REMOVE_REQ *req)
{
    if (req->port == 0 || req->reserved != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_port_lock, &irql);

    for (UINT32 i = 0; i < CBFTCP_MAX_PORTS; i++) {
        if (g_ports[i].in_use && g_ports[i].port == req->port) {
            g_ports[i].in_use = FALSE;
            g_ports[i].port   = 0;
            g_ports[i].flags  = 0;
            g_ports[i].owner  = NULL;
            port_slot_apply_bitmaps(req->port, 0, FALSE);
            InterlockedDecrement(&g_active_port_count);
            KeReleaseSpinLock(&g_port_lock, irql);
            return STATUS_SUCCESS;
        }
    }

    KeReleaseSpinLock(&g_port_lock, irql);
    return STATUS_NOT_FOUND;
}

static VOID handle_clear_persistent_ports(VOID)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_port_lock, &irql);

    for (UINT32 i = 0; i < CBFTCP_MAX_PORTS; i++) {
        if (g_ports[i].in_use && (g_ports[i].flags & CBFTCP_F_PERSIST) != 0) {
            UINT16 port = g_ports[i].port;
            g_ports[i].in_use = FALSE;
            g_ports[i].port   = 0;
            g_ports[i].flags  = 0;
            g_ports[i].owner  = NULL;
            port_slot_apply_bitmaps(port, 0, FALSE);
            InterlockedDecrement(&g_active_port_count);
        }
    }

    KeReleaseSpinLock(&g_port_lock, irql);
}

static VOID handle_cleanup_file_object(PFILE_OBJECT file_obj)
{
    if (file_obj == NULL) {
        return;
    }

    KIRQL irql;
    KeAcquireSpinLock(&g_port_lock, &irql);

    for (UINT32 i = 0; i < CBFTCP_MAX_PORTS; i++) {
        if (g_ports[i].in_use && g_ports[i].owner == file_obj) {
            UINT16 port = g_ports[i].port;
            g_ports[i].in_use = FALSE;
            g_ports[i].port   = 0;
            g_ports[i].flags  = 0;
            g_ports[i].owner  = NULL;
            port_slot_apply_bitmaps(port, 0, FALSE);
            InterlockedDecrement(&g_active_port_count);
        }
    }

    KeReleaseSpinLock(&g_port_lock, irql);
}

static VOID handle_get_stats(CBFTCP_STATS *out)
{
    RtlZeroMemory(out, sizeof(*out));
    out->version = CBFTCP_ABI_VERSION;

    KIRQL irql;
    KeAcquireSpinLock(&g_port_lock, &irql);

    UINT32 count = 0;
    for (UINT32 i = 0; i < CBFTCP_MAX_PORTS; i++) {
        if (g_ports[i].in_use && count < CBFTCP_MAX_PORTS) {
            out->ports[count].port  = g_ports[i].port;
            out->ports[count].flags = g_ports[i].flags;
            count++;
        }
    }
    out->active_port_count = count;

    KeReleaseSpinLock(&g_port_lock, irql);

    out->tx_converted_v4           = (UINT64)InterlockedOr64(&g_stat_tx_converted_v4, 0);
    out->tx_converted_v6           = (UINT64)InterlockedOr64(&g_stat_tx_converted_v6, 0);
    out->tx_udp_passthrough        = (UINT64)InterlockedOr64(&g_stat_tx_udp_passthrough, 0);
    out->rx_converted_v4           = (UINT64)InterlockedOr64(&g_stat_rx_converted_v4, 0);
    out->rx_converted_v6           = (UINT64)InterlockedOr64(&g_stat_rx_converted_v6, 0);
    out->rx_dropped_bad_csum_or_len = (UINT64)InterlockedOr64(&g_stat_rx_dropped_bad, 0);
    out->inject_errors             = (UINT64)InterlockedOr64(&g_stat_inject_errors, 0);
    out->loopback_converted        = (UINT64)InterlockedOr64(&g_stat_loopback_converted, 0);
}

static NTSTATUS complete_irp(PIRP irp, NTSTATUS status)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* Whoever may take over TCP ports of the whole system has to be an administrator. The default
 * security descriptor of the device lets every user open it. */
static NTSTATUS NTAPI cbftcp_dispatch_create(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
    PIO_SECURITY_CONTEXT security = irpSp->Parameters.Create.SecurityContext;
    BOOLEAN admin = FALSE;

    if (security != NULL && security->AccessState != NULL) {
        PSECURITY_SUBJECT_CONTEXT subject = &security->AccessState->SubjectSecurityContext;
        SeLockSubjectContext(subject);
        PACCESS_TOKEN token = subject->ClientToken != NULL ? subject->ClientToken
                                                           : subject->PrimaryToken;
        admin = token != NULL && SeTokenIsAdmin(token);
        SeUnlockSubjectContext(subject);
    }
    return complete_irp(irp, admin ? STATUS_SUCCESS : STATUS_ACCESS_DENIED);
}

static NTSTATUS NTAPI cbftcp_dispatch_close(PDEVICE_OBJECT dev, PIRP irp)
{
    return complete_irp(irp, STATUS_SUCCESS);
}

static NTSTATUS NTAPI cbftcp_dispatch_cleanup(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
    handle_cleanup_file_object(irpSp->FileObject);
    return complete_irp(irp, STATUS_SUCCESS);
}

static NTSTATUS NTAPI cbftcp_dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(irp);
    ULONG code = irpSp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = irpSp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = irp->AssociatedIrp.SystemBuffer;
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    switch (code) {
    case IOCTL_CBFTCP_ADD_PORT:
        if (in_len < sizeof(CBFTCP_PORT_REQ) || buf == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = handle_add_port((const CBFTCP_PORT_REQ *)buf, irpSp->FileObject);
        }
        break;

    case IOCTL_CBFTCP_REMOVE_PORT:
        if (in_len < sizeof(CBFTCP_REMOVE_REQ) || buf == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = handle_remove_port((const CBFTCP_REMOVE_REQ *)buf);
        }
        break;

    case IOCTL_CBFTCP_GET_STATS:
        if (out_len < sizeof(CBFTCP_STATS) || buf == NULL) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            handle_get_stats((CBFTCP_STATS *)buf);
            info = sizeof(CBFTCP_STATS);
            status = STATUS_SUCCESS;
        }
        break;

    case IOCTL_CBFTCP_CLEAR_ALL:
        handle_clear_persistent_ports();
        status = STATUS_SUCCESS;
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

/* =========================================================================
 * WFP Registration & Clean Teardown
 * ========================================================================= */

static NTSTATUS register_one_callout(
    const GUID               *callout_guid,
    const GUID               *layer_guid,
    FWPS_CALLOUT_CLASSIFY_FN0 classify_fn,
    wchar_t                  *name,
    UINT32                   *out_callout_id
)
{
    FWPS_CALLOUT0 s_callout;
    RtlZeroMemory(&s_callout, sizeof(s_callout));
    s_callout.calloutKey   = *callout_guid;
    s_callout.flags        = 0;
    s_callout.classifyFn   = classify_fn;
    s_callout.notifyFn     = cbftcp_notify_fn;
    s_callout.flowDeleteFn = NULL;

    NTSTATUS status = FwpsCalloutRegister0(g_device_obj, &s_callout, out_callout_id);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    FWPM_CALLOUT0 m_callout;
    RtlZeroMemory(&m_callout, sizeof(m_callout));
    m_callout.calloutKey              = *callout_guid;
    m_callout.displayData.name        = name;
    m_callout.displayData.description = name;
    m_callout.providerKey             = (GUID *)&CBFTCP_PROVIDER_GUID;
    m_callout.applicableLayer         = *layer_guid;

    status = FwpmCalloutAdd0(g_engine_handle, &m_callout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    FWPM_FILTER0 filter;
    RtlZeroMemory(&filter, sizeof(filter));
    filter.displayData.name        = name;
    filter.displayData.description = name;
    filter.providerKey             = (GUID *)&CBFTCP_PROVIDER_GUID;
    filter.layerKey                = *layer_guid;
    filter.subLayerKey             = CBFTCP_SUBLAYER_GUID;
    filter.weight.type             = FWP_EMPTY;
    filter.numFilterConditions     = 0;
    filter.filterCondition         = NULL;
    filter.action.type             = FWP_ACTION_CALLOUT_UNKNOWN;
    filter.action.calloutKey       = *callout_guid;

    return FwpmFilterAdd0(g_engine_handle, &filter, NULL, NULL);
}

static VOID cbftcp_cleanup_all(VOID)
{
    InterlockedExchange(&g_stopping, 1);

    /* 1. Close dynamic BFE session -> atomically removes all filters/callouts/sublayer/provider */
    if (g_engine_handle != NULL) {
        FwpmEngineClose0(g_engine_handle);
        g_engine_handle = NULL;
    }

    /* 2. Unregister runtime callouts (synchronizes with any running classifyFn) */
    if (g_callout_out_v4_id != 0) {
        FwpsCalloutUnregisterById0(g_callout_out_v4_id);
        g_callout_out_v4_id = 0;
    }
    if (g_callout_out_v6_id != 0) {
        FwpsCalloutUnregisterById0(g_callout_out_v6_id);
        g_callout_out_v6_id = 0;
    }
    if (g_callout_in_v4_id != 0) {
        FwpsCalloutUnregisterById0(g_callout_in_v4_id);
        g_callout_in_v4_id = 0;
    }
    if (g_callout_in_v6_id != 0) {
        FwpsCalloutUnregisterById0(g_callout_in_v6_id);
        g_callout_in_v6_id = 0;
    }

    /* 3. Drain all in-flight async packet injections before freeing handles/pools */
    if (g_drain_event_init) {
        if (InterlockedDecrement(&g_inflight_injections) > 0) {
            KeWaitForSingleObject(&g_drain_event, Executive, KernelMode, FALSE, NULL);
        }
        g_drain_event_init = FALSE;
    }

    /* 4. Free injection handles and NBL pool */
    if (g_inj_v4 != NULL) {
        FwpsInjectionHandleDestroy0(g_inj_v4);
        g_inj_v4 = NULL;
    }
    if (g_inj_v6 != NULL) {
        FwpsInjectionHandleDestroy0(g_inj_v6);
        g_inj_v6 = NULL;
    }
    if (g_nbl_pool != NULL) {
        NdisFreeNetBufferListPool(g_nbl_pool);
        g_nbl_pool = NULL;
    }

    /* 5. Delete symbolic link and device object */
    if (g_symlink_created) {
        UNICODE_STRING symlink_name;
        RtlInitUnicodeString(&symlink_name, CBFTCP_SYMLINK_NAME_W);
        IoDeleteSymbolicLink(&symlink_name);
        g_symlink_created = FALSE;
    }
    if (g_device_obj != NULL) {
        IoDeleteDevice(g_device_obj);
        g_device_obj = NULL;
    }
}

static VOID NTAPI cbftcp_driver_unload(PDRIVER_OBJECT driver_obj)
{
    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
               "[calibox_ftcp] unloading driver...\n");
    cbftcp_cleanup_all();
    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
               "[calibox_ftcp] driver unloaded cleanly.\n");
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path)
{
    NTSTATUS       status;
    UNICODE_STRING dev_name;
    UNICODE_STRING sym_name;

    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
               "[calibox_ftcp] DriverEntry starting (ABI v%u)\n", CBFTCP_ABI_VERSION);

    KeInitializeSpinLock(&g_port_lock);
    RtlZeroMemory(g_ports, sizeof(g_ports));
    RtlZeroMemory((VOID *)g_bitmap_v4, sizeof(g_bitmap_v4));
    RtlZeroMemory((VOID *)g_bitmap_v6, sizeof(g_bitmap_v6));
    RtlZeroMemory((VOID *)g_bitmap_lo, sizeof(g_bitmap_lo));

    KeInitializeEvent(&g_drain_event, NotificationEvent, FALSE);
    g_inflight_injections = 1; /* Active bias removed during unload */
    g_drain_event_init = TRUE;
    g_stopping = 0;

    /* Create control device and DOS symlink */
    RtlInitUnicodeString(&dev_name, CBFTCP_DEVICE_NAME_W);
    RtlInitUnicodeString(&sym_name, CBFTCP_SYMLINK_NAME_W);

    status = IoCreateDevice(
        driver_obj,
        0,
        &dev_name,
        FILE_DEVICE_NETWORK,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &g_device_obj
    );
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] IoCreateDevice failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    status = IoCreateSymbolicLink(&sym_name, &dev_name);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] IoCreateSymbolicLink failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }
    g_symlink_created = TRUE;

    driver_obj->MajorFunction[IRP_MJ_CREATE]         = cbftcp_dispatch_create;
    driver_obj->MajorFunction[IRP_MJ_CLOSE]          = cbftcp_dispatch_close;
    driver_obj->MajorFunction[IRP_MJ_CLEANUP]        = cbftcp_dispatch_cleanup;
    driver_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = cbftcp_dispatch_ioctl;
    driver_obj->DriverUnload                         = cbftcp_driver_unload;

    /* Allocate NBL pool for packet injection */
    NET_BUFFER_LIST_POOL_PARAMETERS pool_params;
    RtlZeroMemory(&pool_params, sizeof(pool_params));
    pool_params.Header.Type        = NDIS_OBJECT_TYPE_DEFAULT;
    pool_params.Header.Revision    = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool_params.Header.Size        = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    pool_params.ProtocolId         = NDIS_PROTOCOL_ID_DEFAULT;
    pool_params.fAllocateNetBuffer = TRUE;
    pool_params.ContextSize        = 0;
    pool_params.PoolTag            = CBFTCP_POOL_TAG;
    pool_params.DataSize           = 0;

    g_nbl_pool = NdisAllocateNetBufferListPool(NULL, &pool_params);
    if (g_nbl_pool == NULL) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] NdisAllocateNetBufferListPool failed\n");
        cbftcp_cleanup_all();
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Create V4 and V6 network-layer injection handles */
    status = FwpsInjectionHandleCreate0(AF_INET, FWPS_INJECTION_TYPE_NETWORK, &g_inj_v4);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpsInjectionHandleCreate0(V4) failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    status = FwpsInjectionHandleCreate0(AF_INET6, FWPS_INJECTION_TYPE_NETWORK, &g_inj_v6);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpsInjectionHandleCreate0(V6) failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    /* Open dynamic WFP engine session (auto-cleans all objects on close) */
    FWPM_SESSION0 session;
    RtlZeroMemory(&session, sizeof(session));
    session.displayData.name        = L"CaliboxFtcp Dynamic Session";
    session.displayData.description = L"Calibox ADTP Fake-TCP WFP session";
    session.flags                   = FWPM_SESSION_FLAG_DYNAMIC;

    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_engine_handle);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpmEngineOpen0 failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    status = FwpmTransactionBegin0(g_engine_handle, 0);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpmTransactionBegin0 failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    FWPM_PROVIDER0 provider;
    RtlZeroMemory(&provider, sizeof(provider));
    provider.providerKey             = CBFTCP_PROVIDER_GUID;
    provider.displayData.name        = L"CaliboxFtcp Provider";
    provider.displayData.description = L"Calibox Windows WFP Fake-TCP Driver";

    status = FwpmProviderAdd0(g_engine_handle, &provider, NULL);
    if (!NT_SUCCESS(status)) {
        FwpmTransactionAbort0(g_engine_handle);
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpmProviderAdd0 failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    FWPM_SUBLAYER0 sublayer;
    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey             = CBFTCP_SUBLAYER_GUID;
    sublayer.displayData.name        = L"CaliboxFtcp SubLayer";
    sublayer.displayData.description = L"Calibox ADTP Fake-TCP SubLayer";
    sublayer.providerKey             = (GUID *)&CBFTCP_PROVIDER_GUID;
    sublayer.weight                  = 0xFF00u;

    status = FwpmSubLayerAdd0(g_engine_handle, &sublayer, NULL);
    if (!NT_SUCCESS(status)) {
        FwpmTransactionAbort0(g_engine_handle);
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpmSubLayerAdd0 failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    status = register_one_callout(
        &CBFTCP_CALLOUT_OUT_V4_GUID,
        &CBFTCP_FWPM_LAYER_OUTBOUND_IPPACKET_V4,
        classify_outbound_v4,
        L"CaliboxFtcp Outbound IPv4",
        &g_callout_out_v4_id
    );
    if (NT_SUCCESS(status)) {
        status = register_one_callout(
            &CBFTCP_CALLOUT_OUT_V6_GUID,
            &CBFTCP_FWPM_LAYER_OUTBOUND_IPPACKET_V6,
            classify_outbound_v6,
            L"CaliboxFtcp Outbound IPv6",
            &g_callout_out_v6_id
        );
    }
    if (NT_SUCCESS(status)) {
        status = register_one_callout(
            &CBFTCP_CALLOUT_IN_V4_GUID,
            &CBFTCP_FWPM_LAYER_INBOUND_IPPACKET_V4,
            classify_inbound_v4,
            L"CaliboxFtcp Inbound IPv4",
            &g_callout_in_v4_id
        );
    }
    if (NT_SUCCESS(status)) {
        status = register_one_callout(
            &CBFTCP_CALLOUT_IN_V6_GUID,
            &CBFTCP_FWPM_LAYER_INBOUND_IPPACKET_V6,
            classify_inbound_v6,
            L"CaliboxFtcp Inbound IPv6",
            &g_callout_in_v6_id
        );
    }

    if (!NT_SUCCESS(status)) {
        FwpmTransactionAbort0(g_engine_handle);
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] callout/filter registration failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    status = FwpmTransactionCommit0(g_engine_handle);
    if (!NT_SUCCESS(status)) {
        FwpmTransactionAbort0(g_engine_handle);
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                   "[calibox_ftcp] FwpmTransactionCommit0 failed: 0x%08X\n", status);
        cbftcp_cleanup_all();
        return status;
    }

    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL,
               "[calibox_ftcp] loaded successfully (callouts: out4=%u out6=%u in4=%u in6=%u)\n",
               g_callout_out_v4_id, g_callout_out_v6_id,
               g_callout_in_v4_id, g_callout_in_v6_id);
    return STATUS_SUCCESS;
}
