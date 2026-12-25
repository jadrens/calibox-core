// SPDX-License-Identifier: GPL-2.0 OR MIT
// Native in-kernel Mimic-style UDP <-> 20B/32B Fake-TCP packet transformer for Calibox ADTP.
//
// Wire & user-space envelope contract (zero bpf_skb_adjust_room / zero length delta):
// - User-space socket sets SO_NO_CHECK=1 (IPv4) / UDP_NO_CHECK6_TX=1 & UDP_NO_CHECK6_RX=1 (IPv6)
//   so outgoing skbs carry CHECKSUM_NONE (preventing hardware csum_offset=6 corruption).
// - Outgoing UDP payload starts with 12-byte control header:
//     bytes[0..2] = "MM"
//     bytes[2]    = 0x80 | length of the TCP header in bytes (20, more with options on SYN and
//                   SYN|ACK). Received packets have it without 0x80.
//     bytes[3]    = tcp_flags (SYN=0x02, ACK=0x10, PSH|ACK=0x18, SYN|ACK=0x12, FIN|ACK=0x11)
//     bytes[4..8] = seq (__be32)
//     bytes[8..12]= ack_seq (__be32)
//   Because sizeof(udphdr) [8B] + 12B = 20B == sizeof(tcphdr), tc/egress overwrites those 20 bytes
//   in-place with a valid TCP header, whose options follow at bytes[12..], and computes the exact RFC 793 / RFC 8200 TCP checksum.
// - Incoming TCP packets matching target_port_be have their first 20 L4 bytes overwritten in-place
//   with [8B udphdr (check=0)][12B mimic_rx_hdr: 'M','M', doff_bytes, tcp_flags, seq, ack_seq],
//   intercepting SYN / SYN+ACK / ACK / PSH|ACK / FIN / RST before the host TCP stack ever sees them
//   (guaranteeing 0 kernel TCP RST packets without requiring iptables/nftables rules).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define IP_MF_OFFSET_MASK 0x3FFF
#define MAX_MIMIC_PKT_LEN 9216

static __always_inline __u16 target_port_be(void)
{
    /* Patched in ELF .text LD_IMM64 before load:
     * high32 = 0x324D494D ("MIM2" LE), low32 = 0xCAFE0000 | port_be_u16 */
    __u64 v = 0x324D494DCAFEFFFFULL;
    asm volatile("" : "+r"(v));
    return (__u16)(v & 0xFFFFULL);
}

static __always_inline __sum16 fold_csum(__u64 sum)
{
    sum = (sum & 0xffffffffULL) + (sum >> 32);
    sum = (sum & 0xffffffffULL) + (sum >> 32);
    sum = (sum & 0xffffULL) + (sum >> 16);
    sum = (sum & 0xffffULL) + (sum >> 16);
    return (__sum16)(~(__u16)sum);
}

static __always_inline __sum16 ipv4_hdr_csum(struct iphdr *iph)
{
    __u16 *p = (__u16 *)iph;
    __u64 s = 0;
#pragma unroll
    for (int i = 0; i < 10; i++)
        s += p[i];
    return fold_csum(s);
}

static __always_inline __sum16 compute_l4_tcp_csum(__u64 pseudo_sum, __u8 *l4, __u16 l4_len, void *data_end)
{
    __u64 sum = pseudo_sum;
    for (int i = 0; i < 2304; i++) {
        __u32 off = (__u32)i * 4;
        if (off >= l4_len)
            break;
        __u32 rem = l4_len - off;
        __u8 *p = l4 + off;
        if (rem >= 4) {
            if ((void *)(p + 4) > data_end)
                break;
            __u16 w0, w1;
            __builtin_memcpy(&w0, p, 2);
            __builtin_memcpy(&w1, p + 2, 2);
            sum += w0;
            sum += w1;
        } else if (rem == 3) {
            if ((void *)(p + 3) > data_end)
                break;
            __u16 w0;
            __builtin_memcpy(&w0, p, 2);
            sum += w0;
            sum += (__u16)p[2];
            break;
        } else if (rem == 2) {
            if ((void *)(p + 2) > data_end)
                break;
            __u16 w0;
            __builtin_memcpy(&w0, p, 2);
            sum += w0;
            break;
        } else {
            if ((void *)(p + 1) > data_end)
                break;
            sum += (__u16)p[0];
            break;
        }
    }
    return fold_csum(sum);
}

SEC("tc/egress")
int adtp_mimic_egress(struct __sk_buff *skb)
{
    __u16 port_be = target_port_be();
    __u32 pkt_len = skb->len;
    if (pkt_len < 54 || pkt_len > MAX_MIMIC_PKT_LEN)
        return TC_ACT_UNSPEC;

    if (bpf_skb_pull_data(skb, 54) < 0)
        return TC_ACT_UNSPEC;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;

    __be16 proto = eth->h_proto;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *iph = (void *)(eth + 1);
        if ((void *)(iph + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (iph->ihl != 5 || iph->protocol != IPPROTO_UDP)
            return TC_ACT_UNSPEC;
        if (iph->frag_off & bpf_htons(IP_MF_OFFSET_MASK))
            return TC_ACT_UNSPEC;
        struct udphdr *udph = (void *)(iph + 1);
        if ((void *)(udph + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (udph->source != port_be)
            return TC_ACT_UNSPEC;

        if (bpf_skb_pull_data(skb, pkt_len) < 0)
            return TC_ACT_UNSPEC;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        iph = (void *)((char *)data + sizeof(struct ethhdr));
        if ((void *)(iph + 1) > data_end)
            return TC_ACT_UNSPEC;
        __u8 *l4 = (__u8 *)(iph + 1);
        if ((void *)(l4 + 20) > data_end)
            return TC_ACT_UNSPEC;
        if (l4[8] != 'M' || l4[9] != 'M' || !(l4[10] & 0x80))
            return TC_ACT_UNSPEC;

        __u8 header_len = l4[10] & 0x7f;
        __u8 tcp_flags = l4[11];
        if (header_len < 20 || header_len > 60)
            return TC_ACT_UNSPEC;

        __u16 tot_len = bpf_ntohs(iph->tot_len);
        if (tot_len < 40 || tot_len > pkt_len)
            return TC_ACT_UNSPEC;
        __u16 l4_len = tot_len - 20;
        if (header_len > l4_len)
            return TC_ACT_UNSPEC;

        __be16 sport = ((struct udphdr *)l4)->source;
        __be16 dport = ((struct udphdr *)l4)->dest;
        __be32 seq_be, ack_be;
        __builtin_memcpy(&seq_be, l4 + 12, 4);
        __builtin_memcpy(&ack_be, l4 + 16, 4);

        iph->protocol = IPPROTO_TCP;
        iph->check = 0;
        iph->check = ipv4_hdr_csum(iph);

        struct tcphdr tcph = {};
        tcph.source = sport;
        tcph.dest = dport;
        tcph.seq = seq_be;
        tcph.ack_seq = ack_be;
        tcph.doff = header_len / 4;
        tcph.fin = (tcp_flags & 0x01) ? 1 : 0;
        tcph.syn = (tcp_flags & 0x02) ? 1 : 0;
        tcph.rst = (tcp_flags & 0x04) ? 1 : 0;
        tcph.psh = (tcp_flags & 0x08) ? 1 : 0;
        tcph.ack = (tcp_flags & 0x10) ? 1 : 0;
        tcph.urg = (tcp_flags & 0x20) ? 1 : 0;
        tcph.window = bpf_htons(65535);
        __builtin_memcpy(l4, &tcph, sizeof(tcph));

        __u64 pseudo = 0;
        __u32 saddr = iph->saddr;
        __u32 daddr = iph->daddr;
        pseudo += (saddr & 0xffff) + (saddr >> 16);
        pseudo += (daddr & 0xffff) + (daddr >> 16);
        pseudo += bpf_htons(IPPROTO_TCP);
        pseudo += bpf_htons(l4_len);

        ((struct tcphdr *)l4)->check = compute_l4_tcp_csum(pseudo, l4, l4_len, data_end);
        return TC_ACT_OK;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        if (pkt_len < 74)
            return TC_ACT_UNSPEC;
        if (bpf_skb_pull_data(skb, 74) < 0)
            return TC_ACT_UNSPEC;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        struct ipv6hdr *ip6h = (void *)((char *)data + sizeof(struct ethhdr));
        if ((void *)(ip6h + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ip6h->nexthdr != IPPROTO_UDP)
            return TC_ACT_UNSPEC;
        struct udphdr *udph = (void *)(ip6h + 1);
        if ((void *)(udph + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (udph->source != port_be)
            return TC_ACT_UNSPEC;

        if (bpf_skb_pull_data(skb, pkt_len) < 0)
            return TC_ACT_UNSPEC;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
        ip6h = (void *)((char *)data + sizeof(struct ethhdr));
        if ((void *)(ip6h + 1) > data_end)
            return TC_ACT_UNSPEC;
        __u8 *l4 = (__u8 *)(ip6h + 1);
        if ((void *)(l4 + 20) > data_end)
            return TC_ACT_UNSPEC;
        if (l4[8] != 'M' || l4[9] != 'M' || !(l4[10] & 0x80))
            return TC_ACT_UNSPEC;

        __u8 header_len = l4[10] & 0x7f;
        __u8 tcp_flags = l4[11];
        if (header_len < 20 || header_len > 60)
            return TC_ACT_UNSPEC;

        __u16 l4_len = bpf_ntohs(ip6h->payload_len);
        if (l4_len < header_len || (__u32)l4_len + 54 > pkt_len)
            return TC_ACT_UNSPEC;

        __be16 sport = ((struct udphdr *)l4)->source;
        __be16 dport = ((struct udphdr *)l4)->dest;
        __be32 seq_be, ack_be;
        __builtin_memcpy(&seq_be, l4 + 12, 4);
        __builtin_memcpy(&ack_be, l4 + 16, 4);

        ip6h->nexthdr = IPPROTO_TCP;

        struct tcphdr tcph = {};
        tcph.source = sport;
        tcph.dest = dport;
        tcph.seq = seq_be;
        tcph.ack_seq = ack_be;
        tcph.doff = header_len / 4;
        tcph.fin = (tcp_flags & 0x01) ? 1 : 0;
        tcph.syn = (tcp_flags & 0x02) ? 1 : 0;
        tcph.rst = (tcp_flags & 0x04) ? 1 : 0;
        tcph.psh = (tcp_flags & 0x08) ? 1 : 0;
        tcph.ack = (tcp_flags & 0x10) ? 1 : 0;
        tcph.urg = (tcp_flags & 0x20) ? 1 : 0;
        tcph.window = bpf_htons(65535);
        __builtin_memcpy(l4, &tcph, sizeof(tcph));

        __u64 pseudo = 0;
        __u16 *s6 = (__u16 *)&ip6h->saddr;
        __u16 *d6 = (__u16 *)&ip6h->daddr;
#pragma unroll
        for (int i = 0; i < 8; i++) {
            pseudo += s6[i];
            pseudo += d6[i];
        }
        pseudo += bpf_htons(IPPROTO_TCP);
        pseudo += bpf_htons(l4_len);

        ((struct tcphdr *)l4)->check = compute_l4_tcp_csum(pseudo, l4, l4_len, data_end);
        return TC_ACT_OK;
    }

    return TC_ACT_UNSPEC;
}

static __always_inline int rewrite_rx_tcp_to_udp(void *data, void *data_end, __u16 port_be)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;

    __be16 proto = eth->h_proto;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *iph = (void *)(eth + 1);
        if ((void *)(iph + 1) > data_end)
            return 0;
        if (iph->ihl != 5 || iph->protocol != IPPROTO_TCP)
            return 0;
        if (iph->frag_off & bpf_htons(IP_MF_OFFSET_MASK))
            return 0;
        struct tcphdr *tcph = (void *)(iph + 1);
        if ((void *)(tcph + 1) > data_end)
            return 0;
        if (tcph->dest != port_be || tcph->doff < 5)
            return 0;

        __u16 tot_len = bpf_ntohs(iph->tot_len);
        if (tot_len < 40)
            return 0;
        __u16 l4_len = tot_len - 20;

        __be16 sport = tcph->source;
        __be16 dport = tcph->dest;
        __be32 seq_be = tcph->seq;
        __be32 ack_be = tcph->ack_seq;
        __u8 doff_bytes = (__u8)(tcph->doff * 4);
        __u8 flags = ((__u8 *)tcph)[13];

        iph->protocol = IPPROTO_UDP;
        iph->check = 0;
        iph->check = ipv4_hdr_csum(iph);

        __u8 *l4 = (__u8 *)tcph;
        struct udphdr udph = {};
        udph.source = sport;
        udph.dest = dport;
        udph.len = bpf_htons(l4_len);
        udph.check = 0;
        __builtin_memcpy(l4, &udph, 8);
        l4[8] = 'M';
        l4[9] = 'M';
        l4[10] = doff_bytes;
        l4[11] = flags;
        __builtin_memcpy(l4 + 12, &seq_be, 4);
        __builtin_memcpy(l4 + 16, &ack_be, 4);
        return 1;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6h = (void *)(eth + 1);
        if ((void *)(ip6h + 1) > data_end)
            return 0;
        if (ip6h->nexthdr != IPPROTO_TCP)
            return 0;
        struct tcphdr *tcph = (void *)(ip6h + 1);
        if ((void *)(tcph + 1) > data_end)
            return 0;
        if (tcph->dest != port_be || tcph->doff < 5)
            return 0;

        __u16 l4_len = bpf_ntohs(ip6h->payload_len);
        if (l4_len < 20)
            return 0;

        __be16 sport = tcph->source;
        __be16 dport = tcph->dest;
        __be32 seq_be = tcph->seq;
        __be32 ack_be = tcph->ack_seq;
        __u8 doff_bytes = (__u8)(tcph->doff * 4);
        __u8 flags = ((__u8 *)tcph)[13];

        ip6h->nexthdr = IPPROTO_UDP;

        __u8 *l4 = (__u8 *)tcph;
        struct udphdr udph = {};
        udph.source = sport;
        udph.dest = dport;
        udph.len = bpf_htons(l4_len);
        udph.check = 0;
        __builtin_memcpy(l4, &udph, 8);
        l4[8] = 'M';
        l4[9] = 'M';
        l4[10] = doff_bytes;
        l4[11] = flags;
        __builtin_memcpy(l4 + 12, &seq_be, 4);
        __builtin_memcpy(l4 + 16, &ack_be, 4);
        return 1;
    }
    return 0;
}

SEC("xdp")
int adtp_mimic_xdp(struct xdp_md *ctx)
{
    __u16 port_be = target_port_be();
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    (void)rewrite_rx_tcp_to_udp(data, data_end, port_be);
    return XDP_PASS;
}

SEC("tc/ingress")
int adtp_mimic_ingress(struct __sk_buff *skb)
{
    __u16 port_be = target_port_be();
    __u32 pull_len = skb->len < 74 ? skb->len : 74;
    if (pull_len < 54)
        return TC_ACT_UNSPEC;
    if (bpf_skb_pull_data(skb, pull_len) < 0)
        return TC_ACT_UNSPEC;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    return rewrite_rx_tcp_to_udp(data, data_end, port_be) ? TC_ACT_OK : TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "Dual MIT/GPL";
