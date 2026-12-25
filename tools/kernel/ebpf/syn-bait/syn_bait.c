// SPDX-License-Identifier: GPL-2.0 OR MIT
// Pure UAPI tc/egress eBPF program for direct-lab syn-bait (Linux 5.x & 6.x).
// No CO-RE / BTF dependency, no loops, zero SO_MARK interaction.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <stddef.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define IP_MF_OFFSET_MASK 0x3FFF
#define MAX_BAIT_LEN 64

struct syn_bait_key {
    __be16 src_port;
    __be16 dst_port;
    __u8   is_ipv6;
    __u8   pad[3];
};

struct syn_bait_val {
    __u16 len;
    __u16 pad;
    __u8  data[MAX_BAIT_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct syn_bait_key);
    __type(value, struct syn_bait_val);
} syn_bait_map SEC(".maps");

SEC("tc/egress")
int direct_lab_syn_bait(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 proto = eth->h_proto;
    __u32 l3_off = sizeof(struct ethhdr);
    __u32 l4_off = 0;
    __u32 orig_pkt_end = 0;
    __be16 old_l3_len_be = 0;
    __u16 old_l3_len = 0;
    __u8 is_ipv6 = 0;

    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *iph = (void *)(data + l3_off);
        if ((void *)(iph + 1) > data_end) {
            if (bpf_skb_pull_data(skb, l3_off + sizeof(struct iphdr)) < 0)
                return TC_ACT_OK;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            iph = (void *)(data + l3_off);
            if ((void *)(iph + 1) > data_end)
                return TC_ACT_OK;
        }
        if (iph->version != 4 || iph->protocol != IPPROTO_TCP)
            return TC_ACT_OK;
        if (bpf_ntohs(iph->frag_off) & IP_MF_OFFSET_MASK)
            return TC_ACT_OK;

        __u32 l3_len = (__u32)iph->ihl * 4;
        if (l3_len < sizeof(struct iphdr) || l3_len > 60)
            return TC_ACT_OK;

        old_l3_len_be = iph->tot_len;
        old_l3_len = bpf_ntohs(old_l3_len_be);
        if (old_l3_len < l3_len + sizeof(struct tcphdr))
            return TC_ACT_OK;

        l4_off = l3_off + l3_len;
        orig_pkt_end = l3_off + old_l3_len;
        is_ipv6 = 0;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6h = (void *)(data + l3_off);
        if ((void *)(ip6h + 1) > data_end) {
            if (bpf_skb_pull_data(skb, l3_off + sizeof(struct ipv6hdr)) < 0)
                return TC_ACT_OK;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            ip6h = (void *)(data + l3_off);
            if ((void *)(ip6h + 1) > data_end)
                return TC_ACT_OK;
        }
        if (ip6h->nexthdr != IPPROTO_TCP)
            return TC_ACT_OK;

        old_l3_len_be = ip6h->payload_len;
        old_l3_len = bpf_ntohs(old_l3_len_be);
        if (old_l3_len < sizeof(struct tcphdr))
            return TC_ACT_OK;

        l4_off = l3_off + sizeof(struct ipv6hdr);
        orig_pkt_end = l4_off + old_l3_len;
        is_ipv6 = 1;
    } else {
        return TC_ACT_OK;
    }

    if (skb->len != orig_pkt_end)
        return TC_ACT_OK;

    if ((void *)(data + l4_off + sizeof(struct tcphdr)) > data_end) {
        if (bpf_skb_pull_data(skb, l4_off + sizeof(struct tcphdr)) < 0)
            return TC_ACT_OK;
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }

    struct tcphdr *tcph = (void *)(data + l4_off);
    if ((void *)(tcph + 1) > data_end)
        return TC_ACT_OK;

    /* Match pure SYN only (SYN=1, ACK=0, RST=0, FIN=0). */
    if (!tcph->syn || tcph->ack || tcph->rst || tcph->fin)
        return TC_ACT_OK;

    __u32 tcph_len = (__u32)tcph->doff * 4;
    if (tcph_len < sizeof(struct tcphdr) || tcph_len > 60)
        return TC_ACT_OK;

    /* Only append bait when the SYN currently carries zero payload bytes. */
    if (l4_off + tcph_len != orig_pkt_end)
        return TC_ACT_OK;

    struct syn_bait_key key = {
        .src_port = tcph->source,
        .dst_port = tcph->dest,
        .is_ipv6  = is_ipv6,
        .pad      = {0, 0, 0},
    };

    struct syn_bait_val *val = bpf_map_lookup_elem(&syn_bait_map, &key);
    if (!val)
        return TC_ACT_OK;

    __u32 bait_len = (__u32)val->len & 0x7fU;
    if (bait_len == 0 || bait_len > MAX_BAIT_LEN)
        return TC_ACT_OK;

    /* Copy full 64B (zero-padded past bait_len by userspace) into aligned stack buffer. */
    __u32 buf[16];
    __builtin_memcpy(buf, val->data, sizeof(buf));

    __be16 new_l3_len_be = bpf_htons((__u16)(old_l3_len + bait_len));
    __be16 old_l4_len_be = bpf_htons((__u16)tcph_len);
    __be16 new_l4_len_be = bpf_htons((__u16)(tcph_len + bait_len));

    if (bpf_skb_change_tail(skb, orig_pkt_end + bait_len, 0) < 0)
        return TC_ACT_OK;

    if (bpf_skb_store_bytes(skb, orig_pkt_end, buf, bait_len, 0) < 0)
        return TC_ACT_OK;

    if (!is_ipv6) {
        if (bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check),
                                old_l3_len_be, new_l3_len_be, sizeof(__be16)) < 0)
            return TC_ACT_OK;
        if (bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, tot_len),
                                &new_l3_len_be, sizeof(__be16), 0) < 0)
            return TC_ACT_OK;
    } else {
        if (bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, payload_len),
                                &new_l3_len_be, sizeof(__be16), 0) < 0)
            return TC_ACT_OK;
    }

    /* Update TCP checksum: pseudo-header length delta + payload diff (zero-padded to 64B). */
    if (bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check),
                            old_l4_len_be, new_l4_len_be,
                            BPF_F_PSEUDO_HDR | sizeof(__be16)) < 0)
        return TC_ACT_OK;

    __s64 diff = bpf_csum_diff(0, 0, (__be32 *)buf, sizeof(buf), 0);
    if (diff < 0)
        return TC_ACT_OK;

    bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check),
                        0, (__u64)diff, 0);

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
