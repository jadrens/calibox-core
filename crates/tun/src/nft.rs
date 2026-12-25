//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) engine for `auto-redirect`.
//! Atomically installs, updates, and destroys `table inet calibox_auto_redirect`
//! directly in the Linux kernel without calling `nft`, `iptables`, or `ip6tables` binaries.
//! Uses `NFT_TABLE_F_OWNER` when supported so `SIGKILL` / crashes leave zero orphan firewall tables.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicU32, Ordering},
};

use ipnet::IpNet;

const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;
const NLA_F_NESTED: u16 = 0x8000;

const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFNL_SUBSYS_NFTABLES: u16 = 10;

const NFT_MSG_NEWTABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
const NFT_MSG_DELTABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
const NFT_MSG_NEWCHAIN: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 3;
const NFT_MSG_NEWRULE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 6;

const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

const NF_INET_PRE_ROUTING: u32 = 0;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_ACCEPT: u32 = 1;

const NFT_TABLE_F_OWNER: u32 = 0x2;

const NFTA_TABLE_NAME: u16 = 1;
const NFTA_TABLE_FLAGS: u16 = 2;

const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;

const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;

const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;

const NFT_META_MARK: u32 = 3;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_META_SKUID: u32 = 10;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;

const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;

const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_BITWISE_OP: u16 = 6;
const NFT_BITWISE_MASK_XOR: u32 = 0;

const NFTA_BYTEORDER_SREG: u16 = 1;
const NFTA_BYTEORDER_DREG: u16 = 2;
const NFTA_BYTEORDER_OP: u16 = 3;
const NFTA_BYTEORDER_LEN: u16 = 4;
const NFTA_BYTEORDER_SIZE: u16 = 5;
const NFT_BYTEORDER_HTON: u32 = 1;

const NFTA_RANGE_SREG: u16 = 1;
const NFTA_RANGE_OP: u16 = 2;
const NFTA_RANGE_FROM_DATA: u16 = 3;
const NFTA_RANGE_TO_DATA: u16 = 4;
const NFT_RANGE_EQ: u32 = 0;

const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;

const NFTA_FIB_DREG: u16 = 1;
const NFTA_FIB_RESULT: u16 = 2;
const NFTA_FIB_FLAGS: u16 = 3;
const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
const NFTA_FIB_F_DADDR: u32 = 1 << 1;

const NFTA_REDIR_REG_PROTO_MIN: u16 = 1;
const NFTA_REDIR_FLAGS: u16 = 3;
const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 2;

const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;
const NFT_RETURN: i32 = -5;

const RTN_LOCAL: u32 = 2;
const RTN_BROADCAST: u32 = 3;
const RTN_MULTICAST: u32 = 5;

static NFT_SEQ: AtomicU32 = AtomicU32::new(100);

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

fn attr_str(buf: &mut Vec<u8>, kind: u16, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    attr(buf, kind, &b);
}

fn attr_u32_be(buf: &mut Vec<u8>, kind: u16, val: u32) {
    attr(buf, kind, &val.to_be_bytes());
}

fn attr_i32_be(buf: &mut Vec<u8>, kind: u16, val: i32) {
    attr(buf, kind, &val.to_be_bytes());
}

fn nested<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, kind: u16, f: F) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
    f(buf);
    let total = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&total.to_ne_bytes());
}

fn push_nlmsg<F: FnOnce(&mut Vec<u8>)>(
    batch: &mut Vec<u8>,
    nl_type: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
    f: F,
) {
    let start = batch.len();
    batch.resize(start + 20, 0);
    batch[start + 4..start + 6].copy_from_slice(&nl_type.to_ne_bytes());
    batch[start + 6..start + 8].copy_from_slice(&flags.to_ne_bytes());
    batch[start + 8..start + 12].copy_from_slice(&seq.to_ne_bytes());
    // struct nfgenmsg { nfgen_family: u8, version: u8 (0), res_id: __be16 }
    batch[start + 16] = family;
    batch[start + 17] = 0;
    batch[start + 18..start + 20].copy_from_slice(&res_id.to_be_bytes());
    f(batch);
    let pad = align4(batch.len() - start) - (batch.len() - start);
    if pad > 0 {
        batch.resize(batch.len() + pad, 0);
    }
    let total = (batch.len() - start) as u32;
    batch[start..start + 4].copy_from_slice(&total.to_ne_bytes());
}

fn expr<F: FnOnce(&mut Vec<u8>)>(exprs: &mut Vec<u8>, name: &str, f: F) {
    nested(exprs, NFTA_LIST_ELEM, |elem| {
        attr_str(elem, NFTA_EXPR_NAME, name);
        nested(elem, NFTA_EXPR_DATA, f);
    });
}

fn expr_meta_load(exprs: &mut Vec<u8>, key: u32, dreg: u32) {
    expr(exprs, "meta", |d| {
        attr_u32_be(d, NFTA_META_KEY, key);
        attr_u32_be(d, NFTA_META_DREG, dreg);
    });
}

fn expr_cmp(exprs: &mut Vec<u8>, sreg: u32, op: u32, value: &[u8]) {
    expr(exprs, "cmp", |d| {
        attr_u32_be(d, NFTA_CMP_SREG, sreg);
        attr_u32_be(d, NFTA_CMP_OP, op);
        nested(d, NFTA_CMP_DATA, |data| {
            attr(data, NFTA_DATA_VALUE, value);
        });
    });
}

fn expr_bitwise_mask(exprs: &mut Vec<u8>, sreg: u32, dreg: u32, mask: &[u8], xor: &[u8]) {
    expr(exprs, "bitwise", |d| {
        attr_u32_be(d, NFTA_BITWISE_SREG, sreg);
        attr_u32_be(d, NFTA_BITWISE_DREG, dreg);
        attr_u32_be(d, NFTA_BITWISE_OP, NFT_BITWISE_MASK_XOR);
        attr_u32_be(d, NFTA_BITWISE_LEN, mask.len() as u32);
        nested(d, NFTA_BITWISE_MASK, |m| attr(m, NFTA_DATA_VALUE, mask));
        nested(d, NFTA_BITWISE_XOR, |x| attr(x, NFTA_DATA_VALUE, xor));
    });
}

fn expr_return(exprs: &mut Vec<u8>) {
    expr(exprs, "immediate", |d| {
        attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        nested(d, NFTA_IMMEDIATE_DATA, |data| {
            nested(data, NFTA_DATA_VERDICT, |v| {
                attr_i32_be(v, NFTA_VERDICT_CODE, NFT_RETURN);
            });
        });
    });
}

fn expr_payload_load(exprs: &mut Vec<u8>, dreg: u32, offset: u32, len: u32) {
    expr(exprs, "payload", |d| {
        attr_u32_be(d, NFTA_PAYLOAD_DREG, dreg);
        attr_u32_be(d, NFTA_PAYLOAD_BASE, NFT_PAYLOAD_NETWORK_HEADER);
        attr_u32_be(d, NFTA_PAYLOAD_OFFSET, offset);
        attr_u32_be(d, NFTA_PAYLOAD_LEN, len);
    });
}

fn add_rule<F: FnOnce(&mut Vec<u8>)>(batch: &mut Vec<u8>, table: &str, chain: &str, f: F) {
    let seq = NFT_SEQ.fetch_add(1, Ordering::Relaxed);
    push_nlmsg(
        batch,
        NFT_MSG_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
        seq,
        NFPROTO_INET,
        0,
        |b| {
            attr_str(b, NFTA_RULE_TABLE, table);
            attr_str(b, NFTA_RULE_CHAIN, chain);
            nested(b, NFTA_RULE_EXPRESSIONS, f);
        },
    );
}

fn ifname_padded(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = name.len().min(15);
    out[..n].copy_from_slice(&name.as_bytes()[..n]);
    out
}

pub(crate) struct RedirectSpec<'a> {
    pub table_name: &'a str,
    pub routing_mark: u32,
    pub android_masked_mark: bool,
    pub port_v4: Option<u16>,
    pub port_v6: Option<u16>,
    pub exclude_interfaces: &'a [String],
    pub excluded_nets: &'a [IpNet],
    pub uid_ranges: &'a [(u32, u32)],
    pub with_fib: bool,
    pub owner_bound: bool,
}

fn build_install_batch(spec: &RedirectSpec<'_>, include_del_first: bool) -> Vec<u8> {
    let mut batch = Vec::with_capacity(8192);
    push_nlmsg(
        &mut batch,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );

    if include_del_first {
        push_nlmsg(
            &mut batch,
            NFT_MSG_DELTABLE,
            NLM_F_REQUEST | NLM_F_ACK,
            NFT_SEQ.fetch_add(1, Ordering::Relaxed),
            NFPROTO_INET,
            0,
            |b| {
                attr_str(b, NFTA_TABLE_NAME, spec.table_name);
            },
        );
    }

    push_nlmsg(
        &mut batch,
        NFT_MSG_NEWTABLE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        NFPROTO_INET,
        0,
        |b| {
            attr_str(b, NFTA_TABLE_NAME, spec.table_name);
            let flags = if spec.owner_bound {
                NFT_TABLE_F_OWNER
            } else {
                0
            };
            attr_u32_be(b, NFTA_TABLE_FLAGS, flags);
        },
    );

    for (chain, hooknum, is_output) in [
        ("output", NF_INET_LOCAL_OUT, true),
        ("prerouting", NF_INET_PRE_ROUTING, false),
    ] {
        push_nlmsg(
            &mut batch,
            NFT_MSG_NEWCHAIN,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            NFT_SEQ.fetch_add(1, Ordering::Relaxed),
            NFPROTO_INET,
            0,
            |b| {
                attr_str(b, NFTA_CHAIN_TABLE, spec.table_name);
                attr_str(b, NFTA_CHAIN_NAME, chain);
                attr_u32_be(b, NFTA_CHAIN_POLICY, NF_ACCEPT);
                attr_str(b, NFTA_CHAIN_TYPE, "nat");
                nested(b, NFTA_CHAIN_HOOK, |h| {
                    attr_u32_be(h, NFTA_HOOK_HOOKNUM, hooknum);
                    attr_i32_be(h, NFTA_HOOK_PRIORITY, -100);
                });
            },
        );

        // 1. meta l4proto != tcp return
        add_rule(&mut batch, spec.table_name, chain, |e| {
            expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_TCP as u8]);
            expr_return(e);
        });

        // 2. routing-mark bypass
        if spec.android_masked_mark {
            let (val, mask) = calibox_transport::net::android_fwmark(spec.routing_mark);
            add_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_MARK, NFT_REG_1);
                expr_bitwise_mask(
                    e,
                    NFT_REG_1,
                    NFT_REG_1,
                    &mask.to_ne_bytes(),
                    &0u32.to_ne_bytes(),
                );
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &val.to_ne_bytes());
                expr_return(e);
            });
        } else {
            add_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_MARK, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &spec.routing_mark.to_ne_bytes());
                expr_return(e);
            });
        }

        // 3. loopback & excluded interfaces
        let meta_iface_key = if is_output {
            NFT_META_OIFNAME
        } else {
            NFT_META_IIFNAME
        };
        add_rule(&mut batch, spec.table_name, chain, |e| {
            expr_meta_load(e, meta_iface_key, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded("lo"));
            expr_return(e);
        });
        for iface in spec.exclude_interfaces {
            add_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, meta_iface_key, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(iface));
                expr_return(e);
            });
        }

        // 4. UID / UID-range exclusions on local output
        if is_output {
            for &(start, end) in spec.uid_ranges {
                if start == end {
                    add_rule(&mut batch, spec.table_name, chain, |e| {
                        expr_meta_load(e, NFT_META_SKUID, NFT_REG_1);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &start.to_ne_bytes());
                        expr_return(e);
                    });
                } else {
                    add_rule(&mut batch, spec.table_name, chain, |e| {
                        expr_meta_load(e, NFT_META_SKUID, NFT_REG_1);
                        expr(e, "byteorder", |d| {
                            attr_u32_be(d, NFTA_BYTEORDER_SREG, NFT_REG_1);
                            attr_u32_be(d, NFTA_BYTEORDER_DREG, NFT_REG_1);
                            attr_u32_be(d, NFTA_BYTEORDER_OP, NFT_BYTEORDER_HTON);
                            attr_u32_be(d, NFTA_BYTEORDER_LEN, 4);
                            attr_u32_be(d, NFTA_BYTEORDER_SIZE, 4);
                        });
                        expr(e, "range", |d| {
                            attr_u32_be(d, NFTA_RANGE_SREG, NFT_REG_1);
                            attr_u32_be(d, NFTA_RANGE_OP, NFT_RANGE_EQ);
                            nested(d, NFTA_RANGE_FROM_DATA, |f| {
                                attr(f, NFTA_DATA_VALUE, &start.to_be_bytes());
                            });
                            nested(d, NFTA_RANGE_TO_DATA, |t| {
                                attr(t, NFTA_DATA_VALUE, &end.to_be_bytes());
                            });
                        });
                        expr_return(e);
                    });
                }
            }
        }

        // 5. fib daddr type { local, broadcast, multicast } return
        if spec.with_fib {
            for rtn in [RTN_LOCAL, RTN_BROADCAST, RTN_MULTICAST] {
                add_rule(&mut batch, spec.table_name, chain, |e| {
                    expr(e, "fib", |d| {
                        attr_u32_be(d, NFTA_FIB_FLAGS, NFTA_FIB_F_DADDR);
                        attr_u32_be(d, NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE);
                        attr_u32_be(d, NFTA_FIB_DREG, NFT_REG_1);
                    });
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &rtn.to_ne_bytes());
                    expr_return(e);
                });
            }
        }

        // 6. Reserved & excluded IPv4/IPv6 destination subnets
        if spec.port_v4.is_some() {
            for reserved in [
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(&mut batch, spec.table_name, chain, net);
            }
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv4()) {
                add_cidr_return_rule(&mut batch, spec.table_name, chain, net);
            }
        }
        if spec.port_v6.is_some() {
            for reserved in ["::1/128", "fe80::/10", "ff00::/8"] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(&mut batch, spec.table_name, chain, net);
            }
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv6()) {
                add_cidr_return_rule(&mut batch, spec.table_name, chain, net);
            }
        }

        // 7. Redirect TCP to local IPv4 / IPv6 listener port
        if let Some(port) = spec.port_v4 {
            add_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_payload_load(e, NFT_REG_1, 9, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr(e, "immediate", |d| {
                    attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_1);
                    nested(d, NFTA_IMMEDIATE_DATA, |data| {
                        attr(data, NFTA_DATA_VALUE, &port.to_be_bytes());
                    });
                });
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
        if let Some(port) = spec.port_v6 {
            add_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_payload_load(e, NFT_REG_1, 6, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr(e, "immediate", |d| {
                    attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_1);
                    nested(d, NFTA_IMMEDIATE_DATA, |data| {
                        attr(data, NFTA_DATA_VALUE, &port.to_be_bytes());
                    });
                });
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
    }

    push_nlmsg(
        &mut batch,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );
    batch
}

fn add_cidr_return_rule(batch: &mut Vec<u8>, table: &str, chain: &str, net: IpNet) {
    match net.trunc() {
        IpNet::V4(v4) => {
            add_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_payload_load(e, NFT_REG_1, 16, 4);
                let net_bytes = v4.network().octets();
                if v4.prefix_len() < 32 {
                    let mask = v4.netmask().octets();
                    expr_bitwise_mask(e, NFT_REG_1, NFT_REG_1, &mask, &[0u8; 4]);
                }
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &net_bytes);
                expr_return(e);
            });
        }
        IpNet::V6(v6) => {
            add_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_payload_load(e, NFT_REG_1, 24, 16);
                let net_bytes = v6.network().octets();
                if v6.prefix_len() < 128 {
                    let mask = v6.netmask().octets();
                    expr_bitwise_mask(e, NFT_REG_1, NFT_REG_1, &mask, &[0u8; 16]);
                }
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &net_bytes);
                expr_return(e);
            });
        }
    }
}

fn build_delete_batch(table_name: &str) -> Vec<u8> {
    let mut batch = Vec::with_capacity(128);
    push_nlmsg(
        &mut batch,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );
    push_nlmsg(
        &mut batch,
        NFT_MSG_DELTABLE,
        NLM_F_REQUEST | NLM_F_ACK,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        NFPROTO_INET,
        0,
        |b| {
            attr_str(b, NFTA_TABLE_NAME, table_name);
        },
    );
    push_nlmsg(
        &mut batch,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );
    batch
}

pub(crate) struct NftSession {
    fd: OwnedFd,
    table_name: String,
    owner_bound: bool,
    with_fib: bool,
}

impl NftSession {
    fn open_socket() -> io::Result<OwnedFd> {
        // SAFETY: AF_NETLINK NETLINK_NETFILTER raw socket.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is newly opened and owned uniquely here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        let sndbuf: libc::c_int = 512 * 1024;
        // SAFETY: valid sockopt arguments on live fd.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        // SAFETY: sockaddr_nl zero init.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: bind kernel-assigned port id (required for NFT_TABLE_F_OWNER).
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    fn count_expected_acks(batch: &[u8]) -> usize {
        let mut off = 0usize;
        let mut acks = 0usize;
        while off + 16 <= batch.len() {
            let len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            if len < 16 || off + len > batch.len() {
                break;
            }
            let flags = u16::from_ne_bytes(batch[off + 6..off + 8].try_into().unwrap());
            if (flags & NLM_F_ACK) != 0 {
                acks += 1;
            }
            off += align4(len);
        }
        acks
    }

    fn send_batch(fd: &OwnedFd, batch: &[u8]) -> io::Result<()> {
        let expected_acks = Self::count_expected_acks(batch);
        // SAFETY: sockaddr_nl targeting kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: fd is live and batch/kernel are valid.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                batch.as_ptr().cast(),
                batch.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        // Drain all netlink ACKs / errors produced by the transaction.
        let mut seen_acks = 0usize;
        let mut first_err: Option<io::Error> = None;
        let mut rx = vec![0u8; 32768];
        while seen_acks < expected_acks {
            let flags = if first_err.is_some() {
                libc::MSG_DONTWAIT
            } else {
                0
            };
            // SAFETY: fd is live and rx is valid writable memory.
            let n = unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), flags) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if first_err.is_some() && err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                return Err(first_err.unwrap_or(err));
            }
            let n = n as usize;
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
                if len < 16 || off + len > n {
                    break;
                }
                let nl_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
                if nl_type == NLMSG_ERROR && len >= 20 {
                    let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                    seen_acks += 1;
                    if code != 0 && first_err.is_none() {
                        first_err = Some(io::Error::from_raw_os_error(-code));
                    }
                } else if nl_type == NLMSG_DONE {
                    seen_acks = expected_acks;
                }
                off += align4(len);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install(
        table_name: &str,
        routing_mark: u32,
        android_masked_mark: bool,
        port_v4: Option<u16>,
        port_v6: Option<u16>,
        exclude_interfaces: &[String],
        excluded_with_fib: &[IpNet],
        excluded_without_fib: &[IpNet],
        uid_ranges: &[(u32, u32)],
    ) -> io::Result<Self> {
        let fd = Self::open_socket()?;

        // Best-effort clear any stale non-owned table from an older run.
        let del = build_delete_batch(table_name);
        match Self::send_batch(&fd, &del) {
            Ok(()) => {
                tracing::warn!(
                    table = table_name,
                    "removed stale nftables auto-redirect table via netlink"
                );
            }
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
            Err(err)
                if err.raw_os_error() == Some(libc::EBUSY)
                    || err.raw_os_error() == Some(libc::EPERM) =>
            {
                // If owned by another live process, surface conflict cleanly.
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "nftables table inet {table_name} is already owned by another process: {err}"
                    ),
                ));
            }
            Err(_) => {}
        }

        // Try combinations in order of strongest kernel capabilities:
        // 1. with_fib + NFT_TABLE_F_OWNER
        // 2. with_fib (pre-5.18 kernels without owner flag)
        // 3. without_fib + NFT_TABLE_F_OWNER (kernels/netns lacking nft_fib_inet)
        // 4. without_fib
        let attempts = [
            (true, true, excluded_with_fib),
            (true, false, excluded_with_fib),
            (false, true, excluded_without_fib),
            (false, false, excluded_without_fib),
        ];
        let mut last_err = None;
        for (with_fib, owner_bound, excluded_nets) in attempts {
            let spec = RedirectSpec {
                table_name,
                routing_mark,
                android_masked_mark,
                port_v4,
                port_v6,
                exclude_interfaces,
                excluded_nets,
                uid_ranges,
                with_fib,
                owner_bound,
            };
            let batch = build_install_batch(&spec, false);
            match Self::send_batch(&fd, &batch) {
                Ok(()) => {
                    if !with_fib {
                        tracing::info!(
                            table = table_name,
                            owner_bound,
                            "installed nf_tables auto-redirect via netlink using explicit local exclusions"
                        );
                    }
                    return Ok(Self {
                        fd,
                        table_name: table_name.to_owned(),
                        owner_bound,
                        with_fib,
                    });
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("nf_tables netlink install failed")))
    }

    pub(crate) fn uses_fib(&self) -> bool {
        self.with_fib
    }

    /// Atomically replace the table rules in a single netlink transaction when local routes change.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn refresh(
        &self,
        routing_mark: u32,
        android_masked_mark: bool,
        port_v4: Option<u16>,
        port_v6: Option<u16>,
        exclude_interfaces: &[String],
        excluded_nets: &[IpNet],
        uid_ranges: &[(u32, u32)],
    ) -> io::Result<()> {
        let spec = RedirectSpec {
            table_name: &self.table_name,
            routing_mark,
            android_masked_mark,
            port_v4,
            port_v6,
            exclude_interfaces,
            excluded_nets,
            uid_ranges,
            with_fib: self.with_fib,
            owner_bound: self.owner_bound,
        };
        let batch = build_install_batch(&spec, true);
        Self::send_batch(&self.fd, &batch)
    }
}

impl Drop for NftSession {
    fn drop(&mut self) {
        let del = build_delete_batch(&self.table_name);
        let _ = Self::send_batch(&self.fd, &del);
    }
}
