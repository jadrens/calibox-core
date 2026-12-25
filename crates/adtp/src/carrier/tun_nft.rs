//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) NAT plumbing for `fake-tcp tun`.
//!
//! Zero external dependency on `nft` or `iptables` CLI binaries.
//! Uses `NFT_TABLE_F_OWNER` (with automatic pre-5.18 fallback) so normal `Drop` and even
//! `SIGKILL` (`kill -9`) automatically tear down the isolated kernel NAT table.

#![cfg(target_os = "linux")]

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

pub(super) const NLM_F_REQUEST: u16 = 0x0001;
pub(super) const NLM_F_ACK: u16 = 0x0004;
pub(super) const NLM_F_CREATE: u16 = 0x0400;
const NLM_F_APPEND: u16 = 0x0800;
const NLA_F_NESTED: u16 = 0x8000;

pub(super) const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub(super) const NFNL_MSG_BATCH_END: u16 = 0x11;
const NFNL_SUBSYS_NFTABLES: u16 = 10;

pub(super) const NFT_MSG_NEWTABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
pub(super) const NFT_MSG_DELTABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
const NFT_MSG_NEWCHAIN: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 3;
const NFT_MSG_NEWRULE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 6;

pub(super) const NFPROTO_IPV4: u8 = 2;

const NF_INET_PRE_ROUTING: u32 = 0;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_POST_ROUTING: u32 = 4;
const NF_ACCEPT: u32 = 1;

pub(super) const NFT_TABLE_F_OWNER: u32 = 0x2;

pub(super) const NFTA_TABLE_NAME: u16 = 1;
pub(super) const NFTA_TABLE_FLAGS: u16 = 2;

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

pub(super) const NFTA_DATA_VALUE: u16 = 1;
pub(super) const NFTA_DATA_VERDICT: u16 = 2;
pub(super) const NFTA_VERDICT_CODE: u16 = 1;

pub(super) const NFTA_IMMEDIATE_DREG: u16 = 1;
pub(super) const NFTA_IMMEDIATE_DATA: u16 = 2;

const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;

const NFT_META_MARK: u32 = 3;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
pub(super) const NFT_META_L4PROTO: u32 = 16;

const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
pub(super) const NFT_CMP_EQ: u32 = 0;
pub(super) const NFT_CMP_NEQ: u32 = 1;

const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;
pub(super) const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
pub(super) const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;

const NFTA_NAT_TYPE: u16 = 1;
const NFTA_NAT_FAMILY: u16 = 2;
const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
const NFT_NAT_SNAT: u32 = 0;
const NFT_NAT_DNAT: u32 = 1;

// Verified against /usr/include/linux/netfilter/nf_tables.h
const NFTA_FIB_DREG: u16 = 1;
const NFTA_FIB_RESULT: u16 = 2;
const NFTA_FIB_FLAGS: u16 = 3;
const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
const NFT_FIB_F_DADDR: u32 = 1 << 1;

pub(super) const NFT_REG_VERDICT: u32 = 0;
pub(super) const NFT_REG_1: u32 = 1;

pub(super) static TUN_NFT_SEQ: AtomicU32 = AtomicU32::new(10_000);

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

pub(super) fn attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

pub(super) fn attr_str(buf: &mut Vec<u8>, kind: u16, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    attr(buf, kind, &b);
}

pub(super) fn attr_u32_be(buf: &mut Vec<u8>, kind: u16, val: u32) {
    attr(buf, kind, &val.to_be_bytes());
}

pub(super) fn attr_i32_be(buf: &mut Vec<u8>, kind: u16, val: i32) {
    attr(buf, kind, &val.to_be_bytes());
}

pub(super) fn nested<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, kind: u16, f: F) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
    f(buf);
    let total = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&total.to_ne_bytes());
}

pub(super) fn push_nlmsg<F: FnOnce(&mut Vec<u8>)>(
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

pub(super) fn expr<F: FnOnce(&mut Vec<u8>)>(exprs: &mut Vec<u8>, name: &str, f: F) {
    nested(exprs, NFTA_LIST_ELEM, |elem| {
        attr_str(elem, NFTA_EXPR_NAME, name);
        nested(elem, NFTA_EXPR_DATA, f);
    });
}

pub(super) fn expr_meta_load(exprs: &mut Vec<u8>, key: u32, dreg: u32) {
    expr(exprs, "meta", |d| {
        attr_u32_be(d, NFTA_META_KEY, key);
        attr_u32_be(d, NFTA_META_DREG, dreg);
    });
}

fn expr_meta_set(exprs: &mut Vec<u8>, key: u32, sreg: u32) {
    expr(exprs, "meta", |d| {
        attr_u32_be(d, NFTA_META_KEY, key);
        attr_u32_be(d, NFTA_META_SREG, sreg);
    });
}

pub(super) fn expr_cmp(exprs: &mut Vec<u8>, sreg: u32, op: u32, value: &[u8]) {
    expr(exprs, "cmp", |d| {
        attr_u32_be(d, NFTA_CMP_SREG, sreg);
        attr_u32_be(d, NFTA_CMP_OP, op);
        nested(d, NFTA_CMP_DATA, |data| {
            attr(data, NFTA_DATA_VALUE, value);
        });
    });
}

pub(super) fn expr_payload_load(exprs: &mut Vec<u8>, dreg: u32, base: u32, offset: u32, len: u32) {
    expr(exprs, "payload", |d| {
        attr_u32_be(d, NFTA_PAYLOAD_DREG, dreg);
        attr_u32_be(d, NFTA_PAYLOAD_BASE, base);
        attr_u32_be(d, NFTA_PAYLOAD_OFFSET, offset);
        attr_u32_be(d, NFTA_PAYLOAD_LEN, len);
    });
}

fn expr_fib_daddr_type(exprs: &mut Vec<u8>, dreg: u32) {
    expr(exprs, "fib", |d| {
        attr_u32_be(d, NFTA_FIB_DREG, dreg);
        attr_u32_be(d, NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE);
        attr_u32_be(d, NFTA_FIB_FLAGS, NFT_FIB_F_DADDR);
    });
}

fn expr_immediate_bytes(exprs: &mut Vec<u8>, dreg: u32, val: &[u8]) {
    expr(exprs, "immediate", |d| {
        attr_u32_be(d, NFTA_IMMEDIATE_DREG, dreg);
        nested(d, NFTA_IMMEDIATE_DATA, |data| {
            attr(data, NFTA_DATA_VALUE, val);
        });
    });
}

fn expr_accept(exprs: &mut Vec<u8>) {
    expr(exprs, "immediate", |d| {
        attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        nested(d, NFTA_IMMEDIATE_DATA, |data| {
            nested(data, NFTA_DATA_VERDICT, |v| {
                attr_i32_be(v, NFTA_VERDICT_CODE, NF_ACCEPT as i32);
            });
        });
    });
}

fn ifname_padded(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = name.len().min(15);
    out[..n].copy_from_slice(&name.as_bytes()[..n]);
    out
}

pub(super) fn add_chain(
    batch: &mut Vec<u8>,
    family: u8,
    table: &str,
    chain: &str,
    chain_type: &str,
    hook: u32,
    priority: i32,
) {
    push_nlmsg(
        batch,
        NFT_MSG_NEWCHAIN,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        family,
        0,
        |b| {
            attr_str(b, NFTA_CHAIN_TABLE, table);
            attr_str(b, NFTA_CHAIN_NAME, chain);
            nested(b, NFTA_CHAIN_HOOK, |h| {
                attr_u32_be(h, NFTA_HOOK_HOOKNUM, hook);
                attr_i32_be(h, NFTA_HOOK_PRIORITY, priority);
            });
            attr_u32_be(b, NFTA_CHAIN_POLICY, NF_ACCEPT);
            attr_str(b, NFTA_CHAIN_TYPE, chain_type);
        },
    );
}

pub(super) fn add_rule<F: FnOnce(&mut Vec<u8>)>(
    batch: &mut Vec<u8>,
    family: u8,
    table: &str,
    chain: &str,
    f: F,
) {
    push_nlmsg(
        batch,
        NFT_MSG_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
        TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        family,
        0,
        |b| {
            attr_str(b, NFTA_RULE_TABLE, table);
            attr_str(b, NFTA_RULE_CHAIN, chain);
            nested(b, NFTA_RULE_EXPRESSIONS, f);
        },
    );
}

/// `NFNL_MSG_BATCH_BEGIN` / `NFNL_MSG_BATCH_END` delimiter of one atomic nf_tables transaction.
pub(super) fn push_batch_marker(batch: &mut Vec<u8>, kind: u16) {
    push_nlmsg(
        batch,
        kind,
        NLM_F_REQUEST,
        TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );
}

fn build_delete_batch(table_name: &str) -> Vec<u8> {
    let mut batch = Vec::with_capacity(256);
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
    push_nlmsg(
        &mut batch,
        NFT_MSG_DELTABLE,
        NLM_F_REQUEST | NLM_F_ACK,
        TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        NFPROTO_IPV4,
        0,
        |b| attr_str(b, NFTA_TABLE_NAME, table_name),
    );
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

pub enum TunNatMode {
    ClientMasquerade {
        peer_ip: Ipv4Addr,
        routing_mark: Option<u32>,
        snat_fallback_ip: Option<Ipv4Addr>,
    },
    ServerDnat {
        peer_ip: Ipv4Addr,
        listen_ip: Option<Ipv4Addr>,
        listen_port: u16,
        routing_mark: Option<u32>,
    },
}

fn build_tun_nat_batch(
    table_name: &str,
    tun_ifname: &str,
    mode: &TunNatMode,
    owner_bound: bool,
    prefer_masq: bool,
) -> Vec<u8> {
    let mut batch = Vec::with_capacity(4096);
    let ifpad = ifname_padded(tun_ifname);

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);

    push_nlmsg(
        &mut batch,
        NFT_MSG_NEWTABLE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
        NFPROTO_IPV4,
        0,
        |b| {
            attr_str(b, NFTA_TABLE_NAME, table_name);
            let flags = if owner_bound { NFT_TABLE_F_OWNER } else { 0 };
            attr_u32_be(b, NFTA_TABLE_FLAGS, flags);
        },
    );

    let (peer_ip, routing_mark) = match *mode {
        TunNatMode::ClientMasquerade {
            peer_ip,
            routing_mark,
            ..
        }
        | TunNatMode::ServerDnat {
            peer_ip,
            routing_mark,
            ..
        } => (peer_ip, routing_mark),
    };
    if let Some(mark) = routing_mark {
        // Stamp Calibox bypass mark in PREROUTING (-150 mangle) so packets leaving the
        // Fake-TCP TUN bypass any active global Calibox auto-route / auto-redirect rules
        // for both client outbound and server reply traffic.
        add_chain(
            &mut batch,
            NFPROTO_IPV4,
            table_name,
            "prerouting_mark",
            "filter",
            NF_INET_PRE_ROUTING,
            -150,
        );
        add_rule(
            &mut batch,
            NFPROTO_IPV4,
            table_name,
            "prerouting_mark",
            |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
                expr_immediate_bytes(e, NFT_REG_1, &mark.to_ne_bytes());
                expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
            },
        );

        // Stamp bypass mark after PREROUTING NAT_DST (-100) and before route lookup so
        // reverse-NAT return packets (client) and DNATed inbound packets (server) destined
        // to `peer_ip` always look up `main` instead of being hijacked into the primary TUN
        // when `enable-auto-route-lan` or DNS port-53 hijack is enabled.
        add_chain(
            &mut batch,
            NFPROTO_IPV4,
            table_name,
            "prerouting_dst",
            "filter",
            NF_INET_PRE_ROUTING,
            -50,
        );
        add_rule(
            &mut batch,
            NFPROTO_IPV4,
            table_name,
            "prerouting_dst",
            |e| {
                expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, 16, 4);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &peer_ip.octets());
                expr_immediate_bytes(e, NFT_REG_1, &mark.to_ne_bytes());
                expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
            },
        );
    }

    match *mode {
        TunNatMode::ClientMasquerade {
            peer_ip,
            snat_fallback_ip,
            ..
        } => {
            add_chain(
                &mut batch,
                NFPROTO_IPV4,
                table_name,
                "postrouting",
                "nat",
                NF_INET_POST_ROUTING,
                100,
            );
            add_rule(&mut batch, NFPROTO_IPV4, table_name, "postrouting", |e| {
                expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, 12, 4);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &peer_ip.octets());
                expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifpad);
                if prefer_masq || snat_fallback_ip.is_none() {
                    expr(e, "masq", |_| {});
                } else if let Some(snat_ip) = snat_fallback_ip {
                    expr_immediate_bytes(e, NFT_REG_1, &snat_ip.octets());
                    expr(e, "nat", |d| {
                        attr_u32_be(d, NFTA_NAT_TYPE, NFT_NAT_SNAT);
                        attr_u32_be(d, NFTA_NAT_FAMILY, NFPROTO_IPV4 as u32);
                        attr_u32_be(d, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                    });
                }
            });
        }
        TunNatMode::ServerDnat {
            peer_ip,
            listen_ip,
            listen_port,
            ..
        } => {
            add_chain(
                &mut batch,
                NFPROTO_IPV4,
                table_name,
                "prerouting",
                "nat",
                NF_INET_PRE_ROUTING,
                -100,
            );
            add_rule(&mut batch, NFPROTO_IPV4, table_name, "prerouting", |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifpad);
                if let Some(ip) = listen_ip {
                    expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, 16, 4);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ip.octets());
                } else {
                    expr_fib_daddr_type(e, NFT_REG_1);
                    expr_cmp(
                        e,
                        NFT_REG_1,
                        NFT_CMP_EQ,
                        &(libc::RTN_LOCAL as u32).to_ne_bytes(),
                    );
                }
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &listen_port.to_be_bytes());
                expr_immediate_bytes(e, NFT_REG_1, &peer_ip.octets());
                expr(e, "nat", |d| {
                    attr_u32_be(d, NFTA_NAT_TYPE, NFT_NAT_DNAT);
                    attr_u32_be(d, NFTA_NAT_FAMILY, NFPROTO_IPV4 as u32);
                    attr_u32_be(d, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                });
            });
        }
    }

    // Explicitly permit forwarding across the dedicated Fake-TCP TUN device even when host
    // Docker / UFW / firewalld sets default FORWARD policy to DROP.
    add_chain(
        &mut batch,
        NFPROTO_IPV4,
        table_name,
        "forward",
        "filter",
        NF_INET_FORWARD,
        -10,
    );
    add_rule(&mut batch, NFPROTO_IPV4, table_name, "forward", |e| {
        expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
        expr_accept(e);
    });
    add_rule(&mut batch, NFPROTO_IPV4, table_name, "forward", |e| {
        expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
        expr_accept(e);
    });

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

pub struct TunNftGuard {
    fd: OwnedFd,
    table_name: String,
}

impl TunNftGuard {
    pub(super) fn open_socket() -> io::Result<OwnedFd> {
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
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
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

    pub(super) fn send_batch(fd: &OwnedFd, batch: &[u8]) -> io::Result<()> {
        let expected_acks = Self::count_expected_acks(batch);
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                batch.as_ptr().cast(),
                batch.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut seen_acks = 0usize;
        let mut first_err: Option<io::Error> = None;
        let mut rx = vec![0u8; 16_384];
        while seen_acks < expected_acks {
            let flags = if first_err.is_some() {
                libc::MSG_DONTWAIT
            } else {
                0
            };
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

    pub fn install(table_name: &str, tun_ifname: &str, mode: TunNatMode) -> io::Result<Self> {
        let fd = Self::open_socket()?;
        // The first packet waits for these rules. The kernel loads its modules on its own
        // and removes the table with its owner, so usually this is all it takes.
        let batch = build_tun_nat_batch(table_name, tun_ifname, &mode, true, true);
        if Self::send_batch(&fd, &batch).is_ok() {
            return Ok(Self {
                fd,
                table_name: table_name.to_owned(),
            });
        }

        // Best-effort load kernel nftables NAT expression modules on modular kernels (e.g. Rockchip ARM64).
        let _ = std::process::Command::new("modprobe")
            .args([
                "-a",
                "nf_tables",
                "nf_nat",
                "nft_chain_nat",
                "nft_masq",
                "nft_nat",
                "nft_fib_ipv4",
            ])
            .output();

        let mut last_err = None;
        for prefer_masq in [true, false] {
            for owner_bound in [true, false] {
                let _ = Self::send_batch(&fd, &build_delete_batch(table_name));
                let batch =
                    build_tun_nat_batch(table_name, tun_ifname, &mode, owner_bound, prefer_masq);
                match Self::send_batch(&fd, &batch) {
                    Ok(()) => {
                        return Ok(Self {
                            fd,
                            table_name: table_name.to_owned(),
                        });
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            if !matches!(
                mode,
                TunNatMode::ClientMasquerade {
                    snat_fallback_ip: Some(_),
                    ..
                }
            ) {
                break;
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("nf_tables NAT install failed")))
    }
}

impl Drop for TunNftGuard {
    fn drop(&mut self) {
        // Always delete synchronously over the owning Netlink socket so rapid same-port
        // hot-reloads never race against the async NETLINK_URELEASE kernel workqueue,
        // while NFT_TABLE_F_OWNER still guarantees automatic cleanup on SIGKILL.
        let _ = Self::send_batch(&self.fd, &build_delete_batch(&self.table_name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_chain_specs(batch: &[u8]) -> Vec<(String, String, u32, i32)> {
        let mut chains = Vec::new();
        let mut off = 0usize;
        while off + 20 <= batch.len() {
            let msg_len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            let nl_type = u16::from_ne_bytes(batch[off + 4..off + 6].try_into().unwrap());
            if msg_len < 20 || off + msg_len > batch.len() {
                break;
            }
            if nl_type == NFT_MSG_NEWCHAIN {
                let mut name = String::new();
                let mut chain_type = String::new();
                let mut hook = 0u32;
                let mut priority = 0i32;
                let mut aoff = off + 20;
                let end = off + msg_len;
                while aoff + 4 <= end {
                    let nla_len =
                        u16::from_ne_bytes(batch[aoff..aoff + 2].try_into().unwrap()) as usize;
                    let nla_type =
                        u16::from_ne_bytes(batch[aoff + 2..aoff + 4].try_into().unwrap())
                            & !NLA_F_NESTED;
                    if nla_len < 4 || aoff + nla_len > end {
                        break;
                    }
                    let val = &batch[aoff + 4..aoff + nla_len];
                    match nla_type {
                        NFTA_CHAIN_NAME => {
                            let s = val.split(|&b| b == 0).next().unwrap_or(&[]);
                            name = String::from_utf8_lossy(s).into_owned();
                        }
                        NFTA_CHAIN_TYPE => {
                            let s = val.split(|&b| b == 0).next().unwrap_or(&[]);
                            chain_type = String::from_utf8_lossy(s).into_owned();
                        }
                        NFTA_CHAIN_HOOK => {
                            let mut hoff = 0usize;
                            while hoff + 4 <= val.len() {
                                let hlen =
                                    u16::from_ne_bytes(val[hoff..hoff + 2].try_into().unwrap())
                                        as usize;
                                let htype =
                                    u16::from_ne_bytes(val[hoff + 2..hoff + 4].try_into().unwrap());
                                if hlen < 4 || hoff + hlen > val.len() {
                                    break;
                                }
                                let hval = &val[hoff + 4..hoff + hlen];
                                if htype == NFTA_HOOK_HOOKNUM && hval.len() == 4 {
                                    hook = u32::from_be_bytes(hval.try_into().unwrap());
                                } else if htype == NFTA_HOOK_PRIORITY && hval.len() == 4 {
                                    priority = i32::from_be_bytes(hval.try_into().unwrap());
                                }
                                hoff += align4(hlen);
                            }
                        }
                        _ => {}
                    }
                    aoff += align4(nla_len);
                }
                chains.push((name, chain_type, hook, priority));
            }
            off += align4(msg_len);
        }
        chains
    }

    #[test]
    fn client_masquerade_installs_bypass_mark_chains_only_when_marked() {
        let peer_ip = Ipv4Addr::new(100, 127, 40, 2);
        let marked = build_tun_nat_batch(
            "calibox_adtp_tun_c_test",
            "adtpc1_1",
            &TunNatMode::ClientMasquerade {
                peer_ip,
                routing_mark: Some(2026),
                snat_fallback_ip: None,
            },
            true,
            true,
        );
        let chains = extract_chain_specs(&marked);
        assert!(chains.contains(&(
            "prerouting_mark".into(),
            "filter".into(),
            NF_INET_PRE_ROUTING,
            -150
        )));
        assert!(chains.contains(&(
            "prerouting_dst".into(),
            "filter".into(),
            NF_INET_PRE_ROUTING,
            -50
        )));
        assert!(chains.contains(&(
            "postrouting".into(),
            "nat".into(),
            NF_INET_POST_ROUTING,
            100
        )));
        assert!(chains.contains(&("forward".into(), "filter".into(), NF_INET_FORWARD, -10)));

        let unmarked = build_tun_nat_batch(
            "calibox_adtp_tun_c_test",
            "adtpc1_1",
            &TunNatMode::ClientMasquerade {
                peer_ip,
                routing_mark: None,
                snat_fallback_ip: None,
            },
            true,
            true,
        );
        let chains = extract_chain_specs(&unmarked);
        assert!(!chains.iter().any(|c| c.0 == "prerouting_mark"));
        assert!(!chains.iter().any(|c| c.0 == "prerouting_dst"));
        assert!(chains.contains(&(
            "postrouting".into(),
            "nat".into(),
            NF_INET_POST_ROUTING,
            100
        )));
        assert!(chains.contains(&("forward".into(), "filter".into(), NF_INET_FORWARD, -10)));
    }

    #[test]
    fn server_dnat_installs_bypass_mark_chains_only_when_marked() {
        let peer_ip = Ipv4Addr::new(100, 127, 50, 2);
        let marked = build_tun_nat_batch(
            "calibox_adtp_tun_s_test",
            "adtps443",
            &TunNatMode::ServerDnat {
                peer_ip,
                listen_ip: None,
                listen_port: 443,
                routing_mark: Some(2026),
            },
            true,
            true,
        );
        let chains = extract_chain_specs(&marked);
        assert!(chains.contains(&(
            "prerouting_mark".into(),
            "filter".into(),
            NF_INET_PRE_ROUTING,
            -150
        )));
        assert!(chains.contains(&(
            "prerouting_dst".into(),
            "filter".into(),
            NF_INET_PRE_ROUTING,
            -50
        )));
        assert!(chains.contains(&("prerouting".into(), "nat".into(), NF_INET_PRE_ROUTING, -100)));
        assert!(chains.contains(&("forward".into(), "filter".into(), NF_INET_FORWARD, -10)));

        let unmarked = build_tun_nat_batch(
            "calibox_adtp_tun_s_test",
            "adtps443",
            &TunNatMode::ServerDnat {
                peer_ip,
                listen_ip: None,
                listen_port: 443,
                routing_mark: None,
            },
            true,
            true,
        );
        let chains = extract_chain_specs(&unmarked);
        assert!(!chains.iter().any(|c| c.0 == "prerouting_mark"));
        assert!(!chains.iter().any(|c| c.0 == "prerouting_dst"));
        assert!(chains.contains(&("prerouting".into(), "nat".into(), NF_INET_PRE_ROUTING, -100)));
        assert!(chains.contains(&("forward".into(), "filter".into(), NF_INET_FORWARD, -10)));
    }

    /// Parse all `(expr_name, raw_expr_data)` pairs for rules in `target_chain`.
    fn extract_rule_exprs(batch: &[u8], target_chain: &str) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 20 <= batch.len() {
            let msg_len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            let nl_type = u16::from_ne_bytes(batch[off + 4..off + 6].try_into().unwrap());
            if msg_len < 20 || off + msg_len > batch.len() {
                break;
            }
            if nl_type == NFT_MSG_NEWRULE {
                let mut chain = String::new();
                let mut expr_blob: Option<&[u8]> = None;
                let mut aoff = off + 20;
                let end = off + msg_len;
                while aoff + 4 <= end {
                    let nla_len =
                        u16::from_ne_bytes(batch[aoff..aoff + 2].try_into().unwrap()) as usize;
                    let nla_type =
                        u16::from_ne_bytes(batch[aoff + 2..aoff + 4].try_into().unwrap())
                            & !NLA_F_NESTED;
                    if nla_len < 4 || aoff + nla_len > end {
                        break;
                    }
                    let val = &batch[aoff + 4..aoff + nla_len];
                    if nla_type == NFTA_RULE_CHAIN {
                        let s = val.split(|&b| b == 0).next().unwrap_or(&[]);
                        chain = String::from_utf8_lossy(s).into_owned();
                    } else if nla_type == NFTA_RULE_EXPRESSIONS {
                        expr_blob = Some(val);
                    }
                    aoff += align4(nla_len);
                }
                if chain == target_chain
                    && let Some(blob) = expr_blob
                {
                    let mut eoff = 0usize;
                    while eoff + 4 <= blob.len() {
                        let elen =
                            u16::from_ne_bytes(blob[eoff..eoff + 2].try_into().unwrap()) as usize;
                        if elen < 4 || eoff + elen > blob.len() {
                            break;
                        }
                        let elem = &blob[eoff + 4..eoff + elen];
                        let mut name = String::new();
                        let mut data = Vec::new();
                        let mut ioff = 0usize;
                        while ioff + 4 <= elem.len() {
                            let ilen = u16::from_ne_bytes(elem[ioff..ioff + 2].try_into().unwrap())
                                as usize;
                            let itype =
                                u16::from_ne_bytes(elem[ioff + 2..ioff + 4].try_into().unwrap())
                                    & !NLA_F_NESTED;
                            if ilen < 4 || ioff + ilen > elem.len() {
                                break;
                            }
                            let ival = &elem[ioff + 4..ioff + ilen];
                            if itype == NFTA_EXPR_NAME {
                                let s = ival.split(|&b| b == 0).next().unwrap_or(&[]);
                                name = String::from_utf8_lossy(s).into_owned();
                            } else if itype == NFTA_EXPR_DATA {
                                data = ival.to_vec();
                            }
                            ioff += align4(ilen);
                        }
                        out.push((name, data));
                        eoff += align4(elen);
                    }
                }
            }
            off += align4(msg_len);
        }
        out
    }

    fn parse_nlas(blob: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 4 <= blob.len() {
            let len = u16::from_ne_bytes(blob[off..off + 2].try_into().unwrap()) as usize;
            let ty = u16::from_ne_bytes(blob[off + 2..off + 4].try_into().unwrap()) & !NLA_F_NESTED;
            if len < 4 || off + len > blob.len() {
                break;
            }
            out.push((ty, blob[off + 4..off + len].to_vec()));
            off += align4(len);
        }
        out
    }

    #[test]
    fn server_dnat_emits_ip_daddr_or_fib_local_match() {
        let peer_ip = Ipv4Addr::new(100, 127, 50, 2);

        // 1) Specific bind IP -> emits IPv4 daddr payload load (offset=16, len=4) + cmp == ip.
        let bind_ip = Ipv4Addr::new(203, 0, 113, 7);
        let specific = build_tun_nat_batch(
            "calibox_adtp_tun_s_specific",
            "adtps1_1",
            &TunNatMode::ServerDnat {
                peer_ip,
                listen_ip: Some(bind_ip),
                listen_port: 443,
                routing_mark: None,
            },
            true,
            true,
        );
        let exprs = extract_rule_exprs(&specific, "prerouting");
        assert!(!exprs.iter().any(|(name, _)| name == "fib"));
        let daddr_idx = exprs
            .iter()
            .position(|(name, data)| {
                if name != "payload" {
                    return false;
                }
                let attrs = parse_nlas(data);
                attrs.contains(&(
                    NFTA_PAYLOAD_BASE,
                    NFT_PAYLOAD_NETWORK_HEADER.to_be_bytes().to_vec(),
                )) && attrs.contains(&(NFTA_PAYLOAD_OFFSET, 16u32.to_be_bytes().to_vec()))
                    && attrs.contains(&(NFTA_PAYLOAD_LEN, 4u32.to_be_bytes().to_vec()))
            })
            .expect("ServerDnat with listen_ip must emit IPv4 daddr payload load");
        assert_eq!(exprs[daddr_idx + 1].0, "cmp");
        let cmp_attrs = parse_nlas(&exprs[daddr_idx + 1].1);
        let cmp_data = cmp_attrs
            .iter()
            .find(|(ty, _)| *ty == NFTA_CMP_DATA)
            .map(|(_, d)| parse_nlas(d))
            .unwrap();
        assert!(cmp_data.contains(&(NFTA_DATA_VALUE, bind_ip.octets().to_vec())));

        // 2) Unspecified bind IP -> emits fib (daddr -> addrtype) + cmp == RTN_LOCAL.
        let any = build_tun_nat_batch(
            "calibox_adtp_tun_s_any",
            "adtps1_2",
            &TunNatMode::ServerDnat {
                peer_ip,
                listen_ip: None,
                listen_port: 443,
                routing_mark: None,
            },
            true,
            true,
        );
        let exprs = extract_rule_exprs(&any, "prerouting");
        let fib_idx = exprs
            .iter()
            .position(|(name, data)| {
                if name != "fib" {
                    return false;
                }
                let attrs = parse_nlas(data);
                attrs.contains(&(NFTA_FIB_DREG, NFT_REG_1.to_be_bytes().to_vec()))
                    && attrs.contains(&(
                        NFTA_FIB_RESULT,
                        NFT_FIB_RESULT_ADDRTYPE.to_be_bytes().to_vec(),
                    ))
                    && attrs.contains(&(NFTA_FIB_FLAGS, NFT_FIB_F_DADDR.to_be_bytes().to_vec()))
            })
            .expect("ServerDnat with listen_ip=None must emit fib daddr addrtype");
        assert_eq!(exprs[fib_idx + 1].0, "cmp");
        let cmp_attrs = parse_nlas(&exprs[fib_idx + 1].1);
        let cmp_data = cmp_attrs
            .iter()
            .find(|(ty, _)| *ty == NFTA_CMP_DATA)
            .map(|(_, d)| parse_nlas(d))
            .unwrap();
        assert!(cmp_data.contains(&(
            NFTA_DATA_VALUE,
            (libc::RTN_LOCAL as u32).to_ne_bytes().to_vec()
        )));
    }
}
