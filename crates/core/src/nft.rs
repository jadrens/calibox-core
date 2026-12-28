//! Shared `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) message builders and batch execution.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicU32, Ordering},
};

const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;
pub const NLA_F_NESTED: u16 = 0x8000;

pub const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub const NFNL_MSG_BATCH_END: u16 = 0x11;
pub const NFNL_SUBSYS_NFTABLES: u16 = 10;

pub const NFT_MSG_NEWTABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
pub const NFT_MSG_DELTABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
pub const NFT_MSG_NEWCHAIN: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 3;
pub const NFT_MSG_NEWRULE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 6;

pub const NFPROTO_INET: u8 = 1;
pub const NFPROTO_IPV4: u8 = 2;
pub const NFPROTO_IPV6: u8 = 10;

pub const NF_INET_PRE_ROUTING: u32 = 0;
pub const NF_INET_FORWARD: u32 = 2;
pub const NF_INET_LOCAL_OUT: u32 = 3;
pub const NF_INET_POST_ROUTING: u32 = 4;
pub const NF_ACCEPT: u32 = 1;

pub const NFT_TABLE_F_OWNER: u32 = 0x2;

pub const NFTA_TABLE_NAME: u16 = 1;
pub const NFTA_TABLE_FLAGS: u16 = 2;

pub const NFTA_CHAIN_TABLE: u16 = 1;
pub const NFTA_CHAIN_NAME: u16 = 3;
pub const NFTA_CHAIN_HOOK: u16 = 4;
pub const NFTA_CHAIN_POLICY: u16 = 5;
pub const NFTA_CHAIN_TYPE: u16 = 7;

pub const NFTA_HOOK_HOOKNUM: u16 = 1;
pub const NFTA_HOOK_PRIORITY: u16 = 2;

pub const NFTA_RULE_TABLE: u16 = 1;
pub const NFTA_RULE_CHAIN: u16 = 2;
pub const NFTA_RULE_EXPRESSIONS: u16 = 4;

pub const NFTA_LIST_ELEM: u16 = 1;
pub const NFTA_EXPR_NAME: u16 = 1;
pub const NFTA_EXPR_DATA: u16 = 2;

pub const NFTA_DATA_VALUE: u16 = 1;
pub const NFTA_DATA_VERDICT: u16 = 2;
pub const NFTA_VERDICT_CODE: u16 = 1;

pub const NFTA_IMMEDIATE_DREG: u16 = 1;
pub const NFTA_IMMEDIATE_DATA: u16 = 2;

pub const NFTA_META_DREG: u16 = 1;
pub const NFTA_META_KEY: u16 = 2;
pub const NFTA_META_SREG: u16 = 3;

pub const NFT_META_MARK: u32 = 3;
pub const NFT_META_IIFNAME: u32 = 6;
pub const NFT_META_OIFNAME: u32 = 7;
pub const NFT_META_SKUID: u32 = 10;
pub const NFT_META_NFPROTO: u32 = 15;
pub const NFT_META_L4PROTO: u32 = 16;

pub const NFTA_CMP_SREG: u16 = 1;
pub const NFTA_CMP_OP: u16 = 2;
pub const NFTA_CMP_DATA: u16 = 3;
pub const NFT_CMP_EQ: u32 = 0;
pub const NFT_CMP_NEQ: u32 = 1;

pub const NFTA_BITWISE_SREG: u16 = 1;
pub const NFTA_BITWISE_DREG: u16 = 2;
pub const NFTA_BITWISE_LEN: u16 = 3;
pub const NFTA_BITWISE_MASK: u16 = 4;
pub const NFTA_BITWISE_XOR: u16 = 5;
pub const NFTA_BITWISE_OP: u16 = 6;
pub const NFT_BITWISE_MASK_XOR: u32 = 0;

pub const NFTA_PAYLOAD_DREG: u16 = 1;
pub const NFTA_PAYLOAD_BASE: u16 = 2;
pub const NFTA_PAYLOAD_OFFSET: u16 = 3;
pub const NFTA_PAYLOAD_LEN: u16 = 4;
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;

pub const NFTA_FIB_DREG: u16 = 1;
pub const NFTA_FIB_RESULT: u16 = 2;
pub const NFTA_FIB_FLAGS: u16 = 3;
pub const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;
pub const NFT_FIB_F_DADDR: u32 = 1 << 1;

pub const NFTA_NAT_TYPE: u16 = 1;
pub const NFTA_NAT_FAMILY: u16 = 2;
pub const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
pub const NFTA_NAT_REG_ADDR_MAX: u16 = 4;
pub const NFTA_NAT_REG_PROTO_MIN: u16 = 5;
pub const NFTA_NAT_REG_PROTO_MAX: u16 = 6;
pub const NFTA_NAT_FLAGS: u16 = 7;
pub const NFT_NAT_SNAT: u32 = 0;
pub const NFT_NAT_DNAT: u32 = 1;

pub const NFTA_CT_DREG: u16 = 1;
pub const NFTA_CT_KEY: u16 = 2;
pub const NFTA_CT_DIRECTION: u16 = 3;
pub const NFTA_CT_SREG: u16 = 4;
pub const NFT_CT_STATE: u32 = 0;
pub const NFT_CT_DIRECTION: u32 = 1;
pub const NFT_CT_STATUS: u32 = 2;
pub const NFT_CT_MARK: u32 = 3;
pub const IP_CT_DIR_ORIGINAL: u8 = 0;
pub const IP_CT_DIR_REPLY: u8 = 1;

pub const NFT_REG_VERDICT: u32 = 0;
pub const NFT_REG_1: u32 = 1;
pub const NFT_REG_2: u32 = 2;

static NFT_SEQ: AtomicU32 = AtomicU32::new(100);

#[inline]
pub fn next_seq() -> u32 {
    NFT_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[inline]
pub const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

pub fn attr(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

pub fn attr_str(buf: &mut Vec<u8>, kind: u16, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    attr(buf, kind, &b);
}

pub fn attr_u32_be(buf: &mut Vec<u8>, kind: u16, val: u32) {
    attr(buf, kind, &val.to_be_bytes());
}

pub fn attr_i32_be(buf: &mut Vec<u8>, kind: u16, val: i32) {
    attr(buf, kind, &val.to_be_bytes());
}

pub fn nested<F: FnOnce(&mut Vec<u8>)>(buf: &mut Vec<u8>, kind: u16, f: F) {
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
    f(buf);
    let total = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&total.to_ne_bytes());
}

pub fn push_nlmsg<F: FnOnce(&mut Vec<u8>)>(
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

pub fn push_batch_marker(batch: &mut Vec<u8>, kind: u16) {
    push_nlmsg(
        batch,
        kind,
        NLM_F_REQUEST,
        next_seq(),
        0,
        NFNL_SUBSYS_NFTABLES,
        |_| {},
    );
}

pub fn expr<F: FnOnce(&mut Vec<u8>)>(exprs: &mut Vec<u8>, name: &str, f: F) {
    nested(exprs, NFTA_LIST_ELEM, |elem| {
        attr_str(elem, NFTA_EXPR_NAME, name);
        nested(elem, NFTA_EXPR_DATA, f);
    });
}

pub fn expr_meta_load(exprs: &mut Vec<u8>, key: u32, dreg: u32) {
    expr(exprs, "meta", |d| {
        attr_u32_be(d, NFTA_META_KEY, key);
        attr_u32_be(d, NFTA_META_DREG, dreg);
    });
}

pub fn expr_meta_set(exprs: &mut Vec<u8>, key: u32, sreg: u32) {
    expr(exprs, "meta", |d| {
        attr_u32_be(d, NFTA_META_KEY, key);
        attr_u32_be(d, NFTA_META_SREG, sreg);
    });
}

pub fn expr_cmp(exprs: &mut Vec<u8>, sreg: u32, op: u32, value: &[u8]) {
    expr(exprs, "cmp", |d| {
        attr_u32_be(d, NFTA_CMP_SREG, sreg);
        attr_u32_be(d, NFTA_CMP_OP, op);
        nested(d, NFTA_CMP_DATA, |data| {
            attr(data, NFTA_DATA_VALUE, value);
        });
    });
}

pub fn expr_payload_load(exprs: &mut Vec<u8>, dreg: u32, base: u32, offset: u32, len: u32) {
    expr(exprs, "payload", |d| {
        attr_u32_be(d, NFTA_PAYLOAD_DREG, dreg);
        attr_u32_be(d, NFTA_PAYLOAD_BASE, base);
        attr_u32_be(d, NFTA_PAYLOAD_OFFSET, offset);
        attr_u32_be(d, NFTA_PAYLOAD_LEN, len);
    });
}

pub fn expr_fib_daddr_type(exprs: &mut Vec<u8>, dreg: u32) {
    expr(exprs, "fib", |d| {
        attr_u32_be(d, NFTA_FIB_DREG, dreg);
        attr_u32_be(d, NFTA_FIB_RESULT, NFT_FIB_RESULT_ADDRTYPE);
        attr_u32_be(d, NFTA_FIB_FLAGS, NFT_FIB_F_DADDR);
    });
}

pub fn expr_dnat_addr(exprs: &mut Vec<u8>, family: u8, addr_reg: u32) {
    expr(exprs, "nat", |d| {
        attr_u32_be(d, NFTA_NAT_TYPE, NFT_NAT_DNAT);
        attr_u32_be(d, NFTA_NAT_FAMILY, u32::from(family));
        attr_u32_be(d, NFTA_NAT_REG_ADDR_MIN, addr_reg);
    });
}

pub fn expr_ct_load(exprs: &mut Vec<u8>, key: u32, dreg: u32) {
    expr(exprs, "ct", |d| {
        attr_u32_be(d, NFTA_CT_KEY, key);
        attr_u32_be(d, NFTA_CT_DREG, dreg);
    });
}

pub fn expr_immediate_bytes(exprs: &mut Vec<u8>, dreg: u32, val: &[u8]) {
    expr(exprs, "immediate", |d| {
        attr_u32_be(d, NFTA_IMMEDIATE_DREG, dreg);
        nested(d, NFTA_IMMEDIATE_DATA, |data| {
            attr(data, NFTA_DATA_VALUE, val);
        });
    });
}

pub fn expr_verdict(exprs: &mut Vec<u8>, code: i32) {
    expr(exprs, "immediate", |d| {
        attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        nested(d, NFTA_IMMEDIATE_DATA, |data| {
            nested(data, NFTA_DATA_VERDICT, |v| {
                attr_i32_be(v, NFTA_VERDICT_CODE, code);
            });
        });
    });
}

pub fn ifname_padded(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let n = name.len().min(15);
    out[..n].copy_from_slice(&name.as_bytes()[..n]);
    out
}

pub fn add_chain(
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
        next_seq(),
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

pub fn add_rule<F: FnOnce(&mut Vec<u8>)>(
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
        next_seq(),
        family,
        0,
        |b| {
            attr_str(b, NFTA_RULE_TABLE, table);
            attr_str(b, NFTA_RULE_CHAIN, chain);
            nested(b, NFTA_RULE_EXPRESSIONS, f);
        },
    );
}

pub fn build_delete_batch(family: u8, table_name: &str) -> Vec<u8> {
    let mut batch = Vec::with_capacity(256);
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
    push_nlmsg(
        &mut batch,
        NFT_MSG_DELTABLE,
        NLM_F_REQUEST | NLM_F_ACK,
        next_seq(),
        family,
        0,
        |b| attr_str(b, NFTA_TABLE_NAME, table_name),
    );
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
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

/// A socket for [`send_batch`]. Tables with `NFT_TABLE_F_OWNER` live as long as it does.
pub fn open_socket() -> io::Result<OwnedFd> {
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

pub fn send_batch(fd: &OwnedFd, batch: &[u8]) -> io::Result<()> {
    let expected_acks = count_expected_acks(batch);
    // SAFETY: sockaddr_nl targeting kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    // SAFETY: fd is live and batch/kernel are valid.
    loop {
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
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if (sent as usize) != batch.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "truncated netlink nf_tables batch send",
            ));
        }
        break;
    }

    let mut seen_acks = 0usize;
    let mut first_err: Option<io::Error> = None;
    let mut rx = vec![0u8; 32_768];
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
