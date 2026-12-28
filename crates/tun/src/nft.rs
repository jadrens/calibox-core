//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) engine for `auto-redirect`.
//! Atomically installs, updates, and destroys `table inet calibox_auto_redirect`
//! directly in the Linux kernel without calling `nft`, `iptables`, or `ip6tables` binaries.
//! Uses `NFT_TABLE_F_OWNER` when supported so `SIGKILL` / crashes leave zero orphan firewall tables.

use std::{io, os::fd::OwnedFd};

use calibox_transport::nft::{
    NF_INET_LOCAL_OUT, NF_INET_PRE_ROUTING, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_INET,
    NFPROTO_IPV4, NFPROTO_IPV6, NFT_BITWISE_MASK_XOR, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_META_SKUID,
    NFT_MSG_DELTABLE, NFT_MSG_NEWTABLE, NFT_PAYLOAD_NETWORK_HEADER, NFT_REG_1, NFT_TABLE_F_OWNER,
    NFTA_BITWISE_DREG, NFTA_BITWISE_LEN, NFTA_BITWISE_MASK, NFTA_BITWISE_OP, NFTA_BITWISE_SREG,
    NFTA_BITWISE_XOR, NFTA_DATA_VALUE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_REQUEST, add_chain, add_rule, attr, attr_str, attr_u32_be, build_delete_batch, expr,
    expr_cmp, expr_fib_daddr_type, expr_immediate_bytes, expr_meta_load, expr_payload_load,
    expr_verdict, ifname_padded, nested, next_seq, open_socket, push_batch_marker, push_nlmsg,
    send_batch,
};
use ipnet::IpNet;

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

const NFTA_REDIR_REG_PROTO_MIN: u16 = 1;
const NFTA_REDIR_FLAGS: u16 = 3;
const NF_NAT_RANGE_PROTO_SPECIFIED: u32 = 2;

const NFT_RETURN: i32 = -5;

const RTN_LOCAL: u32 = 2;
const RTN_BROADCAST: u32 = 3;
const RTN_MULTICAST: u32 = 5;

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
    expr_verdict(exprs, NFT_RETURN);
}

fn expr_net_payload(exprs: &mut Vec<u8>, dreg: u32, offset: u32, len: u32) {
    expr_payload_load(exprs, dreg, NFT_PAYLOAD_NETWORK_HEADER, offset, len);
}

fn add_inet_rule<F: FnOnce(&mut Vec<u8>)>(batch: &mut Vec<u8>, table: &str, chain: &str, f: F) {
    add_rule(batch, NFPROTO_INET, table, chain, f);
}

pub(crate) struct RedirectSpec<'a> {
    pub table_name: &'a str,
    pub routing_mark: u32,
    pub android_masked_mark: bool,
    pub port_v4: Option<u16>,
    pub port_v6: Option<u16>,
    pub tun_device: &'a str,
    pub allow_lan: bool,
    pub include_interfaces: &'a [String],
    pub exclude_interfaces: &'a [String],
    pub excluded_nets: &'a [IpNet],
    pub uid_ranges: &'a [(u32, u32)],
    pub with_fib: bool,
    pub owner_bound: bool,
}

fn build_install_batch(spec: &RedirectSpec<'_>, include_del_first: bool) -> Vec<u8> {
    let mut batch = Vec::with_capacity(8192);
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);

    if include_del_first {
        push_nlmsg(
            &mut batch,
            NFT_MSG_DELTABLE,
            NLM_F_REQUEST | NLM_F_ACK,
            next_seq(),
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
        next_seq(),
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
        add_chain(
            &mut batch,
            NFPROTO_INET,
            spec.table_name,
            chain,
            "nat",
            hooknum,
            -100,
        );

        // 1. meta l4proto != tcp return
        add_inet_rule(&mut batch, spec.table_name, chain, |e| {
            expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_TCP as u8]);
            expr_return(e);
        });

        // 2. routing-mark bypass
        if spec.android_masked_mark {
            let (val, mask) = calibox_transport::net::android_fwmark(spec.routing_mark);
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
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
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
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
        add_inet_rule(&mut batch, spec.table_name, chain, |e| {
            expr_meta_load(e, meta_iface_key, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded("lo"));
            expr_return(e);
        });
        if !is_output && !spec.allow_lan {
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                if !spec.tun_device.is_empty() {
                    expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(spec.tun_device));
                }
                for iface in spec.include_interfaces {
                    expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(iface));
                }
                expr_return(e);
            });
        }
        for iface in spec.exclude_interfaces {
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, meta_iface_key, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(iface));
                expr_return(e);
            });
        }

        // 4. UID / UID-range exclusions on local output
        if is_output {
            for &(start, end) in spec.uid_ranges {
                if start == end {
                    add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                        expr_meta_load(e, NFT_META_SKUID, NFT_REG_1);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &start.to_ne_bytes());
                        expr_return(e);
                    });
                } else {
                    add_inet_rule(&mut batch, spec.table_name, chain, |e| {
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
                add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                    expr_fib_daddr_type(e, NFT_REG_1);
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
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_net_payload(e, NFT_REG_1, 9, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr_immediate_bytes(e, NFT_REG_1, &port.to_be_bytes());
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
        if let Some(port) = spec.port_v6 {
            add_inet_rule(&mut batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_net_payload(e, NFT_REG_1, 6, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr_immediate_bytes(e, NFT_REG_1, &port.to_be_bytes());
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
    }

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

fn add_cidr_return_rule(batch: &mut Vec<u8>, table: &str, chain: &str, net: IpNet) {
    match net.trunc() {
        IpNet::V4(v4) => {
            add_inet_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_net_payload(e, NFT_REG_1, 16, 4);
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
            add_inet_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_net_payload(e, NFT_REG_1, 24, 16);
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

pub(crate) struct NftSession {
    fd: OwnedFd,
    table_name: String,
    owner_bound: bool,
    with_fib: bool,
}

impl NftSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install(
        table_name: &str,
        routing_mark: u32,
        android_masked_mark: bool,
        port_v4: Option<u16>,
        port_v6: Option<u16>,
        tun_device: &str,
        allow_lan: bool,
        include_interfaces: &[String],
        exclude_interfaces: &[String],
        excluded_with_fib: &[IpNet],
        excluded_without_fib: &[IpNet],
        uid_ranges: &[(u32, u32)],
    ) -> io::Result<Self> {
        let fd = open_socket()?;

        // Best-effort clear any stale non-owned table from an older run.
        let del = build_delete_batch(NFPROTO_INET, table_name);
        match send_batch(&fd, &del) {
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
                tun_device,
                allow_lan,
                include_interfaces,
                exclude_interfaces,
                excluded_nets,
                uid_ranges,
                with_fib,
                owner_bound,
            };
            let batch = build_install_batch(&spec, false);
            match send_batch(&fd, &batch) {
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
        tun_device: &str,
        allow_lan: bool,
        include_interfaces: &[String],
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
            tun_device,
            allow_lan,
            include_interfaces,
            exclude_interfaces,
            excluded_nets,
            uid_ranges,
            with_fib: self.with_fib,
            owner_bound: self.owner_bound,
        };
        let batch = build_install_batch(&spec, true);
        send_batch(&self.fd, &batch)
    }
}

impl Drop for NftSession {
    fn drop(&mut self) {
        let del = build_delete_batch(NFPROTO_INET, &self.table_name);
        let _ = send_batch(&self.fd, &del);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calibox_transport::nft::{
        NFT_MSG_NEWRULE, NFT_REG_VERDICT, NFTA_CMP_DATA, NFTA_CMP_OP, NFTA_DATA_VERDICT,
        NFTA_EXPR_DATA, NFTA_EXPR_NAME, NFTA_IMMEDIATE_DATA, NFTA_IMMEDIATE_DREG, NFTA_LIST_ELEM,
        NFTA_META_KEY, NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS, NFTA_VERDICT_CODE, NLA_F_NESTED,
        align4,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct ParsedIifRule {
        chain: String,
        ops: Vec<(u32, String)>,
        verdict: Option<i32>,
    }

    fn iter_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
            let kind = u16::from_ne_bytes([buf[2], buf[3]]) & !NLA_F_NESTED;
            if len < 4 || len > buf.len() {
                break;
            }
            out.push((kind, &buf[4..len]));
            let step = align4(len);
            if step > buf.len() {
                break;
            }
            buf = &buf[step..];
        }
        out
    }

    fn parse_cstr(raw: &[u8]) -> String {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }

    fn extract_iifname_rules(batch: &[u8]) -> Vec<ParsedIifRule> {
        let mut rules = Vec::new();
        let mut off = 0usize;
        while off + 20 <= batch.len() {
            let len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            if len < 20 || off + len > batch.len() {
                break;
            }
            let nl_type = u16::from_ne_bytes(batch[off + 4..off + 6].try_into().unwrap());
            if nl_type == NFT_MSG_NEWRULE {
                let mut chain = String::new();
                let mut has_iifname = false;
                let mut ops = Vec::new();
                let mut verdict = None;
                for (kind, val) in iter_attrs(&batch[off + 20..off + len]) {
                    if kind == NFTA_RULE_CHAIN {
                        chain = parse_cstr(val);
                    } else if kind == NFTA_RULE_EXPRESSIONS {
                        for (ek, ev) in iter_attrs(val) {
                            if ek != NFTA_LIST_ELEM {
                                continue;
                            }
                            let mut ename = String::new();
                            let mut edata: &[u8] = &[];
                            for (ak, av) in iter_attrs(ev) {
                                if ak == NFTA_EXPR_NAME {
                                    ename = parse_cstr(av);
                                } else if ak == NFTA_EXPR_DATA {
                                    edata = av;
                                }
                            }
                            match ename.as_str() {
                                "meta" => {
                                    for (mk, mv) in iter_attrs(edata) {
                                        if mk == NFTA_META_KEY && mv.len() == 4 {
                                            let key = u32::from_be_bytes(mv.try_into().unwrap());
                                            if key == NFT_META_IIFNAME {
                                                has_iifname = true;
                                            }
                                        }
                                    }
                                }
                                "cmp" if has_iifname => {
                                    let mut op = 0u32;
                                    let mut name = String::new();
                                    for (ck, cv) in iter_attrs(edata) {
                                        if ck == NFTA_CMP_OP && cv.len() == 4 {
                                            op = u32::from_be_bytes(cv.try_into().unwrap());
                                        } else if ck == NFTA_CMP_DATA {
                                            for (dk, dv) in iter_attrs(cv) {
                                                if dk == NFTA_DATA_VALUE {
                                                    name = parse_cstr(dv);
                                                }
                                            }
                                        }
                                    }
                                    ops.push((op, name));
                                }
                                "immediate" if has_iifname => {
                                    let mut dreg = u32::MAX;
                                    let mut code = None;
                                    for (ik, iv) in iter_attrs(edata) {
                                        if ik == NFTA_IMMEDIATE_DREG && iv.len() == 4 {
                                            dreg = u32::from_be_bytes(iv.try_into().unwrap());
                                        } else if ik == NFTA_IMMEDIATE_DATA {
                                            for (dk, dv) in iter_attrs(iv) {
                                                if dk == NFTA_DATA_VERDICT {
                                                    for (vk, vv) in iter_attrs(dv) {
                                                        if vk == NFTA_VERDICT_CODE && vv.len() == 4
                                                        {
                                                            code = Some(i32::from_be_bytes(
                                                                vv.try_into().unwrap(),
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if dreg == NFT_REG_VERDICT {
                                        verdict = code;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if has_iifname {
                    rules.push(ParsedIifRule {
                        chain,
                        ops,
                        verdict,
                    });
                }
            }
            off += align4(len);
        }
        rules
    }

    #[test]
    fn prerouting_filters_interfaces_when_lan_disabled_and_allows_included_bridges() {
        let excluded = vec!["ap0".to_owned()];

        // 1. Default (allow_lan = false, no include_interfaces): prerouting rejects anything other than lo (return) and calibox0.
        let batch_local = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                routing_mark: 2026,
                android_masked_mark: false,
                port_v4: Some(12345),
                port_v6: Some(12346),
                tun_device: "calibox0",
                allow_lan: false,
                include_interfaces: &[],
                exclude_interfaces: &excluded,
                excluded_nets: &[],
                uid_ranges: &[],
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let rules_local = extract_iifname_rules(&batch_local);
        assert!(
            rules_local.iter().all(|r| r.chain == "prerouting"),
            "output chain must not filter iifname: {rules_local:?}"
        );
        assert_eq!(
            rules_local,
            vec![
                ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "lo".into())],
                    verdict: Some(NFT_RETURN),
                },
                ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_NEQ, "calibox0".into())],
                    verdict: Some(NFT_RETURN),
                },
                ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "ap0".into())],
                    verdict: Some(NFT_RETURN),
                },
            ]
        );

        // 2. Container/VM bridges configured in include_interfaces are permitted alongside calibox0.
        let bridges = vec!["docker0".to_owned(), "virbr0".to_owned()];
        let batch_bridges = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                routing_mark: 2026,
                android_masked_mark: false,
                port_v4: Some(12345),
                port_v6: None,
                tun_device: "calibox0",
                allow_lan: false,
                include_interfaces: &bridges,
                exclude_interfaces: &excluded,
                excluded_nets: &[],
                uid_ranges: &[],
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let rules_bridges = extract_iifname_rules(&batch_bridges);
        assert_eq!(
            rules_bridges[1],
            ParsedIifRule {
                chain: "prerouting".into(),
                ops: vec![
                    (NFT_CMP_NEQ, "calibox0".into()),
                    (NFT_CMP_NEQ, "docker0".into()),
                    (NFT_CMP_NEQ, "virbr0".into()),
                ],
                verdict: Some(NFT_RETURN),
            }
        );

        // 3. When allow_lan = true, prerouting removes the device/include-interface restriction.
        let batch_lan = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                routing_mark: 2026,
                android_masked_mark: false,
                port_v4: Some(12345),
                port_v6: None,
                tun_device: "calibox0",
                allow_lan: true,
                include_interfaces: &bridges,
                exclude_interfaces: &excluded,
                excluded_nets: &[],
                uid_ranges: &[],
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let rules_lan = extract_iifname_rules(&batch_lan);
        assert_eq!(
            rules_lan,
            vec![
                ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "lo".into())],
                    verdict: Some(NFT_RETURN),
                },
                ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "ap0".into())],
                    verdict: Some(NFT_RETURN),
                },
            ]
        );
    }
}
