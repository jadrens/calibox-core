//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) engine for `auto-redirect`.
//! Atomically installs, updates, and destroys `table inet calibox_auto_redirect`
//! directly in the Linux kernel without calling `nft`, `iptables`, or `ip6tables` binaries.
//!
//! Chains installed in `table inet calibox_auto_redirect`:
//! - `output` (`type nat hook output priority -100`): DNS TCP/UDP port-53 DNAT to TUN peer + TCP `redir`
//! - `prerouting` (`type nat hook prerouting priority -100`): container/LAN DNS TCP/UDP port-53 DNAT + TCP `redir`
//! - `output_udp_icmp` (`type route hook output priority -150`): `MarkMode` UDP & ICMP Echo `fwmark` steering
//! - `prerouting_udp_icmp` (`type filter hook prerouting priority -150`): forwarded UDP & ICMP Echo `fwmark` steering
//! - `forward` (`type filter hook forward priority -10`): explicit TUN `accept` when forwarding is active
//!
//! Uses `NFT_TABLE_F_OWNER` when supported so `SIGKILL` / crashes leave zero orphan firewall tables.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::OwnedFd,
};

#[cfg(target_os = "linux")]
use calibox_transport::nft::{IP_CT_DIR_ORIGINAL, NFT_CT_STATUS};
use calibox_transport::nft::{
    IP_CT_DIR_REPLY, NF_ACCEPT, NF_INET_FORWARD, NF_INET_LOCAL_OUT, NF_INET_PRE_ROUTING,
    NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6,
    NFT_BITWISE_MASK_XOR, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_CT_DIRECTION, NFT_CT_MARK, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_META_SKUID,
    NFT_MSG_DELTABLE, NFT_MSG_NEWTABLE, NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER,
    NFT_REG_1, NFT_TABLE_F_OWNER, NFTA_BITWISE_DREG, NFTA_BITWISE_LEN, NFTA_BITWISE_MASK,
    NFTA_BITWISE_OP, NFTA_BITWISE_SREG, NFTA_BITWISE_XOR, NFTA_DATA_VALUE, NFTA_TABLE_FLAGS,
    NFTA_TABLE_NAME, NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, add_chain, add_rule, attr, attr_str,
    attr_u32_be, build_delete_batch, expr, expr_cmp, expr_ct_load, expr_dnat_addr,
    expr_fib_daddr_type, expr_immediate_bytes, expr_meta_load, expr_meta_set, expr_payload_load,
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

/// `IPS_DST_NAT`: the packet was sent to another address or port.
#[cfg(target_os = "linux")]
const IPS_DST_NAT: u32 = 1 << 5;

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const DNS_PORT: u16 = 53;
const DHCPV4_SERVER_PORT: u16 = 67;
const DHCPV4_CLIENT_PORT: u16 = 68;
const DHCPV6_CLIENT_PORT: u16 = 546;
const DHCPV6_SERVER_PORT: u16 = 547;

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

fn expr_th_payload(exprs: &mut Vec<u8>, dreg: u32, offset: u32, len: u32) {
    expr_payload_load(exprs, dreg, NFT_PAYLOAD_TRANSPORT_HEADER, offset, len);
}

fn add_inet_rule<F: FnOnce(&mut Vec<u8>)>(batch: &mut Vec<u8>, table: &str, chain: &str, f: F) {
    add_rule(batch, NFPROTO_INET, table, chain, f);
}

fn add_mark_eq_return_rule(
    batch: &mut Vec<u8>,
    table: &str,
    chain: &str,
    mark: (u32, Option<u32>),
    use_ct_mark: bool,
) {
    let (val, mask_opt) = mark;
    add_inet_rule(batch, table, chain, |e| {
        if use_ct_mark {
            expr_ct_load(e, NFT_CT_MARK, NFT_REG_1);
        } else {
            expr_meta_load(e, NFT_META_MARK, NFT_REG_1);
        }
        if let Some(mask) = mask_opt {
            expr_bitwise_mask(
                e,
                NFT_REG_1,
                NFT_REG_1,
                &mask.to_ne_bytes(),
                &0u32.to_ne_bytes(),
            );
        }
        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &val.to_ne_bytes());
        expr_return(e);
    });
}

fn add_mark_set_rule(batch: &mut Vec<u8>, table: &str, chain: &str, mark: (u32, Option<u32>)) {
    let (val, mask_opt) = mark;
    add_inet_rule(batch, table, chain, |e| {
        if let Some(mask) = mask_opt {
            expr_meta_load(e, NFT_META_MARK, NFT_REG_1);
            expr_bitwise_mask(
                e,
                NFT_REG_1,
                NFT_REG_1,
                &(!mask).to_ne_bytes(),
                &val.to_ne_bytes(),
            );
            expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
        } else {
            expr_immediate_bytes(e, NFT_REG_1, &val.to_ne_bytes());
            expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
        }
    });
}

fn add_uid_exclusion_rules(
    batch: &mut Vec<u8>,
    table: &str,
    chain: &str,
    uid_ranges: &[(u32, u32)],
) {
    for &(start, end) in uid_ranges {
        if start == end {
            add_inet_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_SKUID, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &start.to_ne_bytes());
                expr_return(e);
            });
        } else {
            add_inet_rule(batch, table, chain, |e| {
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

fn add_fib_local_broadcast_multicast_return(batch: &mut Vec<u8>, table: &str, chain: &str) {
    for rtn in [RTN_LOCAL, RTN_BROADCAST, RTN_MULTICAST] {
        add_inet_rule(batch, table, chain, |e| {
            expr_fib_daddr_type(e, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &rtn.to_ne_bytes());
            expr_return(e);
        });
    }
}

fn net_already_listed(list: &[IpNet], candidate: IpNet) -> bool {
    let cand = candidate.trunc();
    list.iter().any(|existing| {
        let ex = existing.trunc();
        ex.addr().is_ipv6() == cand.addr().is_ipv6() && ex.contains(&cand)
    })
}

pub(crate) struct NftParams<'a> {
    pub routing_mark: (u32, Option<u32>),
    pub input_mark: (u32, Option<u32>),
    pub port_v4: Option<u16>,
    pub port_v6: Option<u16>,
    pub dns_v4: Option<Ipv4Addr>,
    pub dns_v6: Option<Ipv6Addr>,
    pub mark_v4: bool,
    pub mark_v6: bool,
    pub tun_device: &'a str,
    pub allow_lan: bool,
    pub include_interfaces: &'a [String],
    pub exclude_interfaces: &'a [String],
    pub explicit_excluded_nets: &'a [IpNet],
    pub uid_ranges: &'a [(u32, u32)],
}

pub(crate) struct RedirectSpec<'a> {
    pub table_name: &'a str,
    pub params: &'a NftParams<'a>,
    pub excluded_nets: &'a [IpNet],
    pub mark_mode: bool,
    pub with_ct: bool,
    pub with_fib: bool,
    pub owner_bound: bool,
}

fn build_nat_chains(batch: &mut Vec<u8>, spec: &RedirectSpec<'_>) {
    let p = spec.params;
    let has_dns_dnat = p.dns_v4.is_some() || p.dns_v6.is_some();
    let active_v4 = p.port_v4.is_some() || p.dns_v4.is_some();
    let active_v6 = p.port_v6.is_some() || p.dns_v6.is_some();

    for (chain, hooknum, is_output) in [
        ("output", NF_INET_LOCAL_OUT, true),
        ("prerouting", NF_INET_PRE_ROUTING, false),
    ] {
        add_chain(
            batch,
            NFPROTO_INET,
            spec.table_name,
            chain,
            "nat",
            hooknum,
            -100,
        );

        // 1. L4 protocol fast pre-filter (TCP only, or TCP + UDP when DNS DNAT is active).
        add_inet_rule(batch, spec.table_name, chain, |e| {
            expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_TCP as u8]);
            if has_dns_dnat {
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_UDP as u8]);
            }
            expr_return(e);
        });

        // 2. routing-mark bypass (and conntrack mark bypass when nft_ct is available).
        add_mark_eq_return_rule(batch, spec.table_name, chain, p.routing_mark, false);
        if spec.with_ct {
            add_mark_eq_return_rule(batch, spec.table_name, chain, p.routing_mark, true);
        }

        // 3. Loopback & interface filters.
        let meta_iface_key = if is_output {
            NFT_META_OIFNAME
        } else {
            NFT_META_IIFNAME
        };
        add_inet_rule(batch, spec.table_name, chain, |e| {
            expr_meta_load(e, meta_iface_key, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded("lo"));
            expr_return(e);
        });
        if !is_output && !p.allow_lan {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                if !p.tun_device.is_empty() {
                    expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(p.tun_device));
                }
                for iface in p.include_interfaces {
                    expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(iface));
                }
                expr_return(e);
            });
        }
        for iface in p.exclude_interfaces {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, meta_iface_key, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(iface));
                expr_return(e);
            });
        }

        // 4. UID / UID-range exclusions on local output.
        if is_output {
            add_uid_exclusion_rules(batch, spec.table_name, chain, p.uid_ranges);
        }

        // 5. Loopback/multicast/broadcast & explicit user `route-exclude-address` exemptions
        // run BEFORE DNS port-53 DNAT so explicit exclusions always win while LAN gateway /
        // container bridge `:53` queries are intercepted by DNAT below.
        if active_v4 {
            for reserved in ["127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in p
                .explicit_excluded_nets
                .iter()
                .filter(|n| n.addr().is_ipv4())
            {
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
        }
        if active_v6 {
            for reserved in ["::1/128", "ff00::/8"] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in p
                .explicit_excluded_nets
                .iter()
                .filter(|n| n.addr().is_ipv6())
            {
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
        }

        // 6. DNS TCP/UDP port-53 DNAT to TUN peer DNS IP.
        if let Some(dns_v4) = p.dns_v4 {
            for proto in [libc::IPPROTO_TCP as u8, libc::IPPROTO_UDP as u8] {
                add_inet_rule(batch, spec.table_name, chain, |e| {
                    if !is_output && !p.tun_device.is_empty() {
                        expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(p.tun_device));
                    }
                    expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                    expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[proto]);
                    expr_th_payload(e, NFT_REG_1, 2, 2);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &DNS_PORT.to_be_bytes());
                    expr_immediate_bytes(e, NFT_REG_1, &dns_v4.octets());
                    expr_dnat_addr(e, NFPROTO_IPV4, NFT_REG_1);
                });
            }
        }
        if let Some(dns_v6) = p.dns_v6 {
            for proto in [libc::IPPROTO_TCP as u8, libc::IPPROTO_UDP as u8] {
                add_inet_rule(batch, spec.table_name, chain, |e| {
                    if !is_output && !p.tun_device.is_empty() {
                        expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(p.tun_device));
                    }
                    expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                    expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[proto]);
                    expr_th_payload(e, NFT_REG_1, 2, 2);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &DNS_PORT.to_be_bytes());
                    expr_immediate_bytes(e, NFT_REG_1, &dns_v6.octets());
                    expr_dnat_addr(e, NFPROTO_IPV6, NFT_REG_1);
                });
            }
        }

        // Non-DNS UDP has no further NAT actions; exit before TCP-only checks & redirect.
        if has_dns_dnat {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_TCP as u8]);
                expr_return(e);
            });
        }

        // 7. fib daddr type { local, broadcast, multicast } & remaining link-local / LAN subnets.
        if spec.with_fib {
            add_fib_local_broadcast_multicast_return(batch, spec.table_name, chain);
        }
        if p.port_v4.is_some() {
            add_cidr_return_rule(
                batch,
                spec.table_name,
                chain,
                "169.254.0.0/16".parse().unwrap(),
            );
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv4()) {
                if !net_already_listed(p.explicit_excluded_nets, net) {
                    add_cidr_return_rule(batch, spec.table_name, chain, net);
                }
            }
        }
        if p.port_v6.is_some() {
            add_cidr_return_rule(batch, spec.table_name, chain, "fe80::/10".parse().unwrap());
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv6()) {
                if !net_already_listed(p.explicit_excluded_nets, net) {
                    add_cidr_return_rule(batch, spec.table_name, chain, net);
                }
            }
        }

        // 8. Redirect TCP to local IPv4 / IPv6 listener port.
        // Match `NFT_META_L4PROTO` rather than raw `ip6.nexthdr` so IPv6 packets carrying
        // extension headers are still transparently redirected.
        if let Some(port) = p.port_v4 {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr_immediate_bytes(e, NFT_REG_1, &port.to_be_bytes());
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
        if let Some(port) = p.port_v6 {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
                expr_immediate_bytes(e, NFT_REG_1, &port.to_be_bytes());
                expr(e, "redir", |d| {
                    attr_u32_be(d, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                    attr_u32_be(d, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
                });
            });
        }
    }
}

fn build_mark_mode_chains(batch: &mut Vec<u8>, spec: &RedirectSpec<'_>) {
    let p = spec.params;
    if !spec.mark_mode || (!p.mark_v4 && !p.mark_v6) {
        return;
    }

    for (chain, chain_type, hooknum, is_output) in [
        ("output_udp_icmp", "route", NF_INET_LOCAL_OUT, true),
        ("prerouting_udp_icmp", "filter", NF_INET_PRE_ROUTING, false),
    ] {
        add_chain(
            batch,
            NFPROTO_INET,
            spec.table_name,
            chain,
            chain_type,
            hooknum,
            -150,
        );

        // 1. Restrict to configured TUN IP families and { UDP, ICMP, ICMPv6 }.
        if !p.mark_v4 {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_return(e);
            });
        }
        if !p.mark_v6 {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV6]);
                expr_return(e);
            });
        }
        add_inet_rule(batch, spec.table_name, chain, |e| {
            expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_UDP as u8]);
            if p.mark_v4 {
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_ICMP as u8]);
            }
            if p.mark_v6 {
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[libc::IPPROTO_ICMPV6 as u8]);
            }
            expr_return(e);
        });

        // 2. Bypass packets carrying routing-mark, already stamped with input-mark, or
        // belonging to an inbound server reply conntrack flow.
        add_mark_eq_return_rule(batch, spec.table_name, chain, p.routing_mark, false);
        add_mark_eq_return_rule(batch, spec.table_name, chain, p.input_mark, false);
        if spec.with_ct {
            add_mark_eq_return_rule(batch, spec.table_name, chain, p.routing_mark, true);
            if is_output {
                add_inet_rule(batch, spec.table_name, chain, |e| {
                    expr_ct_load(e, NFT_CT_DIRECTION, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[IP_CT_DIR_REPLY]);
                    expr_return(e);
                });
            }
        }

        // 3. Loopback, TUN self-interface, allowed ingress bridges, and excluded interfaces.
        let meta_iface_key = if is_output {
            NFT_META_OIFNAME
        } else {
            NFT_META_IIFNAME
        };
        add_inet_rule(batch, spec.table_name, chain, |e| {
            expr_meta_load(e, meta_iface_key, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded("lo"));
            expr_return(e);
        });
        if !p.tun_device.is_empty() {
            // In `output_udp_icmp`, packets already routed to `tun_device` (or sent by `Relay`
            // sockets bound to `tun_device`) need no re-marking; in `prerouting_udp_icmp`,
            // packets emerging from `tun_device` must never be re-routed back into `tun_device`.
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, meta_iface_key, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(p.tun_device));
                expr_return(e);
            });
        }
        if !is_output && !p.allow_lan {
            if p.include_interfaces.is_empty() {
                add_inet_rule(batch, spec.table_name, chain, expr_return);
                continue;
            }
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                for iface in p.include_interfaces {
                    expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifname_padded(iface));
                }
                expr_return(e);
            });
        }
        for iface in p.exclude_interfaces {
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, meta_iface_key, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(iface));
                expr_return(e);
            });
        }

        // 4. UID / UID-range exclusions on local output.
        if is_output {
            add_uid_exclusion_rules(batch, spec.table_name, chain, p.uid_ranges);
        }

        // 5. Control-plane protocol exemptions: DHCPv4 (67/68), DHCPv6 (546/547), and all
        // non-EchoRequest ICMP/ICMPv6 messages (exempts NDP 133..137, MLD 130..132/143,
        // PMTUD Packet-Too-Big / Frag-Needed, and host Echo Replies even without `nft_ct`).
        if p.mark_v4 {
            for port in [DHCPV4_SERVER_PORT, DHCPV4_CLIENT_PORT] {
                add_inet_rule(batch, spec.table_name, chain, |e| {
                    expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_UDP as u8]);
                    expr_th_payload(e, NFT_REG_1, 2, 2);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &port.to_be_bytes());
                    expr_return(e);
                });
            }
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_ICMP as u8]);
                expr_th_payload(e, NFT_REG_1, 0, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[ICMP_ECHO_REQUEST]);
                expr_return(e);
            });
        }
        if p.mark_v6 {
            for port in [DHCPV6_CLIENT_PORT, DHCPV6_SERVER_PORT] {
                add_inet_rule(batch, spec.table_name, chain, |e| {
                    expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_UDP as u8]);
                    expr_th_payload(e, NFT_REG_1, 2, 2);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &port.to_be_bytes());
                    expr_return(e);
                });
            }
            add_inet_rule(batch, spec.table_name, chain, |e| {
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_ICMPV6 as u8]);
                expr_th_payload(e, NFT_REG_1, 0, 1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[ICMPV6_ECHO_REQUEST]);
                expr_return(e);
            });
        }

        // 6. Local / broadcast / multicast & excluded destination subnets.
        if spec.with_fib {
            add_fib_local_broadcast_multicast_return(batch, spec.table_name, chain);
        }
        if p.mark_v4 {
            for reserved in [
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in p
                .explicit_excluded_nets
                .iter()
                .filter(|n| n.addr().is_ipv4())
            {
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv4()) {
                if !net_already_listed(p.explicit_excluded_nets, net) {
                    add_cidr_return_rule(batch, spec.table_name, chain, net);
                }
            }
        }
        if p.mark_v6 {
            for reserved in ["::1/128", "fe80::/10", "ff00::/8"] {
                let net: IpNet = reserved.parse().unwrap();
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in p
                .explicit_excluded_nets
                .iter()
                .filter(|n| n.addr().is_ipv6())
            {
                add_cidr_return_rule(batch, spec.table_name, chain, net);
            }
            for &net in spec.excluded_nets.iter().filter(|n| n.addr().is_ipv6()) {
                if !net_already_listed(p.explicit_excluded_nets, net) {
                    add_cidr_return_rule(batch, spec.table_name, chain, net);
                }
            }
        }

        // 7. Stamp `auto-redirect-input-mark` so RPDB routes the packet into TUN `TABLE_ID`.
        add_mark_set_rule(batch, spec.table_name, chain, p.input_mark);
    }
}

fn build_forward_chain(batch: &mut Vec<u8>, spec: &RedirectSpec<'_>) {
    let p = spec.params;
    if p.tun_device.is_empty() || (!p.allow_lan && p.include_interfaces.is_empty()) {
        return;
    }
    let tun_pad = ifname_padded(p.tun_device);
    add_chain(
        batch,
        NFPROTO_INET,
        spec.table_name,
        "forward",
        "filter",
        NF_INET_FORWARD,
        -10,
    );
    // Respect `exclude-interface` before accepting any forwarded TUN traffic.
    for iface in p.exclude_interfaces {
        let excl_pad = ifname_padded(iface);
        add_inet_rule(batch, spec.table_name, "forward", |e| {
            expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &excl_pad);
            expr_return(e);
        });
        add_inet_rule(batch, spec.table_name, "forward", |e| {
            expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &excl_pad);
            expr_return(e);
        });
    }
    if p.allow_lan {
        add_inet_rule(batch, spec.table_name, "forward", |e| {
            expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &tun_pad);
            expr_verdict(e, NF_ACCEPT as i32);
        });
        add_inet_rule(batch, spec.table_name, "forward", |e| {
            expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &tun_pad);
            expr_verdict(e, NF_ACCEPT as i32);
        });
    } else {
        // When `allow-lan` is false, restrict FORWARD acceptance strictly to the configured
        // `include-interface` bridges paired with `tun_device`.
        for iface in p.include_interfaces {
            let br_pad = ifname_padded(iface);
            add_inet_rule(batch, spec.table_name, "forward", |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &br_pad);
                expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &tun_pad);
                expr_verdict(e, NF_ACCEPT as i32);
            });
            add_inet_rule(batch, spec.table_name, "forward", |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &tun_pad);
                expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &br_pad);
                expr_verdict(e, NF_ACCEPT as i32);
            });
        }
    }
}

/// The rules of `contra-tun` or `all-tun`, independent of auto-redirect. Keep the owner socket until
/// all routes are gone.
#[cfg(target_os = "linux")]
pub(crate) struct ModeGuard {
    fd: OwnedFd,
    table: &'static str,
}

#[cfg(target_os = "linux")]
impl ModeGuard {
    fn install(table: &'static str, rules: impl FnOnce(&mut Vec<u8>)) -> io::Result<Self> {
        let fd = open_socket()?;
        let mut batch = Vec::new();
        push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
        push_nlmsg(
            &mut batch,
            NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | libc::NLM_F_EXCL as u16,
            next_seq(),
            NFPROTO_INET,
            0,
            |b| {
                attr_str(b, NFTA_TABLE_NAME, table);
                attr_u32_be(b, NFTA_TABLE_FLAGS, NFT_TABLE_F_OWNER);
            },
        );
        rules(&mut batch);
        push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
        send_batch(&fd, &batch)?;
        Ok(Self { fd, table })
    }

    pub(crate) fn contra(config: &crate::Config, addresses: &[IpNet]) -> io::Result<Self> {
        const TABLE: &str = "calibox_contra_tun";
        Self::install(TABLE, |batch| contra_rules(batch, TABLE, config, addresses))
    }

    pub(crate) fn all(
        config: &crate::Config,
        addresses: &[IpNet],
        excluded: &[IpNet],
    ) -> io::Result<Self> {
        const TABLE: &str = "calibox_all_tun";
        Self::install(TABLE, |batch| {
            all_rules(batch, TABLE, config, addresses, excluded);
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = send_batch(&self.fd, &build_delete_batch(NFPROTO_INET, self.table));
    }
}

/// Marks connections that other hosts open to this one, so that they are routed into the TUN.
#[cfg(target_os = "linux")]
fn all_rules(
    batch: &mut Vec<u8>,
    table: &str,
    config: &crate::Config,
    addresses: &[IpNet],
    excluded: &[IpNet],
) {
    const CHAIN: &str = "prerouting";
    // After DNAT (-100), which can send the connection to a container instead.
    let hook = NF_INET_PRE_ROUTING;
    add_chain(batch, NFPROTO_INET, table, CHAIN, "filter", hook, -90);
    let skipped = ["lo", config.device.as_str()];
    for name in skipped
        .into_iter()
        .chain(config.linux.exclude_interface.iter().map(String::as_str))
    {
        add_inet_rule(batch, table, CHAIN, |e| {
            expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(name));
            expr_return(e);
        });
    }
    // Answers to connections of this host, the proxy included, stay out of the TUN.
    add_inet_rule(batch, table, CHAIN, |e| {
        expr_ct_load(e, NFT_CT_DIRECTION, NFT_REG_1);
        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[IP_CT_DIR_ORIGINAL]);
        expr_return(e);
    });
    // Written back, a redirected packet would look like another connection to conntrack.
    add_inet_rule(batch, table, CHAIN, |e| {
        expr_ct_load(e, NFT_CT_STATUS, NFT_REG_1);
        let (mask, zero) = (IPS_DST_NAT.to_ne_bytes(), [0; 4]);
        expr_bitwise_mask(e, NFT_REG_1, NFT_REG_1, &mask, &zero);
        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &zero);
        expr_return(e);
    });
    // Link-local packets cannot be forwarded.
    let link_local: IpNet = "fe80::/10".parse().unwrap();
    add_cidr_return_rule(batch, table, CHAIN, link_local);
    for &net in excluded.iter().chain([&link_local]) {
        add_cidr_rule(batch, table, CHAIN, net, true);
    }
    for (family, icmp, echo) in [
        (NFPROTO_IPV4, libc::IPPROTO_ICMP, ICMP_ECHO_REQUEST),
        (NFPROTO_IPV6, libc::IPPROTO_ICMPV6, ICMPV6_ECHO_REQUEST),
    ] {
        if !addresses
            .iter()
            .any(|net| net.addr().is_ipv4() == (family == NFPROTO_IPV4))
        {
            continue;
        }
        for proto in [libc::IPPROTO_TCP, libc::IPPROTO_UDP, icmp] {
            add_inet_rule(batch, table, CHAIN, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[family]);
                expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[proto as u8]);
                if proto == icmp {
                    expr_th_payload(e, NFT_REG_1, 0, 1);
                    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[echo]);
                }
                expr_fib_daddr_type(e, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &RTN_LOCAL.to_ne_bytes());
                let mark = config.linux.auto_redirect_input_mark.to_ne_bytes();
                expr_immediate_bytes(e, NFT_REG_1, &mark);
                expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
            });
        }
    }
}

#[cfg(target_os = "linux")]
fn contra_rules(batch: &mut Vec<u8>, table: &str, config: &crate::Config, addresses: &[IpNet]) {
    // After conntrack (-200), before auto-redirect (-150) and DNAT (-100).
    // The kernel has already associated this skb with a connection. Read
    // its direction without a second tuple lookup or a userspace cache.
    add_chain(
        batch,
        NFPROTO_INET,
        table,
        "output",
        "route",
        NF_INET_LOCAL_OUT,
        -151,
    );
    for family in [NFPROTO_IPV4, NFPROTO_IPV6] {
        let matches = |net: &IpNet| net.addr().is_ipv4() == (family == NFPROTO_IPV4);
        if !addresses.iter().any(matches) {
            continue;
        }
        add_inet_rule(batch, table, "output", |e| {
            expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[family]);
            expr_ct_load(e, NFT_CT_DIRECTION, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[IP_CT_DIR_REPLY]);
            expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifname_padded(&config.device));
            // The system stack's local relay replies to a synthetic peer
            // on the TUN. Those replies must go back through the stack.
            for net in addresses.iter().filter(|net| matches(net)) {
                match net.addr() {
                    std::net::IpAddr::V4(ip) => {
                        expr_net_payload(e, NFT_REG_1, 12, 4);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ip.octets());
                    }
                    std::net::IpAddr::V6(ip) => {
                        expr_net_payload(e, NFT_REG_1, 8, 16);
                        expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ip.octets());
                    }
                }
            }
            expr_immediate_bytes(e, NFT_REG_1, &config.linux.routing_mark.to_ne_bytes());
            expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
        });
    }
}

pub(crate) fn build_install_batch(spec: &RedirectSpec<'_>, include_del_first: bool) -> Vec<u8> {
    let mut batch = Vec::with_capacity(16_384);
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

    build_nat_chains(&mut batch, spec);
    build_mark_mode_chains(&mut batch, spec);
    build_forward_chain(&mut batch, spec);

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

fn add_cidr_return_rule(batch: &mut Vec<u8>, table: &str, chain: &str, net: IpNet) {
    add_cidr_rule(batch, table, chain, net, false);
}

/// Skips the chain for packets from (`source`) or to `net`.
fn add_cidr_rule(batch: &mut Vec<u8>, table: &str, chain: &str, net: IpNet, source: bool) {
    match net.trunc() {
        IpNet::V4(v4) => {
            add_inet_rule(batch, table, chain, |e| {
                expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[NFPROTO_IPV4]);
                expr_net_payload(e, NFT_REG_1, if source { 12 } else { 16 }, 4);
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
                expr_net_payload(e, NFT_REG_1, if source { 8 } else { 24 }, 16);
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
    mark_mode: bool,
    with_ct: bool,
    with_fib: bool,
    owner_bound: bool,
}

impl NftSession {
    pub(crate) fn install(
        table_name: &str,
        params: &NftParams<'_>,
        excluded_with_fib: &[IpNet],
        excluded_without_fib: &[IpNet],
        allow_no_mark_fallback: bool,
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

        let want_mark_mode = !params.tun_device.is_empty() && (params.mark_v4 || params.mark_v6);
        let mut candidates: Vec<(bool, bool, bool, bool)> = Vec::with_capacity(11);
        if want_mark_mode {
            candidates.extend_from_slice(&[
                (true, true, true, true),
                (true, true, true, false),
                (true, false, true, true),
                (true, false, true, false),
                (true, true, false, true),
                (true, false, false, true),
                (true, false, false, false),
            ]);
        }
        if !want_mark_mode || allow_no_mark_fallback {
            candidates.extend_from_slice(&[
                (false, true, true, true),
                (false, false, true, true),
                (false, false, true, false),
                (false, false, false, true),
                (false, false, false, false),
            ]);
        }

        let mut last_err = None;
        for (mark_mode, with_ct, with_fib, owner_bound) in candidates {
            let excluded_nets = if with_fib {
                excluded_with_fib
            } else {
                excluded_without_fib
            };
            let spec = RedirectSpec {
                table_name,
                params,
                excluded_nets,
                mark_mode,
                with_ct,
                with_fib,
                owner_bound,
            };
            let batch = build_install_batch(&spec, false);
            match send_batch(&fd, &batch) {
                Ok(()) => {
                    if !with_fib {
                        tracing::info!(
                            table = table_name,
                            mark_mode,
                            with_ct,
                            owner_bound,
                            "installed nf_tables auto-redirect via netlink using explicit local exclusions"
                        );
                    }
                    if want_mark_mode && !mark_mode {
                        tracing::warn!(
                            table = table_name,
                            "kernel lacks nf_tables route-chain MarkMode; continuing with auto-route UDP/ICMP and nf_tables TCP/DNS"
                        );
                    }
                    return Ok(Self {
                        fd,
                        table_name: table_name.to_owned(),
                        mark_mode,
                        with_ct,
                        with_fib,
                        owner_bound,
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

    pub(crate) fn uses_mark_mode(&self) -> bool {
        self.mark_mode
    }

    /// Atomically replace the table rules in a single netlink transaction when local routes change.
    pub(crate) fn refresh(
        &self,
        params: &NftParams<'_>,
        excluded_nets: &[IpNet],
    ) -> io::Result<()> {
        let spec = RedirectSpec {
            table_name: &self.table_name,
            params,
            excluded_nets,
            mark_mode: self.mark_mode,
            with_ct: self.with_ct,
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
        NFT_MSG_NEWCHAIN, NFT_MSG_NEWRULE, NFT_NAT_DNAT, NFT_REG_VERDICT, NFTA_CHAIN_NAME,
        NFTA_CHAIN_TYPE, NFTA_CMP_DATA, NFTA_CMP_OP, NFTA_CT_KEY, NFTA_DATA_VERDICT,
        NFTA_EXPR_DATA, NFTA_EXPR_NAME, NFTA_IMMEDIATE_DATA, NFTA_IMMEDIATE_DREG, NFTA_LIST_ELEM,
        NFTA_META_KEY, NFTA_META_SREG, NFTA_NAT_FAMILY, NFTA_NAT_TYPE, NFTA_RULE_CHAIN,
        NFTA_RULE_EXPRESSIONS, NFTA_VERDICT_CODE, NLA_F_NESTED, align4,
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

    fn extract_chains(batch: &[u8]) -> Vec<(String, String)> {
        let mut chains = Vec::new();
        let mut off = 0usize;
        while off + 20 <= batch.len() {
            let len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            if len < 20 || off + len > batch.len() {
                break;
            }
            let nl_type = u16::from_ne_bytes(batch[off + 4..off + 6].try_into().unwrap());
            if nl_type == NFT_MSG_NEWCHAIN {
                let mut name = String::new();
                let mut ctype = String::new();
                for (k, v) in iter_attrs(&batch[off + 20..off + len]) {
                    if k == NFTA_CHAIN_NAME {
                        name = parse_cstr(v);
                    } else if k == NFTA_CHAIN_TYPE {
                        ctype = parse_cstr(v);
                    }
                }
                chains.push((name, ctype));
            }
            off += align4(len);
        }
        chains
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
                let mut active_meta_iif = false;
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
                                    active_meta_iif = false;
                                    for (mk, mv) in iter_attrs(edata) {
                                        if mk == NFTA_META_KEY && mv.len() == 4 {
                                            let key = u32::from_be_bytes(mv.try_into().unwrap());
                                            if key == NFT_META_IIFNAME {
                                                has_iifname = true;
                                                active_meta_iif = true;
                                            }
                                        }
                                    }
                                }
                                "payload" | "fib" | "ct" => {
                                    active_meta_iif = false;
                                }
                                "cmp" if active_meta_iif => {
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

    fn base_params<'a>(
        allow_lan: bool,
        include_interfaces: &'a [String],
        exclude_interfaces: &'a [String],
    ) -> NftParams<'a> {
        NftParams {
            routing_mark: (2026, None),
            input_mark: (0x2023, None),
            port_v4: Some(12345),
            port_v6: Some(12346),
            dns_v4: None,
            dns_v6: None,
            mark_v4: true,
            mark_v6: true,
            tun_device: "calibox0",
            allow_lan,
            include_interfaces,
            exclude_interfaces,
            explicit_excluded_nets: &[],
            uid_ranges: &[],
        }
    }

    #[test]
    fn prerouting_filters_interfaces_when_lan_disabled_and_allows_included_bridges() {
        let excluded = vec!["ap0".to_owned()];

        // 1. Default (allow_lan = false, no include_interfaces): no `forward` chain,
        // `prerouting` only permits calibox0, and `prerouting_udp_icmp` rejects lo & calibox0 then returns.
        let p_local = base_params(false, &[], &excluded);
        let batch_local = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                params: &p_local,
                excluded_nets: &[],
                mark_mode: true,
                with_ct: true,
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let chains_local = extract_chains(&batch_local);
        assert_eq!(
            chains_local,
            vec![
                ("output".into(), "nat".into()),
                ("prerouting".into(), "nat".into()),
                ("output_udp_icmp".into(), "route".into()),
                ("prerouting_udp_icmp".into(), "filter".into()),
            ]
        );
        let rules_local = extract_iifname_rules(&batch_local);
        assert!(
            rules_local.iter().all(|r| !r.chain.starts_with("output")),
            "output chains must not filter iifname: {rules_local:?}"
        );
        let prerouting_local: Vec<_> = rules_local
            .iter()
            .filter(|r| r.chain == "prerouting")
            .collect();
        assert_eq!(
            prerouting_local,
            vec![
                &ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "lo".into())],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_NEQ, "calibox0".into())],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "ap0".into())],
                    verdict: Some(NFT_RETURN),
                },
            ]
        );

        // 2. Container/VM bridges in include_interfaces unlock `prerouting`, `prerouting_udp_icmp`, and `forward`.
        let bridges = vec!["docker0".to_owned(), "virbr0".to_owned()];
        let p_bridges = NftParams {
            port_v6: None,
            mark_v6: false,
            ..base_params(false, &bridges, &excluded)
        };
        let batch_bridges = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                params: &p_bridges,
                excluded_nets: &[],
                mark_mode: true,
                with_ct: true,
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let chains_bridges = extract_chains(&batch_bridges);
        assert!(
            chains_bridges.contains(&("forward".into(), "filter".into())),
            "expected forward chain when include_interfaces is non-empty: {chains_bridges:?}"
        );
        let rules_bridges = extract_iifname_rules(&batch_bridges);
        let prerouting_bridges: Vec<_> = rules_bridges
            .iter()
            .filter(|r| r.chain == "prerouting")
            .collect();
        assert_eq!(
            prerouting_bridges[1],
            &ParsedIifRule {
                chain: "prerouting".into(),
                ops: vec![
                    (NFT_CMP_NEQ, "calibox0".into()),
                    (NFT_CMP_NEQ, "docker0".into()),
                    (NFT_CMP_NEQ, "virbr0".into()),
                ],
                verdict: Some(NFT_RETURN),
            }
        );
        let udp_icmp_bridges: Vec<_> = rules_bridges
            .iter()
            .filter(|r| r.chain == "prerouting_udp_icmp")
            .collect();
        assert_eq!(
            udp_icmp_bridges,
            vec![
                &ParsedIifRule {
                    chain: "prerouting_udp_icmp".into(),
                    ops: vec![(NFT_CMP_EQ, "lo".into())],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting_udp_icmp".into(),
                    ops: vec![(NFT_CMP_EQ, "calibox0".into())],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting_udp_icmp".into(),
                    ops: vec![
                        (NFT_CMP_NEQ, "docker0".into()),
                        (NFT_CMP_NEQ, "virbr0".into()),
                    ],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting_udp_icmp".into(),
                    ops: vec![(NFT_CMP_EQ, "ap0".into())],
                    verdict: Some(NFT_RETURN),
                },
            ]
        );

        // 3. When allow_lan = true, prerouting & prerouting_udp_icmp open to all non-excluded interfaces.
        let p_lan = NftParams {
            port_v6: None,
            mark_v6: false,
            ..base_params(true, &bridges, &excluded)
        };
        let batch_lan = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                params: &p_lan,
                excluded_nets: &[],
                mark_mode: true,
                with_ct: true,
                with_fib: true,
                owner_bound: true,
            },
            false,
        );
        let rules_lan = extract_iifname_rules(&batch_lan);
        let prerouting_lan: Vec<_> = rules_lan
            .iter()
            .filter(|r| r.chain == "prerouting")
            .collect();
        assert_eq!(
            prerouting_lan,
            vec![
                &ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "lo".into())],
                    verdict: Some(NFT_RETURN),
                },
                &ParsedIifRule {
                    chain: "prerouting".into(),
                    ops: vec![(NFT_CMP_EQ, "ap0".into())],
                    verdict: Some(NFT_RETURN),
                },
            ]
        );
    }

    #[test]
    fn dns_dnat_and_mark_mode_emit_expected_nat_ct_and_mark_set_expressions() {
        let explicit_excl: Vec<IpNet> = vec!["198.51.100.1/32".parse().unwrap()];
        let discovered_lan: Vec<IpNet> = vec![
            "198.51.100.1/32".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
            "fd25:a07c:6a30::/64".parse().unwrap(),
        ];
        let params = NftParams {
            routing_mark: (2026, None),
            input_mark: (0x2023, None),
            port_v4: Some(15004),
            port_v6: Some(15006),
            dns_v4: Some(Ipv4Addr::new(172, 19, 0, 2)),
            dns_v6: Some("fd00:19::2".parse().unwrap()),
            mark_v4: true,
            mark_v6: true,
            tun_device: "calibox0",
            allow_lan: true,
            include_interfaces: &[],
            exclude_interfaces: &[],
            explicit_excluded_nets: &explicit_excl,
            uid_ranges: &[(1000, 1000)],
        };
        let batch = build_install_batch(
            &RedirectSpec {
                table_name: "calibox_auto_redirect",
                params: &params,
                excluded_nets: &discovered_lan,
                mark_mode: true,
                with_ct: true,
                with_fib: true,
                owner_bound: true,
            },
            false,
        );

        let mut dnat_rules: Vec<(String, u32)> = Vec::new();
        let mut redir_chains: Vec<String> = Vec::new();
        let mut mark_set_chains: Vec<(String, u32)> = Vec::new();
        let mut ct_dir_chains: Vec<String> = Vec::new();
        let mut output_rule_events: Vec<&'static str> = Vec::new();

        let mut off = 0usize;
        while off + 20 <= batch.len() {
            let len = u32::from_ne_bytes(batch[off..off + 4].try_into().unwrap()) as usize;
            if len < 20 || off + len > batch.len() {
                break;
            }
            let nl_type = u16::from_ne_bytes(batch[off + 4..off + 6].try_into().unwrap());
            if nl_type == NFT_MSG_NEWRULE {
                let mut chain = String::new();
                let mut last_imm_u32 = None;
                let mut rule_bytes = Vec::new();
                for (kind, val) in iter_attrs(&batch[off + 20..off + len]) {
                    if kind == NFTA_RULE_CHAIN {
                        chain = parse_cstr(val);
                    } else if kind == NFTA_RULE_EXPRESSIONS {
                        rule_bytes = val.to_vec();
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
                                "immediate" => {
                                    for (ik, iv) in iter_attrs(edata) {
                                        if ik == NFTA_IMMEDIATE_DATA {
                                            for (dk, dv) in iter_attrs(iv) {
                                                if dk == NFTA_DATA_VALUE && dv.len() == 4 {
                                                    last_imm_u32 = Some(u32::from_ne_bytes(
                                                        dv.try_into().unwrap(),
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                                "nat" => {
                                    let mut ntype = u32::MAX;
                                    let mut nfam = 0u32;
                                    for (nk, nv) in iter_attrs(edata) {
                                        if nk == NFTA_NAT_TYPE && nv.len() == 4 {
                                            ntype = u32::from_be_bytes(nv.try_into().unwrap());
                                        } else if nk == NFTA_NAT_FAMILY && nv.len() == 4 {
                                            nfam = u32::from_be_bytes(nv.try_into().unwrap());
                                        }
                                    }
                                    if ntype == NFT_NAT_DNAT {
                                        dnat_rules.push((chain.clone(), nfam));
                                        if chain == "output" {
                                            output_rule_events.push("dnat");
                                        }
                                    }
                                }
                                "redir" => {
                                    redir_chains.push(chain.clone());
                                    if chain == "output" {
                                        output_rule_events.push("redir");
                                    }
                                }
                                "meta" => {
                                    let mut is_mark_set = false;
                                    for (mk, mv) in iter_attrs(edata) {
                                        if mk == NFTA_META_SREG && mv.len() == 4 {
                                            is_mark_set = true;
                                        }
                                    }
                                    if is_mark_set && let Some(v) = last_imm_u32 {
                                        mark_set_chains.push((chain.clone(), v));
                                    }
                                }
                                "ct" => {
                                    for (ck, cv) in iter_attrs(edata) {
                                        if ck == NFTA_CT_KEY && cv.len() == 4 {
                                            let key = u32::from_be_bytes(cv.try_into().unwrap());
                                            if key == NFT_CT_DIRECTION {
                                                ct_dir_chains.push(chain.clone());
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                if chain == "output" {
                    if rule_bytes.windows(4).any(|w| w == [198, 51, 100, 1]) {
                        output_rule_events.push("explicit_exclude");
                    }
                    if rule_bytes.windows(4).any(|w| w == [192, 168, 1, 0]) {
                        output_rule_events.push("lan_exclude");
                    }
                }
            }
            off += align4(len);
        }

        // 4 DNAT rules in `output` (v4 tcp, v4 udp, v6 tcp, v6 udp) + 4 in `prerouting`.
        assert_eq!(
            dnat_rules,
            vec![
                ("output".into(), u32::from(NFPROTO_IPV4)),
                ("output".into(), u32::from(NFPROTO_IPV4)),
                ("output".into(), u32::from(NFPROTO_IPV6)),
                ("output".into(), u32::from(NFPROTO_IPV6)),
                ("prerouting".into(), u32::from(NFPROTO_IPV4)),
                ("prerouting".into(), u32::from(NFPROTO_IPV4)),
                ("prerouting".into(), u32::from(NFPROTO_IPV6)),
                ("prerouting".into(), u32::from(NFPROTO_IPV6)),
            ]
        );
        // Explicit `route-exclude-address` must precede DNS DNAT, which must precede LAN subnet
        // exclusions and TCP redirect!
        let idx_explicit = output_rule_events
            .iter()
            .position(|&e| e == "explicit_exclude")
            .expect("missing explicit exclude in output");
        let idx_first_dnat = output_rule_events
            .iter()
            .position(|&e| e == "dnat")
            .expect("missing dnat in output");
        let idx_lan = output_rule_events
            .iter()
            .position(|&e| e == "lan_exclude")
            .expect("missing lan exclude in output");
        let idx_redir = output_rule_events
            .iter()
            .position(|&e| e == "redir")
            .expect("missing redir in output");
        assert!(
            idx_explicit < idx_first_dnat && idx_first_dnat < idx_lan && idx_lan < idx_redir,
            "unexpected ordering in output chain: {output_rule_events:?}"
        );

        assert_eq!(
            mark_set_chains,
            vec![
                ("output_udp_icmp".into(), 0x2023),
                ("prerouting_udp_icmp".into(), 0x2023),
            ]
        );
        assert_eq!(ct_dir_chains, vec!["output_udp_icmp".to_owned()]);
        assert_eq!(redir_chains.len(), 4);
    }
}
