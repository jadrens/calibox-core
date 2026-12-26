//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) engine for `auto-redirect`.
//! Atomically installs, updates, and destroys `table inet calibox_auto_redirect`
//! directly in the Linux kernel without calling `nft`, `iptables`, or `ip6tables` binaries.
//! Uses `NFT_TABLE_F_OWNER` when supported so `SIGKILL` / crashes leave zero orphan firewall tables.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use calibox_transport::nft::{
    NF_INET_LOCAL_OUT, NF_INET_PRE_ROUTING, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_INET,
    NFPROTO_IPV4, NFPROTO_IPV6, NFT_BITWISE_MASK_XOR, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_META_SKUID,
    NFT_MSG_DELTABLE, NFT_MSG_NEWTABLE, NFT_PAYLOAD_NETWORK_HEADER, NFT_REG_1, NFT_TABLE_F_OWNER,
    NFTA_BITWISE_DREG, NFTA_BITWISE_LEN, NFTA_BITWISE_MASK, NFTA_BITWISE_OP, NFTA_BITWISE_SREG,
    NFTA_BITWISE_XOR, NFTA_DATA_VALUE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_REQUEST, add_chain, add_rule, attr, attr_str, attr_u32_be, build_delete_batch, expr,
    expr_cmp, expr_fib_daddr_type, expr_immediate_bytes, expr_meta_load, expr_payload_load,
    expr_verdict, ifname_padded, nested, next_seq, push_batch_marker, push_nlmsg, send_batch,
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
        send_batch(&self.fd, &batch)
    }
}

impl Drop for NftSession {
    fn drop(&mut self) {
        let del = build_delete_batch(NFPROTO_INET, &self.table_name);
        let _ = send_batch(&self.fd, &del);
    }
}
