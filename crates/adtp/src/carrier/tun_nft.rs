//! Pure-Rust `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`) NAT plumbing for `fake-tcp tun`.
//!
//! Zero external dependency on `nft` or `iptables` CLI binaries.
//! Uses `NFT_TABLE_F_OWNER` (with automatic pre-5.18 fallback) so normal `Drop` and even
//! `SIGKILL` (`kill -9`) automatically tear down the isolated kernel NAT table.

#![cfg(target_os = "linux")]

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use calibox_transport::nft::{
    NF_ACCEPT, NF_INET_FORWARD, NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NFNL_MSG_BATCH_BEGIN,
    NFNL_MSG_BATCH_END, NFPROTO_IPV4, NFPROTO_IPV6, NFT_CMP_EQ, NFT_CMP_NEQ, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_OIFNAME, NFT_MSG_NEWTABLE,
    NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1, NFT_TABLE_F_OWNER,
    NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, add_chain, add_rule,
    attr_str, attr_u32_be, build_delete_batch, expr, expr_cmp, expr_fib_daddr_type,
    expr_immediate_bytes, expr_meta_load, expr_meta_set, expr_payload_load, expr_verdict,
    ifname_padded, next_seq, push_batch_marker, push_nlmsg, send_batch,
};

const NFTA_NAT_TYPE: u16 = 1;
const NFTA_NAT_FAMILY: u16 = 2;
const NFTA_NAT_REG_ADDR_MIN: u16 = 3;
const NFT_NAT_SNAT: u32 = 0;
const NFT_NAT_DNAT: u32 = 1;

pub enum TunNatMode {
    ClientMasquerade {
        peer_ip: IpAddr,
        routing_mark: Option<u32>,
        snat_fallback_ip: Option<IpAddr>,
    },
    ServerDnat {
        peer_ip: IpAddr,
        listen_ip: Option<IpAddr>,
        listen_port: u16,
        routing_mark: Option<u32>,
    },
}

impl TunNatMode {
    fn peer_ip(&self) -> IpAddr {
        match *self {
            Self::ClientMasquerade { peer_ip, .. } | Self::ServerDnat { peer_ip, .. } => peer_ip,
        }
    }

    /// The family of the table, which is that of the TUN subnet.
    fn family(&self) -> u8 {
        if self.peer_ip().is_ipv6() {
            NFPROTO_IPV6
        } else {
            NFPROTO_IPV4
        }
    }
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// Compares the source or the destination address in the IP header with `ip`.
fn match_address(e: &mut Vec<u8>, ip: IpAddr, source: bool) {
    let offset = match (ip.is_ipv6(), source) {
        (false, true) => 12,
        (false, false) => 16,
        (true, true) => 8,
        (true, false) => 24,
    };
    let ip = octets(ip);
    let len = ip.len() as u32;
    expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, offset, len);
    expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ip);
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
    let family = mode.family();

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);

    push_nlmsg(
        &mut batch,
        NFT_MSG_NEWTABLE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        next_seq(),
        family,
        0,
        |b| {
            attr_str(b, NFTA_TABLE_NAME, table_name);
            let flags = if owner_bound { NFT_TABLE_F_OWNER } else { 0 };
            attr_u32_be(b, NFTA_TABLE_FLAGS, flags);
        },
    );

    let peer_ip = mode.peer_ip();
    let (TunNatMode::ClientMasquerade { routing_mark, .. }
    | TunNatMode::ServerDnat { routing_mark, .. }) = *mode;
    if let Some(mark) = routing_mark {
        // Stamp Calibox bypass mark in PREROUTING (-150 mangle) so packets leaving the
        // Fake-TCP TUN bypass any active global Calibox auto-route / auto-redirect rules
        // for both client outbound and server reply traffic.
        add_chain(
            &mut batch,
            family,
            table_name,
            "prerouting_mark",
            "filter",
            NF_INET_PRE_ROUTING,
            -150,
        );
        add_rule(&mut batch, family, table_name, "prerouting_mark", |e| {
            expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
            expr_immediate_bytes(e, NFT_REG_1, &mark.to_ne_bytes());
            expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
        });

        // Stamp bypass mark after PREROUTING NAT_DST (-100) and before route lookup so
        // reverse-NAT return packets (client) and DNATed inbound packets (server) destined
        // to `peer_ip` always look up `main` instead of being hijacked into the primary TUN
        // when `auto-route-lan` or DNS port-53 hijack is enabled.
        add_chain(
            &mut batch,
            family,
            table_name,
            "prerouting_dst",
            "filter",
            NF_INET_PRE_ROUTING,
            -50,
        );
        add_rule(&mut batch, family, table_name, "prerouting_dst", |e| {
            match_address(e, peer_ip, false);
            expr_immediate_bytes(e, NFT_REG_1, &mark.to_ne_bytes());
            expr_meta_set(e, NFT_META_MARK, NFT_REG_1);
        });
    }

    match *mode {
        TunNatMode::ClientMasquerade {
            snat_fallback_ip, ..
        } => {
            add_chain(
                &mut batch,
                family,
                table_name,
                "postrouting",
                "nat",
                NF_INET_POST_ROUTING,
                100,
            );
            add_rule(&mut batch, family, table_name, "postrouting", |e| {
                match_address(e, peer_ip, true);
                expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifpad);
                if prefer_masq || snat_fallback_ip.is_none() {
                    expr(e, "masq", |_| {});
                } else if let Some(snat_ip) = snat_fallback_ip {
                    expr_immediate_bytes(e, NFT_REG_1, &octets(snat_ip));
                    expr(e, "nat", |d| {
                        attr_u32_be(d, NFTA_NAT_TYPE, NFT_NAT_SNAT);
                        attr_u32_be(d, NFTA_NAT_FAMILY, u32::from(family));
                        attr_u32_be(d, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                    });
                }
            });
        }
        TunNatMode::ServerDnat {
            listen_ip,
            listen_port,
            ..
        } => {
            add_chain(
                &mut batch,
                family,
                table_name,
                "prerouting",
                "nat",
                NF_INET_PRE_ROUTING,
                -100,
            );
            add_rule(&mut batch, family, table_name, "prerouting", |e| {
                expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
                expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &ifpad);
                if let Some(ip) = listen_ip {
                    match_address(e, ip, false);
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
                expr_immediate_bytes(e, NFT_REG_1, &octets(peer_ip));
                expr(e, "nat", |d| {
                    attr_u32_be(d, NFTA_NAT_TYPE, NFT_NAT_DNAT);
                    attr_u32_be(d, NFTA_NAT_FAMILY, u32::from(family));
                    attr_u32_be(d, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
                });
            });
        }
    }

    // Explicitly permit forwarding across the dedicated Fake-TCP TUN device even when host
    // Docker / UFW / firewalld sets default FORWARD policy to DROP.
    add_chain(
        &mut batch,
        family,
        table_name,
        "forward",
        "filter",
        NF_INET_FORWARD,
        -10,
    );
    add_rule(&mut batch, family, table_name, "forward", |e| {
        expr_meta_load(e, NFT_META_IIFNAME, NFT_REG_1);
        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
        expr_verdict(e, NF_ACCEPT as i32);
    });
    add_rule(&mut batch, family, table_name, "forward", |e| {
        expr_meta_load(e, NFT_META_OIFNAME, NFT_REG_1);
        expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ifpad);
        expr_verdict(e, NF_ACCEPT as i32);
    });

    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

pub struct TunNftGuard {
    fd: OwnedFd,
    family: u8,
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

    pub fn install(table_name: &str, tun_ifname: &str, mode: TunNatMode) -> io::Result<Self> {
        let fd = Self::open_socket()?;
        let family = mode.family();
        // The first packet waits for these rules. The kernel loads its modules on its own
        // and removes the table with its owner, so usually this is all it takes.
        let batch = build_tun_nat_batch(table_name, tun_ifname, &mode, true, true);
        if send_batch(&fd, &batch).is_ok() {
            return Ok(Self {
                fd,
                family,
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
                "nft_fib_ipv6",
            ])
            .output();

        let mut last_err = None;
        for prefer_masq in [true, false] {
            for owner_bound in [true, false] {
                let _ = send_batch(&fd, &build_delete_batch(family, table_name));
                let batch =
                    build_tun_nat_batch(table_name, tun_ifname, &mode, owner_bound, prefer_masq);
                match send_batch(&fd, &batch) {
                    Ok(()) => {
                        return Ok(Self {
                            fd,
                            family,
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
        let _ = send_batch(&self.fd, &build_delete_batch(self.family, &self.table_name));
    }
}

#[cfg(test)]
mod tests {
    use calibox_transport::nft::{
        NFT_FIB_F_DADDR, NFT_FIB_RESULT_ADDRTYPE, NFT_MSG_NEWCHAIN, NFT_MSG_NEWRULE,
        NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME, NFTA_CHAIN_TYPE, NFTA_CMP_DATA, NFTA_DATA_VALUE,
        NFTA_EXPR_DATA, NFTA_EXPR_NAME, NFTA_FIB_DREG, NFTA_FIB_FLAGS, NFTA_FIB_RESULT,
        NFTA_HOOK_HOOKNUM, NFTA_HOOK_PRIORITY, NFTA_PAYLOAD_BASE, NFTA_PAYLOAD_LEN,
        NFTA_PAYLOAD_OFFSET, NFTA_RULE_CHAIN, NFTA_RULE_EXPRESSIONS, NLA_F_NESTED, align4,
    };

    use super::*;
    use std::net::Ipv4Addr;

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
        let peer_ip = IpAddr::V4(Ipv4Addr::new(100, 127, 40, 2));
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
        let peer_ip = IpAddr::V4(Ipv4Addr::new(100, 127, 50, 2));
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
        let peer_ip = IpAddr::V4(Ipv4Addr::new(100, 127, 50, 2));

        // 1) Specific bind IP -> emits IPv4 daddr payload load (offset=16, len=4) + cmp == ip.
        let bind_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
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
        assert!(cmp_data.contains(&(NFTA_DATA_VALUE, octets(bind_ip))));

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

    #[test]
    fn ipv6_rules_match_the_addresses_of_the_ipv6_header() {
        let peer_ip: IpAddr = "fd12:3456:789a::2".parse().unwrap();
        let bind_ip: IpAddr = "2001:db8::7".parse().unwrap();
        // Offset of the address in the header, and the address that it must equal.
        let matched = |batch: &[u8], chain: &str| {
            let exprs = extract_rule_exprs(batch, chain);
            let at = exprs
                .iter()
                .position(|(name, data)| {
                    name == "payload"
                        && parse_nlas(data)
                            .contains(&(NFTA_PAYLOAD_LEN, 16u32.to_be_bytes().to_vec()))
                })
                .unwrap();
            let offset = parse_nlas(&exprs[at].1)
                .into_iter()
                .find(|(kind, _)| *kind == NFTA_PAYLOAD_OFFSET)
                .unwrap();
            let cmp = parse_nlas(&exprs[at + 1].1)
                .into_iter()
                .find(|(kind, _)| *kind == NFTA_CMP_DATA)
                .unwrap();
            let offset = u32::from_be_bytes(offset.1.try_into().unwrap());
            (offset, parse_nlas(&cmp.1)[0].1.clone())
        };
        let client = TunNatMode::ClientMasquerade {
            peer_ip,
            routing_mark: Some(2026),
            snat_fallback_ip: None,
        };
        assert_eq!(client.family(), NFPROTO_IPV6);
        let batch = build_tun_nat_batch("t", "adtpc1_1", &client, true, true);
        assert_eq!(matched(&batch, "postrouting"), (8, octets(peer_ip)));
        assert_eq!(matched(&batch, "prerouting_dst"), (24, octets(peer_ip)));

        let server = TunNatMode::ServerDnat {
            peer_ip,
            listen_ip: Some(bind_ip),
            listen_port: 443,
            routing_mark: None,
        };
        let batch = build_tun_nat_batch("t", "adtps1_1", &server, true, true);
        assert_eq!(matched(&batch, "prerouting"), (24, octets(bind_ip)));
    }
}
