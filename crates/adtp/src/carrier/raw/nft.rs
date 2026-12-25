//! Scoped suppression of the kernel's TCP RSTs.
//!
//! The kernel has no socket for a userspace Fake-TCP flow and answers its segments with RST.
//! One nf_tables rule drops exactly those: RST, from the carrier's local port and, for clients,
//! to the one server. The chain runs before conntrack (priority -200), so a suppressed RST
//! cannot move the flow's conntrack entry to CLOSE either.
//!
//! The table carries `NFT_TABLE_F_OWNER`: it belongs to the netlink socket and disappears with
//! it, also after SIGKILL. Kernels before 5.12 do not have the flag and are refused, because
//! there a killed process would leave the rule behind.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU32, Ordering};

use super::super::ftcp::segment::RST;
use super::super::tun_nft::{
    NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_IPV4, NFT_CMP_EQ, NFT_CMP_NEQ,
    NFT_META_L4PROTO, NFT_MSG_DELTABLE, NFT_MSG_NEWTABLE, NFT_PAYLOAD_NETWORK_HEADER,
    NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1, NFT_REG_VERDICT, NFT_TABLE_F_OWNER, NFTA_DATA_VALUE,
    NFTA_DATA_VERDICT, NFTA_IMMEDIATE_DATA, NFTA_IMMEDIATE_DREG, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME,
    NFTA_VERDICT_CODE, NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, TUN_NFT_SEQ, TunNftGuard, add_chain,
    add_rule, attr, attr_i32_be, attr_str, attr_u32_be, expr, expr_cmp, expr_meta_load,
    expr_payload_load, nested, push_batch_marker, push_nlmsg,
};

const NFPROTO_IPV6: u8 = 10;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_DROP: i32 = 0;
/// `NF_IP_PRI_RAW`: before conntrack.
const PRIORITY: i32 = -300;

const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;

static TABLE_SEQ: AtomicU32 = AtomicU32::new(1);

/// Which RSTs to drop.
pub(super) struct RstScope {
    pub(super) v4: bool,
    pub(super) v6: bool,
    pub(super) local_ip: Option<IpAddr>,
    pub(super) local_port: u16,
    pub(super) peer: Option<SocketAddr>,
}

impl RstScope {
    fn families(&self) -> impl Iterator<Item = u8> {
        [(self.v4, NFPROTO_IPV4), (self.v6, NFPROTO_IPV6)]
            .into_iter()
            .filter_map(|(on, family)| on.then_some(family))
    }
}

fn match_addr(e: &mut Vec<u8>, offset_v4: u32, offset_v6: u32, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, offset_v4, 4);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ip.octets());
        }
        IpAddr::V6(ip) => {
            expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, offset_v6, 16);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &ip.octets());
        }
    }
}

fn build_install_batch(table: &str, scope: &RstScope) -> Vec<u8> {
    let mut batch = Vec::with_capacity(1024);
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
    for family in scope.families() {
        push_nlmsg(
            &mut batch,
            NFT_MSG_NEWTABLE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
            family,
            0,
            |b| {
                attr_str(b, NFTA_TABLE_NAME, table);
                attr_u32_be(b, NFTA_TABLE_FLAGS, NFT_TABLE_F_OWNER);
            },
        );
        add_chain(
            &mut batch,
            family,
            table,
            "output",
            "filter",
            NF_INET_LOCAL_OUT,
            PRIORITY,
        );
        add_rule(&mut batch, family, table, "output", |e| {
            expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[libc::IPPROTO_TCP as u8]);
            expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 0, 2);
            expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &scope.local_port.to_be_bytes());
            if let Some(ip) = scope.local_ip {
                match_addr(e, 12, 8, ip);
            }
            if let Some(peer) = scope.peer {
                expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2);
                expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &peer.port().to_be_bytes());
                match_addr(e, 16, 24, peer.ip());
            }
            expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 13, 1);
            expr(e, "bitwise", |d| {
                attr_u32_be(d, NFTA_BITWISE_SREG, NFT_REG_1);
                attr_u32_be(d, NFTA_BITWISE_DREG, NFT_REG_1);
                attr_u32_be(d, NFTA_BITWISE_LEN, 1);
                nested(d, NFTA_BITWISE_MASK, |m| attr(m, NFTA_DATA_VALUE, &[RST]));
                nested(d, NFTA_BITWISE_XOR, |x| attr(x, NFTA_DATA_VALUE, &[0]));
            });
            expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[0]);
            expr(e, "immediate", |d| {
                attr_u32_be(d, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
                nested(d, NFTA_IMMEDIATE_DATA, |data| {
                    nested(data, NFTA_DATA_VERDICT, |v| {
                        attr_i32_be(v, NFTA_VERDICT_CODE, NF_DROP)
                    });
                });
            });
        });
    }
    push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

/// Holds the suppression rule; dropping it (or losing the process) removes the rule.
pub(super) struct RstGuard {
    fd: OwnedFd,
    table: String,
    families: Vec<u8>,
}

impl RstGuard {
    pub(super) fn install(scope: &RstScope) -> io::Result<Self> {
        let fd = TunNftGuard::open_socket()?;
        let table = format!(
            "calibox_adtp_raw_{}_{}_{}",
            std::process::id(),
            scope.local_port,
            TABLE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        TunNftGuard::send_batch(&fd, &build_install_batch(&table, scope)).map_err(|e| {
            let hint = match e.raw_os_error() {
                Some(libc::EPERM | libc::EACCES) => "needs CAP_NET_ADMIN",
                _ => "needs Linux 5.12+ with nf_tables",
            };
            io::Error::new(
                e.kind(),
                format!("adtp-ftcp-raw: installing the nf_tables RST rule failed ({hint}): {e}"),
            )
        })?;
        Ok(Self {
            fd,
            table,
            families: scope.families().collect(),
        })
    }
}

impl Drop for RstGuard {
    fn drop(&mut self) {
        // Closing the fd removes the table too, but asynchronously; delete it now so a
        // carrier re-created on the same port starts from a clean state.
        let mut batch = Vec::with_capacity(256);
        push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
        for &family in &self.families {
            push_nlmsg(
                &mut batch,
                NFT_MSG_DELTABLE,
                NLM_F_REQUEST | NLM_F_ACK,
                TUN_NFT_SEQ.fetch_add(1, Ordering::Relaxed),
                family,
                0,
                |b| attr_str(b, NFTA_TABLE_NAME, &self.table),
            );
        }
        push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
        let _ = TunNftGuard::send_batch(&self.fd, &batch);
    }
}
