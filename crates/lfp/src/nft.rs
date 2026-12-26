//! The firewall rules of a gateway: masquerading, and keeping its clients apart from the server
//! and from each other.
use anyhow::{Context, Result};
use calibox_transport::nft::{
    self, NF_INET_FORWARD, NF_INET_POST_ROUTING, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END,
    NFPROTO_INET, NFPROTO_IPV4, NFPROTO_IPV6, NFT_BITWISE_MASK_XOR, NFT_CMP_EQ, NFT_CMP_NEQ,
    NFT_META_IIFNAME, NFT_META_L4PROTO, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_MSG_NEWTABLE,
    NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1, NFT_TABLE_F_OWNER,
    NFTA_BITWISE_DREG, NFTA_BITWISE_LEN, NFTA_BITWISE_MASK, NFTA_BITWISE_OP, NFTA_BITWISE_SREG,
    NFTA_BITWISE_XOR, NFTA_DATA_VALUE, NFTA_TABLE_FLAGS, NFTA_TABLE_NAME, NLM_F_ACK, NLM_F_CREATE,
    NLM_F_REQUEST, attr, attr_str, attr_u32_be, expr, nested,
};
use ipnet::IpNet;
use std::os::fd::OwnedFd;

const NF_INET_LOCAL_IN: u32 = 1;
const NF_DROP: i32 = 0;
const FILTER: i32 = 0;
const SRCNAT: i32 = 100;
const TCP: u8 = 6;
const TCP_SYN: u8 = 2;
/// The state bits of established and related connections.
const KNOWN: u32 = 2 | 4;

type Exprs = Vec<u8>;

fn bitwise(e: &mut Exprs, mask: &[u8]) {
    expr(e, "bitwise", |d| {
        attr_u32_be(d, NFTA_BITWISE_SREG, NFT_REG_1);
        attr_u32_be(d, NFTA_BITWISE_DREG, NFT_REG_1);
        attr_u32_be(d, NFTA_BITWISE_OP, NFT_BITWISE_MASK_XOR);
        attr_u32_be(d, NFTA_BITWISE_LEN, mask.len() as u32);
        nested(d, NFTA_BITWISE_MASK, |m| attr(m, NFTA_DATA_VALUE, mask));
        let zero = vec![0; mask.len()];
        nested(d, NFTA_BITWISE_XOR, |x| attr(x, NFTA_DATA_VALUE, &zero));
    });
}

fn interface(e: &mut Exprs, key: u32, op: u32, name: &str) {
    nft::expr_meta_load(e, key, NFT_REG_1);
    nft::expr_cmp(e, NFT_REG_1, op, &nft::ifname_padded(name));
}

fn source(e: &mut Exprs, net: &IpNet) {
    let (family, offset, address, mask) = match net {
        IpNet::V4(net) => (
            NFPROTO_IPV4,
            12,
            net.network().octets().to_vec(),
            net.netmask().octets().to_vec(),
        ),
        IpNet::V6(net) => (
            NFPROTO_IPV6,
            8,
            net.network().octets().to_vec(),
            net.netmask().octets().to_vec(),
        ),
    };
    nft::expr_meta_load(e, NFT_META_NFPROTO, NFT_REG_1);
    nft::expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[family]);
    let len = address.len() as u32;
    nft::expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_NETWORK_HEADER, offset, len);
    bitwise(e, &mask);
    nft::expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &address);
}

/// `ct state` into the register.
fn connection_state(e: &mut Exprs) {
    const NFTA_CT_DREG: u16 = 1;
    const NFTA_CT_KEY: u16 = 2;
    const NFT_CT_STATE: u32 = 0;
    expr(e, "ct", |d| {
        attr_u32_be(d, NFTA_CT_DREG, NFT_REG_1);
        attr_u32_be(d, NFTA_CT_KEY, NFT_CT_STATE);
    });
}

/// `tcp flags syn tcp option maxseg size set rt mtu`. The two ends learn from ICMP errors that a
/// packet was too big for the server's own network, but not every program listens to them.
fn clamp_segments(e: &mut Exprs) {
    const NFTA_RT_DREG: u16 = 1;
    const NFTA_RT_KEY: u16 = 2;
    const NFT_RT_TCPMSS: u32 = 3;
    const NFTA_BYTEORDER_SREG: u16 = 1;
    const NFTA_BYTEORDER_DREG: u16 = 2;
    const NFTA_BYTEORDER_OP: u16 = 3;
    const NFTA_BYTEORDER_LEN: u16 = 4;
    const NFTA_BYTEORDER_SIZE: u16 = 5;
    const NFT_BYTEORDER_HTON: u32 = 1;
    const NFTA_EXTHDR_TYPE: u16 = 2;
    const NFTA_EXTHDR_OFFSET: u16 = 3;
    const NFTA_EXTHDR_LEN: u16 = 4;
    const NFTA_EXTHDR_OP: u16 = 6;
    const NFTA_EXTHDR_SREG: u16 = 7;
    const NFT_EXTHDR_OP_TCPOPT: u32 = 1;
    const TCPOPT_MAXSEG: u8 = 2;

    nft::expr_meta_load(e, NFT_META_L4PROTO, NFT_REG_1);
    nft::expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &[TCP]);
    nft::expr_payload_load(e, NFT_REG_1, NFT_PAYLOAD_TRANSPORT_HEADER, 13, 1);
    bitwise(e, &[TCP_SYN]);
    nft::expr_cmp(e, NFT_REG_1, NFT_CMP_NEQ, &[0]);
    expr(e, "rt", |d| {
        attr_u32_be(d, NFTA_RT_DREG, NFT_REG_1);
        attr_u32_be(d, NFTA_RT_KEY, NFT_RT_TCPMSS);
    });
    expr(e, "byteorder", |d| {
        attr_u32_be(d, NFTA_BYTEORDER_SREG, NFT_REG_1);
        attr_u32_be(d, NFTA_BYTEORDER_DREG, NFT_REG_1);
        attr_u32_be(d, NFTA_BYTEORDER_OP, NFT_BYTEORDER_HTON);
        attr_u32_be(d, NFTA_BYTEORDER_LEN, 2);
        attr_u32_be(d, NFTA_BYTEORDER_SIZE, 2);
    });
    expr(e, "exthdr", |d| {
        attr_u32_be(d, NFTA_EXTHDR_SREG, NFT_REG_1);
        attr(d, NFTA_EXTHDR_TYPE, &[TCPOPT_MAXSEG]);
        attr_u32_be(d, NFTA_EXTHDR_OFFSET, 2);
        attr_u32_be(d, NFTA_EXTHDR_LEN, 2);
        attr_u32_be(d, NFTA_EXTHDR_OP, NFT_EXTHDR_OP_TCPOPT);
    });
}

fn build(table: &str, device: &str, pool: &[IpNet], owned: bool) -> Vec<u8> {
    let mut batch = Vec::with_capacity(4096);
    nft::push_batch_marker(&mut batch, NFNL_MSG_BATCH_BEGIN);
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    let seq = nft::next_seq();
    nft::push_nlmsg(
        &mut batch,
        NFT_MSG_NEWTABLE,
        flags,
        seq,
        NFPROTO_INET,
        0,
        |b| {
            attr_str(b, NFTA_TABLE_NAME, table);
            let flags = if owned { NFT_TABLE_F_OWNER } else { 0 };
            attr_u32_be(b, NFTA_TABLE_FLAGS, flags);
        },
    );
    for (chain, kind, hook, priority) in [
        ("input", "filter", NF_INET_LOCAL_IN, FILTER),
        ("forward", "filter", NF_INET_FORWARD, FILTER),
        ("postrouting", "nat", NF_INET_POST_ROUTING, SRCNAT),
    ] {
        nft::add_chain(&mut batch, NFPROTO_INET, table, chain, kind, hook, priority);
    }
    let mut rule = |chain: &str, f: &dyn Fn(&mut Exprs)| {
        nft::add_rule(&mut batch, NFPROTO_INET, table, chain, f);
    };
    rule("input", &|e| {
        interface(e, NFT_META_IIFNAME, NFT_CMP_EQ, device);
        nft::expr_verdict(e, NF_DROP);
    });
    rule("forward", &|e| {
        interface(e, NFT_META_IIFNAME, NFT_CMP_EQ, device);
        interface(e, NFT_META_OIFNAME, NFT_CMP_EQ, device);
        nft::expr_verdict(e, NF_DROP);
    });
    rule("forward", &|e| {
        interface(e, NFT_META_OIFNAME, NFT_CMP_EQ, device);
        connection_state(e);
        bitwise(e, &KNOWN.to_ne_bytes());
        nft::expr_cmp(e, NFT_REG_1, NFT_CMP_EQ, &0u32.to_ne_bytes());
        nft::expr_verdict(e, NF_DROP);
    });
    for key in [NFT_META_IIFNAME, NFT_META_OIFNAME] {
        rule("forward", &|e| {
            interface(e, key, NFT_CMP_EQ, device);
            clamp_segments(e);
        });
    }
    for net in pool {
        rule("postrouting", &|e| {
            interface(e, NFT_META_OIFNAME, NFT_CMP_NEQ, device);
            source(e, net);
            expr(e, "masq", |_| {});
        });
    }
    nft::push_batch_marker(&mut batch, NFNL_MSG_BATCH_END);
    batch
}

pub(crate) struct Rules {
    socket: OwnedFd,
    table: String,
}

impl Rules {
    pub(crate) fn install(device: &str, pool: &[IpNet]) -> Result<Self> {
        let table = format!("calibox_{device}");
        let socket = nft::open_socket()?;
        // The device is new, so a table with its name was left behind by a crash.
        let _ = nft::send_batch(&socket, &nft::build_delete_batch(NFPROTO_INET, &table));
        // The kernel removes an owned table when the socket closes. Older ones cannot do that.
        nft::send_batch(&socket, &build(&table, device, pool, true))
            .or_else(|_| nft::send_batch(&socket, &build(&table, device, pool, false)))
            .context("cannot add nftables rules for lfp")?;
        Ok(Self { socket, table })
    }
}

impl Drop for Rules {
    fn drop(&mut self) {
        let batch = nft::build_delete_batch(NFPROTO_INET, &self.table);
        let _ = nft::send_batch(&self.socket, &batch);
    }
}
