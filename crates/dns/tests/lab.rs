use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};

use anyhow::{Result, ensure};
use calibox_dns::{Config, DnsLabConfig, DnsLabQ2Type, DnsLabStrategy, Resolver};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
};
use serde_json::json;
use tokio::net::UdpSocket;

/// Decodes a DNS QNAME at `start_offset`, following both forward and backward compression pointers.
fn resolve_wire_name(packet: &[u8], start_offset: usize) -> Result<(String, usize, usize)> {
    let mut pos = start_offset;
    let mut next_offset: Option<usize> = None;
    let mut hops = 0usize;
    let mut visited = HashSet::new();
    let mut labels = Vec::new();

    loop {
        ensure!(pos < packet.len(), "unexpected EOF at offset {pos}");
        let len = packet[pos];
        if len == 0 {
            let end = next_offset.unwrap_or(pos + 1);
            return Ok((labels.join("."), end, hops));
        }
        if (len & 0xC0) == 0xC0 {
            ensure!(pos + 1 < packet.len(), "truncated pointer at offset {pos}");
            ensure!(visited.insert(pos), "pointer loop at offset {pos}");
            let target = (u16::from_be_bytes([len, packet[pos + 1]]) & 0x3FFF) as usize;
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            hops += 1;
            pos = target;
            continue;
        }
        let label_len = len as usize;
        let end = pos + 1 + label_len;
        ensure!(end <= packet.len(), "truncated label at offset {pos}");
        labels.push(std::str::from_utf8(&packet[pos + 1..end])?.to_owned());
        pos = end;
    }
}

fn read_question(packet: &[u8], offset: usize) -> Result<(String, u16, u16, usize, usize)> {
    let (name, after_name, hops) = resolve_wire_name(packet, offset)?;
    ensure!(after_name + 4 <= packet.len(), "truncated QTYPE/QCLASS");
    let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
    let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
    Ok((name, qtype, qclass, after_name + 4, hops))
}

/// Spins up a mock UDP DNS server that captures every raw query packet and answers
/// with an A record (`203.0.113.77`) for the resolved Q1 domain.
async fn spawn_capturing_udp_server() -> Result<(
    SocketAddr,
    Arc<Mutex<Vec<Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let raw = buf[..n].to_vec();
            captured_bg.lock().unwrap().push(raw.clone());

            if raw.len() < 12 {
                continue;
            }
            let id = u16::from_be_bytes([raw[0], raw[1]]);
            let flags = u16::from_be_bytes([raw[2], raw[3]]);
            let rd = (flags & 0x0100) != 0;
            let Ok((domain, qtype, _, _, _)) = read_question(&raw, 12) else {
                continue;
            };
            let fqdn = format!("{domain}.");
            let Ok(name) = Name::from_ascii(&fqdn) else {
                continue;
            };
            let rtype = RecordType::from(qtype);
            let mut resp = Message::new();
            resp.set_id(id)
                .set_message_type(MessageType::Response)
                .set_recursion_desired(rd)
                .set_recursion_available(true)
                .set_response_code(ResponseCode::NoError)
                .add_query(Query::query(name.clone(), rtype));
            if rtype == RecordType::A {
                resp.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::A(A(Ipv4Addr::new(203, 0, 113, 77))),
                ));
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });

    Ok((addr, captured, handle))
}

fn make_wire_a_query(name: &str, id: u16) -> Result<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name)?, RecordType::A));
    Ok(msg.to_vec()?)
}

#[tokio::test]
async fn lab_split_labels_pointer_end_to_end() -> Result<()> {
    let (addr, captured, srv) = spawn_capturing_udp_server().await?;
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "fake-ip-filter": ["+.example.test"],
        "ns": [format!("lab://{addr}?strategy=split-labels-pointer")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;

    let addrs = resolver
        .direct_addresses("www.split.example.test", 443)
        .await?;
    assert_eq!(addrs, vec!["203.0.113.77:443".parse::<SocketAddr>()?]);

    let raw_resp = resolver
        .exchange(make_wire_a_query("api.split.example.test.", 0x1A2B)?)
        .await?;
    let resp = Message::from_vec(&raw_resp)?;
    assert_eq!(resp.id(), 0x1A2B);
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(
        resp.answers()[0].data().unwrap().to_string(),
        "203.0.113.77"
    );

    let packets = captured.lock().unwrap().clone();
    assert_eq!(packets.len(), 2);

    // Inspect first captured packet: literal first label "\x03www" + pointer after QTYPE/QCLASS.
    let pkt = &packets[0];
    assert_eq!(&pkt[12..16], b"\x03www");
    assert_eq!(pkt[16] & 0xC0, 0xC0);
    let (domain, qtype, qclass, after_q, hops) = read_question(pkt, 12)?;
    assert_eq!(domain, "www.split.example.test");
    assert_eq!((qtype, qclass, after_q, hops), (1, 1, 22, 1));

    // Second packet preserved TXID 0x1A2B.
    assert_eq!(u16::from_be_bytes([packets[1][0], packets[1][1]]), 0x1A2B);

    srv.abort();
    Ok(())
}

#[tokio::test]
async fn lab_uses_dns_lab_defaults_and_url_overrides() -> Result<()> {
    let (addr, captured, srv) = spawn_capturing_udp_server().await?;

    // 1. Default dns.lab config (deep-pointer-chain depth 24) used by bare lab:// URL.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "fake-ip-filter": ["+.example.test"],
        "lab": {
            "strategy": "deep-pointer-chain",
            "pointer-chain-depth": 24
        },
        "ns": [format!("lab://{addr}")]
    }))?;
    assert_eq!(cfg.lab.strategy, DnsLabStrategy::DeepPointerChain);
    assert_eq!(cfg.lab.pointer_chain_depth, 24);
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver.direct_addresses("deep.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        let (domain, qtype, _, _, hops) = read_question(pkt, 12)?;
        assert_eq!(domain, "deep.example.test");
        assert_eq!(qtype, 1);
        assert_eq!(hops, 24);
    }

    // 2. Per-URL override: padding-forward-pointer with custom padding=48.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "lab": {
            "strategy": "deep-pointer-chain",
            "padding-bytes": 16
        },
        "ns": [format!("lab://{addr}?strategy=padding-forward-pointer&padding=48")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver.direct_addresses("pad.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        assert_eq!(&pkt[12..14], &(0xC000u16 | 66).to_be_bytes());
        assert!(pkt[18..66].iter().all(|&b| b == 0));
        let (domain, _, _, _, hops) = read_question(pkt, 12)?;
        assert_eq!(domain, "pad.example.test");
        assert_eq!(hops, 1);
    }

    // 3. Per-URL override: multi-question-decoy with custom decoy.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "ns": [format!("lab://{addr}?strategy=multi-question-decoy&decoy=cdn.example.org")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver.direct_addresses("target.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 2); // QDCOUNT = 2
        let (q1, t1, _, q2_off, _) = read_question(pkt, 12)?;
        let (q2, t2, c2, end, _) = read_question(pkt, q2_off)?;
        assert_eq!((q1.as_str(), t1), ("target.example.test", 1));
        assert_eq!((q2.as_str(), t2, c2), ("cdn.example.org", 1, 1));
        assert_eq!(end, pkt.len());
    }

    // 4. Per-URL override: multi-question-qtype with q2-type=TXT.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "ns": [format!("lab://{addr}?strategy=multi-question-qtype&q2-type=TXT")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver.direct_addresses("q2txt.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 2);
        let (q1, t1, _, q2_off, _) = read_question(pkt, 12)?;
        let (q2, t2, c2, _, hops) = read_question(pkt, q2_off)?;
        assert_eq!((q1.as_str(), t1), ("q2txt.example.test", 1));
        assert_eq!(
            (q2.as_str(), t2, c2, hops),
            ("q2txt.example.test", 16, 1, 1)
        );
    }

    // 5. Per-URL override: domain-in-edns0.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "ns": [format!("lab://{addr}?strategy=domain-in-edns0")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver.direct_addresses("edns0.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        assert_eq!(u16::from_be_bytes([pkt[10], pkt[11]]), 1); // ARCOUNT = 1
        assert_eq!(pkt[18], 0x00);
        assert_eq!(u16::from_be_bytes([pkt[19], pkt[20]]), 41); // OPT
        let (domain, _, _, _, hops) = read_question(pkt, 12)?;
        assert_eq!((domain.as_str(), hops), ("edns0.example.test", 1));
    }

    // 6. Per-URL override: deep-pointer-chain with depth=22 overriding default 20.
    let cfg: Config = serde_json::from_value(json!({
        "enable-ipv6": false,
        "ns": [format!("lab://{addr}?strategy=deep-pointer-chain&depth=22")]
    }))?;
    let resolver = Resolver::new(cfg, "")?;
    let addrs = resolver
        .direct_addresses("override-depth.example.test", 80)
        .await?;
    assert_eq!(addrs, vec!["203.0.113.77:80".parse::<SocketAddr>()?]);
    {
        let packets = captured.lock().unwrap();
        let pkt = packets.last().unwrap();
        let (domain, _, _, _, hops) = read_question(pkt, 12)?;
        assert_eq!((domain.as_str(), hops), ("override-depth.example.test", 22));
    }

    srv.abort();
    Ok(())
}

#[test]
fn lab_rejects_invalid_urls_and_configs() -> Result<()> {
    for bad_url in [
        "lab://127.0.0.1:0",
        "lab://127.0.0.1:53/dns-query",
        "lab://127.0.0.1:53?unknown=1",
        "lab://127.0.0.1:53?sni=example.com",
        "lab://127.0.0.1:53?strategy=invalid-mode",
        "lab://127.0.0.1:53?depth=17",
        "lab://127.0.0.1:53?depth=65",
        "lab://127.0.0.1:53?depth=abc",
        "lab://127.0.0.1:53?padding=0",
        "lab://127.0.0.1:53?padding=257",
        "lab://127.0.0.1:53?q2-type=MX",
        "lab://127.0.0.1:53?decoy=",
        "lab://127.0.0.1:53?decoy=.",
        "lab://127.0.0.1:53?decoy=bad..domain",
    ] {
        let cfg: Config = serde_json::from_value(json!({
            "ns": [bad_url]
        }))?;
        assert!(
            Resolver::new(cfg, "").is_err(),
            "expected failure for lab URL {bad_url:?}"
        );
    }

    // Domain host in base-ns is rejected just like udp://.
    let bad_base: Config = serde_json::from_value(json!({
        "base-ns": ["lab://dns.example.test:53"]
    }))?;
    assert!(Resolver::new(bad_base, "").is_err());

    // URL override resulting in invalid merged lab config is rejected eagerly.
    let incompatible: Config = serde_json::from_value(json!({
        "lab": {
            "flags-z": false,
            "flags-tc": false
        },
        "ns": ["lab://127.0.0.1:53?strategy=flags-tc-z"]
    }))?;
    assert!(Resolver::new(incompatible, "").is_err());

    // Valid default & lowercase alias config succeeds.
    let good: Config = serde_json::from_value(json!({
        "lab": {
            "strategy": "multi-question-qtype",
            "q2-type": "any"
        },
        "ns": ["lab://1.1.1.1", "lab://8.8.8.8:53?strategy=split-labels-pointer"]
    }))?;
    assert_eq!(good.lab.q2_type, DnsLabQ2Type::Any);
    assert_eq!(
        DnsLabConfig::default().strategy,
        DnsLabStrategy::SplitLabelsPointer
    );
    let _ = Resolver::new(good, "")?;
    Ok(())
}
