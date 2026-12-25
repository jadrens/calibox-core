use std::{fmt, str::FromStr};

use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::Message,
    rr::{DNSClass, Name, RecordType},
};
use serde::{Deserialize, Serialize};

const DNS_HEADER_LEN: usize = 12;
const DNS_POINTER_MASK: u16 = 0xC000;
const DNS_MAX_POINTER_OFFSET: usize = 0x3FFF;
const DNS_MAX_LABEL_LEN: usize = 63;
const DNS_MAX_WIRE_NAME_LEN: usize = 255;

const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_OPCODE_IQUERY: u16 = 0x0800;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_Z: u16 = 0x0040;

const EDNS0_TYPE_OPT: u16 = 41;
const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1232;
const EDNS0_LAB_OPTION_CODE: u16 = 65001;

pub(crate) const MIN_POINTER_CHAIN_DEPTH: usize = 18;
pub(crate) const MAX_POINTER_CHAIN_DEPTH: usize = 64;
pub(crate) const MIN_PADDING_BYTES: usize = 1;
pub(crate) const MAX_PADDING_BYTES: usize = 256;
pub(crate) const MIN_FAKE_QDCOUNT: u16 = 2;
pub(crate) const MAX_FAKE_QDCOUNT: u16 = 16;

/// DNS query evasion constructions from GFW Report (CCS 2026, §4.2 Table 2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsLabStrategy {
    DeepPointerChain,
    ForwardPointer,
    PaddingForwardPointer,
    DomainInEdns0,
    #[default]
    SplitLabelsPointer,
    Q2PointsToQ1,
    FalsifyQdcount,
    MultiQuestionQtype,
    MultiQuestionDecoy,
    FlagsTcZ,
    FakeCounts,
    NonStandardOpcode,
}

impl DnsLabStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeepPointerChain => "deep-pointer-chain",
            Self::ForwardPointer => "forward-pointer",
            Self::PaddingForwardPointer => "padding-forward-pointer",
            Self::DomainInEdns0 => "domain-in-edns0",
            Self::SplitLabelsPointer => "split-labels-pointer",
            Self::Q2PointsToQ1 => "q2-points-to-q1",
            Self::FalsifyQdcount => "falsify-qdcount",
            Self::MultiQuestionQtype => "multi-question-qtype",
            Self::MultiQuestionDecoy => "multi-question-decoy",
            Self::FlagsTcZ => "flags-tc-z",
            Self::FakeCounts => "fake-counts",
            Self::NonStandardOpcode => "non-standard-opcode",
        }
    }
}

impl fmt::Display for DnsLabStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DnsLabStrategy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deep-pointer-chain" => Ok(Self::DeepPointerChain),
            "forward-pointer" => Ok(Self::ForwardPointer),
            "padding-forward-pointer" => Ok(Self::PaddingForwardPointer),
            "domain-in-edns0" => Ok(Self::DomainInEdns0),
            "split-labels-pointer" => Ok(Self::SplitLabelsPointer),
            "q2-points-to-q1" => Ok(Self::Q2PointsToQ1),
            "falsify-qdcount" => Ok(Self::FalsifyQdcount),
            "multi-question-qtype" => Ok(Self::MultiQuestionQtype),
            "multi-question-decoy" => Ok(Self::MultiQuestionDecoy),
            "flags-tc-z" => Ok(Self::FlagsTcZ),
            "fake-counts" => Ok(Self::FakeCounts),
            "non-standard-opcode" => Ok(Self::NonStandardOpcode),
            other => bail!("unknown DNS lab strategy {other:?}"),
        }
    }
}

/// QTYPE for the second question in `multi-question-qtype`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsLabQ2Type {
    #[default]
    #[serde(alias = "aaaa")]
    Aaaa,
    #[serde(alias = "txt")]
    Txt,
    #[serde(alias = "any")]
    Any,
}

impl DnsLabQ2Type {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aaaa => "AAAA",
            Self::Txt => "TXT",
            Self::Any => "ANY",
        }
    }

    pub fn record_type_code(self) -> u16 {
        match self {
            Self::Aaaa => u16::from(RecordType::AAAA),
            Self::Txt => u16::from(RecordType::TXT),
            Self::Any => u16::from(RecordType::ANY),
        }
    }
}

impl fmt::Display for DnsLabQ2Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DnsLabQ2Type {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "AAAA" => Ok(Self::Aaaa),
            "TXT" => Ok(Self::Txt),
            "ANY" => Ok(Self::Any),
            other => bail!("invalid DNS lab q2-type {other:?}: expected AAAA, TXT, or ANY"),
        }
    }
}

/// Configuration under `dns.lab` for `lab://` DNS upstreams.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnsLabConfig {
    pub strategy: DnsLabStrategy,
    pub pointer_chain_depth: usize,
    pub padding_bytes: usize,
    pub fake_qdcount: u16,
    pub q2_type: DnsLabQ2Type,
    pub decoy_domain: String,
    pub flags_z: bool,
    pub flags_tc: bool,
    pub fake_ancount: u16,
    pub fake_nscount: u16,
    pub fake_arcount: u16,
}

impl Default for DnsLabConfig {
    fn default() -> Self {
        Self {
            strategy: DnsLabStrategy::SplitLabelsPointer,
            pointer_chain_depth: 20,
            padding_bytes: 32,
            fake_qdcount: 2,
            q2_type: DnsLabQ2Type::Aaaa,
            decoy_domain: "example.com".to_owned(),
            flags_z: true,
            flags_tc: false,
            fake_ancount: 1,
            fake_nscount: 0,
            fake_arcount: 0,
        }
    }
}

/// Per-upstream URL query overrides for `lab://` servers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DnsLabOverrides {
    pub(crate) strategy: Option<DnsLabStrategy>,
    pub(crate) pointer_chain_depth: Option<usize>,
    pub(crate) decoy_domain: Option<String>,
    pub(crate) q2_type: Option<DnsLabQ2Type>,
    pub(crate) padding_bytes: Option<usize>,
}

impl DnsLabConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (MIN_POINTER_CHAIN_DEPTH..=MAX_POINTER_CHAIN_DEPTH).contains(&self.pointer_chain_depth),
            "dns.lab.pointer-chain-depth must be {MIN_POINTER_CHAIN_DEPTH}..={MAX_POINTER_CHAIN_DEPTH}, got {}",
            self.pointer_chain_depth
        );
        ensure!(
            (MIN_PADDING_BYTES..=MAX_PADDING_BYTES).contains(&self.padding_bytes),
            "dns.lab.padding-bytes must be {MIN_PADDING_BYTES}..={MAX_PADDING_BYTES}, got {}",
            self.padding_bytes
        );
        ensure!(
            (MIN_FAKE_QDCOUNT..=MAX_FAKE_QDCOUNT).contains(&self.fake_qdcount),
            "dns.lab.fake-qdcount must be {MIN_FAKE_QDCOUNT}..={MAX_FAKE_QDCOUNT}, got {}",
            self.fake_qdcount
        );
        parse_decoy_domain(&self.decoy_domain)?;
        if self.strategy == DnsLabStrategy::FlagsTcZ {
            ensure!(
                self.flags_z || self.flags_tc,
                "dns.lab strategy flags-tc-z requires flags-z or flags-tc to be true"
            );
        }
        if self.strategy == DnsLabStrategy::FakeCounts {
            ensure!(
                self.fake_ancount > 0 || self.fake_nscount > 0 || self.fake_arcount > 0,
                "dns.lab strategy fake-counts requires at least one of fake-ancount, fake-nscount, or fake-arcount to be > 0"
            );
        }
        Ok(())
    }

    pub(crate) fn apply_lab_overrides(&self, overrides: &DnsLabOverrides) -> Result<DnsLabConfig> {
        let mut merged = self.clone();
        if let Some(strategy) = overrides.strategy {
            merged.strategy = strategy;
        }
        if let Some(depth) = overrides.pointer_chain_depth {
            merged.pointer_chain_depth = depth;
        }
        if let Some(ref decoy) = overrides.decoy_domain {
            merged.decoy_domain = decoy.clone();
        }
        if let Some(q2_type) = overrides.q2_type {
            merged.q2_type = q2_type;
        }
        if let Some(padding) = overrides.padding_bytes {
            merged.padding_bytes = padding;
        }
        merged.validate()?;
        Ok(merged)
    }
}

pub(crate) fn parse_decoy_domain(raw: &str) -> Result<Name> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty(),
        "dns.lab.decoy-domain must not be empty"
    );
    ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "dns.lab.decoy-domain must not contain whitespace: {raw:?}"
    );
    ensure!(
        !trimmed.starts_with('.') && !trimmed.contains(".."),
        "invalid dns.lab.decoy-domain {raw:?}"
    );
    let stripped = trimmed.trim_end_matches('.');
    ensure!(
        !stripped.is_empty(),
        "dns.lab.decoy-domain must not be empty"
    );
    let name = Name::from_utf8(stripped)
        .with_context(|| format!("invalid dns.lab.decoy-domain {raw:?}"))?;
    let _ =
        encode_name_wire(&name).with_context(|| format!("invalid dns.lab.decoy-domain {raw:?}"))?;
    Ok(name)
}

fn encode_pointer(offset: usize) -> Result<[u8; 2]> {
    ensure!(
        offset <= DNS_MAX_POINTER_OFFSET,
        "DNS compression pointer offset {offset} exceeds 14-bit limit ({DNS_MAX_POINTER_OFFSET})"
    );
    Ok((DNS_POINTER_MASK | (offset as u16)).to_be_bytes())
}

fn collect_validated_labels(name: &Name) -> Result<Vec<&[u8]>> {
    let labels: Vec<&[u8]> = name.iter().collect();
    let mut wire_len = 1usize; // terminating root 0x00
    for label in &labels {
        ensure!(!label.is_empty(), "DNS name contains empty label");
        ensure!(
            label.len() <= DNS_MAX_LABEL_LEN,
            "DNS label length {} exceeds RFC 1035 limit of {DNS_MAX_LABEL_LEN} bytes",
            label.len()
        );
        wire_len += 1 + label.len();
    }
    ensure!(
        wire_len <= DNS_MAX_WIRE_NAME_LEN,
        "DNS wire name length {wire_len} exceeds RFC 1035 limit of {DNS_MAX_WIRE_NAME_LEN} bytes"
    );
    Ok(labels)
}

fn encode_labels_wire(labels: &[&[u8]]) -> Vec<u8> {
    let cap = labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;
    let mut out = Vec::with_capacity(cap);
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

fn encode_name_wire(name: &Name) -> Result<Vec<u8>> {
    let labels = collect_validated_labels(name)?;
    Ok(encode_labels_wire(&labels))
}

#[allow(clippy::too_many_arguments)]
fn write_header(
    out: &mut Vec<u8>,
    id: u16,
    flags: u16,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&arcount.to_be_bytes());
}

fn write_forward_pointer(
    out: &mut Vec<u8>,
    id: u16,
    flags: u16,
    qname_wire: &[u8],
    qtype: u16,
    qclass: u16,
    padding_bytes: usize,
) -> Result<()> {
    write_header(out, id, flags, 1, 0, 0, 0);
    let target_offset = DNS_HEADER_LEN + 2 + 4 + padding_bytes;
    out.extend_from_slice(&encode_pointer(target_offset)?);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    if padding_bytes > 0 {
        out.resize(out.len() + padding_bytes, 0);
    }
    out.extend_from_slice(qname_wire);
    Ok(())
}

/// Builds raw RFC 1035 DNS wire bytes for a `lab://` upstream using the selected strategy.
pub fn build_lab_dns_query(request: &Message, cfg: &DnsLabConfig) -> Result<Vec<u8>> {
    cfg.validate()?;
    let query = request
        .queries()
        .first()
        .context("DNS request has no question")?;
    let labels = collect_validated_labels(query.name())?;
    let qname_wire = encode_labels_wire(&labels);
    let id = request.id();
    let base_flags = if request.recursion_desired() {
        FLAG_RD
    } else {
        0
    };
    let qtype = u16::from(query.query_type());
    let qclass = u16::from(query.query_class());
    let in_class = u16::from(DNSClass::IN);

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + qname_wire.len() + 64);

    match cfg.strategy {
        DnsLabStrategy::DeepPointerChain => {
            write_header(&mut out, id, base_flags, 1, 0, 0, 0);
            // Hop 1 at offset 12 points to offset 18 (right after QTYPE + QCLASS).
            let chain_start = DNS_HEADER_LEN + 2 + 4;
            out.extend_from_slice(&encode_pointer(chain_start)?);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
            // Hops 2..=depth placed sequentially at chain_start; final hop points to literal QNAME.
            let extra_hops = cfg.pointer_chain_depth - 1;
            for hop in 0..extra_hops {
                let next_offset = chain_start + (hop + 1) * 2;
                out.extend_from_slice(&encode_pointer(next_offset)?);
            }
            out.extend_from_slice(&qname_wire);
        }
        DnsLabStrategy::ForwardPointer => {
            write_forward_pointer(&mut out, id, base_flags, &qname_wire, qtype, qclass, 0)?;
        }
        DnsLabStrategy::PaddingForwardPointer => {
            write_forward_pointer(
                &mut out,
                id,
                base_flags,
                &qname_wire,
                qtype,
                qclass,
                cfg.padding_bytes,
            )?;
        }
        DnsLabStrategy::DomainInEdns0 => {
            write_header(&mut out, id, base_flags, 1, 0, 0, 1);
            // Question section: 2-byte ptr (12..14) + QTYPE (14..16) + QCLASS (16..18).
            // Additional OPT RR starts at 18:
            //   root owner (1B: 18)
            //   TYPE=41 (2B: 19..21)
            //   UDP payload size=1232 (2B: 21..23)
            //   TTL=0 (4B: 23..27)
            //   RDLENGTH (2B: 27..29)
            //   OPT code=65001 (2B: 29..31)
            //   OPT len (2B: 31..33)
            //   OPT data = qname_wire (starts at offset 33)
            let qname_offset = DNS_HEADER_LEN + 2 + 4 + 1 + 2 + 2 + 4 + 2 + 2 + 2;
            out.extend_from_slice(&encode_pointer(qname_offset)?);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());

            let opt_data_len =
                u16::try_from(qname_wire.len()).context("QNAME too large for EDNS0 option")?;
            let rdlength = opt_data_len
                .checked_add(4)
                .context("EDNS0 RDLENGTH overflow")?;

            out.push(0x00); // root owner
            out.extend_from_slice(&EDNS0_TYPE_OPT.to_be_bytes());
            out.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // TTL = 0
            out.extend_from_slice(&rdlength.to_be_bytes());
            out.extend_from_slice(&EDNS0_LAB_OPTION_CODE.to_be_bytes());
            out.extend_from_slice(&opt_data_len.to_be_bytes());
            out.extend_from_slice(&qname_wire);
        }
        DnsLabStrategy::SplitLabelsPointer => {
            if labels.len() < 2 {
                write_forward_pointer(&mut out, id, base_flags, &qname_wire, qtype, qclass, 0)?;
            } else {
                write_header(&mut out, id, base_flags, 1, 0, 0, 0);
                let first = labels[0];
                out.push(first.len() as u8);
                out.extend_from_slice(first);
                // After the 2-byte pointer come QTYPE (2B) and QCLASS (2B), then remaining labels.
                let tail_offset = out.len() + 2 + 4;
                out.extend_from_slice(&encode_pointer(tail_offset)?);
                out.extend_from_slice(&qtype.to_be_bytes());
                out.extend_from_slice(&qclass.to_be_bytes());
                let remaining = encode_labels_wire(&labels[1..]);
                out.extend_from_slice(&remaining);
            }
        }
        DnsLabStrategy::Q2PointsToQ1 => {
            write_header(&mut out, id, base_flags, 2, 0, 0, 0);
            // Q1 at offset 12.
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
            // Q2 points to Q1 at offset 12 (0xC00C).
            out.extend_from_slice(&encode_pointer(DNS_HEADER_LEN)?);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }
        DnsLabStrategy::FalsifyQdcount => {
            write_header(&mut out, id, base_flags, cfg.fake_qdcount, 0, 0, 0);
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }
        DnsLabStrategy::MultiQuestionQtype => {
            write_header(&mut out, id, base_flags, 2, 0, 0, 0);
            // Q1: original query.
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
            // Q2: same domain via compression pointer 0xC00C with q2_type and IN class.
            out.extend_from_slice(&encode_pointer(DNS_HEADER_LEN)?);
            out.extend_from_slice(&cfg.q2_type.record_type_code().to_be_bytes());
            out.extend_from_slice(&in_class.to_be_bytes());
        }
        DnsLabStrategy::MultiQuestionDecoy => {
            let decoy_name = parse_decoy_domain(&cfg.decoy_domain)?;
            let decoy_wire = encode_name_wire(&decoy_name)?;
            write_header(&mut out, id, base_flags, 2, 0, 0, 0);
            // Q1: original query.
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
            // Q2: decoy domain with same QTYPE and IN class.
            out.extend_from_slice(&decoy_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&in_class.to_be_bytes());
        }
        DnsLabStrategy::FlagsTcZ => {
            let mut flags = base_flags;
            if cfg.flags_z {
                flags |= FLAG_Z;
            }
            if cfg.flags_tc {
                flags |= FLAG_TC;
            }
            write_header(&mut out, id, flags, 1, 0, 0, 0);
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }
        DnsLabStrategy::FakeCounts => {
            write_header(
                &mut out,
                id,
                base_flags,
                1,
                cfg.fake_ancount,
                cfg.fake_nscount,
                cfg.fake_arcount,
            );
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }
        DnsLabStrategy::NonStandardOpcode => {
            let flags = (base_flags & !FLAG_OPCODE_MASK) | FLAG_OPCODE_IQUERY;
            write_header(&mut out, id, flags, 1, 0, 0, 0);
            out.extend_from_slice(&qname_wire);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use hickory_proto::op::{MessageType, OpCode, Query};

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    struct WireHeader {
        id: u16,
        flags: u16,
        qdcount: u16,
        ancount: u16,
        nscount: u16,
        arcount: u16,
    }

    fn parse_header(wire: &[u8]) -> WireHeader {
        assert!(
            wire.len() >= DNS_HEADER_LEN,
            "packet shorter than DNS header"
        );
        WireHeader {
            id: u16::from_be_bytes([wire[0], wire[1]]),
            flags: u16::from_be_bytes([wire[2], wire[3]]),
            qdcount: u16::from_be_bytes([wire[4], wire[5]]),
            ancount: u16::from_be_bytes([wire[6], wire[7]]),
            nscount: u16::from_be_bytes([wire[8], wire[9]]),
            arcount: u16::from_be_bytes([wire[10], wire[11]]),
        }
    }

    /// Resolves a DNS QNAME at `start_offset`, following both backward and forward
    /// compression pointers, returning `(domain_without_trailing_dot, next_offset, hop_count)`.
    fn resolve_wire_name(packet: &[u8], start_offset: usize) -> Result<(String, usize, usize)> {
        let mut pos = start_offset;
        let mut next_offset: Option<usize> = None;
        let mut hops = 0usize;
        let mut visited_ptrs = HashSet::new();
        let mut labels: Vec<String> = Vec::new();

        loop {
            ensure!(pos < packet.len(), "unexpected EOF at offset {pos}");
            let len = packet[pos];
            if len == 0 {
                let end = next_offset.unwrap_or(pos + 1);
                return Ok((labels.join("."), end, hops));
            }
            if (len & 0xC0) == 0xC0 {
                ensure!(
                    pos + 1 < packet.len(),
                    "truncated compression pointer at offset {pos}"
                );
                let ptr = u16::from_be_bytes([len, packet[pos + 1]]) & 0x3FFF;
                ensure!(
                    visited_ptrs.insert(pos),
                    "compression pointer loop detected at offset {pos}"
                );
                if next_offset.is_none() {
                    next_offset = Some(pos + 2);
                }
                hops += 1;
                pos = ptr as usize;
                continue;
            }
            ensure!(
                (len & 0xC0) == 0,
                "invalid DNS label length prefix 0x{len:02x} at offset {pos}"
            );
            let label_len = len as usize;
            let start = pos + 1;
            let end = start + label_len;
            ensure!(end <= packet.len(), "truncated label at offset {pos}");
            labels.push(std::str::from_utf8(&packet[start..end])?.to_owned());
            pos = end;
        }
    }

    fn read_question(packet: &[u8], offset: usize) -> Result<(String, u16, u16, usize, usize)> {
        let (name, after_name, hops) = resolve_wire_name(packet, offset)?;
        ensure!(
            after_name + 4 <= packet.len(),
            "truncated QTYPE/QCLASS at offset {after_name}"
        );
        let qtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let qclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        Ok((name, qtype, qclass, after_name + 4, hops))
    }

    fn make_request(domain: &str, qtype: RecordType, id: u16, rd: bool) -> Message {
        let mut msg = Message::new();
        msg.set_id(id)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(rd)
            .add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
        msg
    }

    #[test]
    fn strategy_deep_pointer_chain() -> Result<()> {
        let req = make_request("www.blocked.example.", RecordType::A, 0x1234, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::DeepPointerChain,
            pointer_chain_depth: 22,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x1234);
        assert_eq!(hdr.flags, FLAG_RD);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 0)
        );

        let (name, qtype, qclass, after_q, hops) = read_question(&wire, 12)?;
        assert_eq!(name, "www.blocked.example");
        assert_eq!(qtype, u16::from(RecordType::A));
        assert_eq!(qclass, u16::from(DNSClass::IN));
        assert_eq!(after_q, 18);
        assert_eq!(hops, 22);
        assert!(hops >= 18);
        Ok(())
    }

    #[test]
    fn strategy_forward_pointer() -> Result<()> {
        let req = make_request("test.example.org.", RecordType::AAAA, 0x2222, false);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::ForwardPointer,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x2222);
        assert_eq!(hdr.flags, 0);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 0)
        );
        // Offset 12 points directly to offset 18.
        assert_eq!(&wire[12..14], &(0xC000u16 | 18).to_be_bytes());

        let (name, qtype, qclass, after_q, hops) = read_question(&wire, 12)?;
        assert_eq!(name, "test.example.org");
        assert_eq!(qtype, u16::from(RecordType::AAAA));
        assert_eq!(qclass, u16::from(DNSClass::IN));
        assert_eq!(after_q, 18);
        assert_eq!(hops, 1);
        Ok(())
    }

    #[test]
    fn strategy_padding_forward_pointer() -> Result<()> {
        let req = make_request("pad.example.net.", RecordType::A, 0x3333, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::PaddingForwardPointer,
            padding_bytes: 40,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x3333);
        assert_eq!(hdr.flags, FLAG_RD);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 0)
        );
        assert_eq!(&wire[12..14], &(0xC000u16 | 58).to_be_bytes());
        assert!(wire[18..58].iter().all(|&b| b == 0));

        let (name, qtype, qclass, after_q, hops) = read_question(&wire, 12)?;
        assert_eq!(name, "pad.example.net");
        assert_eq!(qtype, u16::from(RecordType::A));
        assert_eq!(qclass, u16::from(DNSClass::IN));
        assert_eq!(after_q, 18);
        assert_eq!(hops, 1);
        Ok(())
    }

    #[test]
    fn strategy_domain_in_edns0() -> Result<()> {
        let req = make_request("edns.example.com.", RecordType::A, 0x4444, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::DomainInEdns0,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x4444);
        assert_eq!(hdr.flags, FLAG_RD);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 1)
        );

        let (name, qtype, qclass, after_q, hops) = read_question(&wire, 12)?;
        assert_eq!(name, "edns.example.com");
        assert_eq!(qtype, u16::from(RecordType::A));
        assert_eq!(qclass, u16::from(DNSClass::IN));
        assert_eq!(after_q, 18);
        assert_eq!(hops, 1);

        // Verify EDNS0 OPT record at offset 18.
        assert_eq!(wire[18], 0x00); // root owner
        assert_eq!(u16::from_be_bytes([wire[19], wire[20]]), EDNS0_TYPE_OPT);
        assert_eq!(
            u16::from_be_bytes([wire[21], wire[22]]),
            EDNS0_UDP_PAYLOAD_SIZE
        );
        assert_eq!(
            u32::from_be_bytes([wire[23], wire[24], wire[25], wire[26]]),
            0
        );
        let rdlength = u16::from_be_bytes([wire[27], wire[28]]) as usize;
        assert_eq!(wire.len(), 29 + rdlength);
        let opt_code = u16::from_be_bytes([wire[29], wire[30]]);
        let opt_len = u16::from_be_bytes([wire[31], wire[32]]) as usize;
        assert_eq!(opt_code, EDNS0_LAB_OPTION_CODE);
        assert_eq!(rdlength, 4 + opt_len);
        // Compression pointer at offset 12 points exactly to offset 33 (OPT data start).
        assert_eq!(&wire[12..14], &(0xC000u16 | 33).to_be_bytes());
        let (opt_name, opt_end, opt_hops) = resolve_wire_name(&wire, 33)?;
        assert_eq!(opt_name, "edns.example.com");
        assert_eq!(opt_end, 33 + opt_len);
        assert_eq!(opt_hops, 0);
        Ok(())
    }

    #[test]
    fn strategy_split_labels_pointer_multi_and_single_label() -> Result<()> {
        // Multi-label domain: first label literal at 12, then pointer to remaining labels.
        let req = make_request("sub.example.com.", RecordType::A, 0x5555, true);
        let cfg = DnsLabConfig::default();
        assert_eq!(cfg.strategy, DnsLabStrategy::SplitLabelsPointer);
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x5555);
        assert_eq!(hdr.flags, FLAG_RD);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 0)
        );
        // Literal first label "\x03sub" at 12..16, pointer at 16..18 to 22.
        assert_eq!(&wire[12..16], b"\x03sub");
        assert_eq!(&wire[16..18], &(0xC000u16 | 22).to_be_bytes());

        let (name, qtype, qclass, after_q, hops) = read_question(&wire, 12)?;
        assert_eq!(name, "sub.example.com");
        assert_eq!(qtype, u16::from(RecordType::A));
        assert_eq!(qclass, u16::from(DNSClass::IN));
        assert_eq!(after_q, 22);
        assert_eq!(hops, 1);

        // Single-label domain falls back cleanly to forward-pointer.
        let single = make_request("localhost.", RecordType::A, 0x5556, true);
        let wire_single = build_lab_dns_query(&single, &cfg)?;
        assert_eq!(&wire_single[12..14], &(0xC000u16 | 18).to_be_bytes());
        let (name, _, _, after_q, hops) = read_question(&wire_single, 12)?;
        assert_eq!(name, "localhost");
        assert_eq!(after_q, 18);
        assert_eq!(hops, 1);
        Ok(())
    }

    #[test]
    fn strategy_q2_points_to_q1() -> Result<()> {
        let req = make_request("dup.example.com.", RecordType::TXT, 0x6666, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::Q2PointsToQ1,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x6666);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (2, 0, 0, 0)
        );

        let (n1, t1, c1, q2_off, h1) = read_question(&wire, 12)?;
        assert_eq!((n1.as_str(), t1, c1, h1), ("dup.example.com", 16, 1, 0));
        assert_eq!(&wire[q2_off..q2_off + 2], &[0xC0, 0x0C]);
        let (n2, t2, c2, end, h2) = read_question(&wire, q2_off)?;
        assert_eq!((n2.as_str(), t2, c2, h2), ("dup.example.com", 16, 1, 1));
        assert_eq!(end, wire.len());
        Ok(())
    }

    #[test]
    fn strategy_falsify_qdcount() -> Result<()> {
        let req = make_request("one.example.com.", RecordType::A, 0x7777, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::FalsifyQdcount,
            fake_qdcount: 5,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0x7777);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (5, 0, 0, 0)
        );

        let (name, qtype, qclass, end, hops) = read_question(&wire, 12)?;
        assert_eq!(
            (name.as_str(), qtype, qclass, hops),
            ("one.example.com", 1, 1, 0)
        );
        assert_eq!(end, wire.len());
        Ok(())
    }

    #[test]
    fn strategy_multi_question_qtype() -> Result<()> {
        for (q2_type, expected_code) in [
            (DnsLabQ2Type::Aaaa, 28u16),
            (DnsLabQ2Type::Txt, 16u16),
            (DnsLabQ2Type::Any, 255u16),
        ] {
            let req = make_request("multi.example.com.", RecordType::A, 0x8888, true);
            let cfg = DnsLabConfig {
                strategy: DnsLabStrategy::MultiQuestionQtype,
                q2_type,
                ..Default::default()
            };
            let wire = build_lab_dns_query(&req, &cfg)?;
            let hdr = parse_header(&wire);
            assert_eq!(
                (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
                (2, 0, 0, 0)
            );
            let (n1, t1, c1, q2_off, _) = read_question(&wire, 12)?;
            let (n2, t2, c2, end, h2) = read_question(&wire, q2_off)?;
            assert_eq!((n1.as_str(), t1, c1), ("multi.example.com", 1, 1));
            assert_eq!(
                (n2.as_str(), t2, c2, h2),
                ("multi.example.com", expected_code, 1, 1)
            );
            assert_eq!(end, wire.len());
        }
        Ok(())
    }

    #[test]
    fn strategy_multi_question_decoy() -> Result<()> {
        let req = make_request("target.example.net.", RecordType::AAAA, 0x9999, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::MultiQuestionDecoy,
            decoy_domain: "cdn.benign.org".to_owned(),
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (2, 0, 0, 0)
        );
        let (n1, t1, c1, q2_off, _) = read_question(&wire, 12)?;
        let (n2, t2, c2, end, _) = read_question(&wire, q2_off)?;
        assert_eq!((n1.as_str(), t1, c1), ("target.example.net", 28, 1));
        assert_eq!((n2.as_str(), t2, c2), ("cdn.benign.org", 28, 1));
        assert_eq!(end, wire.len());
        Ok(())
    }

    #[test]
    fn strategy_flags_tc_z() -> Result<()> {
        let req = make_request("flags.example.com.", RecordType::A, 0xAAAA, true);
        for (flags_z, flags_tc, expected_flags) in [
            (true, false, FLAG_RD | FLAG_Z),
            (false, true, FLAG_RD | FLAG_TC),
            (true, true, FLAG_RD | FLAG_Z | FLAG_TC),
        ] {
            let cfg = DnsLabConfig {
                strategy: DnsLabStrategy::FlagsTcZ,
                flags_z,
                flags_tc,
                ..Default::default()
            };
            let wire = build_lab_dns_query(&req, &cfg)?;
            let hdr = parse_header(&wire);
            assert_eq!(hdr.id, 0xAAAA);
            assert_eq!(hdr.flags, expected_flags);
            assert_eq!(
                (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
                (1, 0, 0, 0)
            );
            let (name, qtype, qclass, end, _) = read_question(&wire, 12)?;
            assert_eq!((name.as_str(), qtype, qclass), ("flags.example.com", 1, 1));
            assert_eq!(end, wire.len());
        }
        Ok(())
    }

    #[test]
    fn strategy_fake_counts() -> Result<()> {
        let req = make_request("counts.example.com.", RecordType::A, 0xBBBB, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::FakeCounts,
            fake_ancount: 2,
            fake_nscount: 1,
            fake_arcount: 3,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0xBBBB);
        assert_eq!(hdr.flags, FLAG_RD);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 2, 1, 3)
        );
        let (name, qtype, qclass, end, _) = read_question(&wire, 12)?;
        assert_eq!((name.as_str(), qtype, qclass), ("counts.example.com", 1, 1));
        assert_eq!(end, wire.len());
        Ok(())
    }

    #[test]
    fn strategy_non_standard_opcode() -> Result<()> {
        let req = make_request("opcode.example.com.", RecordType::A, 0xCCCC, true);
        let cfg = DnsLabConfig {
            strategy: DnsLabStrategy::NonStandardOpcode,
            ..Default::default()
        };
        let wire = build_lab_dns_query(&req, &cfg)?;
        let hdr = parse_header(&wire);
        assert_eq!(hdr.id, 0xCCCC);
        assert_eq!((hdr.flags & FLAG_OPCODE_MASK) >> 11, 1); // IQUERY
        assert_eq!(hdr.flags, FLAG_RD | FLAG_OPCODE_IQUERY);
        assert_eq!(
            (hdr.qdcount, hdr.ancount, hdr.nscount, hdr.arcount),
            (1, 0, 0, 0)
        );
        let (name, qtype, qclass, end, _) = read_question(&wire, 12)?;
        assert_eq!((name.as_str(), qtype, qclass), ("opcode.example.com", 1, 1));
        assert_eq!(end, wire.len());
        Ok(())
    }

    #[test]
    fn validation_rejects_invalid_configs_and_requests() {
        assert!(DnsLabConfig::default().validate().is_ok());

        for bad in [
            DnsLabConfig {
                pointer_chain_depth: 17,
                ..Default::default()
            },
            DnsLabConfig {
                pointer_chain_depth: 65,
                ..Default::default()
            },
            DnsLabConfig {
                padding_bytes: 0,
                ..Default::default()
            },
            DnsLabConfig {
                padding_bytes: 257,
                ..Default::default()
            },
            DnsLabConfig {
                fake_qdcount: 1,
                ..Default::default()
            },
            DnsLabConfig {
                fake_qdcount: 17,
                ..Default::default()
            },
            DnsLabConfig {
                decoy_domain: "".into(),
                ..Default::default()
            },
            DnsLabConfig {
                decoy_domain: ".".into(),
                ..Default::default()
            },
            DnsLabConfig {
                decoy_domain: "bad domain.com".into(),
                ..Default::default()
            },
            DnsLabConfig {
                decoy_domain: "bad..domain.com".into(),
                ..Default::default()
            },
            DnsLabConfig {
                strategy: DnsLabStrategy::FlagsTcZ,
                flags_z: false,
                flags_tc: false,
                ..Default::default()
            },
            DnsLabConfig {
                strategy: DnsLabStrategy::FakeCounts,
                fake_ancount: 0,
                fake_nscount: 0,
                fake_arcount: 0,
                ..Default::default()
            },
        ] {
            assert!(
                bad.validate().is_err(),
                "expected validation failure for {bad:?}"
            );
        }

        // Empty query list fails cleanly.
        let empty = Message::new();
        assert!(build_lab_dns_query(&empty, &DnsLabConfig::default()).is_err());
    }

    #[test]
    fn serde_roundtrip_and_aliases() -> Result<()> {
        let cfg: DnsLabConfig = serde_json::from_value(serde_json::json!({
            "strategy": "multi-question-qtype",
            "pointer-chain-depth": 24,
            "padding-bytes": 64,
            "fake-qdcount": 3,
            "q2-type": "txt",
            "decoy-domain": "example.org",
            "flags-z": false,
            "flags-tc": true,
            "fake-ancount": 0,
            "fake-nscount": 1,
            "fake-arcount": 0
        }))?;
        assert_eq!(cfg.strategy, DnsLabStrategy::MultiQuestionQtype);
        assert_eq!(cfg.q2_type, DnsLabQ2Type::Txt);
        cfg.validate()?;

        // Unknown field is rejected.
        assert!(
            serde_json::from_value::<DnsLabConfig>(serde_json::json!({
                "unknown-field": 1
            }))
            .is_err()
        );

        // Every strategy round-trips through as_str / FromStr / serde.
        for strategy in [
            DnsLabStrategy::DeepPointerChain,
            DnsLabStrategy::ForwardPointer,
            DnsLabStrategy::PaddingForwardPointer,
            DnsLabStrategy::DomainInEdns0,
            DnsLabStrategy::SplitLabelsPointer,
            DnsLabStrategy::Q2PointsToQ1,
            DnsLabStrategy::FalsifyQdcount,
            DnsLabStrategy::MultiQuestionQtype,
            DnsLabStrategy::MultiQuestionDecoy,
            DnsLabStrategy::FlagsTcZ,
            DnsLabStrategy::FakeCounts,
            DnsLabStrategy::NonStandardOpcode,
        ] {
            assert_eq!(DnsLabStrategy::from_str(strategy.as_str())?, strategy);
            let encoded = serde_json::to_string(&strategy)?;
            assert_eq!(serde_json::from_str::<DnsLabStrategy>(&encoded)?, strategy);
        }
        Ok(())
    }
}
